package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/api/middleware"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/netguard"
	"github.com/LaokeQwQ/CheeseWAF/internal/realtime"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage/log_sink"
	"github.com/go-chi/chi/v5"
)

func TestAIConfigUsesProviderAndHidesHeader(t *testing.T) {
	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIKey = "existing-secret"
	cfg.AI.APIKeyHeader = "api-key"
	cfg.AI.InvocationModelName = "provider-model"
	cfg.AI.DisplayModelName = "Visible Model"
	cfg.AI.ContextWindow = 131072
	cfg.AI.ReasoningEffort = "high"
	cfg.AI.ModelListPath = "models"
	cfg.AI.BalancePath = "balance"
	cfg.AI.UsagePath = "usage"
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	handler := New(Options{Config: &cfg, ConfigPath: configPath})

	// Use a vendor-neutral public host. Local fake-ip/proxy DNS can map real
	// provider names onto 198.18.0.0/15 and trip the private-base guard.
	const apiBase = "https://example.com/v1"
	if host, err := url.Parse(apiBase); err == nil {
		if ips, lookupErr := net.LookupIP(host.Hostname()); lookupErr == nil {
			for _, ip := range ips {
				if !netguard.IsPublicIP(ip) {
					t.Skip("environment resolves the test API host to a non-public address (local fake-ip/proxy DNS)")
				}
			}
		}
	}
	body := []byte(`{"enabled":true,"provider":"openai","api_base":"` + apiBase + `","api_key":"replacement-secret","api_key_header":"x-api-key","model":"local-model","async":true}`)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body))
	handler.UpdateAIConfig(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected ai config update ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if cfg.AI.Provider != "openai" || cfg.AI.APIKey != "replacement-secret" || cfg.AI.APIBase != apiBase {
		t.Fatalf("unexpected saved AI config: %+v", cfg.AI)
	}

	var response struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data["provider"] != "openai" {
		t.Fatalf("expected provider in response, got %+v", response.Data)
	}
	if _, ok := response.Data["api_key_header"]; ok {
		t.Fatalf("api_key_header should not be returned to the Web UI: %+v", response.Data)
	}
	if _, ok := response.Data["api_key"]; ok {
		t.Fatalf("api_key should not be returned to the Web UI: %+v", response.Data)
	}
	assistant, _ := response.Data["assistant"].(map[string]any)
	if assistant["invocation_model_name"] != "provider-model" || assistant["display_model_name"] != "Visible Model" || assistant["reasoning_effort"] != "high" {
		t.Fatalf("model identity and reasoning metadata missing from config view: %+v", assistant)
	}
}

func TestAIOpsUsageSupportsPresetsAndRejectsUnsafeCustomRanges(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	oldStore := currentAIUsageStore()
	store := ai.NewUsageStore(ai.UsageStoreOptions{Now: func() time.Time { return now }})
	processAIUsageStore.Store(store)
	t.Cleanup(func() { processAIUsageStore.Store(oldStore) })
	store.Record(ai.UsageEvent{At: now.Add(-48 * time.Hour), Provider: "openai", Model: "recent", InputTokens: 1200, OutputTokens: 800})
	store.Record(ai.UsageEvent{At: now.Add(-8 * 24 * time.Hour), Provider: "openai", Model: "old", InputTokens: 1, OutputTokens: 1})

	cfg := config.Default()
	h := New(Options{Config: &cfg, Clock: &handlerTestClock{now: now}})
	recorder := httptest.NewRecorder()
	h.AIOpsUsage(recorder, httptest.NewRequest(http.MethodGet, "/api/ai/ops/usage?range=7d", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"call_count":1`) || !strings.Contains(recorder.Body.String(), `"total_tokens_formatted":"2.00K"`) {
		t.Fatalf("unexpected 7d usage response: code=%d body=%s", recorder.Code, recorder.Body.String())
	}

	for _, query := range []string{
		"range=custom&start=2026-09-11T00:00:00Z&end=2026-09-11T01:00:00Z",
		"range=custom&start=2026-09-10T10:00:00%2B08:00&end=2026-09-10T11:00:00%2B08:00",
		"range=custom&start=2026-09-10T11:00:00Z&end=2026-09-10T10:00:00Z",
		"range=custom&start=2026-06-01T00:00:00Z&end=2026-09-10T12:00:00Z",
	} {
		recorder = httptest.NewRecorder()
		h.AIOpsUsage(recorder, httptest.NewRequest(http.MethodGet, "/api/ai/ops/usage?"+query, nil))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("unsafe custom query %q returned %d: %s", query, recorder.Code, recorder.Body.String())
		}
	}
}

func TestAIOpsProviderStatusNeverReturnsRawProviderErrorsOrSecrets(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"raw prompt existing-secret"}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.APIBase = upstream.URL
	cfg.AI.APIKey = "existing-secret"
	cfg.AI.Model = "actual-model"
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.BalancePath = "balance"
	cfg.AI.UsagePath = "usage"
	h := New(Options{Config: &cfg})
	recorder := httptest.NewRecorder()
	h.AIOpsProviders(recorder, httptest.NewRequest(http.MethodGet, "/api/ai/ops/providers", nil))
	body := recorder.Body.String()
	if recorder.Code != http.StatusOK || !strings.Contains(body, `"status":"degraded"`) {
		t.Fatalf("unexpected provider status: code=%d body=%s", recorder.Code, body)
	}
	if strings.Contains(body, "raw prompt") || strings.Contains(body, "existing-secret") {
		t.Fatalf("provider raw error or secret leaked: %s", body)
	}
}

func TestHandlerRuntimeAIClientsRecordLocalUsage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	defer upstream.Close()
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	oldStore := currentAIUsageStore()
	store := ai.NewUsageStore(ai.UsageStoreOptions{Now: func() time.Time { return now }})
	processAIUsageStore.Store(store)
	t.Cleanup(func() { processAIUsageStore.Store(oldStore) })

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.APIBase = upstream.URL
	cfg.AI.APIKey = "secret"
	cfg.AI.Model = "actual-model"
	cfg.AI.AllowPrivateAPIBase = true
	h := New(Options{Config: &cfg})
	if _, err := h.aiAssistantClient().CompleteWithUsage(context.Background(), []ai.Message{{Role: "user", Content: "ping"}}); err != nil {
		t.Fatalf("complete: %v", err)
	}
	snapshot, err := store.Snapshot(ai.UsageRange{Start: now.Add(-time.Hour), End: now})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.CallCount != 1 || snapshot.TotalTokens != 7 {
		t.Fatalf("handler runtime client did not record usage: %+v", snapshot)
	}
}

func TestUpdateAIConfigPersistsProviderPathsAndSeparateModelIdentity(t *testing.T) {
	cfg := config.Default()
	cfg.AI.APIKey = "existing-secret"
	cfg.AI.AllowPrivateAPIBase = true
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Config: &cfg, ConfigPath: configPath})
	body := []byte(`{
		"enabled":true,
		"provider":"openai",
		"api_base":"http://127.0.0.1:9999/v1",
		"api_key":"replacement-secret-for-assistant-config",
		"model":"assistant-invoke",
		"allow_private_api_base":true,
		"assistant":{
			"provider":"openai",
			"api_base":"http://127.0.0.1:9999/v1",
			"api_key":"replacement-secret-for-assistant-config",
			"model":"assistant-invoke",
			"invocation_model_name":"assistant-invoke",
			"display_model_name":"Assistant Visible",
			"context_window":131072,
			"reasoning_effort":"medium",
			"model_list_path":"models",
			"balance_path":"account/balance",
			"usage_path":"account/usage",
			"configured_catalog":[{"id":"assistant-invoke","display_name":"Assistant Visible","context_window":131072,"reasoning_efforts":["low","medium"]}],
			"allow_private_api_base":true
		},
		"reasoning":{
			"provider":"openai",
			"api_base":"http://127.0.0.1:9999/v1",
			"api_key":"replacement-secret-for-reasoning-config",
			"model":"reasoning-invoke",
			"invocation_model_name":"reasoning-invoke",
			"display_model_name":"Reasoning Visible",
			"context_window":200000,
			"reasoning_effort":"high",
			"model_list_path":"models",
			"balance_path":"account/balance",
			"usage_path":"account/usage",
			"allow_private_api_base":true
		}
	}`)
	recorder := httptest.NewRecorder()
	h.UpdateAIConfig(recorder, httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("update AI config: %d %s", recorder.Code, recorder.Body.String())
	}
	assistant := cfg.AI.Assistant
	reasoning := cfg.AI.Reasoning
	if assistant.InvocationModelName != "assistant-invoke" || assistant.DisplayModelName != "Assistant Visible" || assistant.ContextWindow != 131072 || assistant.ReasoningEffort != "medium" {
		t.Fatalf("assistant metadata was not persisted: %+v", assistant)
	}
	if assistant.ModelListPath != "models" || assistant.BalancePath != "account/balance" || assistant.UsagePath != "account/usage" || len(assistant.ConfiguredCatalog) != 1 {
		t.Fatalf("assistant provider operations config was not persisted: %+v", assistant)
	}
	if reasoning.InvocationModelName != "reasoning-invoke" || reasoning.DisplayModelName != "Reasoning Visible" || reasoning.ReasoningEffort != "high" {
		t.Fatalf("reasoning metadata was not persisted: %+v", reasoning)
	}
	if strings.Contains(recorder.Body.String(), "existing-secret") || strings.Contains(recorder.Body.String(), `"api_key":`) {
		t.Fatalf("config response leaked API key material: %s", recorder.Body.String())
	}
}

func TestUpdateAIConfigCanClearOptionalProviderOperationPaths(t *testing.T) {
	cfg := config.Default()
	cfg.AI.Enabled = false
	cfg.AI.Assistant = config.AIModelConfig{
		Provider: "openai", APIBase: "https://example.invalid/v1", Model: "model",
		ModelListPath: "models", BalancePath: "account/balance", UsagePath: "account/usage",
	}
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Config: &cfg, ConfigPath: configPath})
	body := []byte(`{"enabled":false,"async":true,"assistant":{"provider":"openai","api_base":"https://example.invalid/v1","model":"model","model_list_path":"","balance_path":"","usage_path":"","allow_private_api_base":false}}`)
	recorder := httptest.NewRecorder()
	h.UpdateAIConfig(recorder, httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("clear provider operation paths: %d %s", recorder.Code, recorder.Body.String())
	}
	if cfg.AI.Assistant.ModelListPath != "" || cfg.AI.Assistant.BalancePath != "" || cfg.AI.Assistant.UsagePath != "" {
		t.Fatalf("optional provider paths were not cleared: %+v", cfg.AI.Assistant)
	}
}

func TestAIApprovalRecoveryFiltersByRequesterSession(t *testing.T) {
	cfg := config.Default()
	store := ai.NewApprovalStore()
	tool := approvalRecoveryTestTool{}
	owned, err := store.CreateFor(tool, map[string]any{"enabled": true}, "enable test", ai.ApprovalActor{Subject: "user-1", SessionID: "session-1", Username: "one"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.CreateFor(tool, nil, "other", ai.ApprovalActor{Subject: "user-2", SessionID: "session-2", Username: "two"})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Options{Config: &cfg, AssistantApprovals: store})
	router := chi.NewRouter()
	router.Get("/approvals", h.ListAIApprovals)
	router.Get("/approvals/{id}", h.GetAIApproval)

	request := withAIApprovalClaims(httptest.NewRequest(http.MethodGet, "/approvals", nil), "user-1", "session-1", "readonly")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"items"`) || !strings.Contains(recorder.Body.String(), `"total":1`) || !strings.Contains(recorder.Body.String(), owned.ID) || strings.Contains(recorder.Body.String(), other.ID) {
		t.Fatalf("unexpected requester list: code=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = withAIApprovalClaims(httptest.NewRequest(http.MethodGet, "/approvals/"+owned.ID, nil), "user-1", "other-session", "readonly")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected session mismatch forbidden, got %d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAIApprovalRecoveryAllowsCrossUserApprover(t *testing.T) {
	cfg := config.Default()
	cfg.APISec.Permissions["approver"] = []string{"read:ai", "approve:ai"}
	store := ai.NewApprovalStore()
	request, err := store.CreateFor(approvalRecoveryTestTool{}, nil, "", ai.ApprovalActor{Subject: "user-1", SessionID: "session-1"})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Options{Config: &cfg, AssistantApprovals: store})
	router := chi.NewRouter()
	router.Get("/approvals", h.ListAIApprovals)
	router.Get("/approvals/{id}", h.GetAIApproval)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, withAIApprovalClaims(httptest.NewRequest(http.MethodGet, "/approvals/"+request.ID, nil), "approver-1", "approver-session", "approver"))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), request.ID) {
		t.Fatalf("expected cross-user approver access, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

type approvalRecoveryTestTool struct{}

func (approvalRecoveryTestTool) Name() string                    { return "approval_recovery_test" }
func (approvalRecoveryTestTool) Description() string             { return "approval recovery test" }
func (approvalRecoveryTestTool) Sensitivity() ai.ToolSensitivity { return ai.Modify }
func (approvalRecoveryTestTool) Parameters() map[string]any      { return map[string]any{"type": "object"} }
func (approvalRecoveryTestTool) Execute(context.Context, map[string]any) (*ai.ToolResult, error) {
	return &ai.ToolResult{Success: true}, nil
}

func withAIApprovalClaims(request *http.Request, subject, sessionID, role string) *http.Request {
	claims := &middleware.Claims{Subject: subject, ID: sessionID, Username: subject, Role: role}
	return request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, claims))
}

func TestAIModelsCanUseUnsavedOpenAIConfig(t *testing.T) {
	var gotPath string
	var gotAuthorization string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuthorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"catalog-alpha","owned_by":"test-alpha"},{"id":"catalog-beta","owned_by":"test-beta"}]}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AI.Enabled = false
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = "https://saved.invalid/v1"
	cfg.AI.APIKey = "saved-key"
	cfg.AI.AllowPrivateAPIBase = true
	handler := New(Options{Config: &cfg})

	raw, _ := json.Marshal(map[string]any{
		"provider":               "openai",
		"api_base":               upstream.URL,
		"api_key":                "typed-key",
		"allow_private_api_base": true,
	})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/models", bytes.NewReader(raw))
	handler.AIModels(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected models ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if gotPath != "/models" || gotAuthorization != "Bearer typed-key" {
		t.Fatalf("expected unsaved config to be used, path=%q authorization=%q", gotPath, gotAuthorization)
	}
	if cfg.AI.APIBase != "https://saved.invalid/v1" || cfg.AI.APIKey != "saved-key" || cfg.AI.Enabled {
		t.Fatalf("AIModels should not persist temporary config: %+v", cfg.AI)
	}
	var response struct {
		Data struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			Total int `json:"total"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data.Total != 2 || response.Data.Items[0].ID != "catalog-alpha" {
		t.Fatalf("unexpected model response: %+v", response.Data)
	}
}

func TestAITestConnectionCanUseUnsavedOpenAIConfig(t *testing.T) {
	var gotPath string
	var gotAuthorization string
	var gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		gotBody = raw.String()
		gotPath = r.URL.Path
		gotAuthorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = "https://saved.invalid/v1"
	cfg.AI.APIKey = "saved-key"
	cfg.AI.Model = "saved-model"
	cfg.AI.AllowPrivateAPIBase = true
	handler := New(Options{Config: &cfg})

	raw, _ := json.Marshal(map[string]any{
		"target":                 "assistant",
		"provider":               "openai",
		"api_base":               upstream.URL,
		"api_key":                "typed-key",
		"model":                  "typed-model",
		"allow_private_api_base": true,
	})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/test", bytes.NewReader(raw))
	handler.TestAIConnection(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected test connection ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if gotPath != "/chat/completions" || gotAuthorization != "Bearer typed-key" || !strings.Contains(gotBody, "typed-model") {
		t.Fatalf("expected unsaved config to be used, path=%q authorization=%q body=%s", gotPath, gotAuthorization, gotBody)
	}
	if cfg.AI.APIBase != "https://saved.invalid/v1" || cfg.AI.APIKey != "saved-key" || cfg.AI.Model != "saved-model" {
		t.Fatalf("TestAIConnection should not persist temporary config: %+v", cfg.AI)
	}
}

func TestAITestConnectionRejectsMissingAPIKeyBeforeProviderCall(t *testing.T) {
	var called bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = upstream.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = ""
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg})

	raw, _ := json.Marshal(map[string]any{
		"target":                 "assistant",
		"provider":               "openai",
		"api_base":               upstream.URL,
		"api_key":                "",
		"model":                  "test-model",
		"allow_private_api_base": true,
	})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/test", bytes.NewReader(raw))
	handler.TestAIConnection(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected missing key to be rejected before provider call, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if called {
		t.Fatalf("provider should not be called when api key is missing")
	}
	if !strings.Contains(recorder.Body.String(), "AI_KEY_REQUIRED") {
		t.Fatalf("expected AI_KEY_REQUIRED, body=%s", recorder.Body.String())
	}
}

func TestAIModelsRejectsPrivateAPIBaseByDefault(t *testing.T) {
	cfg := config.Default()
	cfg.AI.APIKey = "saved-key"
	handler := New(Options{Config: &cfg})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/models", bytes.NewReader([]byte(`{"provider":"openai","api_base":"http://127.0.0.1:11434/v1","api_key":"typed-key"}`)))
	handler.AIModels(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected private api base to be rejected, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "AI_API_BASE_INVALID") {
		t.Fatalf("expected invalid api base code, body=%s", recorder.Body.String())
	}
}

func TestUpdateAIConfigRejectsPrivateAPIBaseByDefault(t *testing.T) {
	cfg := config.Default()
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	handler := New(Options{Config: &cfg, ConfigPath: configPath})

	body := []byte(`{"enabled":true,"provider":"openai","api_base":"http://127.0.0.1:11434/v1","api_key":"typed-key","model":"local-model","async":true}`)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body))
	handler.UpdateAIConfig(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected private api base config to be rejected, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "AI_API_BASE_INVALID") {
		t.Fatalf("expected invalid api base code, body=%s", recorder.Body.String())
	}
}

func TestUpdateAIConfigAllowsPrivateAPIBaseWhenExplicit(t *testing.T) {
	cfg := config.Default()
	cfg.AI.AllowPrivateAPIBase = true
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	handler := New(Options{Config: &cfg, ConfigPath: configPath})

	body := []byte(`{"enabled":true,"provider":"openai","api_base":"http://127.0.0.1:11434/v1","api_key":"typed-key","model":"local-model","async":true,"allow_private_api_base":true}`)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body))
	handler.UpdateAIConfig(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected explicit private api base config ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !cfg.AI.AllowPrivateAPIBase || cfg.AI.APIBase != "http://127.0.0.1:11434/v1" {
		t.Fatalf("expected private api base to be saved only after explicit opt-in, got %+v", cfg.AI)
	}
}

func TestAIModelsRejectsInvalidAPIBase(t *testing.T) {
	cfg := config.Default()
	cfg.AI.APIKey = "saved-key"
	handler := New(Options{Config: &cfg})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/models", bytes.NewReader([]byte(`{"provider":"openai","api_base":"file:///tmp/models","api_key":"typed-key"}`)))
	handler.AIModels(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid api base to be rejected, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "AI_API_BASE_INVALID") {
		t.Fatalf("expected invalid api base code, body=%s", recorder.Body.String())
	}
}

func TestAnalyzeEventsAppliesTimeRange(t *testing.T) {
	start := time.Date(2026, 6, 8, 10, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	sink := &recordingAISink{
		items: []storage.LogEntry{{
			ID:        "event-1",
			Timestamp: start.Add(5 * time.Minute),
			Action:    "block",
			Category:  "sqli",
			URI:       "/?id=1",
		}},
	}
	cfg := config.Default()
	handler := New(Options{Config: &cfg, Sink: sink})
	raw, _ := json.Marshal(map[string]any{
		"limit": 20,
		"start": start.Format(time.RFC3339Nano),
		"end":   end.Format(time.RFC3339Nano),
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/events/analyze", bytes.NewReader(raw))
	handler.AnalyzeEvents(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected event analysis ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !sink.filter.StartTime.Equal(start) || !sink.filter.EndTime.Equal(end) || sink.filter.Limit != 20 {
		t.Fatalf("unexpected log filter: %+v", sink.filter)
	}
}

func TestAIEventSelectionFiltersCapacityBeforeLimit(t *testing.T) {
	sink, err := log_sink.NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	now := time.Now().UTC()
	for _, entry := range []storage.LogEntry{
		{ID: "rule", Timestamp: now.Add(-time.Second), Action: "block", Category: "origin_capacity", StatusCode: 403},
		{ID: "busy", Timestamp: now, Action: "error", Category: "origin_capacity", StatusCode: 503},
	} {
		if err := sink.Write(t.Context(), &entry); err != nil {
			t.Fatal(err)
		}
	}
	h := New(Options{Config: ptrConfig(config.Default()), Sink: sink})
	for path, run := range map[string]http.HandlerFunc{
		"/api/ai/events/analyze":        h.AnalyzeEvents,
		"/api/ai/events/analyze/stream": h.AnalyzeEventsStream,
	} {
		w := httptest.NewRecorder()
		run(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"limit":1}`)))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"log_id":"rule"`) || strings.Contains(w.Body.String(), `"log_id":"busy"`) {
			t.Errorf("%s: expected only the rule hit, got %d %s", path, w.Code, w.Body.String())
		}
	}

	r := withAIApprovalClaims(httptest.NewRequest(http.MethodPost, "/api/ai/assistant", nil), "reader", "session", "admin")
	reply, err := h.runAssistantAgent(r.Context(), aiAssistantPayload{Message: "hello", Limit: 1}, nil)
	if err != nil || !reflect.DeepEqual(reply.LogIDs, []string{"rule"}) {
		t.Fatalf("local assistant: expected only the rule hit, got %+v err=%v", reply, err)
	}
}

func TestAnalyzeEventsRejectsInvalidTimeRange(t *testing.T) {
	cfg := config.Default()
	handler := New(Options{Config: &cfg})
	body := []byte(`{"start":"2026-06-08T11:00:00Z","end":"2026-06-08T10:00:00Z"}`)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/events/analyze", bytes.NewReader(body))
	handler.AnalyzeEvents(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected bad time range, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAnalyzeEventsRejectsBatchAboveCostBoundary(t *testing.T) {
	handler := New(Options{Config: ptrConfig(config.Default())})
	for _, endpoint := range []string{"/api/ai/events/analyze", "/api/ai/events/analyze/stream"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader([]byte(`{"limit":21}`)))
		if strings.HasSuffix(endpoint, "/stream") {
			handler.AnalyzeEventsStream(recorder, request)
		} else {
			handler.AnalyzeEvents(recorder, request)
		}
		if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "AI_BATCH_LIMIT_EXCEEDED") {
			t.Fatalf("endpoint %s accepted oversized batch: %d %s", endpoint, recorder.Code, recorder.Body.String())
		}
	}
}

func TestAnalyzeLogReferenceLoadsStoredEvent(t *testing.T) {
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:         "log-1",
		TraceID:    "trace-real",
		Action:     "block",
		Category:   "sqli",
		Severity:   "high",
		Method:     http.MethodGet,
		URI:        "/search?q=1",
		ClientIP:   "203.0.113.9",
		DetectorID: "semantic.sqli",
	}}}
	handler := New(Options{Config: ptrConfig(config.Default()), Sink: sink})
	body := []byte(`{"reference":"trace-real","event":{"id":"fake","trace_id":"trace-real","category":"xss","severity":"low","uri":"/fake"}}`)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/analyze", bytes.NewReader(body))
	handler.AnalyzeLog(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected analysis ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got := response.Data["risk"]; got != "high" {
		t.Fatalf("expected stored event risk, got %v response=%+v", got, response.Data)
	}
	if got := response.Data["summary"]; !strings.Contains(got.(string), "sqli") || strings.Contains(got.(string), "xss") {
		t.Fatalf("expected summary to use stored event, got %q", got)
	}
	if len(sink.filters) == 0 || sink.filters[0].TraceID != "trace-real" {
		t.Fatalf("expected first query by trace reference, filters=%+v", sink.filters)
	}
}

func TestAnalyzeLogReferenceNotFound(t *testing.T) {
	sink := &filteringAISink{}
	handler := New(Options{Config: ptrConfig(config.Default()), Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/analyze", bytes.NewReader([]byte(`{"reference":"missing-trace"}`)))
	handler.AnalyzeLog(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("expected log not found, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAnalyzeLogLegacyPayloadPrefersStoredEvent(t *testing.T) {
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:       "stored-id",
		TraceID:  "trace-from-legacy",
		Action:   "block",
		Category: "rce",
		Severity: "critical",
		URI:      "/api/run",
	}}}
	handler := New(Options{Config: ptrConfig(config.Default()), Sink: sink})
	body := []byte(`{"id":"client-id","trace_id":"trace-from-legacy","action":"block","category":"xss","severity":"low","uri":"/client"}`)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/analyze", bytes.NewReader(body))
	handler.AnalyzeLog(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected analysis ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got := response.Data["risk"]; got != "critical" {
		t.Fatalf("expected stored critical risk, got %v response=%+v", got, response.Data)
	}
}

func TestAnalyzeLogStreamEmitsProviderTraceAndDone(t *testing.T) {
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:        "event-stream-analysis",
		TraceID:   "trace-stream-analysis",
		Action:    "block",
		Category:  "sqli",
		Severity:  "high",
		Method:    http.MethodGet,
		URI:       "/search?q=1",
		ClientIP:  "203.0.113.9",
		Timestamp: time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC),
	}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Checking\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\" \"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"evidence\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"SQLi\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":17,\"completion_tokens\":4,\"total_tokens\":21}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = server.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "test-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg, Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/analyze/stream", bytes.NewReader([]byte(`{"reference":"trace-stream-analysis","language":"zh-CN"}`)))
	handler.AnalyzeLogStream(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected stream ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); !strings.Contains(got, "text/event-stream") {
		t.Fatalf("expected SSE content type, got %q", got)
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"event: trace",
		`"type":"stream_open"`,
		`"type":"provider_response_start"`,
		`"type":"reasoning_delta","message":" "`,
		`"type":"content_delta"`,
		"event: done",
		`"summary":"SQLi"`,
		`"reasoning_summary":"Checking evidence"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q in body:\n%s", want, body)
		}
	}
}

func TestAnalyzeLogStreamFallsBackToDoneWhenProviderFails(t *testing.T) {
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:        "event-stream-provider-fail",
		TraceID:   "trace-stream-provider-fail",
		Action:    "block",
		Category:  "xss",
		Severity:  "medium",
		Method:    http.MethodPost,
		URI:       "/comment",
		ClientIP:  "203.0.113.20",
		Timestamp: time.Date(2026, 6, 11, 10, 5, 0, 0, time.UTC),
	}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad api key", http.StatusUnauthorized)
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = server.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "bad-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg, Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/analyze/stream", bytes.NewReader([]byte(`{"reference":"trace-stream-provider-fail","language":"en-US"}`)))
	handler.AnalyzeLogStream(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected stream fallback ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"event: trace",
		"event: done",
		`"log_id":"event-stream-provider-fail"`,
		`"ai_used":false`,
		"Provider error",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("fallback stream missing %q in body:\n%s", want, body)
		}
	}
	if strings.Contains(body, "event: error") {
		t.Fatalf("provider failure should be returned as heuristic done result, got body:\n%s", body)
	}
}

func TestAnalyzeEventsStreamEmitsItemsAndDone(t *testing.T) {
	now := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	sink := &filteringAISink{items: []storage.LogEntry{
		{
			ID:        "batch-event-1",
			TraceID:   "batch-trace-1",
			Timestamp: now,
			Action:    "block",
			Category:  "sqli",
			Severity:  "high",
			ClientIP:  "203.0.113.10",
			URI:       "/search?q=1",
		},
		{
			ID:        "batch-event-pass",
			TraceID:   "batch-trace-pass",
			Timestamp: now.Add(time.Second),
			Action:    "pass",
			Category:  "normal",
			Severity:  "info",
			ClientIP:  "198.51.100.20",
			URI:       "/",
		},
		{
			ID:        "batch-event-2",
			TraceID:   "batch-trace-2",
			Timestamp: now.Add(2 * time.Second),
			Action:    "challenge",
			Category:  "xss",
			Severity:  "medium",
			ClientIP:  "203.0.113.11",
			URI:       "/comment",
		},
	}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Reviewing\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"batch analysis\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = server.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "test-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg, Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/events/analyze/stream", bytes.NewReader([]byte(`{"limit":10,"language":"zh-CN"}`)))
	handler.AnalyzeEventsStream(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected event stream ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); !strings.Contains(got, "text/event-stream") {
		t.Fatalf("expected SSE content type, got %q", got)
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"event: trace",
		`"type":"stream_open"`,
		`"mode":"events_analysis"`,
		"event: item",
		`"log_id":"batch-event-1"`,
		`"log_id":"batch-event-2"`,
		"event: done",
		`"total":2`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("events stream missing %q in body:\n%s", want, body)
		}
	}
	if strings.Contains(body, "batch-event-pass") {
		t.Fatalf("events stream should skip pass events, body:\n%s", body)
	}
}

func TestAIAssistantReturnsRealToolExecutions(t *testing.T) {
	now := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:        "event-1",
		TraceID:   "trace-1",
		Timestamp: now,
		Action:    "block",
		Category:  "sqli",
		Severity:  "high",
		ClientIP:  "203.0.113.10",
		URI:       "/search?q=1",
	}}}
	handler := New(Options{Config: ptrConfig(config.Default()), Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant", bytes.NewReader([]byte(`{"message":"请读取系统状态和最近安全事件","limit":10}`)))
	request = withAIApprovalClaims(request, "ai-reader", "ai-reader-session", "admin")
	handler.AIAssistant(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected assistant ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			ToolExecutions []struct {
				Name        string `json:"name"`
				Sensitivity string `json:"sensitivity"`
				Result      *struct {
					Success bool   `json:"success"`
					Output  string `json:"output"`
				} `json:"result"`
			} `json:"tool_executions"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Data.ToolExecutions) != 2 {
		t.Fatalf("expected system and event tools, got %+v", response.Data.ToolExecutions)
	}
	seenEvents := false
	for _, call := range response.Data.ToolExecutions {
		if call.Sensitivity != "read_only" || call.Result == nil || !call.Result.Success {
			t.Fatalf("expected read-only successful tool call, got %+v", call)
		}
		if call.Name == "recent_security_events" && strings.Contains(call.Result.Output, "event-1") {
			seenEvents = true
		}
	}
	if !seenEvents {
		t.Fatalf("expected recent events tool output to include stored event: %+v", response.Data.ToolExecutions)
	}
}

func TestAIAssistantUsesKnowledgeBaseForProductQuestions(t *testing.T) {
	cfg := config.Default()
	cfg.AI.Knowledge.Enabled = true
	cfg.AI.Knowledge.Builtin = true
	handler := New(Options{Config: &cfg})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant", bytes.NewReader([]byte(`{"message":"How do self-learning rules reduce false positives?","limit":10}`)))
	handler.AIAssistant(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected assistant ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			ToolExecutions []struct {
				Name   string `json:"name"`
				Result *struct {
					Output string `json:"output"`
				} `json:"result"`
			} `json:"tool_executions"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, call := range response.Data.ToolExecutions {
		if call.Name == "knowledge_base" && call.Result != nil && strings.Contains(call.Result.Output, "ai-self-learning") {
			return
		}
	}
	t.Fatalf("expected knowledge_base tool execution, got %+v", response.Data.ToolExecutions)
}

func TestAIAssistantFetchesEventsOnlyAfterToolRequest(t *testing.T) {
	now := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:        "event-1",
		TraceID:   "trace-1",
		Timestamp: now,
		Action:    "block",
		Category:  "sqli",
		Severity:  "high",
		ClientIP:  "203.0.113.10",
		URI:       "/search?q=1",
	}}}
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		bodies = append(bodies, raw.String())
		w.Header().Set("Content-Type", "application/json")
		if len(bodies) == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"tool_calls\":[{\"name\":\"recent_security_events\",\"args\":{\"limit\":5}}]}"}}],"usage":{"prompt_tokens":31,"completion_tokens":9,"total_tokens":40}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"已读取工具结果：最近 1 条安全事件，1 条已拦截。"}}],"usage":{"prompt_tokens":41,"completion_tokens":12,"total_tokens":53}}`))
	}))
	defer server.Close()
	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = server.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "test-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg, Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant", bytes.NewReader([]byte(`{"message":"请分析最近安全事件","language":"zh-CN","limit":10}`)))
	request = withAIApprovalClaims(request, "ai-reader", "ai-reader-session", "admin")
	handler.AIAssistant(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected assistant ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if len(bodies) != 2 {
		t.Fatalf("expected planning and final AI calls, got %d bodies=%+v", len(bodies), bodies)
	}
	if strings.Contains(bodies[0], "event-1") || strings.Contains(bodies[0], "runtime_json") || strings.Contains(bodies[0], "event_json") {
		t.Fatalf("planning request should not include runtime/event data: %s", bodies[0])
	}
	if !strings.Contains(bodies[0], "使用{%Language}") || !strings.Contains(bodies[0], "Simplified Chinese") {
		t.Fatalf("planning request missing language directive: %s", bodies[0])
	}
	if !strings.Contains(bodies[1], "event-1") || !strings.Contains(bodies[1], "tool_results") {
		t.Fatalf("final request should include tool results only after execution: %s", bodies[1])
	}
	var response struct {
		Data struct {
			Answer         string `json:"answer"`
			AIUsed         bool   `json:"ai_used"`
			InputTokens    int    `json:"input_tokens"`
			OutputTokens   int    `json:"output_tokens"`
			ToolExecutions []struct {
				Name string `json:"name"`
			} `json:"tool_executions"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !response.Data.AIUsed || !strings.Contains(response.Data.Answer, "最近 1 条安全事件") || len(response.Data.ToolExecutions) != 1 {
		t.Fatalf("unexpected assistant response: %+v", response.Data)
	}
	if strings.Contains(response.Data.Answer, "工具结果") {
		t.Fatalf("assistant final answer leaked tool process: %s", response.Data.Answer)
	}
	if response.Data.InputTokens != 72 || response.Data.OutputTokens != 21 {
		t.Fatalf("expected aggregated token usage, got %+v", response.Data)
	}
}

func TestAIAssistantAllowsNonStreamingResponsePastServerWriteTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"OK after delay"}}],"usage":{"prompt_tokens":11,"completion_tokens":3,"total_tokens":14}}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = upstream.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "test-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg})
	server := httptest.NewUnstartedServer(http.HandlerFunc(handler.AIAssistant))
	server.Config.WriteTimeout = 80 * time.Millisecond
	server.Start()
	defer server.Close()

	client := server.Client()
	client.Timeout = 2 * time.Second
	resp, err := client.Post(server.URL, "application/json", strings.NewReader(`{"message":"hello","language":"en","limit":10}`))
	if err != nil {
		t.Fatalf("post assistant request: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read assistant response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected assistant ok, status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "OK after delay") {
		t.Fatalf("expected delayed AI answer, body=%s", body)
	}
}

func TestProviderStreamEmitterEmitsRepeatedWaitingProgress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan ai.AssistantTraceEvent, 4)
	timerSignal := make(chan time.Time, 1)
	tickerSignal := make(chan time.Time, 1)
	timerSignal <- time.Unix(1, 0)
	tickerSignal <- time.Unix(2, 0)
	timers := &testProviderWaitTimerFactory{timer: timerSignal, ticker: tickerSignal}
	_, stop := providerStreamEmitterWithTimers(ctx, "zh-CN", "planning", func(event ai.AssistantTraceEvent) {
		events <- event
	}, 5*time.Millisecond, 7*time.Millisecond, timers)
	defer stop()

	want := []string{"provider_first_event_slow", "provider_waiting_progress"}
	got := make([]string, 0, len(want))
	deadline := time.After(time.Second)
	for len(got) < len(want) {
		select {
		case event := <-events:
			if event.Type == "provider_first_event_slow" || event.Type == "provider_waiting_progress" {
				got = append(got, event.Type)
			}
		case <-deadline:
			t.Fatalf("expected repeated provider waiting progress %v, got %v", want, got)
		}
	}
	for index, wantType := range want {
		if got[index] != wantType {
			t.Fatalf("event %d = %q, want %q; all=%v", index, got[index], wantType, got)
		}
	}
	if timers.timerInterval != 5*time.Millisecond || timers.tickerInterval != 7*time.Millisecond {
		t.Fatalf("timer intervals=%s/%s, want 5ms/7ms", timers.timerInterval, timers.tickerInterval)
	}
}

type testProviderWaitSignal struct{ signal <-chan time.Time }

func (signal testProviderWaitSignal) C() <-chan time.Time { return signal.signal }
func (testProviderWaitSignal) Stop()                      {}

type testProviderWaitTimerFactory struct {
	timer          <-chan time.Time
	ticker         <-chan time.Time
	timerInterval  time.Duration
	tickerInterval time.Duration
}

func (factory *testProviderWaitTimerFactory) NewTimer(interval time.Duration) providerWaitSignal {
	factory.timerInterval = interval
	return testProviderWaitSignal{signal: factory.timer}
}

func (factory *testProviderWaitTimerFactory) NewTicker(interval time.Duration) providerWaitSignal {
	factory.tickerInterval = interval
	return testProviderWaitSignal{signal: factory.ticker}
}

func TestAIAssistantStreamEmitsToolTraceAndDone(t *testing.T) {
	now := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:        "event-stream-1",
		TraceID:   "trace-stream-1",
		Timestamp: now,
		Action:    "block",
		Category:  "sqli",
		Severity:  "high",
		ClientIP:  "203.0.113.10",
		URI:       "/search?q=1",
	}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.Contains(raw.String(), `"tools"`) {
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"recent_security_events\",\"arguments\":\"{\\\"limit\\\":5}\"}}]}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":31,\"completion_tokens\":5,\"total_tokens\":36}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"已基于工具 observation 完成分析。\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":41,\"completion_tokens\":8,\"total_tokens\":49}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()
	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = server.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "test-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg, Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant/stream", bytes.NewReader([]byte(`{"message":"请分析最近安全事件","language":"zh-CN","limit":10}`)))
	request = withAIApprovalClaims(request, "ai-reader", "ai-reader-session", "admin")
	handler.AIAssistantStream(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected assistant stream ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"event: trace",
		`"type":"planning_start"`,
		`"type":"tool_call"`,
		`"type":"tool_result"`,
		"event-stream-1",
		"event: done",
		`"answer":"已完成分析。"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q in body:\n%s", want, body)
		}
	}
}

func TestAIAssistantStreamStopsBeforeInferenceWhenInitialWriteFails(t *testing.T) {
	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = "https://ai.invalid/v1"
	cfg.AI.APIKey = "secret"
	cfg.AI.Model = "test"
	h := New(Options{Config: &cfg})
	w := &failingAssistantStreamWriter{header: make(http.Header)}
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant/stream", bytes.NewReader([]byte(`{"message":"hello"}`)))

	h.AIAssistantStream(w, request)

	if w.writeCalls != 1 {
		t.Fatalf("expected one failed initial SSE write and no inference writes, got %d", w.writeCalls)
	}
}

func TestAssistantStreamContextUsesLongRequestBudget(t *testing.T) {
	ctx, cancel := newAIStreamContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("expected stream context deadline")
	}
	remaining := time.Until(deadline)
	if remaining < 4*time.Minute+50*time.Second || remaining > 5*time.Minute+time.Second {
		t.Fatalf("unexpected stream budget: %s", remaining)
	}
}

type failingAssistantStreamWriter struct {
	header     http.Header
	writeCalls int
}

func (w *failingAssistantStreamWriter) Header() http.Header { return w.header }
func (w *failingAssistantStreamWriter) WriteHeader(int)     {}
func (w *failingAssistantStreamWriter) Flush()              {}
func (w *failingAssistantStreamWriter) Write([]byte) (int, error) {
	w.writeCalls++
	return 0, io.ErrClosedPipe
}

func TestAIAssistantStreamEmitsProviderReasoningBeforeDone(t *testing.T) {
	sink := &filteringAISink{items: []storage.LogEntry{{
		ID:        "event-stream-reasoning",
		TraceID:   "trace-stream-reasoning",
		Timestamp: time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC),
		Action:    "block",
		Category:  "xss",
		Severity:  "high",
		ClientIP:  "203.0.113.42",
		URI:       "/login",
	}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.Contains(raw.String(), `"tools"`) {
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"先读取最近事件\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"recent_security_events\",\"arguments\":\"{\\\"limit\\\":5}\"}}]}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":31,\"completion_tokens\":5,\"total_tokens\":36}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"基于 observation 汇总\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"已基于真实工具 observation 完成分析。\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":41,\"completion_tokens\":8,\"total_tokens\":49}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	cfg := config.Default()
	cfg.AI.Enabled = true
	cfg.AI.Provider = "openai"
	cfg.AI.APIBase = server.URL
	cfg.AI.AllowPrivateAPIBase = true
	cfg.AI.APIKey = "test-secret"
	cfg.AI.Model = "test-model"
	handler := New(Options{Config: &cfg, Sink: sink})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant/stream", bytes.NewReader([]byte(`{"message":"请分析最近安全事件","language":"zh-CN","limit":10}`)))
	request = withAIApprovalClaims(request, "ai-reader", "ai-reader-session", "admin")
	handler.AIAssistantStream(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected assistant stream ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	reasoningIndex := strings.Index(body, `"type":"reasoning_delta"`)
	doneIndex := strings.Index(body, "event: done")
	if reasoningIndex < 0 || doneIndex < 0 || reasoningIndex > doneIndex {
		t.Fatalf("expected reasoning delta before done, reasoning=%d done=%d body:\n%s", reasoningIndex, doneIndex, body)
	}
	for _, want := range []string{
		`"type":"provider_response_start"`,
		`"type":"tool_call_delta"`,
		`"type":"content_delta"`,
		`"answer":"已完成分析。"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q in body:\n%s", want, body)
		}
	}
}

func TestAIAssistantCreatesApprovalForConfigIntent(t *testing.T) {
	cfg := config.Default()
	cfg.Protection.Bot.Secret = "test-bot-secret-value"
	handler := New(Options{Config: &cfg})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/ai/assistant", bytes.NewReader([]byte(`{"message":"请帮我开启滑块验证码","limit":10}`)))
	request = withAIApprovalClaims(request, "admin-id", "admin-session", "admin")
	handler.AIAssistant(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected assistant ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			ToolExecutions []struct {
				Name     string `json:"name"`
				Approval *struct {
					ID       string         `json:"id"`
					ToolName string         `json:"tool_name"`
					Args     map[string]any `json:"args"`
					Diff     string         `json:"diff"`
					Status   string         `json:"status"`
				} `json:"approval"`
			} `json:"tool_executions"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Data.ToolExecutions) != 1 || response.Data.ToolExecutions[0].Approval == nil {
		t.Fatalf("expected one pending approval, got %+v", response.Data.ToolExecutions)
	}
	approval := response.Data.ToolExecutions[0].Approval
	if approval.ToolName != "set_bot_challenge" || approval.Status != "pending" || approval.Args["captcha_type"] != "slider" {
		t.Fatalf("unexpected approval: %+v", approval)
	}
	if strings.Contains(approval.Diff, cfg.Protection.Bot.Secret) || !strings.Contains(approval.Diff, "[redacted]") {
		t.Fatalf("approval diff should redact bot secret, got %s", approval.Diff)
	}
	if cfg.Protection.Bot.CAPTCHAType == "slider" && cfg.Protection.Bot.CAPTCHA {
		t.Fatal("bot captcha changed before approval")
	}
}

func TestAIToolApprovalExecutesOnceAndReloadsProtection(t *testing.T) {
	cfg := config.Default()
	cfg.APISec.Permissions["admin"] = append(append([]string(nil), cfg.APISec.Permissions["admin"]...), "approve:ai")
	cfg.APISec.Permissions["approver"] = []string{"read:ai", "approve:ai"}
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	var reloaded bool
	coordinator := &protectionPolicyCoordinatorStub{}
	handler := New(Options{
		Config:                      &cfg,
		ConfigPath:                  configPath,
		ProtectionPolicyCoordinator: coordinator,
		OnProtectionChanged: func(config.ProtectionConfig) error {
			reloaded = true
			return nil
		},
	})
	coordinator.handler = handler
	router := chi.NewRouter()
	router.Post("/execute", handler.ExecuteAITool)
	router.Post("/approvals/{id}/approve", handler.ApproveAIApproval)
	requester := &middleware.Claims{Subject: "operator-id", ID: "session-id", Username: "operator", Role: "admin"}
	approver := &middleware.Claims{Subject: "approver-id", ID: "approver-session", Username: "approver", Role: "approver"}
	withActor := func(actor *middleware.Claims, request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, actor))
	}

	args := `{"area":"bot_cc","level":"high"}`
	recorder := httptest.NewRecorder()
	request := withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","args":`+args+`}`))))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected approval request ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var first struct {
		Data struct {
			Approval *struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Diff   string `json:"diff"`
			} `json:"approval"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&first); err != nil {
		t.Fatalf("decode first: %v", err)
	}
	if first.Data.Approval == nil || first.Data.Approval.ID == "" || !strings.Contains(first.Data.Approval.Diff, `"bot_cc": "high"`) {
		t.Fatalf("expected pending approval with diff, got %+v", first.Data.Approval)
	}
	if cfg.Protection.Policy.BotCC == "high" {
		t.Fatal("policy changed before approval")
	}

	// Self-approve must fail for modify tools.
	recorder = httptest.NewRecorder()
	request = withActor(requester, httptest.NewRequest(http.MethodPost, "/approvals/"+first.Data.Approval.ID+"/approve", nil))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected self-approve forbidden, code=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// A second login by the same user is still the same person and must not
	// satisfy dual control, even when that role has approve:ai.
	sameRequesterNewSession := *requester
	sameRequesterNewSession.ID = "other-session-id"
	recorder = httptest.NewRecorder()
	request = withActor(&sameRequesterNewSession, httptest.NewRequest(http.MethodPost, "/approvals/"+first.Data.Approval.ID+"/approve", nil))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected cross-session self-approve forbidden, code=%d body=%s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	request = withActor(approver, httptest.NewRequest(http.MethodPost, "/approvals/"+first.Data.Approval.ID+"/approve", nil))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected approve ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	request = withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","approval_id":"`+first.Data.Approval.ID+`","args":`+args+`}`))))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected approved execute ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if cfg.Protection.Policy.BotCC != "high" || !reloaded {
		t.Fatalf("expected policy update and reload, policy=%+v reloaded=%v", cfg.Protection.Policy, reloaded)
	}

	recorder = httptest.NewRecorder()
	request = withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","approval_id":"`+first.Data.Approval.ID+`","args":`+args+`}`))))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected approval reuse to fail, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAIToolApprovalCannotWriteDuringClusterProtectionMode(t *testing.T) {
	cfg := minimumHAHandlerConfig()
	cfg.APISec.Permissions["approver"] = []string{"read:ai", "approve:ai"}
	handler := New(Options{Config: &cfg})
	router := chi.NewRouter()
	router.Post("/execute", handler.ExecuteAITool)
	router.Post("/approvals/{id}/approve", handler.ApproveAIApproval)
	requester := &middleware.Claims{Subject: "operator-id", ID: "session-id", Username: "operator", Role: "admin"}
	approver := &middleware.Claims{Subject: "approver-id", ID: "approver-session", Username: "approver", Role: "approver"}
	withActor := func(actor *middleware.Claims, request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, actor))
	}

	args := `{"area":"bot_cc","level":"high"}`
	recorder := httptest.NewRecorder()
	request := withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","args":`+args+`}`))))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected approval request ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var first struct {
		Data struct {
			Approval *struct {
				ID string `json:"id"`
			} `json:"approval"`
		} `json:"data"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&first); err != nil {
		t.Fatalf("decode first: %v", err)
	}
	if first.Data.Approval == nil || first.Data.Approval.ID == "" {
		t.Fatalf("expected pending approval, got %+v", first.Data.Approval)
	}

	recorder = httptest.NewRecorder()
	request = withActor(approver, httptest.NewRequest(http.MethodPost, "/approvals/"+first.Data.Approval.ID+"/approve", nil))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected approve ok, code=%d body=%s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	request = withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","approval_id":"`+first.Data.Approval.ID+`","args":`+args+`}`))))
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected protected execute to fail, code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if cfg.Protection.Policy.BotCC == "high" {
		t.Fatalf("policy changed despite cluster protection mode: %+v", cfg.Protection.Policy)
	}
}

func TestAIProtectionToolDoesNotPublishConfigWhenRuntimeRejects(t *testing.T) {
	cfg := config.Default()
	before := cfg.Protection.Policy
	handler := New(Options{
		Config: &cfg,
		OnProtectionChanged: func(config.ProtectionConfig) error {
			return errors.New("runtime rejected protection")
		},
	})
	tool := setProtectionLevelTool{Handler: handler}
	if _, err := tool.Execute(context.Background(), map[string]any{"area": "bot_cc", "level": "high"}); err == nil {
		t.Fatal("expected runtime failure")
	}
	if !reflect.DeepEqual(cfg.Protection.Policy, before) {
		t.Fatalf("config changed after runtime failure: before=%+v after=%+v", before, cfg.Protection.Policy)
	}
}

func TestAIToolProtectionApprovalRejectsControlPlanePreviewDrift(t *testing.T) {
	cfg := config.Default()
	cfg.APISec.Permissions["admin"] = append(append([]string(nil), cfg.APISec.Permissions["admin"]...), "approve:ai")
	cfg.APISec.Permissions["approver"] = []string{"read:ai", "approve:ai"}
	coordinator := &protectionPolicyCoordinatorStub{}
	handler := New(Options{Config: &cfg, ProtectionPolicyCoordinator: coordinator})
	coordinator.handler = handler
	router := chi.NewRouter()
	router.Post("/execute", handler.ExecuteAITool)
	router.Post("/approvals/{id}/approve", handler.ApproveAIApproval)
	requester := &middleware.Claims{Subject: "operator-id", ID: "session-id", Username: "operator", Role: "admin"}
	approver := &middleware.Claims{Subject: "approver-id", ID: "approver-session", Username: "approver", Role: "approver"}
	withActor := func(actor *middleware.Claims, request *http.Request) *http.Request {
		return request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, actor))
	}

	args := `{"area":"bot_cc","level":"high"}`
	created := httptest.NewRecorder()
	router.ServeHTTP(created, withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","args":`+args+`}`)))))
	if created.Code != http.StatusOK {
		t.Fatalf("create approval: code=%d body=%s", created.Code, created.Body.String())
	}
	var envelope struct {
		Data struct {
			Approval *struct {
				ID string `json:"id"`
			} `json:"approval"`
		} `json:"data"`
	}
	if err := json.NewDecoder(created.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode approval: %v", err)
	}
	if envelope.Data.Approval == nil || envelope.Data.Approval.ID == "" {
		t.Fatalf("missing approval: %s", created.Body.String())
	}

	// The control-plane-backed preview now observes a different current state.
	cfg.Protection.Policy.BotCC = config.ProtectionLevelStrict
	approved := httptest.NewRecorder()
	router.ServeHTTP(approved, withActor(approver, httptest.NewRequest(http.MethodPost, "/approvals/"+envelope.Data.Approval.ID+"/approve", nil)))
	if approved.Code != http.StatusOK {
		t.Fatalf("approve: code=%d body=%s", approved.Code, approved.Body.String())
	}

	executed := httptest.NewRecorder()
	router.ServeHTTP(executed, withActor(requester, httptest.NewRequest(http.MethodPost, "/execute", bytes.NewReader([]byte(`{"name":"set_protection_level","approval_id":"`+envelope.Data.Approval.ID+`","args":`+args+`}`)))))
	if executed.Code != http.StatusBadRequest || !strings.Contains(executed.Body.String(), "stale") {
		t.Fatalf("drifted preview was not rejected: code=%d body=%s", executed.Code, executed.Body.String())
	}
	if coordinator.applyCalls != 0 {
		t.Fatalf("stale preview reached policy consumer: calls=%d", coordinator.applyCalls)
	}
	if cfg.Protection.Policy.BotCC != config.ProtectionLevelStrict {
		t.Fatalf("stale preview changed the newer control-plane state: %q", cfg.Protection.Policy.BotCC)
	}
}

func TestAIProtectionToolFailsClosedWithoutCoordinatorOrActor(t *testing.T) {
	cfg := config.Default()
	tool := setProtectionLevelTool{Handler: New(Options{Config: &cfg, RequireProtectionPolicyCoordinator: true})}
	if _, err := tool.Execute(context.Background(), map[string]any{"area": "bot_cc", "level": "high"}); err == nil || !strings.Contains(err.Error(), "authenticated actor") {
		t.Fatalf("missing actor did not fail closed: %v", err)
	}
	ctx := ai.ContextWithApprovalActor(context.Background(), ai.ApprovalActor{Subject: "operator-a", SessionID: "session-a", Role: "admin"})
	if _, err := tool.Execute(ctx, map[string]any{"area": "bot_cc", "level": "high"}); !errors.Is(err, ErrProtectionPolicyCoordinatorUnavailable) {
		t.Fatalf("missing coordinator error = %v, want %v", err, ErrProtectionPolicyCoordinatorUnavailable)
	}
}

func TestAIProtectionToolRequiresCoordinatorPreviewBinding(t *testing.T) {
	cfg := config.Default()
	handler := New(Options{Config: &cfg, ProtectionPolicyCoordinator: writeOnlyProtectionPolicyCoordinatorStub{}})
	_, err := handler.executeAssistantTool(
		ai.ContextWithApprovalActor(context.Background(), ai.ApprovalActor{Subject: "operator-a", SessionID: "session-a", Role: "admin"}),
		"set_protection_level",
		map[string]any{"area": "bot_cc", "level": "high"},
		"",
	)
	if !errors.Is(err, ErrProtectionPolicyCoordinatorPreviewUnavailable) {
		t.Fatalf("write-only coordinator did not fail closed: %v", err)
	}
	if cfg.Protection.Policy.BotCC == config.ProtectionLevelHigh {
		t.Fatal("preview rejection changed local policy")
	}
}

func TestAIProtectionToolRejectsUnboundPreviewActor(t *testing.T) {
	cfg := config.Default()
	emptyActor := ""
	coordinator := &protectionPolicyCoordinatorStub{previewActorOverride: &emptyActor}
	handler := New(Options{Config: &cfg, ProtectionPolicyCoordinator: coordinator})
	_, err := handler.executeAssistantTool(
		ai.ContextWithApprovalActor(context.Background(), ai.ApprovalActor{Subject: "operator-a", SessionID: "session-a", Role: "admin"}),
		"set_protection_level",
		map[string]any{"area": "bot_cc", "level": "high"},
		"",
	)
	// Either the preview is rejected for the empty binding or the coordinator
	// reports an invalid actor; both are fail-closed.
	if err == nil || (!errors.Is(err, ErrProtectionPolicyCoordinatorPreviewUnavailable) &&
		!strings.Contains(err.Error(), "invalid preview actor binding")) {
		t.Fatalf("unbound preview actor was accepted: %v", err)
	}
	if cfg.Protection.Policy.BotCC == config.ProtectionLevelHigh {
		t.Fatal("invalid preview actor changed local policy")
	}
}

func TestAIProtectionToolRollsBackRuntimeWhenSaveFails(t *testing.T) {
	cfg := config.Default()
	before := cfg.Protection
	var applied []config.ProtectionConfig
	handler := New(Options{
		Config:     &cfg,
		ConfigPath: t.TempDir(),
		OnProtectionChanged: func(next config.ProtectionConfig) error {
			applied = append(applied, next)
			return nil
		},
	})
	tool := setBotChallengeTool{Handler: handler}
	if _, err := tool.Execute(context.Background(), map[string]any{"captcha": true, "captcha_type": "slider"}); err == nil {
		t.Fatal("expected save failure")
	}
	if !reflect.DeepEqual(cfg.Protection, before) {
		t.Fatalf("config changed after save failure: before=%+v after=%+v", before, cfg.Protection)
	}
	if len(applied) != 2 {
		t.Fatalf("expected candidate apply followed by rollback, got %d calls", len(applied))
	}
	// Candidate must land first; rollback must restore the prior bot challenge policy.
	// Compare semantic fields rather than full struct equality: yaml clone on the
	// rollback path can normalize nil vs empty slices.
	if !applied[0].Bot.CAPTCHA || applied[0].Bot.CAPTCHAType != "slider" {
		t.Fatalf("expected candidate bot policy, got CAPTCHA=%v type=%q", applied[0].Bot.CAPTCHA, applied[0].Bot.CAPTCHAType)
	}
	if applied[1].Bot.CAPTCHA != before.Bot.CAPTCHA || applied[1].Bot.CAPTCHAType != before.Bot.CAPTCHAType {
		t.Fatalf("runtime was not rolled back: got CAPTCHA=%v type=%q want CAPTCHA=%v type=%q",
			applied[1].Bot.CAPTCHA, applied[1].Bot.CAPTCHAType, before.Bot.CAPTCHA, before.Bot.CAPTCHAType)
	}
}

func TestContinueAIApprovalDoesNotAutoApprovePendingRequest(t *testing.T) {
	cfg := config.Default()
	handler := New(Options{Config: &cfg})

	args := map[string]any{"area": "bot_cc", "level": "high"}
	call, err := handler.executeAssistantTool(ai.ContextWithApprovalActor(context.Background(), ai.ApprovalActor{Subject: "test-admin", SessionID: "test-session", Role: "admin"}), "set_protection_level", args, "")
	if err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if call.Approval == nil || call.Approval.Status != ai.ApprovalPending {
		t.Fatalf("expected pending approval, got %+v", call.Approval)
	}

	if _, err := handler.continueAIApproval(context.Background(), call.Approval.ID, aiAssistantPayload{Message: "continue"}, nil); err == nil {
		t.Fatal("expected continue on pending approval to fail")
	}
	stored, ok := handler.AssistantApprovals.Get(call.Approval.ID)
	if !ok {
		t.Fatal("expected approval to remain stored")
	}
	if stored.Status != ai.ApprovalPending {
		t.Fatalf("continue must not auto-approve, got %+v", stored)
	}
	if cfg.Protection.Policy.BotCC == "high" {
		t.Fatalf("policy changed before explicit approval: %+v", cfg.Protection.Policy)
	}
}

func TestRecentSecurityEventsToolRequiresReadLogsPermission(t *testing.T) {
	cfg := config.Default()
	handler := New(Options{Config: &cfg})
	ctx := ai.ContextWithApprovalActor(context.Background(), ai.ApprovalActor{
		Subject:     "ai-user",
		SessionID:   "ai-session",
		Role:        "ai_user",
		Permissions: []string{"use:ai"},
	})
	if _, err := handler.executeAssistantTool(ctx, "recent_security_events", map[string]any{"limit": 1}, ""); err == nil || !strings.Contains(err.Error(), "read:logs") {
		t.Fatalf("log tool bypassed read:logs permission: %v", err)
	}
}

func TestExecuteAssistantToolPublishesPendingApproval(t *testing.T) {
	cfg := config.Default()
	hub := realtime.NewHub()
	messages := make(chan *realtime.Message, 1)
	transport := &handlerRealtimeTransport{messages: messages}
	hub.Add(transport)
	t.Cleanup(func() { hub.Remove(transport) })
	handler := New(Options{Config: &cfg, Realtime: hub})

	requester := &middleware.Claims{Subject: "requester-id", ID: "requester-session", Username: "requester", Role: "admin"}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, requester)
	call, err := handler.executeAssistantTool(ctx, "set_protection_level", map[string]any{"area": "bot_cc", "level": "high"}, "")
	if err != nil {
		t.Fatalf("create approval: %v", err)
	}
	select {
	case msg := <-messages:
		payload, ok := msg.Payload.(realtime.ApprovalEvent)
		if msg.Type != realtime.MsgApproval || !ok || payload.Status != string(ai.ApprovalPending) {
			t.Fatalf("unexpected realtime approval message: %+v", msg)
		}
		encoded, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal realtime approval message: %v", err)
		}
		for _, protected := range []string{call.Approval.ID, call.Approval.RequesterSubject, "bot_cc", "high"} {
			if protected != "" && bytes.Contains(encoded, []byte(protected)) {
				t.Fatalf("realtime approval event exposed object-scoped value %q: %s", protected, encoded)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("pending approval was not published")
	}
}

type handlerRealtimeTransport struct {
	messages chan *realtime.Message
}

func (t *handlerRealtimeTransport) Send(_ context.Context, msg *realtime.Message) error {
	t.messages <- msg
	return nil
}

func (*handlerRealtimeTransport) Receive(context.Context) (*realtime.Message, error) {
	return nil, errors.New("receive unsupported")
}

func (*handlerRealtimeTransport) Close() error { return nil }
func (*handlerRealtimeTransport) Type() string { return "test" }

type recordingAISink struct {
	items  []storage.LogEntry
	filter storage.LogFilter
}

func (s *recordingAISink) Write(context.Context, *storage.LogEntry) error {
	return nil
}

func (s *recordingAISink) Query(_ context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	s.filter = filter
	return s.items, int64(len(s.items)), nil
}

func (s *recordingAISink) Flush(context.Context) error {
	return nil
}

func (s *recordingAISink) Close() error {
	return nil
}

type filteringAISink struct {
	items   []storage.LogEntry
	filters []storage.LogFilter
}

func (s *filteringAISink) Write(context.Context, *storage.LogEntry) error {
	return nil
}

func (s *filteringAISink) Query(_ context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	s.filters = append(s.filters, filter)
	out := make([]storage.LogEntry, 0, len(s.items))
	for _, entry := range s.items {
		if filter.TraceID != "" && entry.TraceID != filter.TraceID {
			continue
		}
		out = append(out, entry)
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, int64(len(out)), nil
}

func (s *filteringAISink) Flush(context.Context) error {
	return nil
}

func (s *filteringAISink) Close() error {
	return nil
}

func ptrConfig(cfg config.Config) *config.Config {
	return &cfg
}

func TestRunAISelfLearningCannotDisableConfiguredDryRun(t *testing.T) {
	cfg := config.Default()
	cfg.AI.SelfLearning.Enabled = true
	cfg.AI.SelfLearning.AutoApply = true
	cfg.AI.SelfLearning.DryRun = true
	h := New(Options{Config: &cfg, Sink: &filteringAISink{}})
	body := []byte(`{"dry_run":false}`)
	req := httptest.NewRequest(http.MethodPost, "/api/ai/self-learning", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.RunAISelfLearning(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data ai.SelfLearningReport `json:"data"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Data.DryRun {
		t.Fatalf("expected dry_run to stay true when the request tries to set it false, report=%+v", resp.Data)
	}
	if !cfg.AI.SelfLearning.DryRun {
		t.Fatalf("configured dry_run was mutated by the request")
	}
}

func TestSelfLearningRuleWriteRequiresRulesPermission(t *testing.T) {
	cfg := config.Default()
	h := New(Options{Config: &cfg})

	withoutRules := httptest.NewRequest(http.MethodPost, "/api/ai/self-learning/run", nil)
	withoutRules = withoutRules.WithContext(context.WithValue(withoutRules.Context(), middleware.UserContextKey, &middleware.Claims{
		Role:   "operator",
		Scopes: []string{"write:ai"},
	}))
	if err := h.selfLearningRuleWriteAllowed(withoutRules); err == nil {
		t.Fatal("write:ai alone must not permit automatic rule creation")
	}

	withRules := httptest.NewRequest(http.MethodPost, "/api/ai/self-learning/run", nil)
	withRules = withRules.WithContext(context.WithValue(withRules.Context(), middleware.UserContextKey, &middleware.Claims{
		Role:   "operator",
		Scopes: []string{"write:ai", "write:rules"},
	}))
	if err := h.selfLearningRuleWriteAllowed(withRules); err != nil {
		t.Fatalf("write:rules should permit automatic rule creation: %v", err)
	}
}

func TestUpdateAIConfigRequiresWriteSystemToEnableAutoApply(t *testing.T) {
	cfg := config.Default()
	h := New(Options{Config: &cfg})
	body := []byte(`{"self_learning":{"auto_apply":true}}`)
	req := httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), middleware.UserContextKey, &middleware.Claims{Role: "operator", Scopes: []string{"read:ai"}}))
	rec := httptest.NewRecorder()
	h.UpdateAIConfig(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, code=%d body=%s", rec.Code, rec.Body.String())
	}
	if cfg.AI.SelfLearning.AutoApply {
		t.Fatalf("auto_apply must not be enabled without write:system/admin")
	}

	// Admin may enable auto-apply.
	cfg2 := config.Default()
	h2 := New(Options{Config: &cfg2})
	req2 := httptest.NewRequest(http.MethodPut, "/api/ai/config", bytes.NewReader(body))
	req2 = req2.WithContext(context.WithValue(req2.Context(), middleware.UserContextKey, &middleware.Claims{Role: "admin"}))
	rec2 := httptest.NewRecorder()
	h2.UpdateAIConfig(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected admin 200, code=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if !cfg2.AI.SelfLearning.AutoApply {
		t.Fatalf("admin should be able to enable auto_apply")
	}
}

func TestSystemSummaryToolRedactsSiteIdentityAndAdminListener(t *testing.T) {
	cfg := config.Default()
	cfg.Server.AdminListen = "0.0.0.0:9443"
	cfg.Sites = []config.SiteConfig{
		{ID: "site-prod-1", WAF: config.WAFConfig{Mode: "block"}},
		{ID: "site-prod-2", WAF: config.WAFConfig{Mode: "block"}},
		{ID: "site-dev-1", WAF: config.WAFConfig{Mode: "observe"}},
	}
	result, err := (ai.SystemSummaryTool{Config: &cfg}).Execute(context.Background(), nil)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success")
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(result.Output), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if _, ok := summary["admin_listener"]; ok {
		t.Fatalf("admin_listener must not be exposed to the LLM: %+v", summary)
	}
	if v, ok := summary["sites"].(float64); !ok || v != 3 {
		t.Fatalf("expected sites count 3, got %v", summary["sites"])
	}
	raw, _ := json.Marshal(summary)
	if strings.Contains(string(raw), "site-prod-1") || strings.Contains(string(raw), "site-dev-1") || strings.Contains(string(raw), "0.0.0.0") {
		t.Fatalf("summary leaked site id or admin listener: %s", raw)
	}
	modes, ok := summary["waf_modes"].(map[string]any)
	if !ok {
		t.Fatalf("expected waf_modes as map, got %T", summary["waf_modes"])
	}
	if v, _ := modes["block"].(float64); v != 2 {
		t.Fatalf("expected 2 sites in block mode, got %v", modes["block"])
	}
	if v, _ := modes["observe"].(float64); v != 1 {
		t.Fatalf("expected 1 site in observe mode, got %v", modes["observe"])
	}
}

func TestValidateAIAPIBaseFailsClosedOnDNSLookupError(t *testing.T) {
	previous := lookupAIAPIBaseIP
	lookupAIAPIBaseIP = func(string) ([]net.IP, error) {
		return nil, errors.New("resolver unavailable")
	}
	t.Cleanup(func() { lookupAIAPIBaseIP = previous })

	err := validateAIAPIBase("https://model.example.test/v1", false)
	if err == nil || !strings.Contains(err.Error(), "lookup") {
		t.Fatalf("DNS lookup failure was not rejected: %v", err)
	}
}

type aiApprovalStreamFixture struct {
	handler   *Handler
	cfg       *config.Config
	router    chi.Router
	store     *ai.ApprovalStore
	requester *middleware.Claims
	approver  *middleware.Claims
}

func newAIApprovalStreamFixture(t *testing.T, mutate func(*config.Config)) aiApprovalStreamFixture {
	t.Helper()
	cfg := config.Default()
	if mutate != nil {
		mutate(&cfg)
	}
	configPath := filepath.Join(t.TempDir(), "cheesewaf.yaml")
	if err := config.Save(configPath, &cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	store := ai.NewApprovalStore()
	coordinator := &protectionPolicyCoordinatorStub{}
	handler := New(Options{Config: &cfg, ConfigPath: configPath, AssistantApprovals: store, ProtectionPolicyCoordinator: coordinator})
	coordinator.handler = handler
	router := chi.NewRouter()
	router.Get("/tools", handler.AITools)
	router.Post("/execute", handler.ExecuteAITool)
	router.Post("/approvals/{id}/approve", handler.ApproveAIApproval)
	router.Post("/approvals/{id}/reject", handler.RejectAIApproval)
	router.Post("/approvals/{id}/continue/stream", handler.ContinueAIApprovalStream)
	return aiApprovalStreamFixture{
		handler:   handler,
		cfg:       &cfg,
		router:    router,
		store:     store,
		requester: &middleware.Claims{Subject: "requester-id", ID: "requester-session", Username: "requester", Role: "admin"},
		approver:  &middleware.Claims{Subject: "approver-id", ID: "approver-session", Username: "approver", Role: "admin"},
	}
}

func (f aiApprovalStreamFixture) call(actor *middleware.Claims, method, target, body string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, actor))
	recorder := httptest.NewRecorder()
	f.router.ServeHTTP(recorder, request)
	return recorder
}

func (f aiApprovalStreamFixture) createApprovedProtectionApproval(t *testing.T) string {
	t.Helper()
	args := `{"area":"bot_cc","level":"high"}`
	created := f.call(f.requester, http.MethodPost, "/execute", `{"name":"set_protection_level","args":`+args+`}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create approval: code=%d body=%s", created.Code, created.Body.String())
	}
	var envelope struct {
		Data struct {
			Approval *struct {
				ID string `json:"id"`
			} `json:"approval"`
		} `json:"data"`
	}
	if err := json.NewDecoder(created.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if envelope.Data.Approval == nil || envelope.Data.Approval.ID == "" {
		t.Fatalf("expected pending approval, body=%s", created.Body.String())
	}
	approved := f.call(f.approver, http.MethodPost, "/approvals/"+envelope.Data.Approval.ID+"/approve", "")
	if approved.Code != http.StatusOK {
		t.Fatalf("approve: code=%d body=%s", approved.Code, approved.Body.String())
	}
	return envelope.Data.Approval.ID
}

// An approval id is visible to every holder of approve:ai through the list
// endpoint, so a read-only call that carries somebody else's in-flight id must
// not be able to finalize it.
func TestExecuteAIToolReadOnlyCallCannotFinalizeAnotherRequestersApproval(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	approvalID := fixture.createApprovedProtectionApproval(t)

	// Park the request in `executing`, exactly like an in-flight
	// continue/stream call made by its owner.
	_, preview, err := setProtectionLevelTool{Handler: fixture.handler}.ResolvePreview(ai.ContextWithApprovalActor(context.Background(), ai.ApprovalActor{Subject: "requester-id", SessionID: "requester-session"}), map[string]any{"area": "bot_cc", "level": "high"})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	executing, err := fixture.store.BeginExecutionForWithPreview(
		approvalID,
		"set_protection_level",
		map[string]any{"area": "bot_cc", "level": "high"},
		preview,
		ai.ApprovalActor{Subject: "requester-id", SessionID: "requester-session"},
	)
	if err != nil {
		t.Fatalf("begin execution: %v", err)
	}
	if executing.Status != ai.ApprovalExecuting {
		t.Fatalf("expected executing approval, got %s", executing.Status)
	}

	// Another console user calls a read-only tool while carrying that id.
	intruder := &middleware.Claims{Subject: "intruder-id", ID: "intruder-session", Username: "intruder", Role: "admin"}
	readonly := fixture.call(intruder, http.MethodPost, "/execute", `{"name":"knowledge_base","args":{"query":"waf"},"approval_id":"`+approvalID+`"}`)
	if readonly.Code != http.StatusOK {
		t.Fatalf("read-only tool should still execute: code=%d body=%s", readonly.Code, readonly.Body.String())
	}
	if strings.Contains(readonly.Body.String(), `"approval"`) {
		t.Fatalf("read-only execution must not adopt an approval: %s", readonly.Body.String())
	}
	stored, ok := fixture.store.Get(approvalID)
	if !ok {
		t.Fatal("foreign approval disappeared from the store")
	}
	if stored.Status != ai.ApprovalExecuting {
		t.Fatalf("read-only call finalized a foreign approval: status=%s", stored.Status)
	}
	// The owner must still be able to finalize its own request.
	if _, err := fixture.store.MarkExecuted(approvalID, ai.ApprovalActor{Subject: "requester-id", SessionID: "requester-session"}); err != nil {
		t.Fatalf("owner can no longer complete its own approval: %v", err)
	}
}

// Dual control is only meaningful if the person who may execute an approved
// change is the one who asked for it, from the same login.
func TestContinueAIApprovalStreamRequiresOriginalRequesterSession(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	approvalID := fixture.createApprovedProtectionApproval(t)

	sameUserNewSession := *fixture.requester
	sameUserNewSession.ID = "requester-session-2"
	for name, actor := range map[string]*middleware.Claims{
		"same user on a new session": &sameUserNewSession,
		"a different user":           fixture.approver,
	} {
		recorder := fixture.call(actor, http.MethodPost, "/approvals/"+approvalID+"/continue/stream", `{"message":"继续"}`)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("%s was allowed to continue: code=%d body=%s", name, recorder.Code, recorder.Body.String())
		}
		if !strings.Contains(recorder.Body.String(), "AI_APPROVAL_CONTINUE_FORBIDDEN") {
			t.Fatalf("%s returned an unexpected error: %s", name, recorder.Body.String())
		}
	}
	if approval, _ := fixture.store.Get(approvalID); approval.Status != ai.ApprovalApproved {
		t.Fatalf("rejected continuation must not consume the approval: %s", approval.Status)
	}
	if fixture.cfg.Protection.Policy.BotCC == "high" {
		t.Fatalf("policy changed without a valid continuation: %+v", fixture.cfg.Protection.Policy)
	}

	// An unknown id must not be treated as an authorization failure.
	missing := fixture.call(fixture.requester, http.MethodPost, "/approvals/does-not-exist/continue/stream", `{"message":"继续"}`)
	if missing.Code != http.StatusOK || !strings.Contains(missing.Body.String(), "event: error") {
		t.Fatalf("unknown approval should surface a stream error: code=%d body=%s", missing.Code, missing.Body.String())
	}
}

func TestContinueAIApprovalStreamExecutesApprovedRequestAndEmitsDone(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	approvalID := fixture.createApprovedProtectionApproval(t)

	recorder := fixture.call(fixture.requester, http.MethodPost, "/approvals/"+approvalID+"/continue/stream", `{"message":"继续执行刚才的变更","language":"zh-CN"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("continue stream: code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"event: trace",
		`"type":"stream_open"`,
		`"type":"approval_approved"`,
		`"type":"tool_call"`,
		`"type":"tool_result"`,
		"event: done",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("continue stream missing %q:\n%s", want, body)
		}
	}
	if fixture.cfg.Protection.Policy.BotCC != "high" {
		t.Fatalf("approved change was not applied: %+v", fixture.cfg.Protection.Policy)
	}
	stored, ok := fixture.store.Get(approvalID)
	if !ok || stored.Status != ai.ApprovalExecuted {
		t.Fatalf("expected executed approval, got %+v", stored)
	}
}

// Replaying the continuation must not re-apply an already executed change.
func TestContinueAIApprovalStreamRejectsReplayedExecution(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	approvalID := fixture.createApprovedProtectionApproval(t)

	first := fixture.call(fixture.requester, http.MethodPost, "/approvals/"+approvalID+"/continue/stream", `{"message":"继续执行刚才的变更"}`)
	if first.Code != http.StatusOK {
		t.Fatalf("first continue: code=%d body=%s", first.Code, first.Body.String())
	}
	second := fixture.call(fixture.requester, http.MethodPost, "/approvals/"+approvalID+"/continue/stream", `{"message":"再执行一次"}`)
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), "already executed") {
		t.Fatalf("replayed continuation was accepted: code=%d body=%s", second.Code, second.Body.String())
	}
	if !strings.Contains(second.Body.String(), "event: error") {
		t.Fatalf("replayed continuation should surface a stream error: %s", second.Body.String())
	}
	if stored, _ := fixture.store.Get(approvalID); stored.Status != ai.ApprovalExecuted {
		t.Fatalf("replay moved the approval to %s", stored.Status)
	}
}

// A non-flushing client must get the documented JSON fallback rather than a
// silently truncated stream.
func TestContinueAIApprovalStreamFallsBackToJSONWithoutFlusher(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	approvalID := fixture.createApprovedProtectionApproval(t)

	writer := &nonFlushingAIStreamWriter{header: make(http.Header)}
	request := httptest.NewRequest(http.MethodPost, "/approvals/"+approvalID+"/continue/stream", strings.NewReader(`{"message":"继续"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, fixture.requester))
	fixture.router.ServeHTTP(writer, request)
	// writeData relies on the implicit 200, so an unset code is expected here.
	if writer.code != 0 && writer.code != http.StatusOK {
		t.Fatalf("expected JSON fallback success, code=%d body=%s", writer.code, writer.body.String())
	}
	if writer.header.Get("X-CheeseWAF-Stream-Fallback") != "json" {
		t.Fatalf("expected JSON fallback, code=%d header=%v body=%s", writer.code, writer.header, writer.body.String())
	}
	if !strings.Contains(writer.body.String(), "set_protection_level") {
		t.Fatalf("fallback payload missing tool result: %s", writer.body.String())
	}
}

// When the tool itself fails, the stream must report the error and the request
// must land in `failed` instead of being stranded in `executing`.
func TestContinueAIApprovalStreamReportsExecutionFailure(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, func(cfg *config.Config) {
		*cfg = minimumHAHandlerConfig()
	})
	approvalID := fixture.createApprovedProtectionApproval(t)

	recorder := fixture.call(fixture.requester, http.MethodPost, "/approvals/"+approvalID+"/continue/stream", `{"message":"继续执行刚才的变更"}`)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "event: error") {
		t.Fatalf("expected stream error: code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "cluster protection mode") {
		t.Fatalf("stream error should carry the tool failure: %s", recorder.Body.String())
	}
	if fixture.cfg.Protection.Policy.BotCC == "high" {
		t.Fatalf("policy changed during a failed execution: %+v", fixture.cfg.Protection.Policy)
	}
	stored, ok := fixture.store.Get(approvalID)
	if !ok || stored.Status != ai.ApprovalFailed {
		t.Fatalf("failed execution should park the request in failed, got %+v", stored)
	}
}

func TestRejectAIApprovalBlocksContinuation(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	args := `{"area":"bot_cc","level":"high"}`
	created := fixture.call(fixture.requester, http.MethodPost, "/execute", `{"name":"set_protection_level","args":`+args+`}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create approval: code=%d body=%s", created.Code, created.Body.String())
	}
	var envelope struct {
		Data struct {
			Approval *struct {
				ID string `json:"id"`
			} `json:"approval"`
		} `json:"data"`
	}
	if err := json.NewDecoder(created.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	approvalID := envelope.Data.Approval.ID

	// The requester cannot decide its own modification request either way.
	selfReject := fixture.call(fixture.requester, http.MethodPost, "/approvals/"+approvalID+"/reject", "")
	if selfReject.Code != http.StatusForbidden {
		t.Fatalf("self-reject was allowed: code=%d body=%s", selfReject.Code, selfReject.Body.String())
	}

	rejected := fixture.call(fixture.approver, http.MethodPost, "/approvals/"+approvalID+"/reject", "")
	if rejected.Code != http.StatusOK {
		t.Fatalf("reject: code=%d body=%s", rejected.Code, rejected.Body.String())
	}
	stored, _ := fixture.store.Get(approvalID)
	if stored.Status != ai.ApprovalRejected || stored.RejectedBySubject != "approver-id" {
		t.Fatalf("unexpected rejected approval: %+v", stored)
	}

	continueAfter := fixture.call(fixture.requester, http.MethodPost, "/approvals/"+approvalID+"/continue/stream", `{"message":"继续"}`)
	if continueAfter.Code != http.StatusOK || !strings.Contains(continueAfter.Body.String(), "is rejected") {
		t.Fatalf("rejected approval was continued: code=%d body=%s", continueAfter.Code, continueAfter.Body.String())
	}
	if fixture.cfg.Protection.Policy.BotCC == "high" {
		t.Fatalf("rejected change was applied: %+v", fixture.cfg.Protection.Policy)
	}
}

// Read-only requests do not need dual control: the requester may decide them
// with write:ai, but a role without either permission must still be refused.
func TestCanDecideAIApprovalScopesReadOnlySelfApproval(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, func(cfg *config.Config) {
		cfg.APISec.Permissions["operator"] = []string{"use:ai", "write:ai"}
		cfg.APISec.Permissions["ai_user"] = []string{"use:ai"}
	})
	request, err := fixture.store.CreateFor(
		continueReadOnlyTestTool{},
		map[string]any{"query": "waf"},
		"",
		ai.ApprovalActor{Subject: "operator-id", SessionID: "operator-session", Role: "operator"},
	)
	if err != nil {
		t.Fatalf("create read-only approval: %v", err)
	}

	owner := &middleware.Claims{Subject: "operator-id", ID: "operator-session", Username: "operator", Role: "operator"}
	if recorder := fixture.call(owner, http.MethodPost, "/approvals/"+request.ID+"/approve", ""); recorder.Code != http.StatusOK {
		t.Fatalf("write:ai should decide its own read-only request: code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	stored, _ := fixture.store.Get(request.ID)
	if stored.Status != ai.ApprovalApproved {
		t.Fatalf("expected approved read-only request, got %+v", stored)
	}

	other, err := fixture.store.CreateFor(
		continueReadOnlyTestTool{},
		map[string]any{"query": "waf"},
		"",
		ai.ApprovalActor{Subject: "ai-user-id", SessionID: "ai-user-session", Role: "ai_user"},
	)
	if err != nil {
		t.Fatalf("create second read-only approval: %v", err)
	}
	underprivileged := &middleware.Claims{Subject: "ai-user-id", ID: "ai-user-session", Username: "ai-user", Role: "ai_user"}
	if recorder := fixture.call(underprivileged, http.MethodPost, "/approvals/"+other.ID+"/approve", ""); recorder.Code != http.StatusForbidden {
		t.Fatalf("use:ai alone must not decide a request: code=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAIToolsListsRegisteredToolsWithSensitivity(t *testing.T) {
	fixture := newAIApprovalStreamFixture(t, nil)
	recorder := fixture.call(fixture.requester, http.MethodGet, "/tools", "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("list tools: code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{
		`"name":"set_protection_level"`,
		`"sensitivity":"modify"`,
		`"name":"knowledge_base"`,
		`"sensitivity":"read_only"`,
		`"parameters"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("tool list missing %q:\n%s", want, body)
		}
	}
}

type continueReadOnlyTestTool struct{}

func (continueReadOnlyTestTool) Name() string                    { return "continue_read_only_test" }
func (continueReadOnlyTestTool) Description() string             { return "read-only approval decision test" }
func (continueReadOnlyTestTool) Sensitivity() ai.ToolSensitivity { return ai.ReadOnly }
func (continueReadOnlyTestTool) Parameters() map[string]any      { return map[string]any{"type": "object"} }
func (continueReadOnlyTestTool) Execute(context.Context, map[string]any) (*ai.ToolResult, error) {
	return &ai.ToolResult{Success: true, Output: "ok"}, nil
}

type nonFlushingAIStreamWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *nonFlushingAIStreamWriter) Header() http.Header  { return w.header }
func (w *nonFlushingAIStreamWriter) WriteHeader(code int) { w.code = code }
func (w *nonFlushingAIStreamWriter) Write(payload []byte) (int, error) {
	return w.body.Write(payload)
}

func TestAssistantSensitiveToolsRequireExplicitCommands(t *testing.T) {
	h := &Handler{}
	for _, message := range []string{
		"How would disabling captcha affect false positives?",
		"文档里提到开启验证码会增加一步验证",
		"Why does setting the protection level to high increase false positives?",
		"如果把防护等级设置为高，会发生什么？",
	} {
		for _, intent := range h.assistantToolIntents(message) {
			if intent.Name == "set_bot_challenge" || intent.Name == "set_protection_level" {
				t.Fatalf("informational message %q produced sensitive intent %+v", message, intent)
			}
		}
	}

	tests := []struct {
		message string
		name    string
	}{
		{message: "Please enable slider captcha", name: "set_bot_challenge"},
		{message: "请关闭验证码", name: "set_bot_challenge"},
		{message: "Set the web protection level to high", name: "set_protection_level"},
		{message: "请把 API 防护等级设置为严格", name: "set_protection_level"},
	}
	for _, test := range tests {
		intents := h.assistantToolIntents(test.message)
		found := false
		for _, intent := range intents {
			found = found || intent.Name == test.name
		}
		if !found {
			t.Fatalf("explicit command %q did not produce %s: %+v", test.message, test.name, intents)
		}
	}
}
