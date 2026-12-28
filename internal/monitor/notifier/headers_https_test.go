package notifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
)

func TestProviderEndpointBuildersRequireHTTPSForCustomHeaders(t *testing.T) {
	builders := []struct {
		name string
		call func(config.NotifierConfig) (string, error)
	}{
		{name: "datadog", call: datadogEventsEndpoint},
		{name: "grafana", call: grafanaAnnotationsEndpoint},
		{name: "flashcat", call: flashcatEventEndpoint},
		{name: "nightingale", call: nightingaleCallbackEndpoint},
		{name: "dingtalk", call: dingTalkEndpoint},
		{name: "telegram", call: telegramEndpoint},
	}
	for _, builder := range builders {
		t.Run(builder.name, func(t *testing.T) {
			cfg := config.NotifierConfig{
				Endpoint: "http://hooks.example.test/base",
				Headers:  map[string]string{"X-Provider-Credential": "secret"},
			}
			if _, err := builder.call(cfg); err == nil || !strings.Contains(err.Error(), "HTTPS") {
				t.Fatalf("HTTP endpoint with custom credential header returned %v, want HTTPS error", err)
			}

			// Public HTTP with no configured credential/header remains available
			// for backward-compatible, credential-free integrations.
			cfg.Headers = nil
			if endpoint, err := builder.call(cfg); err != nil || !strings.HasPrefix(endpoint, "http://") {
				t.Fatalf("credential-free HTTP endpoint = %q, %v; want accepted HTTP URL", endpoint, err)
			}
			cfg.Endpoint = "http://hooks.example.test/base?integration_key=secret"
			if _, err := builder.call(cfg); err == nil || !strings.Contains(err.Error(), "HTTPS") {
				t.Fatalf("HTTP endpoint with URL query returned %v, want HTTPS error", err)
			}
			cfg.Endpoint = "http://user:secret@hooks.example.test/base"
			if _, err := builder.call(cfg); err == nil {
				t.Fatal("HTTP endpoint with URL userinfo was accepted")
			}
		})
	}
}

func TestRequireHTTPSForNotifierCredentialsTreatsURLUserinfoAsSecret(t *testing.T) {
	if err := requireHTTPSForNotifierCredentials("http://user:secret@hooks.example.test/base", config.NotifierConfig{}); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("HTTP endpoint with URL userinfo error = %v, want HTTPS rejection", err)
	}
	if err := requireHTTPSForNotifierCredentials("https://user:secret@hooks.example.test/base", config.NotifierConfig{}); err != nil {
		t.Fatalf("HTTPS endpoint with URL userinfo rejected: %v", err)
	}
}

func TestTextProviderRejectsCustomHeaderOnHTTP(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	cfg := config.NotifierConfig{
		ID:       "text-provider",
		Type:     "dingtalk",
		Endpoint: server.URL,
		Headers:  map[string]string{"X-Provider-Credential": "secret"},
	}
	provider := &textProvider{
		cfg:    cfg,
		client: server.Client(),
		endpoint: func() (string, error) {
			return server.URL, nil
		},
		payload: func(monitor.Alert) any { return textContent{Content: "test"} },
	}
	err := provider.Notify(context.Background(), monitor.Alert{RuleID: "test"})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("Notify() error = %v, want HTTPS error", err)
	}
	if requests != 0 {
		t.Fatalf("sent %d requests to plaintext endpoint, want none", requests)
	}
}

func TestCredentialFreeTextProviderStillAllowsHTTP(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	provider := &textProvider{
		cfg:    config.NotifierConfig{ID: "plain", Type: "dingtalk", Endpoint: server.URL},
		client: server.Client(),
		endpoint: func() (string, error) {
			return server.URL, nil
		},
		payload: func(monitor.Alert) any { return textContent{Content: "test"} },
	}
	if err := provider.Notify(context.Background(), monitor.Alert{RuleID: "test"}); err != nil {
		t.Fatalf("credential-free HTTP notification failed: %v", err)
	}
	if requests != 1 {
		t.Fatalf("sent %d requests, want one", requests)
	}
}

func TestWebhookRejectsQueryOnHTTPBeforeSending(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	webhook := NewWebhook(config.NotifierConfig{
		ID:       "query-secret",
		Type:     "webhook",
		Endpoint: server.URL + "?integration_key=secret",
	}, server.Client())
	err := webhook.Notify(context.Background(), monitor.Alert{RuleID: "test"})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("Notify() error = %v, want HTTPS error", err)
	}
	if requests != 0 {
		t.Fatalf("sent %d requests to HTTP endpoint with query, want none", requests)
	}
}
