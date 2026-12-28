package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/netguard"
	openaisdk "github.com/openai/openai-go/v4"
	openaioption "github.com/openai/openai-go/v4/option"
	openaiparam "github.com/openai/openai-go/v4/packages/param"
	openaishared "github.com/openai/openai-go/v4/shared"
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type CompletionResult struct {
	Content          string          `json:"content"`
	ReasoningSummary string          `json:"reasoning_summary,omitempty"`
	Provider         string          `json:"provider"`
	Model            string          `json:"model"`
	Usage            CompletionUsage `json:"usage"`
}

type CompletionUsage struct {
	InputTokens  int `json:"input_tokens,omitempty"`
	OutputTokens int `json:"output_tokens,omitempty"`
	TotalTokens  int `json:"total_tokens,omitempty"`
}

type StreamEmitter func(AssistantTraceEvent)

type ModelInfo struct {
	ID                  string   `json:"id"`
	OwnedBy             string   `json:"owned_by,omitempty"`
	Created             int64    `json:"created,omitempty"`
	DisplayName         string   `json:"display_name,omitempty"`
	ContextWindow       int      `json:"context_window,omitempty"`
	InvocationModelName string   `json:"invocation_model_name,omitempty"`
	ReasoningEfforts    []string `json:"reasoning_efforts,omitempty"`
}

type ModelDiscoveryStatus string

const (
	ModelDiscoveryAvailable   ModelDiscoveryStatus = "available"
	ModelDiscoveryConfigured  ModelDiscoveryStatus = "configured"
	ModelDiscoveryUnsupported ModelDiscoveryStatus = "unsupported"
	ModelDiscoveryError       ModelDiscoveryStatus = "error"
)

type ModelDiscovery struct {
	Status ModelDiscoveryStatus `json:"status"`
	Models []ModelInfo          `json:"items,omitempty"`
	Reason string               `json:"reason,omitempty"`
}

type ProviderBalance struct {
	Available float64 `json:"available,omitempty"`
	Used      float64 `json:"used,omitempty"`
	Limit     float64 `json:"limit,omitempty"`
	Currency  string  `json:"currency,omitempty"`
}

type ProviderUsage struct {
	InputTokens  int `json:"input_tokens,omitempty"`
	OutputTokens int `json:"output_tokens,omitempty"`
	TotalTokens  int `json:"total_tokens,omitempty"`
	CallCount    int `json:"call_count,omitempty"`
}

type Client struct {
	provider          string
	openAIResponses   bool
	apiBase           string
	apiKey            string
	apiKeyHeader      string
	model             string
	displayModel      string
	contextWindow     int
	prompts           []config.AIPromptConfig
	reasoningEffort   string
	maxTokens         int
	allowPrivate      bool
	modelListPath     string
	balancePath       string
	usagePath         string
	configuredCatalog []config.AIModelCatalogEntry
	usageStore        *UsageStore
	http              *http.Client
	openai            openaisdk.Client
}

const (
	defaultAIHTTPTimeout      = 5 * time.Minute
	maxAIJSONResponseBytes    = 4 << 20
	maxAIStreamResponseBytes  = 16 << 20
	defaultAnthropicMaxTokens = 4096
	maxAIProviderPathBytes    = 2048
	maxDiscoveredModels       = 2000
	maxAIContextWindow        = 2_000_000
	maxAI429Retries           = 1
	maxAI429RetryDelay        = 2 * time.Second
)

var errAIResponseTooLarge = errors.New("AI API response exceeds byte limit")

func NewClient(cfg config.AIConfig, httpClient *http.Client) *Client {
	return newClient(cfg, httpClient, defaultAIHTTPTimeout)
}

func NewClientWithTimeout(cfg config.AIConfig, timeout time.Duration) *Client {
	return newClient(cfg, nil, timeout)
}

func newClient(cfg config.AIConfig, httpClient *http.Client, timeout time.Duration) *Client {
	// A caller-supplied client may target a local test server. Choosing a
	// timeout alone must not opt the default client into private endpoints.
	allowLoopbackHTTP := cfg.AllowPrivateAPIBase || httpClient != nil
	if httpClient == nil {
		httpClient = newAIHTTPClient(cfg, timeout)
	}
	httpClient = withAIResponseLimits(httpClient)
	rawProvider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	provider := normalizeProvider(rawProvider)
	apiBase := strings.TrimRight(defaultAPIBase(provider, cfg.APIBase), "/")
	client := &Client{
		provider:          provider,
		openAIResponses:   shouldUseOpenAIResponses(rawProvider, apiBase),
		apiBase:           apiBase,
		apiKey:            cfg.APIKey,
		apiKeyHeader:      strings.TrimSpace(cfg.APIKeyHeader),
		model:             cfg.Model,
		displayModel:      strings.TrimSpace(cfg.DisplayModelName),
		contextWindow:     cfg.ContextWindow,
		prompts:           append([]config.AIPromptConfig(nil), cfg.Prompts...),
		reasoningEffort:   strings.TrimSpace(cfg.ReasoningEffort),
		maxTokens:         normalizedMaxTokens(cfg.MaxTokens),
		allowPrivate:      cfg.AllowPrivateAPIBase,
		modelListPath:     strings.TrimSpace(cfg.ModelListPath),
		balancePath:       strings.TrimSpace(cfg.BalancePath),
		usagePath:         strings.TrimSpace(cfg.UsagePath),
		configuredCatalog: append([]config.AIModelCatalogEntry(nil), cfg.ConfiguredCatalog...),
		http:              httpClient,
	}
	if provider == "openai" {
		client.openai = newOpenAISDKClient(client.apiBase, client.apiKey, client.apiKeyHeader, httpClient, allowLoopbackHTTP)
	}
	return client
}

// SetUsageStore connects this client to process-local accounting. The store
// records only provider/model identifiers and token counts; prompts,
// responses, credentials, and endpoint URLs are never retained.
func (c *Client) SetUsageStore(store *UsageStore) *Client {
	if c != nil {
		c.usageStore = store
	}
	return c
}

func normalizedMaxTokens(value int) int {
	if value <= 0 {
		return defaultAnthropicMaxTokens
	}
	if value > 200000 {
		return 200000
	}
	return value
}

func (c *Client) setAPIKeyHeader(req *http.Request, fallback string) {
	if c.apiKey == "" {
		return
	}
	name := strings.TrimSpace(c.apiKeyHeader)
	if name == "" {
		name = fallback
	}
	value := c.apiKey
	if strings.EqualFold(name, "authorization") && !strings.HasPrefix(strings.ToLower(value), "bearer ") {
		value = "Bearer " + value
	}
	req.Header.Set(name, value)
}

func (c *Client) setAnthropicHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("anthropic-version", "2023-06-01")
	if c.apiKey == "" {
		return
	}
	// The Anthropic API requires x-api-key. Keep an explicitly configured
	// gateway header as an additional same-origin credential for compatible
	// proxies instead of replacing the standard header.
	req.Header.Set("x-api-key", c.apiKey)
	if name := strings.TrimSpace(c.apiKeyHeader); name != "" && !strings.EqualFold(name, "x-api-key") {
		value := c.apiKey
		if strings.EqualFold(name, "authorization") && !strings.HasPrefix(strings.ToLower(value), "bearer ") {
			value = "Bearer " + value
		}
		req.Header.Set(name, value)
	}
}

type aiResponseLimitTransport struct {
	base        http.RoundTripper
	jsonLimit   int64
	streamLimit int64
}

func (t *aiResponseLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	wrapAIResponseLimit(resp, t.jsonLimit, t.streamLimit)
	return resp, nil
}

func wrapAIResponseLimit(resp *http.Response, jsonLimit, streamLimit int64) {
	if resp == nil || resp.Body == nil {
		return
	}
	if _, alreadyLimited := resp.Body.(*aiLimitedReadCloser); alreadyLimited {
		return
	}
	limit := jsonLimit
	mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream") {
		limit = streamLimit
	}
	if limit <= 0 {
		limit = maxAIJSONResponseBytes
	}
	resp.Body = &aiLimitedReadCloser{body: resp.Body, remaining: limit, limit: limit}
}

func aiResponseLimitMiddleware(req *http.Request, next openaioption.MiddlewareNext) (*http.Response, error) {
	resp, err := next(req)
	if err != nil {
		return resp, err
	}
	wrapAIResponseLimit(resp, maxAIJSONResponseBytes, maxAIStreamResponseBytes)
	return resp, nil
}

func aiOriginGuardMiddleware(rawBase string) openaioption.Middleware {
	base, parseErr := url.Parse(strings.TrimSpace(rawBase))
	return func(req *http.Request, next openaioption.MiddlewareNext) (*http.Response, error) {
		if parseErr != nil || base == nil || req == nil || req.URL == nil ||
			!strings.EqualFold(req.URL.Scheme, base.Scheme) || !strings.EqualFold(req.URL.Host, base.Host) {
			return nil, fmt.Errorf("openai request escaped configured API origin")
		}
		return next(req)
	}
}

func isLoopbackHTTPURL(raw string) bool {
	parsed, err := netguard.ValidateURL(raw, netguard.URLPolicy{
		AllowedSchemes: []string{"http"},
		AllowPrivate:   true,
	})
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type aiLimitedReadCloser struct {
	body      io.ReadCloser
	remaining int64
	limit     int64
}

func (r *aiLimitedReadCloser) Read(p []byte) (int, error) {
	if r.remaining > 0 {
		if int64(len(p)) > r.remaining {
			p = p[:r.remaining]
		}
		n, err := r.body.Read(p)
		r.remaining -= int64(n)
		return n, err
	}
	var probe [1]byte
	n, err := r.body.Read(probe[:])
	if n > 0 {
		return 0, fmt.Errorf("%w (%d bytes)", errAIResponseTooLarge, r.limit)
	}
	return 0, err
}

func (r *aiLimitedReadCloser) Close() error {
	return r.body.Close()
}

func withAIResponseLimits(client *http.Client) *http.Client {
	clone := *client
	clone.Transport = &aiResponseLimitTransport{
		base:        client.Transport,
		jsonLimit:   maxAIJSONResponseBytes,
		streamLimit: maxAIStreamResponseBytes,
	}
	// Provider metadata and completion requests must never follow redirects.
	// This keeps credentials and request bodies pinned to the configured
	// origin, including when callers inject their own http.Client.
	clone.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &clone
}

func newAIHTTPClient(cfg config.AIConfig, timeout time.Duration) *http.Client {
	return netguard.NewHTTPClient(netguard.HTTPClientOptions{
		Timeout: timeout,
		Policy: netguard.URLPolicy{
			Purpose:        "AI API base",
			HostPurpose:    "AI API base",
			AllowedSchemes: []string{"http", "https"},
			AllowPrivate:   cfg.AllowPrivateAPIBase,
		},
	})
}

func newOpenAISDKClient(apiBase, apiKey, apiKeyHeader string, httpClient *http.Client, allowLoopbackHTTP bool) openaisdk.Client {
	options := []openaioption.RequestOption{
		openaioption.WithHTTPClient(httpClient),
		openaioption.WithMaxRetries(0),
		openaioption.WithAPIKey(apiKey),
	}
	if strings.TrimSpace(apiBase) != "" {
		options = append(options, openaioption.WithBaseURL(apiBase))
		if allowLoopbackHTTP && isLoopbackHTTPURL(apiBase) {
			// The v4 SDK uses a dedicated transport for authenticated loopback
			// HTTP. Keep the configured origin explicit and apply the same byte
			// limits even when it skips our RoundTripper. The SDK's transport also
			// validates every redirect hop against this origin.
			options = append(options,
				openaioption.WithUnsafeAllowHTTP(),
				openaioption.WithMiddleware(aiOriginGuardMiddleware(apiBase), aiResponseLimitMiddleware),
			)
		}
	}
	if name := strings.TrimSpace(apiKeyHeader); name != "" && apiKey != "" {
		if strings.EqualFold(name, "authorization") {
			options = append(options, openaioption.WithHeader("authorization", "Bearer "+apiKey))
		} else {
			options = append(options, openaioption.WithHeaderDel("authorization"), openaioption.WithHeader(name, apiKey))
		}
	}
	return openaisdk.NewClient(options...)
}

func (c *Client) openAIChatParams(messages []Message) openaisdk.ChatCompletionNewParams {
	params := openaisdk.ChatCompletionNewParams{
		Model:       openaishared.ChatModel(c.model),
		Messages:    openAIMessageParams(messages),
		Temperature: openaiparam.NewOpt(0.2),
	}
	if effort := normalizeReasoningEffort(c.reasoningEffort); effort != "" {
		params.ReasoningEffort = openaishared.ReasoningEffort(effort)
	}
	return params
}

func (c *Client) openAIChatToolParams(messages []Message, tools []map[string]any) (openaisdk.ChatCompletionNewParams, error) {
	params := c.openAIChatParams(messages)
	converted, err := openAIToolParams(tools)
	if err != nil {
		return params, err
	}
	params.Tools = converted
	params.ToolChoice = openaisdk.ChatCompletionToolChoiceOptionUnionParam{
		OfAuto: openaiparam.NewOpt("auto"),
	}
	return params, nil
}

func openAIMessageParams(messages []Message) []openaisdk.ChatCompletionMessageParamUnion {
	out := make([]openaisdk.ChatCompletionMessageParamUnion, 0, len(messages))
	for _, message := range messages {
		content := message.Content
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "system":
			out = append(out, openaisdk.SystemMessage(content))
		case "developer":
			out = append(out, openaisdk.DeveloperMessage(content))
		case "assistant":
			out = append(out, openaisdk.AssistantMessage(content))
		case "user", "":
			out = append(out, openaisdk.UserMessage(content))
		default:
			out = append(out, openaisdk.UserMessage(content))
		}
	}
	return out
}

func openAIToolParams(tools []map[string]any) ([]openaisdk.ChatCompletionToolUnionParam, error) {
	if len(tools) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return nil, err
	}
	var converted []openaisdk.ChatCompletionToolUnionParam
	if err := json.Unmarshal(raw, &converted); err != nil {
		return nil, err
	}
	return converted, nil
}

func openAIStreamOptions() openaisdk.ChatCompletionStreamOptionsParam {
	return openaisdk.ChatCompletionStreamOptionsParam{
		IncludeUsage: openaiparam.NewOpt(true),
	}
}

func openAIChunkRawJSON(chunk openaisdk.ChatCompletionChunk) string {
	if raw := strings.TrimSpace(chunk.RawJSON()); raw != "" {
		return raw
	}
	raw, err := json.Marshal(chunk)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func (c *Client) Complete(ctx context.Context, messages []Message) (string, error) {
	result, err := c.CompleteWithUsage(ctx, messages)
	if err != nil {
		return "", err
	}
	return result.Content, nil
}

func (c *Client) ListModels(ctx context.Context) ([]ModelInfo, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	if c.apiBase == "" {
		return nil, fmt.Errorf("ai api_base is required")
	}
	discovery, err := c.DiscoverModels(ctx)
	if err != nil {
		return nil, err
	}
	if discovery.Status == ModelDiscoveryUnsupported {
		return nil, fmt.Errorf("model discovery unsupported: %s", discovery.Reason)
	}
	if len(discovery.Models) == 0 {
		return nil, fmt.Errorf("ai api returned no models")
	}
	return discovery.Models, nil
}

// DiscoverModels never fabricates a provider model. Anthropic-compatible
// gateways may expose no catalog endpoint; in that case the caller receives a
// deliberate unsupported state unless an operator supplied configured catalog
// is present.
func (c *Client) DiscoverModels(ctx context.Context) (ModelDiscovery, error) {
	if c == nil {
		return ModelDiscovery{}, fmt.Errorf("ai client is nil")
	}
	if len(c.configuredCatalog) > 0 {
		models := make([]ModelInfo, 0, len(c.configuredCatalog))
		seen := map[string]bool{}
		for _, item := range c.configuredCatalog {
			id := strings.TrimSpace(item.ID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			display := strings.TrimSpace(item.DisplayName)
			if display == "" {
				display = id
			}
			models = append(models, ModelInfo{ID: id, DisplayName: display, ContextWindow: boundedContextWindow(item.ContextWindow), InvocationModelName: id, ReasoningEfforts: normalizeReasoningEfforts(item.ReasoningEfforts)})
		}
		if len(models) > 0 {
			return ModelDiscovery{Status: ModelDiscoveryConfigured, Models: models}, nil
		}
	}
	if c.provider == "anthropic" && strings.TrimSpace(c.modelListPath) == "" {
		return ModelDiscovery{Status: ModelDiscoveryUnsupported, Reason: "Anthropic-compatible providers do not guarantee model-list support; configure ai.configured_catalog or ai.model_list_path."}, nil
	}
	if c.apiBase == "" {
		return ModelDiscovery{}, fmt.Errorf("ai api_base is required")
	}
	models, err := c.listModelsAt(ctx, c.modelListPath)
	if err != nil {
		return ModelDiscovery{Status: ModelDiscoveryError, Reason: "provider model discovery failed"}, err
	}
	return ModelDiscovery{Status: ModelDiscoveryAvailable, Models: models}, nil
}

func (c *Client) FetchBalance(ctx context.Context) (ProviderBalance, error) {
	if c == nil || strings.TrimSpace(c.balancePath) == "" {
		return ProviderBalance{}, fmt.Errorf("provider balance endpoint is not configured")
	}
	raw, err := c.fetchJSONEndpoint(ctx, c.balancePath, parseProviderBalance)
	if err != nil {
		return ProviderBalance{}, err
	}
	result, ok := raw.(ProviderBalance)
	if !ok {
		return ProviderBalance{}, fmt.Errorf("provider balance response has unexpected type %T", raw)
	}
	return result, nil
}

func (c *Client) FetchProviderUsage(ctx context.Context) (ProviderUsage, error) {
	if c == nil || strings.TrimSpace(c.usagePath) == "" {
		return ProviderUsage{}, fmt.Errorf("provider usage endpoint is not configured")
	}
	raw, err := c.fetchJSONEndpoint(ctx, c.usagePath, parseProviderUsage)
	if err != nil {
		return ProviderUsage{}, err
	}
	result, ok := raw.(ProviderUsage)
	if !ok {
		return ProviderUsage{}, fmt.Errorf("provider usage response has unexpected type %T", raw)
	}
	return result, nil
}

func (c *Client) CompleteWithUsage(ctx context.Context, messages []Message) (*CompletionResult, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	if c.apiBase == "" {
		return nil, fmt.Errorf("ai api_base is required")
	}
	if c.model == "" {
		return nil, fmt.Errorf("ai model is required")
	}
	prepared, budgetErr := c.prepareMessages(ctx, messages, nil)
	if budgetErr != nil {
		return nil, budgetErr
	}
	messages = prepared
	switch c.provider {
	case "openai":
		result, err := c.completeOpenAI(ctx, messages)
		c.recordCompletionUsage(result)
		return result, safeProviderCallError(err)
	case "anthropic":
		result, err := c.completeAnthropic(ctx, messages)
		c.recordCompletionUsage(result)
		return result, safeProviderCallError(err)
	default:
		return nil, fmt.Errorf("unsupported ai provider %q", c.provider)
	}
}

func (c *Client) CompleteToolPlan(ctx context.Context, messages []Message, tools []map[string]any) (*AssistantPlan, error) {
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("tool definitions are required")
	}
	prepared, budgetErr := c.prepareMessages(ctx, messages, tools)
	if budgetErr != nil {
		return nil, budgetErr
	}
	messages = prepared
	switch c.provider {
	case "openai":
		plan, err := c.completeOpenAIToolPlan(ctx, messages, tools)
		c.recordPlanUsage(plan)
		return plan, safeProviderCallError(err)
	case "anthropic":
		plan, err := c.completeAnthropicToolPlan(ctx, messages, tools)
		c.recordPlanUsage(plan)
		return plan, safeProviderCallError(err)
	default:
		return nil, fmt.Errorf("unsupported ai provider %q", c.provider)
	}
}

func (c *Client) CompleteWithUsageStream(ctx context.Context, messages []Message, emit StreamEmitter) (*CompletionResult, error) {
	if emit == nil {
		return c.CompleteWithUsage(ctx, messages)
	}
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	if c.apiBase == "" {
		return nil, fmt.Errorf("ai api_base is required")
	}
	if c.model == "" {
		return nil, fmt.Errorf("ai model is required")
	}
	prepared, budgetErr := c.prepareMessages(ctx, messages, nil)
	if budgetErr != nil {
		return nil, budgetErr
	}
	messages = prepared
	switch c.provider {
	case "openai":
		result, started, protocol, err := c.completeOpenAIStream(ctx, messages, emit)
		c.recordCompletionUsage(result)
		if err == nil || started || !openAIStreamFallbackSafe(err) {
			return result, safeProviderCallError(err)
		}
		if protocol == openAIProtocolResponses {
			result, err = c.completeOpenAIResponse(ctx, messages)
		} else {
			result, err = c.completeOpenAIChat(ctx, messages)
		}
		c.recordCompletionUsage(result)
		return result, safeProviderCallError(err)
	case "anthropic":
		result, started, err := c.completeAnthropicStream(ctx, messages, emit)
		c.recordCompletionUsage(result)
		if err == nil || started {
			return result, safeProviderCallError(err)
		}
		result, err = c.completeAnthropic(ctx, messages)
		c.recordCompletionUsage(result)
		return result, safeProviderCallError(err)
	default:
		return nil, fmt.Errorf("unsupported ai provider %q", c.provider)
	}
}

func (c *Client) CompleteToolPlanStream(ctx context.Context, messages []Message, tools []map[string]any, emit StreamEmitter) (*AssistantPlan, error) {
	if emit == nil {
		return c.CompleteToolPlan(ctx, messages, tools)
	}
	if c == nil {
		return nil, fmt.Errorf("ai client is nil")
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("tool definitions are required")
	}
	prepared, budgetErr := c.prepareMessages(ctx, messages, tools)
	if budgetErr != nil {
		return nil, budgetErr
	}
	messages = prepared
	switch c.provider {
	case "openai":
		plan, started, protocol, err := c.completeOpenAIToolPlanStream(ctx, messages, tools, emit)
		c.recordPlanUsage(plan)
		if err == nil || started || !openAIStreamFallbackSafe(err) {
			return plan, safeProviderCallError(err)
		}
		if protocol == openAIProtocolResponses {
			plan, err = c.completeOpenAIResponseToolPlan(ctx, messages, tools)
		} else {
			plan, err = c.completeOpenAIChatToolPlan(ctx, messages, tools)
		}
		c.recordPlanUsage(plan)
		return plan, safeProviderCallError(err)
	case "anthropic":
		plan, started, err := c.completeAnthropicToolPlanStream(ctx, messages, tools, emit)
		c.recordPlanUsage(plan)
		if err == nil || started {
			return plan, safeProviderCallError(err)
		}
		plan, err = c.completeAnthropicToolPlan(ctx, messages, tools)
		c.recordPlanUsage(plan)
		return plan, safeProviderCallError(err)
	default:
		return nil, fmt.Errorf("unsupported ai provider %q", c.provider)
	}
}

func (c *Client) recordCompletionUsage(result *CompletionResult) {
	if result == nil {
		c.recordProviderUsage(CompletionUsage{})
		return
	}
	c.recordProviderUsage(result.Usage)
}

func (c *Client) recordPlanUsage(plan *AssistantPlan) {
	if plan == nil {
		c.recordProviderUsage(CompletionUsage{})
		return
	}
	c.recordProviderUsage(CompletionUsage{InputTokens: plan.InputTokens, OutputTokens: plan.OutputTokens, TotalTokens: plan.TotalTokens})
}

func (c *Client) recordProviderUsage(usage CompletionUsage) {
	if c == nil || c.usageStore == nil {
		return
	}
	c.usageStore.Record(UsageEvent{
		Provider:     c.provider,
		Model:        c.model,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		TotalTokens:  usage.TotalTokens,
	})
}

func safeProviderCallError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errAIResponseTooLarge) {
		return err
	}
	return errors.New("AI provider request failed")
}

func (c *Client) completeOpenAIChat(ctx context.Context, messages []Message) (*CompletionResult, error) {
	completion, err := c.openai.Chat.Completions.New(ctx, c.openAIChatParams(messages))
	if err != nil {
		return nil, err
	}
	var parsed chatResponse
	if err := json.Unmarshal([]byte(completion.RawJSON()), &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, fmt.Errorf("ai api returned no choices")
	}
	return &CompletionResult{
		Content:          strings.TrimSpace(parsed.Choices[0].Message.Content),
		ReasoningSummary: sanitizeAssistantReasoningSummary(firstNonEmpty(parsed.Choices[0].Message.ReasoningContent, parsed.Choices[0].Message.Reasoning)),
		Provider:         c.provider,
		Model:            c.model,
		Usage: CompletionUsage{
			InputTokens:  parsed.Usage.PromptTokens,
			OutputTokens: parsed.Usage.CompletionTokens,
			TotalTokens:  parsed.Usage.TotalTokens,
		},
	}, nil
}

func (c *Client) completeOpenAIChatToolPlan(ctx context.Context, messages []Message, tools []map[string]any) (*AssistantPlan, error) {
	params, err := c.openAIChatToolParams(messages, tools)
	if err != nil {
		return nil, err
	}
	completion, err := c.openai.Chat.Completions.New(ctx, params)
	if err != nil {
		return nil, err
	}
	var parsed chatResponse
	if err := json.Unmarshal([]byte(completion.RawJSON()), &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, fmt.Errorf("ai api returned no choices")
	}
	message := parsed.Choices[0].Message
	plan := parseAssistantPlan(message.Content)
	if len(message.ToolCalls) > 0 {
		plan.ToolRequests = plan.ToolRequests[:0]
		for _, call := range message.ToolCalls {
			args := map[string]any{}
			if strings.TrimSpace(call.Function.Arguments) != "" {
				decoder := json.NewDecoder(strings.NewReader(call.Function.Arguments))
				decoder.UseNumber()
				if err := decoder.Decode(&args); err != nil {
					return nil, fmt.Errorf("decode tool arguments for %s: %w", call.Function.Name, err)
				}
			}
			plan.ToolRequests = append(plan.ToolRequests, AssistantToolRequest{Name: call.Function.Name, Args: args})
		}
		plan.Answer = strings.TrimSpace(message.Content)
		plan.Mode = "native_openai_tool_calls"
	} else if plan.Mode == "" {
		plan.Mode = "native_openai_no_tool_call"
	}
	plan.Provider = c.provider
	plan.Model = c.model
	plan.ReasoningSummary = strings.TrimSpace(firstNonEmpty(message.ReasoningContent, message.Reasoning))
	plan.InputTokens = parsed.Usage.PromptTokens
	plan.OutputTokens = parsed.Usage.CompletionTokens
	plan.TotalTokens = parsed.Usage.TotalTokens
	return plan, nil
}

func (c *Client) listOpenAIModels(ctx context.Context) ([]ModelInfo, error) {
	return c.listModelsAt(ctx, c.modelListPath)
}

func (c *Client) listModelsAt(ctx context.Context, configuredPath string) ([]ModelInfo, error) {
	path := strings.TrimSpace(configuredPath)
	if path == "" {
		path = "/models"
	}
	endpoint, err := c.endpoint(path)
	if err != nil {
		return nil, err
	}
	var raw any
	for attempt := 0; ; attempt++ {
		req, err := netguard.NewRequest(ctx, http.MethodGet, endpoint, nil, c.urlPolicy())
		if err != nil {
			return nil, err
		}
		c.setAPIKeyHeader(req, "Authorization")
		if c.provider == "anthropic" {
			c.setAnthropicHeaders(req)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < maxAI429Retries {
			delay := boundedRetryAfter(resp.Header.Get("Retry-After"))
			_ = netguard.DrainAndClose(resp.Body)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		defer func() { _ = netguard.DrainAndClose(resp.Body) }()
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("ai api returned %s", resp.Status)
		}
		if err := decodeBoundedProviderJSON(resp.Body, &raw); err != nil {
			return nil, err
		}
		break
	}
	models := c.enrichDiscoveredModels(parseModelList(raw))
	if len(models) == 0 {
		return nil, fmt.Errorf("ai api returned no models")
	}
	return models, nil
}

func parseModelList(raw any) []ModelInfo {
	items := modelListItems(raw, 0)
	if len(items) > maxDiscoveredModels {
		items = items[:maxDiscoveredModels]
	}
	models := make([]ModelInfo, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		var id, owned, display string
		var created int64
		var contextWindow int
		switch value := item.(type) {
		case string:
			id = value
		case map[string]any:
			id, _ = value["id"].(string)
			owned, _ = value["owned_by"].(string)
			display, _ = value["display_name"].(string)
			if number, ok := value["created"].(float64); ok {
				created = int64(number)
			}
			contextWindow = boundedContextWindow(int(numberField(value, "context_window", "context_length", "max_context_tokens")))
		}
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if strings.TrimSpace(display) == "" {
			display = id
		}
		var reasoningEfforts []string
		if value, ok := item.(map[string]any); ok {
			reasoningEfforts = reasoningEffortsField(value, "reasoning_efforts", "supported_reasoning_efforts")
		}
		models = append(models, ModelInfo{ID: id, OwnedBy: owned, Created: created, DisplayName: display, ContextWindow: contextWindow, InvocationModelName: id, ReasoningEfforts: reasoningEfforts})
	}
	return models
}

func modelListItems(raw any, depth int) []any {
	if depth > 4 {
		return nil
	}
	switch value := raw.(type) {
	case []any:
		return value
	case map[string]any:
		for _, key := range []string{"data", "models", "items", "result"} {
			if candidate, ok := value[key]; ok {
				if items := modelListItems(candidate, depth+1); len(items) > 0 {
					return items
				}
			}
		}
	}
	return nil
}

func (c *Client) enrichDiscoveredModels(models []ModelInfo) []ModelInfo {
	for index := range models {
		if models[index].ID != c.model {
			continue
		}
		if c.displayModel != "" {
			models[index].DisplayName = c.displayModel
		}
		if c.contextWindow > 0 {
			models[index].ContextWindow = boundedContextWindow(c.contextWindow)
		}
		models[index].ReasoningEfforts = normalizeReasoningEfforts(append(models[index].ReasoningEfforts, c.reasoningEffort))
	}
	return models
}

func boundedContextWindow(value int) int {
	if value <= 0 {
		return 0
	}
	if value > maxAIContextWindow {
		return maxAIContextWindow
	}
	return value
}

func reasoningEffortsField(obj map[string]any, keys ...string) []string {
	var values []string
	for _, key := range keys {
		switch raw := obj[key].(type) {
		case []any:
			for _, value := range raw {
				if text, ok := value.(string); ok {
					values = append(values, text)
				}
			}
		case []string:
			values = append(values, raw...)
		case string:
			values = append(values, raw)
		}
	}
	return normalizeReasoningEfforts(values)
}

func normalizeReasoningEfforts(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = normalizeReasoningEffort(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func normalizeReasoningEffort(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "none", "low", "medium", "high", "xhigh":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return ""
	}
}

func (c *Client) fetchJSONEndpoint(ctx context.Context, path string, parse func(any) any) (any, error) {
	endpoint, err := c.endpoint(path)
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		req, err := netguard.NewRequest(ctx, http.MethodGet, endpoint, nil, c.urlPolicy())
		if err != nil {
			return nil, err
		}
		c.setAPIKeyHeader(req, "Authorization")
		if c.provider == "anthropic" {
			c.setAnthropicHeaders(req)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < maxAI429Retries {
			delay := boundedRetryAfter(resp.Header.Get("Retry-After"))
			_ = netguard.DrainAndClose(resp.Body)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		defer func() { _ = netguard.DrainAndClose(resp.Body) }()
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("ai api returned %s", resp.Status)
		}
		var raw any
		if err := decodeBoundedProviderJSON(resp.Body, &raw); err != nil {
			return nil, err
		}
		return parse(raw), nil
	}
}

func boundedRetryAfter(raw string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || seconds < 0 {
		return 0
	}
	if seconds > int(maxAI429RetryDelay/time.Second) {
		seconds = int(maxAI429RetryDelay / time.Second)
	}
	return time.Duration(seconds) * time.Second
}

func decodeBoundedProviderJSON(body io.Reader, target any) error {
	const limit = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if len(raw) > limit {
		return fmt.Errorf("AI provider JSON response exceeds 2 MiB")
	}
	return json.Unmarshal(raw, target)
}

func parseProviderBalance(raw any) any {
	result := ProviderBalance{}
	obj := unwrapProviderObject(raw, []string{"data", "account", "balance"}, 0)
	result.Available = nonNegativeNumberField(obj, "balance", "available", "remaining", "credit", "credits")
	result.Used = nonNegativeNumberField(obj, "used", "usage", "used_quota", "quota_used", "spent")
	result.Limit = nonNegativeNumberField(obj, "limit", "quota", "total", "total_quota")
	if result.Available == 0 && result.Limit >= result.Used {
		result.Available = result.Limit - result.Used
	}
	result.Currency, _ = obj["currency"].(string)
	result.Currency = strings.TrimSpace(result.Currency)
	if len(result.Currency) > 16 {
		result.Currency = result.Currency[:16]
	}
	return result
}

func parseProviderUsage(raw any) any {
	result := ProviderUsage{}
	obj := unwrapProviderObject(raw, []string{"data", "usage", "metrics", "result"}, 0)
	result.InputTokens = boundedProviderInteger(nonNegativeNumberField(obj, "input_tokens", "prompt_tokens"))
	result.OutputTokens = boundedProviderInteger(nonNegativeNumberField(obj, "output_tokens", "completion_tokens"))
	result.TotalTokens = boundedProviderInteger(nonNegativeNumberField(obj, "total_tokens", "tokens"))
	if result.TotalTokens == 0 {
		result.TotalTokens = boundedProviderInteger(float64(result.InputTokens) + float64(result.OutputTokens))
	}
	result.CallCount = boundedProviderInteger(nonNegativeNumberField(obj, "requests", "request_count", "call_count", "calls"))
	return result
}

func unwrapProviderObject(raw any, keys []string, depth int) map[string]any {
	obj, _ := raw.(map[string]any)
	if obj == nil || depth >= 4 {
		return obj
	}
	for _, key := range keys {
		if nested, ok := obj[key].(map[string]any); ok {
			return unwrapProviderObject(nested, keys, depth+1)
		}
	}
	return obj
}

func nonNegativeNumberField(obj map[string]any, keys ...string) float64 {
	value := numberField(obj, keys...)
	if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0
	}
	return value
}

func boundedProviderInteger(value float64) int {
	const maxProviderCounter = 1_000_000_000_000_000
	if value <= 0 {
		return 0
	}
	if value > maxProviderCounter {
		value = maxProviderCounter
	}
	return int(value)
}

func numberField(obj map[string]any, keys ...string) float64 {
	for _, key := range keys {
		switch value := obj[key].(type) {
		case float64:
			return value
		case int:
			return float64(value)
		case json.Number:
			if parsed, err := value.Float64(); err == nil {
				return parsed
			}
		case string:
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				return parsed
			}
		}
	}
	return 0
}

func (c *Client) completeOpenAIChatStream(ctx context.Context, messages []Message, emit StreamEmitter) (*CompletionResult, bool, error) {
	params := c.openAIChatParams(messages)
	params.StreamOptions = openAIStreamOptions()
	stream := c.openai.Chat.Completions.NewStreaming(ctx, params)
	defer stream.Close()
	assembler := newOpenAIStreamAssembler(c.provider, c.model, emit)
	for stream.Next() {
		if err := assembler.accept(openAIChunkRawJSON(stream.Current())); err != nil {
			return nil, assembler.started, err
		}
	}
	if err := stream.Err(); err != nil {
		return nil, assembler.started, err
	}
	if !assembler.started {
		return nil, false, fmt.Errorf("ai stream returned no events")
	}
	return assembler.completion(), assembler.started, nil
}

func (c *Client) completeOpenAIChatToolPlanStream(ctx context.Context, messages []Message, tools []map[string]any, emit StreamEmitter) (*AssistantPlan, bool, error) {
	params, err := c.openAIChatToolParams(messages, tools)
	if err != nil {
		return nil, false, err
	}
	params.StreamOptions = openAIStreamOptions()
	stream := c.openai.Chat.Completions.NewStreaming(ctx, params)
	defer stream.Close()
	assembler := newOpenAIStreamAssembler(c.provider, c.model, emit)
	for stream.Next() {
		if err := assembler.accept(openAIChunkRawJSON(stream.Current())); err != nil {
			return nil, assembler.started, err
		}
	}
	if err := stream.Err(); err != nil {
		return nil, assembler.started, err
	}
	if !assembler.started {
		return nil, false, fmt.Errorf("ai stream returned no events")
	}
	return assembler.plan(), assembler.started, nil
}

func (c *Client) completeAnthropic(ctx context.Context, messages []Message) (*CompletionResult, error) {
	system, conversation := anthropicMessages(messages)
	if len(conversation) == 0 {
		conversation = []anthropicMessage{{Role: "user", Content: "Continue."}}
	}
	payload := anthropicRequest{
		Model:       c.model,
		System:      system,
		Messages:    conversation,
		MaxTokens:   c.maxTokens,
		Temperature: 0.2,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint, err := c.endpoint("/messages")
	if err != nil {
		return nil, err
	}
	req, err := netguard.NewRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(body), c.urlPolicy())
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAnthropicHeaders(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = netguard.DrainAndClose(resp.Body) }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai api returned %s", resp.Status)
	}
	var parsed anthropicResponse
	if err := decodeBoundedProviderJSON(resp.Body, &parsed); err != nil {
		return nil, err
	}
	var parts []string
	var reasoning []string
	for _, block := range parsed.Content {
		if strings.TrimSpace(block.Thinking) != "" {
			reasoning = append(reasoning, strings.TrimSpace(block.Thinking))
			continue
		}
		if block.Type == "thinking" && strings.TrimSpace(block.Text) != "" {
			reasoning = append(reasoning, strings.TrimSpace(block.Text))
			continue
		}
		if strings.TrimSpace(block.Text) != "" {
			parts = append(parts, strings.TrimSpace(block.Text))
		}
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("ai api returned no content")
	}
	return &CompletionResult{
		Content:          strings.Join(parts, "\n"),
		ReasoningSummary: sanitizeAssistantReasoningSummary(strings.Join(reasoning, "\n")),
		Provider:         c.provider,
		Model:            c.model,
		Usage: CompletionUsage{
			InputTokens:  parsed.Usage.InputTokens,
			OutputTokens: parsed.Usage.OutputTokens,
			TotalTokens:  parsed.Usage.InputTokens + parsed.Usage.OutputTokens,
		},
	}, nil
}

func (c *Client) completeAnthropicToolPlan(ctx context.Context, messages []Message, tools []map[string]any) (*AssistantPlan, error) {
	system, conversation := anthropicMessages(messages)
	if len(conversation) == 0 {
		conversation = []anthropicMessage{{Role: "user", Content: "Continue."}}
	}
	payload := anthropicRequest{
		Model:       c.model,
		System:      system,
		Messages:    conversation,
		MaxTokens:   c.maxTokens,
		Temperature: 0.2,
		Tools:       anthropicTools(tools),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint, err := c.endpoint("/messages")
	if err != nil {
		return nil, err
	}
	req, err := netguard.NewRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(body), c.urlPolicy())
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAnthropicHeaders(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = netguard.DrainAndClose(resp.Body) }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai api returned %s", resp.Status)
	}
	var parsed anthropicResponse
	if err := decodeBoundedProviderJSON(resp.Body, &parsed); err != nil {
		return nil, err
	}
	var parts []string
	var reasoning []string
	var requests []AssistantToolRequest
	for _, block := range parsed.Content {
		switch block.Type {
		case "tool_use":
			requests = append(requests, AssistantToolRequest{Name: block.Name, Args: block.Input})
		case "thinking":
			if strings.TrimSpace(block.Thinking) != "" {
				reasoning = append(reasoning, strings.TrimSpace(block.Thinking))
			} else if strings.TrimSpace(block.Text) != "" {
				reasoning = append(reasoning, strings.TrimSpace(block.Text))
			}
		default:
			if strings.TrimSpace(block.Thinking) != "" {
				reasoning = append(reasoning, strings.TrimSpace(block.Thinking))
				continue
			}
			if strings.TrimSpace(block.Text) != "" {
				parts = append(parts, strings.TrimSpace(block.Text))
			}
		}
	}
	plan := parseAssistantPlan(strings.Join(parts, "\n"))
	if len(requests) > 0 {
		plan.ToolRequests = requests
		plan.Mode = "native_anthropic_tool_use"
	} else if plan.Mode == "" {
		plan.Mode = "native_anthropic_no_tool_use"
	}
	plan.Provider = c.provider
	plan.Model = c.model
	plan.ReasoningSummary = strings.Join(reasoning, "\n")
	plan.InputTokens = parsed.Usage.InputTokens
	plan.OutputTokens = parsed.Usage.OutputTokens
	plan.TotalTokens = parsed.Usage.InputTokens + parsed.Usage.OutputTokens
	return plan, nil
}

func (c *Client) listAnthropicModels(ctx context.Context) ([]ModelInfo, error) {
	endpoint, err := c.endpoint("/models")
	if err != nil {
		return nil, err
	}
	req, err := netguard.NewRequest(ctx, http.MethodGet, endpoint, nil, c.urlPolicy())
	if err != nil {
		return nil, err
	}
	c.setAnthropicHeaders(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = netguard.DrainAndClose(resp.Body) }()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai api returned %s", resp.Status)
	}
	var parsed struct {
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			CreatedAt   string `json:"created_at"`
		} `json:"data"`
	}
	if err := decodeBoundedProviderJSON(resp.Body, &parsed); err != nil {
		return nil, err
	}
	models := make([]ModelInfo, 0, len(parsed.Data))
	seen := map[string]bool{}
	for _, item := range parsed.Data {
		id := strings.TrimSpace(item.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		models = append(models, ModelInfo{ID: id, OwnedBy: strings.TrimSpace(item.DisplayName)})
	}
	if len(models) == 0 {
		return nil, fmt.Errorf("ai api returned no models")
	}
	return models, nil
}

func (c *Client) completeAnthropicStream(ctx context.Context, messages []Message, emit StreamEmitter) (*CompletionResult, bool, error) {
	payload := c.anthropicPayload(messages, nil)
	payload.Stream = true
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.doAnthropicRequest(ctx, body)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = netguard.DrainAndClose(resp.Body) }()
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("ai api returned %s", resp.Status)
	}
	assembler := newAnthropicStreamAssembler(c.provider, c.model, emit)
	if err := readSSE(resp.Body, func(_ string, data string) error {
		return assembler.accept(data)
	}); err != nil {
		return nil, assembler.started, err
	}
	if !assembler.started {
		return nil, false, fmt.Errorf("ai stream returned no events")
	}
	return assembler.completion(), assembler.started, nil
}

func (c *Client) completeAnthropicToolPlanStream(ctx context.Context, messages []Message, tools []map[string]any, emit StreamEmitter) (*AssistantPlan, bool, error) {
	payload := c.anthropicPayload(messages, tools)
	payload.Stream = true
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.doAnthropicRequest(ctx, body)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = netguard.DrainAndClose(resp.Body) }()
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("ai api returned %s", resp.Status)
	}
	assembler := newAnthropicStreamAssembler(c.provider, c.model, emit)
	if err := readSSE(resp.Body, func(_ string, data string) error {
		return assembler.accept(data)
	}); err != nil {
		return nil, assembler.started, err
	}
	if !assembler.started {
		return nil, false, fmt.Errorf("ai stream returned no events")
	}
	return assembler.plan(), assembler.started, nil
}

func (c *Client) anthropicPayload(messages []Message, tools []map[string]any) anthropicRequest {
	system, conversation := anthropicMessages(messages)
	if len(conversation) == 0 {
		conversation = []anthropicMessage{{Role: "user", Content: "Continue."}}
	}
	payload := anthropicRequest{
		Model:       c.model,
		System:      system,
		Messages:    conversation,
		MaxTokens:   c.maxTokens,
		Temperature: 0.2,
	}
	if len(tools) > 0 {
		payload.Tools = anthropicTools(tools)
	}
	return payload
}

func (c *Client) doAnthropicRequest(ctx context.Context, body []byte) (*http.Response, error) {
	endpoint, err := c.endpoint("/messages")
	if err != nil {
		return nil, err
	}
	req, err := netguard.NewRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(body), c.urlPolicy())
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAnthropicHeaders(req)
	return c.http.Do(req)
}

func (c *Client) endpoint(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("ai provider path is required")
	}
	if len(path) > maxAIProviderPathBytes {
		return "", fmt.Errorf("ai provider path exceeds %d bytes", maxAIProviderPathBytes)
	}
	if strings.Contains(path, "\\") {
		return "", fmt.Errorf("ai provider path contains an unsupported separator")
	}
	for _, char := range path {
		if char < 0x20 || char == 0x7f {
			return "", fmt.Errorf("ai provider path contains a control character")
		}
	}
	base, err := url.Parse(strings.TrimRight(c.apiBase, "/") + "/")
	if err != nil {
		return "", err
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return "", fmt.Errorf("ai api base must use http or https")
	}
	if base.Host == "" {
		return "", fmt.Errorf("ai api base host is required")
	}
	ref, err := url.Parse(path)
	if err != nil {
		return "", fmt.Errorf("invalid ai provider path: %w", err)
	}
	if ref.IsAbs() || ref.Host != "" || ref.User != nil || ref.Fragment != "" || strings.HasPrefix(path, "//") {
		return "", fmt.Errorf("ai provider path must remain on the configured API base")
	}
	for _, segment := range strings.Split(ref.Path, "/") {
		if segment == "." || segment == ".." {
			return "", fmt.Errorf("ai provider path must not contain dot segments")
		}
	}
	ref.Path = strings.TrimPrefix(ref.Path, "/")
	resolved := base.ResolveReference(ref)
	if !strings.EqualFold(resolved.Scheme, base.Scheme) || !strings.EqualFold(resolved.Host, base.Host) {
		return "", fmt.Errorf("ai provider path escaped the configured API base")
	}
	return resolved.String(), nil
}

func (c *Client) urlPolicy() netguard.URLPolicy {
	return netguard.URLPolicy{
		Purpose:        "AI API base",
		HostPurpose:    "AI API base",
		AllowedSchemes: []string{"http", "https"},
		AllowPrivate:   c.allowPrivate,
	}
}

func normalizeProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "openai", "openai-compatible", "openai_compatible",
		"openai-responses", "openai_responses", "openai-response", "openai_response",
		"openai-chat", "openai_chat", "openai-chat-completions", "openai_chat_completions":
		return "openai"
	case "anthropic", "claude":
		return "anthropic"
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}

func defaultAPIBase(provider, apiBase string) string {
	if strings.TrimSpace(apiBase) != "" {
		return strings.TrimSpace(apiBase)
	}
	if provider == "anthropic" {
		return "https://api.anthropic.com/v1"
	}
	return "https://api.openai.com/v1"
}

func anthropicMessages(messages []Message) (string, []anthropicMessage) {
	var system []string
	var conversation []anthropicMessage
	for _, message := range messages {
		content := strings.TrimSpace(message.Content)
		if content == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(message.Role)) {
		case "system":
			system = append(system, content)
		case "assistant":
			conversation = append(conversation, anthropicMessage{Role: "assistant", Content: content})
		default:
			conversation = append(conversation, anthropicMessage{Role: "user", Content: content})
		}
	}
	return strings.Join(system, "\n\n"), conversation
}

type chatRequest struct {
	Model         string           `json:"model"`
	Messages      []Message        `json:"messages"`
	Temperature   float64          `json:"temperature"`
	Tools         []map[string]any `json:"tools,omitempty"`
	ToolChoice    any              `json:"tool_choice,omitempty"`
	Stream        bool             `json:"stream,omitempty"`
	StreamOptions map[string]any   `json:"stream_options,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message chatResponseMessage `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

type chatResponseMessage struct {
	Role             string         `json:"role"`
	Content          string         `json:"content"`
	Reasoning        string         `json:"reasoning"`
	ReasoningContent string         `json:"reasoning_content"`
	ToolCalls        []chatToolCall `json:"tool_calls"`
}

type chatToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type anthropicRequest struct {
	Model       string             `json:"model"`
	System      string             `json:"system,omitempty"`
	Messages    []anthropicMessage `json:"messages"`
	MaxTokens   int                `json:"max_tokens"`
	Temperature float64            `json:"temperature"`
	Tools       []anthropicTool    `json:"tools,omitempty"`
	Stream      bool               `json:"stream,omitempty"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicResponse struct {
	Content []struct {
		Type     string         `json:"type"`
		Text     string         `json:"text"`
		Thinking string         `json:"thinking"`
		ID       string         `json:"id"`
		Name     string         `json:"name"`
		Input    map[string]any `json:"input"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

type anthropicTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema"`
}

type chatStreamChunk struct {
	Choices []struct {
		Delta struct {
			Role             string               `json:"role"`
			Content          string               `json:"content"`
			Reasoning        string               `json:"reasoning"`
			ReasoningContent string               `json:"reasoning_content"`
			ToolCalls        []chatStreamToolCall `json:"tool_calls"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

type chatStreamToolCall struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type anthropicStreamChunk struct {
	Type         string `json:"type"`
	Index        int    `json:"index"`
	ContentBlock struct {
		Type  string         `json:"type"`
		ID    string         `json:"id"`
		Name  string         `json:"name"`
		Text  string         `json:"text"`
		Input map[string]any `json:"input"`
	} `json:"content_block"`
	Delta struct {
		Type        string `json:"type"`
		Text        string `json:"text"`
		Thinking    string `json:"thinking"`
		PartialJSON string `json:"partial_json"`
	} `json:"delta"`
	Message struct {
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	} `json:"message"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

type openAIStreamAssembler struct {
	provider     string
	model        string
	emit         StreamEmitter
	started      bool
	content      strings.Builder
	reasoning    strings.Builder
	usage        CompletionUsage
	toolCalls    map[int]*chatToolCall
	toolArgParts map[int]*strings.Builder
}

func newOpenAIStreamAssembler(provider, model string, emit StreamEmitter) *openAIStreamAssembler {
	return &openAIStreamAssembler{
		provider:     provider,
		model:        model,
		emit:         emit,
		toolCalls:    map[int]*chatToolCall{},
		toolArgParts: map[int]*strings.Builder{},
	}
}

func (a *openAIStreamAssembler) accept(data string) error {
	var chunk chatStreamChunk
	if err := json.Unmarshal([]byte(data), &chunk); err != nil {
		return err
	}
	if chunk.Usage.PromptTokens > 0 || chunk.Usage.CompletionTokens > 0 || chunk.Usage.TotalTokens > 0 {
		a.usage = CompletionUsage{
			InputTokens:  chunk.Usage.PromptTokens,
			OutputTokens: chunk.Usage.CompletionTokens,
			TotalTokens:  chunk.Usage.TotalTokens,
		}
	}
	for _, choice := range chunk.Choices {
		a.markStarted()
		if delta := firstPresent(choice.Delta.ReasoningContent, choice.Delta.Reasoning); delta != "" {
			a.reasoning.WriteString(delta)
			a.emitDelta("reasoning_delta", delta, "")
		}
		if choice.Delta.Content != "" {
			a.content.WriteString(choice.Delta.Content)
			a.emitDelta("content_delta", choice.Delta.Content, "")
		}
		for _, delta := range choice.Delta.ToolCalls {
			call := a.toolCalls[delta.Index]
			if call == nil {
				call = &chatToolCall{ID: delta.ID, Type: firstNonEmpty(delta.Type, "function")}
				a.toolCalls[delta.Index] = call
			}
			if delta.ID != "" {
				call.ID = delta.ID
			}
			if delta.Type != "" {
				call.Type = delta.Type
			}
			if delta.Function.Name != "" {
				call.Function.Name += delta.Function.Name
			}
			if delta.Function.Arguments != "" {
				builder := a.toolArgParts[delta.Index]
				if builder == nil {
					builder = &strings.Builder{}
					a.toolArgParts[delta.Index] = builder
				}
				builder.WriteString(delta.Function.Arguments)
				call.Function.Arguments = builder.String()
			}
			a.emitToolDelta(call.Function.Name, delta.Function.Arguments)
		}
	}
	return nil
}

func firstPresent(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (a *openAIStreamAssembler) completion() *CompletionResult {
	return &CompletionResult{
		Content:          strings.TrimSpace(a.content.String()),
		ReasoningSummary: sanitizeAssistantReasoningSummary(a.reasoning.String()),
		Provider:         a.provider,
		Model:            a.model,
		Usage:            a.usage,
	}
}

func (a *openAIStreamAssembler) plan() *AssistantPlan {
	result := a.completion()
	plan := parseAssistantPlan(result.Content)
	requests := a.toolRequests()
	if len(requests) > 0 {
		plan.ToolRequests = requests
		plan.Answer = strings.TrimSpace(result.Content)
		plan.Mode = "native_openai_tool_calls_stream"
	} else if plan.Mode == "" {
		plan.Mode = "native_openai_no_tool_call_stream"
	}
	plan.Provider = result.Provider
	plan.Model = result.Model
	plan.ReasoningSummary = result.ReasoningSummary
	plan.InputTokens = result.Usage.InputTokens
	plan.OutputTokens = result.Usage.OutputTokens
	plan.TotalTokens = result.Usage.TotalTokens
	return plan
}

func (a *openAIStreamAssembler) toolRequests() []AssistantToolRequest {
	requests := make([]AssistantToolRequest, 0, len(a.toolCalls))
	for i := 0; i < len(a.toolCalls); i++ {
		call := a.toolCalls[i]
		if call == nil || strings.TrimSpace(call.Function.Name) == "" {
			continue
		}
		args := map[string]any{}
		if strings.TrimSpace(call.Function.Arguments) != "" {
			decoder := json.NewDecoder(strings.NewReader(call.Function.Arguments))
			decoder.UseNumber()
			if err := decoder.Decode(&args); err != nil {
				args = map[string]any{"raw_arguments": call.Function.Arguments}
			}
		}
		requests = append(requests, AssistantToolRequest{Name: call.Function.Name, Args: args})
	}
	return requests
}

func (a *openAIStreamAssembler) markStarted() {
	if a.started {
		return
	}
	a.started = true
	a.emitEvent(AssistantTraceEvent{Type: "provider_response_start", Provider: a.provider, Model: a.model})
}

func (a *openAIStreamAssembler) emitDelta(kind, delta, tool string) {
	if delta == "" {
		return
	}
	a.emitEvent(AssistantTraceEvent{Type: kind, Message: delta, ToolName: tool, Provider: a.provider, Model: a.model})
}

func (a *openAIStreamAssembler) emitToolDelta(name, argsDelta string) {
	if strings.TrimSpace(name) == "" && strings.TrimSpace(argsDelta) == "" {
		return
	}
	a.emitEvent(AssistantTraceEvent{Type: "tool_call_delta", Message: argsDelta, ToolName: name, Provider: a.provider, Model: a.model})
}

func (a *openAIStreamAssembler) emitEvent(event AssistantTraceEvent) {
	if a.emit != nil {
		a.emit(event)
	}
}

type anthropicStreamBlock struct {
	kind       string
	name       string
	text       strings.Builder
	thinking   strings.Builder
	inputJSON  strings.Builder
	input      map[string]any
	outputSeen bool
}

type anthropicStreamAssembler struct {
	provider  string
	model     string
	emit      StreamEmitter
	started   bool
	blocks    map[int]*anthropicStreamBlock
	content   strings.Builder
	reasoning strings.Builder
	usage     CompletionUsage
}

func newAnthropicStreamAssembler(provider, model string, emit StreamEmitter) *anthropicStreamAssembler {
	return &anthropicStreamAssembler{
		provider: provider,
		model:    model,
		emit:     emit,
		blocks:   map[int]*anthropicStreamBlock{},
	}
}

func (a *anthropicStreamAssembler) accept(data string) error {
	if strings.TrimSpace(data) == "" {
		return nil
	}
	var chunk anthropicStreamChunk
	if err := json.Unmarshal([]byte(data), &chunk); err != nil {
		return err
	}
	switch chunk.Type {
	case "message_start":
		a.markStarted()
		if chunk.Message.Usage.InputTokens > 0 {
			a.usage.InputTokens = chunk.Message.Usage.InputTokens
		}
	case "content_block_start":
		a.markStarted()
		block := a.block(chunk.Index)
		block.kind = chunk.ContentBlock.Type
		block.name = chunk.ContentBlock.Name
		block.input = chunk.ContentBlock.Input
		if chunk.ContentBlock.Text != "" {
			block.text.WriteString(chunk.ContentBlock.Text)
		}
	case "content_block_delta":
		a.markStarted()
		block := a.block(chunk.Index)
		switch chunk.Delta.Type {
		case "thinking_delta":
			block.thinking.WriteString(chunk.Delta.Thinking)
			a.reasoning.WriteString(chunk.Delta.Thinking)
			a.emitDelta("reasoning_delta", chunk.Delta.Thinking, block.name)
		case "text_delta":
			block.text.WriteString(chunk.Delta.Text)
			a.content.WriteString(chunk.Delta.Text)
			a.emitDelta("content_delta", chunk.Delta.Text, block.name)
		case "input_json_delta":
			block.inputJSON.WriteString(chunk.Delta.PartialJSON)
			a.emitToolDelta(block.name, chunk.Delta.PartialJSON)
		}
	case "message_delta":
		if chunk.Usage.OutputTokens > 0 {
			a.usage.OutputTokens = chunk.Usage.OutputTokens
		}
	case "content_block_stop":
		block := a.block(chunk.Index)
		if block.input == nil && strings.TrimSpace(block.inputJSON.String()) != "" {
			var input map[string]any
			decoder := json.NewDecoder(strings.NewReader(block.inputJSON.String()))
			decoder.UseNumber()
			if err := decoder.Decode(&input); err == nil {
				block.input = input
			}
		}
	}
	if a.usage.InputTokens > 0 || a.usage.OutputTokens > 0 {
		a.usage.TotalTokens = a.usage.InputTokens + a.usage.OutputTokens
	}
	return nil
}

func (a *anthropicStreamAssembler) completion() *CompletionResult {
	if strings.TrimSpace(a.content.String()) == "" {
		for i := 0; i < len(a.blocks); i++ {
			if block := a.blocks[i]; block != nil && block.kind == "text" {
				a.content.WriteString(block.text.String())
			}
		}
	}
	return &CompletionResult{
		Content:          strings.TrimSpace(a.content.String()),
		ReasoningSummary: sanitizeAssistantReasoningSummary(a.reasoning.String()),
		Provider:         a.provider,
		Model:            a.model,
		Usage:            a.usage,
	}
}

func (a *anthropicStreamAssembler) plan() *AssistantPlan {
	result := a.completion()
	plan := parseAssistantPlan(result.Content)
	requests := a.toolRequests()
	if len(requests) > 0 {
		plan.ToolRequests = requests
		plan.Answer = strings.TrimSpace(result.Content)
		plan.Mode = "native_anthropic_tool_use_stream"
	} else if plan.Mode == "" {
		plan.Mode = "native_anthropic_no_tool_use_stream"
	}
	plan.Provider = result.Provider
	plan.Model = result.Model
	plan.ReasoningSummary = result.ReasoningSummary
	plan.InputTokens = result.Usage.InputTokens
	plan.OutputTokens = result.Usage.OutputTokens
	plan.TotalTokens = result.Usage.TotalTokens
	return plan
}

func (a *anthropicStreamAssembler) toolRequests() []AssistantToolRequest {
	requests := make([]AssistantToolRequest, 0)
	for i := 0; i < len(a.blocks); i++ {
		block := a.blocks[i]
		if block == nil || block.kind != "tool_use" || strings.TrimSpace(block.name) == "" {
			continue
		}
		args := block.input
		if args == nil {
			args = map[string]any{}
			if raw := strings.TrimSpace(block.inputJSON.String()); raw != "" {
				args["raw_arguments"] = raw
			}
		}
		requests = append(requests, AssistantToolRequest{Name: block.name, Args: args})
	}
	return requests
}

func (a *anthropicStreamAssembler) block(index int) *anthropicStreamBlock {
	block := a.blocks[index]
	if block == nil {
		block = &anthropicStreamBlock{}
		a.blocks[index] = block
	}
	return block
}

func (a *anthropicStreamAssembler) markStarted() {
	if a.started {
		return
	}
	a.started = true
	a.emitEvent(AssistantTraceEvent{Type: "provider_response_start", Provider: a.provider, Model: a.model})
}

func (a *anthropicStreamAssembler) emitDelta(kind, delta, tool string) {
	if delta == "" {
		return
	}
	a.emitEvent(AssistantTraceEvent{Type: kind, Message: delta, ToolName: tool, Provider: a.provider, Model: a.model})
}

func (a *anthropicStreamAssembler) emitToolDelta(name, argsDelta string) {
	if strings.TrimSpace(name) == "" && strings.TrimSpace(argsDelta) == "" {
		return
	}
	a.emitEvent(AssistantTraceEvent{Type: "tool_call_delta", Message: argsDelta, ToolName: name, Provider: a.provider, Model: a.model})
}

func (a *anthropicStreamAssembler) emitEvent(event AssistantTraceEvent) {
	if a.emit != nil {
		a.emit(event)
	}
}

func readSSE(body io.Reader, handle func(event string, data string) error) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	var eventName string
	var dataLines []string
	flush := func() error {
		if len(dataLines) == 0 {
			eventName = ""
			return nil
		}
		data := strings.Join(dataLines, "\n")
		dataLines = nil
		event := eventName
		eventName = ""
		return handle(event, data)
	}
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch name {
		case "event":
			eventName = value
		case "data":
			dataLines = append(dataLines, value)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return flush()
}

func anthropicTools(tools []map[string]any) []anthropicTool {
	out := make([]anthropicTool, 0, len(tools))
	for _, tool := range tools {
		fn, _ := tool["function"].(map[string]any)
		if fn == nil {
			continue
		}
		name, _ := fn["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		description, _ := fn["description"].(string)
		schema, _ := fn["parameters"].(map[string]any)
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		out = append(out, anthropicTool{Name: name, Description: description, InputSchema: schema})
	}
	return out
}
