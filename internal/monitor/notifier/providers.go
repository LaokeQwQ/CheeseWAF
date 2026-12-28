package notifier

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
)

type textProvider struct {
	cfg      config.NotifierConfig
	client   *http.Client
	endpoint func() (string, error)
	payload  func(monitor.Alert) any
}

func (p *textProvider) Notify(ctx context.Context, alert monitor.Alert) error {
	endpoint, err := p.endpoint()
	if err != nil {
		return fmt.Errorf("notifier %q: %w", p.cfg.ID, err)
	}
	if err := requireHTTPSForNotifierCredentials(endpoint, p.cfg); err != nil {
		return fmt.Errorf("notifier %q: %w", p.cfg.ID, err)
	}
	body, err := json.Marshal(p.payload(alert))
	if err != nil {
		return fmt.Errorf("notifier %q could not encode payload: %w", p.cfg.ID, err)
	}
	return sendJSON(ctx, p.cfg, p.client, jsonDelivery{
		endpoint: endpoint,
		body:     body,
		headers:  p.cfg.Headers,
	})
}

type textContent struct {
	Content string `json:"content"`
}

type dingTalkPayload struct {
	MsgType string      `json:"msgtype"`
	Text    textContent `json:"text"`
}

type feishuContent struct {
	Text string `json:"text"`
}

type feishuPayload struct {
	MsgType string        `json:"msg_type"`
	Content feishuContent `json:"content"`
}

type weComPayload struct {
	MsgType string      `json:"msgtype"`
	Text    textContent `json:"text"`
}

type telegramPayload struct {
	ChatID string `json:"chat_id"`
	Text   string `json:"text"`
}

func newDingTalkNotifier(cfg config.NotifierConfig, client *http.Client) *textProvider {
	return &textProvider{
		cfg:      cfg,
		client:   notifierHTTPClient(cfg, client),
		endpoint: func() (string, error) { return dingTalkEndpoint(cfg) },
		payload: func(alert monitor.Alert) any {
			return dingTalkPayload{MsgType: "text", Text: textContent{Content: alertText(alert)}}
		},
	}
}

func newFeishuNotifier(cfg config.NotifierConfig, client *http.Client) *textProvider {
	return &textProvider{
		cfg:      cfg,
		client:   notifierHTTPClient(cfg, client),
		endpoint: func() (string, error) { return requiredHTTPSEndpoint(cfg.Endpoint) },
		payload: func(alert monitor.Alert) any {
			return feishuPayload{MsgType: "text", Content: feishuContent{Text: alertText(alert)}}
		},
	}
}

func newWeComNotifier(cfg config.NotifierConfig, client *http.Client) *textProvider {
	return &textProvider{
		cfg:      cfg,
		client:   notifierHTTPClient(cfg, client),
		endpoint: func() (string, error) { return requiredHTTPSEndpoint(cfg.Endpoint) },
		payload: func(alert monitor.Alert) any {
			return weComPayload{MsgType: "text", Text: textContent{Content: alertText(alert)}}
		},
	}
}

func newTelegramNotifier(cfg config.NotifierConfig, client *http.Client) *textProvider {
	return &textProvider{
		cfg:      cfg,
		client:   notifierHTTPClient(cfg, client),
		endpoint: func() (string, error) { return telegramEndpoint(cfg) },
		payload: func(alert monitor.Alert) any {
			return telegramPayload{ChatID: cfg.To, Text: alertText(alert)}
		},
	}
}

func notifierHTTPClient(cfg config.NotifierConfig, client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return newNotifierHTTPClient(cfg)
}

// notifierHeaders copies the configured headers and adds one credential
// header. Credentials travel in headers so they never end up in an alert body
// that the far side may log or forward.
func notifierHeaders(cfg config.NotifierConfig, name, value string) map[string]string {
	headers := make(map[string]string, len(cfg.Headers)+1)
	for key, headerValue := range cfg.Headers {
		headers[key] = headerValue
	}
	if value = strings.TrimSpace(value); value != "" {
		headers[name] = value
	}
	return headers
}

// requireHTTPSForNotifierCredentials is a provider-layer defense in depth for
// callers that construct a notifier without first validating config. Custom
// header names are arbitrary, so every non-empty configured header is treated
// as potentially sensitive. Credential-free HTTP integrations remain valid.
func requireHTTPSForNotifierCredentials(endpoint string, cfg config.NotifierConfig) error {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return errors.New("endpoint must be an absolute URL")
	}
	// URL userinfo is turned into Basic Authorization by net/http. Treat it as
	// a credential even when a provider was constructed directly without the
	// config validator, just like explicit tokens and custom headers.
	if parsed.User == nil && strings.TrimSpace(cfg.Token) == "" && !hasConfiguredNotifierHeaders(cfg.Headers) && parsed.RawQuery == "" {
		return nil
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return errors.New("endpoint must use HTTPS when credentials, custom headers, URL userinfo, or a URL query are configured")
	}
	return nil
}

func hasConfiguredNotifierHeaders(headers map[string]string) bool {
	for _, value := range headers {
		if value != "" {
			return true
		}
	}
	return false
}

// bearerValue renders an Authorization header value, or an empty string when
// no token is configured, so callers never send a bare "Bearer" scheme.
func bearerValue(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	return "Bearer " + token
}

func requiredHTTPSEndpoint(raw string) (string, error) {
	parsed, err := parseHTTPEndpoint(raw)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("endpoint must use HTTPS")
	}
	return parsed.String(), nil
}

func requiredHTTPEndpoint(raw string) (string, error) {
	parsed, err := parseHTTPEndpoint(raw)
	if err != nil {
		return "", err
	}
	return parsed.String(), nil
}

func parseHTTPEndpoint(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("endpoint is required")
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("endpoint is invalid: %w", err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return nil, errors.New("endpoint must use http or https")
	}
	if parsed.Hostname() == "" {
		return nil, errors.New("endpoint must include a host")
	}
	return parsed, nil
}

func dingTalkEndpoint(cfg config.NotifierConfig) (string, error) {
	parsed, err := parseHTTPEndpoint(cfg.Endpoint)
	if err != nil {
		return "", err
	}
	if cfg.Token == "" {
		endpoint := parsed.String()
		if err := requireHTTPSForNotifierCredentials(endpoint, cfg); err != nil {
			return "", err
		}
		return endpoint, nil
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("endpoint must use HTTPS when a secret is configured")
	}
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(cfg.Token))
	_, _ = mac.Write([]byte(timestamp + "\n" + cfg.Token))
	query := parsed.Query()
	query.Set("timestamp", timestamp)
	query.Set("sign", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	parsed.RawQuery = query.Encode()
	endpoint := parsed.String()
	if err := requireHTTPSForNotifierCredentials(endpoint, cfg); err != nil {
		return "", err
	}
	return endpoint, nil
}

func telegramEndpoint(cfg config.NotifierConfig) (string, error) {
	raw := strings.TrimSpace(cfg.Endpoint)
	parsed, err := parseHTTPEndpoint(raw)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(cfg.Token)
	if token != "" && !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("endpoint must use HTTPS when a bot token is configured")
	}
	path := strings.TrimRight(parsed.Path, "/")
	if token != "" && !strings.Contains(raw, token) {
		if strings.HasSuffix(path, "/sendMessage") {
			path = strings.TrimSuffix(path, "/sendMessage") + "/bot" + token + "/sendMessage"
		} else {
			path += "/bot" + token
		}
	}
	if !strings.HasSuffix(path, "/sendMessage") {
		path += "/sendMessage"
	}
	parsed.Path = path
	endpoint := parsed.String()
	if err := requireHTTPSForNotifierCredentials(endpoint, cfg); err != nil {
		return "", err
	}
	return endpoint, nil
}

// alertTitle is the heading every provider uses for a single alert, so the
// same event keeps one name across all delivery channels.
func alertTitle(alert monitor.Alert) string {
	return firstNonEmpty(strings.TrimSpace(alert.Name), strings.TrimSpace(alert.RuleID), "Security alert")
}

func alertText(alert monitor.Alert) string {
	title := alertTitle(alert)
	lines := []string{title}
	if severity := strings.TrimSpace(alert.Severity); severity != "" {
		lines[0] = "[" + severity + "] " + title
	}
	if message := strings.TrimSpace(alert.Message); message != "" {
		lines = append(lines, message)
	}
	if metric := strings.TrimSpace(alert.Metric); metric != "" {
		lines = append(lines, fmt.Sprintf("%s: %g (threshold %g)", metric, alert.Value, alert.Threshold))
	}
	if !alert.StartsAt.IsZero() {
		lines = append(lines, "started at "+alert.StartsAt.UTC().Format(time.RFC3339))
	}
	return strings.Join(lines, "\n")
}
