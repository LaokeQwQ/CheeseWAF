package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/LaokeQwQ/CheeseWAF/internal/adapterapi"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

// InspectAdapter evaluates one gateway-supplied inspection request with the
// same site-scoped pipeline and protection policy used by the inline proxy.
// It is intentionally metadata/body-only: no upstream request is made and no
// gateway response is rendered here.
// adapterBodyTruncated reports a partial body. The validator accepts
// body_truncated with an omitted body_state, so checking only the state would
// let that combination skip the incomplete-input decision.
func adapterBodyTruncated(request adapterapi.Request) bool {
	return request.BodyTruncated || request.BodyState == adapterapi.BodyStateTruncated
}

func (s *Server) InspectAdapter(ctx context.Context, request adapterapi.Request) (adapterapi.Decision, error) {
	if s == nil {
		return adapterapi.Decision{}, errors.New("proxy server is required")
	}
	// A disabled site explicitly allows inspection; an unknown host does not.
	site, siteRT, pipeline := s.requestSite(request.Authority, true)
	if site.ID == "" {
		return adapterapi.Decision{
			Action:     adapterapi.ActionBlock,
			StatusCode: http.StatusForbidden,
			Reason:     "no matching site",
		}.Normalized(), nil
	}
	if !site.Enabled || !site.WAF.Enabled || strings.EqualFold(site.WAF.Mode, "off") {
		return adapterapi.Decision{Action: adapterapi.ActionAllow}.Normalized(), nil
	}
	if siteRT == nil {
		return adapterapi.Decision{}, errors.New("site runtime is unavailable")
	}

	target, err := url.ParseRequestURI(request.Path)
	if err != nil {
		return adapterapi.Decision{}, errors.New("invalid adapter path")
	}
	target.Scheme = request.Scheme
	if target.Scheme == "" {
		target.Scheme = "http"
	}
	target.Host = request.Authority
	target.RawQuery = request.Query

	header := make(http.Header, len(request.Headers))
	for name, values := range request.Headers {
		for _, value := range values {
			header.Add(name, value)
		}
	}

	var body io.ReadCloser = http.NoBody
	var contentLength int64
	if request.BodyForwarded {
		body = io.NopCloser(bytes.NewReader(request.Body))
		contentLength = int64(len(request.Body))
	}
	remoteAddr := ""
	if request.Client.IP != "" {
		remoteAddr = net.JoinHostPort(request.Client.IP, "0")
	}
	httpRequest := &http.Request{
		Method:        request.Method,
		URL:           target,
		Host:          request.Authority,
		Header:        header,
		Body:          body,
		ContentLength: contentLength,
		RemoteAddr:    remoteAddr,
		RequestURI:    target.RequestURI(),
	}
	if request.BodyForwarded {
		httpRequest.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(request.Body)), nil
		}
	}

	maxBody := site.WAF.Performance.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 8 << 20
	}
	reqCtx, err := engine.NewRequestContextDeferredBody(httpRequest, site.ID, siteRT.trustedProxyCIDRs, maxBody)
	if err != nil {
		return adapterapi.Decision{}, err
	}
	if request.Client.IP != "" {
		reqCtx.ClientIP = request.Client.IP
	}
	reqCtx.TraceID = request.RequestID
	reqCtx.HostValidated = true
	if reqCtx.Metadata == nil {
		reqCtx.Metadata = map[string]any{}
	}
	reqCtx.Metadata["detection_budget"] = site.WAF.SemanticPolicy.DetectionBudget
	reqCtx.Metadata["adapter_body_state"] = string(request.BodyState)
	reqCtx.Metadata["adapter_body_encoding"] = request.BodyEncoding
	reqCtx.Metadata["adapter_source"] = string(request.Source)
	if adapterBodyTruncated(request) {
		// The gateway forwarded only a prefix. Detecting on that prefix and
		// returning allow would report a clean verdict for a body the WAF never
		// saw, so route the request through the incomplete-input decision path:
		// the site's fail mode then decides between challenge, log, and pass.
		reqCtx.Metadata["adapter_body_truncated"] = true
	}

	s.runtimeMu.RLock()
	protectionPolicy := s.protectionPolicy
	s.runtimeMu.RUnlock()
	policy := config.EffectiveProtectionPolicy(protectionPolicy, site.WAF.ProtectionPolicy)
	reqCtx.Metadata["budget_exhausted_policy"] = config.ResolveBudgetExhaustedPolicy(
		site.WAF.SemanticPolicy.BudgetExhaustedPolicy,
		policy.WebAttack,
	)

	if pipeline == nil {
		return adapterapi.Decision{}, errors.New("detection pipeline is unavailable")
	}
	result, err := pipeline.Detect(ctx, reqCtx)
	if err != nil {
		return adapterapi.Decision{}, err
	}
	if adapterBodyTruncated(request) {
		// Applied after detection so a real block still wins: the incomplete
		// path keeps an existing block/challenge and only fills the gap.
		if marker, ok := pipeline.(incompleteInputMarker); ok {
			result = marker.MarkInputIncomplete(reqCtx, result, "adapter_body_truncated")
		}
	}
	if result == nil || !result.Detected {
		return adapterapi.Decision{Action: adapterapi.ActionAllow}.Normalized(), nil
	}

	decision := evaluateWebAttackPolicyForSite(policy.WebAttack, result, reqCtx.Results, site, reqCtx)
	out := adapterapi.Decision{
		Action:        adapterapi.ActionAllow,
		Reason:        adapterDecisionText(result.Message, 4*1024),
		RuleID:        adapterDecisionText(result.DetectorID, 4*1024),
		PolicyVersion: adapterDecisionText(decision.Level, 256),
		Metadata: map[string]string{
			"category": adapterDecisionText(result.Category, 16*1024),
		},
	}
	switch decision.Action {
	case engine.ActionBlock.String():
		out.Action = adapterapi.ActionBlock
		out.StatusCode = http.StatusForbidden
	case engine.ActionChallenge.String():
		out.Action = adapterapi.ActionChallenge
		out.StatusCode = http.StatusUnauthorized
	case engine.ActionLog.String():
		out.Action = adapterapi.ActionLog
	default:
		out.Action = adapterapi.ActionAllow
	}
	if !strings.EqualFold(site.WAF.Mode, "block") && out.Action == adapterapi.ActionBlock {
		out.Action = adapterapi.ActionLog
		out.StatusCode = 0
	}
	return out.Normalized(), nil
}

// adapterDecisionText keeps detector-provided text within the shared adapter
// contract. Some detection messages include raw request fragments; encode
// control characters visibly so a hostile header cannot make a valid WAF
// decision fail the adapter contract or forge log/response lines.
func adapterDecisionText(value string, maxBytes int) string {
	if maxBytes <= 0 || value == "" {
		return ""
	}
	value = strings.ToValidUTF8(value, "\uFFFD")
	var out strings.Builder
	out.Grow(min(len(value), maxBytes))
	for _, r := range value {
		part := string(r)
		if unicode.IsControl(r) {
			part = fmt.Sprintf("\\u%04X", r)
		}
		if out.Len()+len(part) > maxBytes {
			break
		}
		out.WriteString(part)
	}
	return out.String()
}
