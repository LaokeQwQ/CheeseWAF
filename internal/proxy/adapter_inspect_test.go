package proxy

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/adapterapi"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

type adapterBlockDetector struct{}

func (adapterBlockDetector) ID() string    { return "adapter-test" }
func (adapterBlockDetector) Name() string  { return "adapter test detector" }
func (adapterBlockDetector) Priority() int { return 300 }
func (adapterBlockDetector) Detect(_ context.Context, request *engine.RequestContext) (*engine.DetectionResult, error) {
	if request == nil || request.Request == nil || !strings.Contains(request.Request.URL.Path, "blocked") {
		return nil, nil
	}
	return &engine.DetectionResult{
		Detected:   true,
		DetectorID: "adapter-test",
		Category:   "sqli",
		Severity:   engine.SeverityCritical,
		Action:     engine.ActionBlock,
		Confidence: 1,
		Message:    "adapter test attack",
	}, nil
}

type adapterStaticResultDetector struct{ result engine.DetectionResult }

func (d adapterStaticResultDetector) ID() string    { return "adapter-static" }
func (d adapterStaticResultDetector) Name() string  { return "adapter static result detector" }
func (d adapterStaticResultDetector) Priority() int { return 300 }
func (d adapterStaticResultDetector) Detect(context.Context, *engine.RequestContext) (*engine.DetectionResult, error) {
	result := d.result
	return &result, nil
}

func TestInspectAdapterUsesSitePipeline(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.SiteConfig{{
		ID:      "site-1",
		Name:    "adapter test",
		Domains: []string{"app.example"},
		Enabled: true,
		WAF: config.WAFConfig{
			Enabled:       true,
			Mode:          "block",
			ParanoiaLevel: 3,
		},
	}}
	cfg.Protection.Policy.WebAttack = config.ProtectionLevelStrict
	server, err := NewServer(&cfg, engine.NewPipeline(adapterBlockDetector{}), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	base := adapterapi.Request{
		ContractVersion: adapterapi.Version,
		Source:          adapterapi.SourceGeneric,
		Method:          http.MethodGet,
		Scheme:          "https",
		Authority:       "app.example",
		Path:            "/safe",
		BodyState:       adapterapi.BodyStateAbsent,
		Client:          adapterapi.ClientContext{IP: "203.0.113.10"},
	}
	allow, err := server.InspectAdapter(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	if allow.Action != adapterapi.ActionAllow {
		t.Fatalf("safe action = %q", allow.Action)
	}

	blocked := base
	blocked.Path = "/blocked"
	decision, err := server.InspectAdapter(context.Background(), blocked)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != adapterapi.ActionBlock || decision.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked decision = %+v", decision)
	}
}

func TestInspectAdapterBoundsAndSanitizesDecisionText(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.SiteConfig{{
		ID: "site-1", Name: "adapter output", Domains: []string{"app.example"}, Enabled: true,
		WAF: config.WAFConfig{Enabled: true, Mode: "block", ParanoiaLevel: 3},
	}}
	message := strings.Repeat("é", 3000) + "\r\nforged-log-line"
	detector := adapterStaticResultDetector{result: engine.DetectionResult{
		Detected: true, DetectorID: "detector\nforged", Category: "sqli", Severity: engine.SeverityHigh,
		Action: engine.ActionBlock, Message: message,
	}}
	server, err := NewServer(&cfg, engine.NewPipeline(detector), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := server.InspectAdapter(context.Background(), adapterapi.Request{
		ContractVersion: adapterapi.Version, Source: adapterapi.SourceGeneric, Method: http.MethodGet,
		Scheme: "https", Authority: "app.example", Path: "/blocked", BodyState: adapterapi.BodyStateAbsent,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("normalized decision violates canonical contract: %v (decision=%+v)", err, decision)
	}
	if len(decision.Reason) > 4*1024 || strings.ContainsAny(decision.Reason, "\r\n") {
		t.Fatalf("decision reason is not bounded and sanitized: bytes=%d reason=%q", len(decision.Reason), decision.Reason)
	}
	if decision.RuleID != "detector\\u000Aforged" {
		t.Fatalf("decision rule id = %q, want escaped control", decision.RuleID)
	}
}

func TestInspectAdapterDistinguishesDisabledFromUnknownSite(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.SiteConfig{{
		ID:      "disabled-site",
		Name:    "disabled",
		Domains: []string{"disabled.example"},
		Enabled: false,
		WAF:     config.WAFConfig{Enabled: true, Mode: "block"},
	}}
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	request := adapterapi.Request{
		ContractVersion: adapterapi.Version,
		Source:          adapterapi.SourceGeneric,
		Method:          http.MethodGet,
		Path:            "/",
		Authority:       "disabled.example",
		BodyState:       adapterapi.BodyStateAbsent,
	}
	decision, err := server.InspectAdapter(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != adapterapi.ActionAllow {
		t.Fatalf("disabled site action = %q, want allow", decision.Action)
	}
	request.Authority = "unknown.example"
	decision, err = server.InspectAdapter(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != adapterapi.ActionBlock {
		t.Fatalf("unknown site action = %q, want block", decision.Action)
	}
}

// A site that configured an open/observe budget policy must keep it on the
// adapter path: the pipeline defaults a missing value to closed, which would
// challenge requests the site chose to let through.
type adapterPolicyProbe struct {
	seen chan string
}

func (p adapterPolicyProbe) ID() string    { return "adapter-policy-probe" }
func (p adapterPolicyProbe) Name() string  { return "adapter policy probe" }
func (p adapterPolicyProbe) Priority() int { return 300 }
func (p adapterPolicyProbe) Detect(_ context.Context, request *engine.RequestContext) (*engine.DetectionResult, error) {
	policy, _ := request.Metadata["budget_exhausted_policy"].(string)
	select {
	case p.seen <- policy:
	default:
	}
	return nil, nil
}

func TestInspectAdapterHonorsConfiguredBudgetPolicy(t *testing.T) {
	for _, tc := range []struct {
		policy string
	}{
		{config.BudgetPolicyOpen},
		{config.BudgetPolicyObserve},
		{config.BudgetPolicyClosed},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			cfg := config.Default()
			cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
			cfg.Sites = []config.SiteConfig{{
				ID:      "site-1",
				Name:    "adapter policy",
				Domains: []string{"policy.example"},
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticPolicy: config.SemanticPolicyConfig{
						BudgetExhaustedPolicy: tc.policy,
					},
				},
			}}
			probe := adapterPolicyProbe{seen: make(chan string, 1)}
			server, err := NewServer(&cfg, engine.NewPipeline(probe), noopSink{})
			if err != nil {
				t.Fatal(err)
			}
			request := adapterapi.Request{
				ContractVersion: adapterapi.Version,
				Source:          adapterapi.SourceGeneric,
				Method:          http.MethodGet,
				Path:            "/",
				Authority:       "policy.example",
				BodyState:       adapterapi.BodyStateAbsent,
			}
			if _, err := server.InspectAdapter(context.Background(), request); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-probe.seen:
				if got != tc.policy {
					t.Fatalf("adapter budget policy = %q, want %q", got, tc.policy)
				}
			default:
				t.Fatal("adapter inspection never reached the pipeline")
			}
		})
	}
}

// A concurrent protection update must not race with an in-flight inspection.
// Run with -race: the old code read s.protectionPolicy without the lock.
func TestInspectAdapterReadsProtectionPolicyUnderLock(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.SiteConfig{{
		ID:      "site-1",
		Name:    "race",
		Domains: []string{"race.example"},
		Enabled: true,
		WAF:     config.WAFConfig{Enabled: true, Mode: "block", ParanoiaLevel: 3},
	}}
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	request := adapterapi.Request{
		ContractVersion: adapterapi.Version,
		Source:          adapterapi.SourceGeneric,
		Method:          http.MethodGet,
		Path:            "/",
		Authority:       "race.example",
		BodyState:       adapterapi.BodyStateAbsent,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			policy := cfg.Protection.Policy
			policy.WebAttack = config.ProtectionLevelStrict
			_ = server.UpdateProtection(config.ProtectionConfig{Policy: policy})
		}
	}()
	for i := 0; i < 50; i++ {
		if _, err := server.InspectAdapter(context.Background(), request); err != nil {
			t.Fatal(err)
		}
	}
	<-done
}

// A truncated body is a prefix, not a verdict. The site's incomplete-input
// fail mode must decide, otherwise a clean prefix returns allow for a payload
// the WAF never saw.
func TestInspectAdapterRoutesTruncatedBodyThroughIncompletePolicy(t *testing.T) {
	for _, tc := range []struct {
		policy string
		want   adapterapi.Action
	}{
		{config.BudgetPolicyClosed, adapterapi.ActionChallenge},
		{config.BudgetPolicyObserve, adapterapi.ActionLog},
		{config.BudgetPolicyOpen, adapterapi.ActionAllow},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			cfg := config.Default()
			cfg.Sites = []config.SiteConfig{{
				ID: "site-1", Name: "truncated", Domains: []string{"trunc.example"}, Enabled: true,
				WAF: config.WAFConfig{
					Enabled: true, Mode: "block", ParanoiaLevel: 3,
					SemanticPolicy: config.SemanticPolicyConfig{BudgetExhaustedPolicy: tc.policy},
				},
			}}
			server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
			if err != nil {
				t.Fatal(err)
			}
			decision, err := server.InspectAdapter(context.Background(), adapterapi.Request{
				ContractVersion: adapterapi.Version, Source: adapterapi.SourceGeneric,
				Method: http.MethodPost, Path: "/upload", Authority: "trunc.example",
				BodyState: adapterapi.BodyStateTruncated, BodyForwarded: true, BodyTruncated: true,
				Body: []byte("harmless prefix"),
			})
			if err != nil {
				t.Fatal(err)
			}
			if decision.Action != tc.want {
				t.Fatalf("truncated body action = %q, want %q (reason %q)", decision.Action, tc.want, decision.Reason)
			}
		})
	}
}

// body_truncated is accepted with an omitted body_state, so the truncation
// branch must look at the flag as well as the state; otherwise a clean prefix
// still returns allow.
func TestInspectAdapterTreatsBodyTruncatedFlagAsIncomplete(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.SiteConfig{{
		ID: "site-1", Name: "truncated", Domains: []string{"trunc.example"}, Enabled: true,
		WAF: config.WAFConfig{
			Enabled: true, Mode: "block", ParanoiaLevel: 3,
			SemanticPolicy: config.SemanticPolicyConfig{BudgetExhaustedPolicy: config.BudgetPolicyClosed},
		},
	}}
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := server.InspectAdapter(context.Background(), adapterapi.Request{
		ContractVersion: adapterapi.Version, Source: adapterapi.SourceGeneric,
		Method: http.MethodPost, Path: "/upload", Authority: "trunc.example",
		BodyForwarded: true, BodyTruncated: true,
		Body: []byte("harmless prefix"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != adapterapi.ActionChallenge {
		t.Fatalf("truncated flag action = %q, want challenge (reason %q)", decision.Action, decision.Reason)
	}
}

func TestInspectAdapterPreservesClosedActionForProvisionalHit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		policy    string
		severity  engine.Severity
		bodyState adapterapi.BodyState
		truncated bool
		want      adapterapi.Action
		status    int
		ruleID    string
	}{
		{"marked", config.BudgetPolicyClosed, engine.SeverityHigh, adapterapi.BodyStateTruncated, true, adapterapi.ActionChallenge, http.StatusUnauthorized, "pipeline.incomplete"},
		{"flag", config.BudgetPolicyClosed, engine.SeverityHigh, "", true, adapterapi.ActionChallenge, http.StatusUnauthorized, "pipeline.incomplete"},
		{"complete", config.BudgetPolicyClosed, engine.SeverityHigh, "", false, adapterapi.ActionLog, 0, "pre"},
		{"observe", config.BudgetPolicyObserve, engine.SeverityHigh, "", true, adapterapi.ActionLog, 0, "pre"},
		{"open", config.BudgetPolicyOpen, engine.SeverityHigh, "", true, adapterapi.ActionLog, 0, "pre"},
		{"confirmed", config.BudgetPolicyClosed, engine.SeverityCritical, "", true, adapterapi.ActionBlock, http.StatusForbidden, "pre"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Protection.Policy.WebAttack = config.ProtectionLevelLow
			cfg.Sites = []config.SiteConfig{{
				ID: "site-1", Name: "admission", Domains: []string{"app.example"}, Enabled: true,
				WAF: config.WAFConfig{Enabled: true, Mode: "block", ParanoiaLevel: 3,
					SemanticPolicy: config.SemanticPolicyConfig{BudgetExhaustedPolicy: tc.policy}},
			}}
			server, err := NewServer(&cfg, engine.NewPipeline(adapterStaticResultDetector{engine.DetectionResult{
				Detected: true, DetectorID: "pre", Category: "exposure", Action: engine.ActionBlock,
				Confidence: 0.99, Severity: tc.severity, ContinueInspection: tc.severity < engine.SeverityCritical,
			}}), noopSink{})
			if err != nil {
				t.Fatal(err)
			}
			d, err := server.InspectAdapter(t.Context(), adapterapi.Request{
				ContractVersion: adapterapi.Version, Source: adapterapi.SourceGeneric, Authority: "app.example",
				Method: http.MethodPost, Path: "/upload", BodyForwarded: true, Body: []byte("example"),
				BodyTruncated: tc.truncated, BodyState: tc.bodyState,
			})
			if err != nil || d.Action != tc.want || d.StatusCode != tc.status || d.RuleID != tc.ruleID {
				t.Fatalf("decision = %+v, err=%v", d, err)
			}
		})
	}
}
