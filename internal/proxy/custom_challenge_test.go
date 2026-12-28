package proxy

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/adapterapi"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/rules"
)

// A detector's raw recommendation and the enforcement decision can differ.
// Check attribution as well as the action on each production entry point.
func TestCustomChallengeWithProvisionalBlock(t *testing.T) {
	for _, tc := range []struct {
		name, level string
		custom      engine.Action
		want        string
		wantID      string
	}{
		{"below site threshold", config.ProtectionLevelLow, engine.ActionChallenge, "challenge", "rules.custom.confirm"},
		{"stronger effective block", config.ProtectionLevelStrict, engine.ActionChallenge, "block", "guard"},
		{"custom log is not a challenge", config.ProtectionLevelLow, engine.ActionLog, "log", "guard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custom := rules.New([]rules.Rule{{ID: "confirm", Name: "confirm", Enabled: true, Location: "uri",
				Pattern: regexp.MustCompile("^/(confirm|original)$"), Action: tc.custom, Severity: engine.SeverityMedium}})
			guard := staticDetector{priority: 288, result: &engine.DetectionResult{
				Detected: true, DetectorID: "guard", Message: "guard recommendation", Category: "exposure",
				Severity: engine.SeverityHigh, Action: engine.ActionBlock, Confidence: 0.99, ContinueInspection: true,
			}}
			pipeline := engine.NewPipeline(custom, guard)
			server, sink := newRewriteWAFServer(t, "/target", pipeline, func(cfg *config.Config) {
				cfg.Protection.Policy.WebAttack = tc.level
				cfg.Sites[0].WAF.SemanticPolicy.ActionThresholds = config.SemanticActionThresholds{Block: 0.90, Challenge: 0.90}
			})
			for _, path := range []string{"/confirm", "/original"} {
				sink.entries = nil
				rec := httptest.NewRecorder()
				server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil))
				action, decision := policyDecisionFromSink(t, sink)
				if action != tc.want || decision.Action != tc.want || decision.DetectorID != tc.wantID || sink.entries[0].DetectorID != tc.wantID {
					t.Errorf("path=%s action=%s detector=%s policy=%+v", path, action, sink.entries[0].DetectorID, decision)
				}
				if reached := rec.Header().Get("X-Upstream-URI") != ""; reached != (tc.want == "log") {
					t.Errorf("path=%s upstream reached=%v status=%d", path, reached, rec.Code)
				}
			}
			d, err := server.InspectAdapter(t.Context(), adapterapi.Request{
				ContractVersion: adapterapi.Version, Source: adapterapi.SourceGeneric, Authority: "localhost",
				Method: http.MethodGet, Path: "/confirm",
			})
			if err != nil || string(d.Action) != tc.want || d.RuleID != tc.wantID {
				t.Errorf("adapter decision=%+v err=%v", d, err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://localhost/confirm", nil)
			err = server.inspectWebSocketMessage(req, server.SiteForHost("localhost"), &engine.RequestContext{}, true, 1, []byte("hello"))
			if (err == nil) != (tc.want == "log") || (tc.want == "challenge" && err != nil && !strings.Contains(err.Error(), "confirm")) {
				t.Errorf("websocket decision=%v", err)
			}
		})
	}
}
