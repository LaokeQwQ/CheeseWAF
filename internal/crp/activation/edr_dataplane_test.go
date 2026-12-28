//go:build !windows

package activation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/edr"
	"github.com/LaokeQwQ/CheeseWAF/internal/plugin/hostapi"
)

func buildEDRSidecar(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	directory := canonicalSecureTestDirectory(t)
	output := filepath.Join(directory, "cheesewaf-edr-sidecar")
	command := exec.Command("go", "build", "-o", output, "./cmd/cheesewaf-edr-sidecar")
	command.Dir = root
	if data, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build EDR sidecar: %v\n%s", err, data)
	}
	if err := os.Chmod(output, 0o700); err != nil {
		t.Fatal(err)
	}
	return output
}

func TestEDRSidecarEmitsAuthBurstHint(t *testing.T) {
	executable := buildEDRSidecar(t)
	identity := ProcessSidecarIdentity{
		PluginID: edr.PluginID, Namespace: "official/edr", Version: edr.PluginVersion,
		ManifestIdentity: strings.Repeat("c", 64), ArtifactIdentity: strings.Repeat("d", 64),
	}
	entry := ProcessSidecarRegistryEntry{
		Identity: identity, Executable: executable,
		WorkingDirectory: filepath.Dir(executable), Environment: map[string]string{},
	}
	backend, err := NewProcessSidecarBackend(ProcessSidecarBackendOptions{
		Registry:  []ProcessSidecarRegistryEntry{entry},
		Admission: allowProcessSidecarTestAdmission,
		DataPlaneFactory: func(id ProcessSidecarIdentity, hostToPlugin, pluginToHost *os.File) (ProcessDataPlane, error) {
			return hostapi.NewSession(pluginToHost, hostToPlugin, hostapi.SessionOptions{
				Identity: hostapi.Identity{
					PluginID: id.PluginID, Namespace: id.Namespace, Version: id.Version,
					ManifestIdentity: id.ManifestIdentity, ArtifactIdentity: id.ArtifactIdentity,
				},
				Capabilities: []hostapi.Capability{
					hostapi.CapabilityEventsSubscribe, hostapi.CapabilityHintsSubmit,
					hostapi.CapabilityHealth, hostapi.CapabilityConfigRead,
				},
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close(context.Background())

	descriptor := SidecarDescriptor{
		PluginID: identity.PluginID, Runtime: "sidecar", Version: identity.Version,
		Namespace: identity.Namespace, Source: "offline", SourceRoot: "root",
		ManifestIdentity: identity.ManifestIdentity, ArtifactIdentity: identity.ArtifactIdentity,
		Capabilities: []string{"observe", "hint", "health", "candidate_snapshot"},
	}
	target := RuntimeTarget{
		Key: edr.PluginID, PluginID: identity.PluginID, Namespace: identity.Namespace,
		Version: identity.Version, ReleaseSequence: 1,
		ManifestIdentity: identity.ManifestIdentity, ArtifactIdentity: identity.ArtifactIdentity, Revision: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	process, err := backend.Start(ctx, SidecarLaunchSpec{Descriptor: descriptor, Target: target})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer process.Stop(context.Background())
	session := process.(*processSidecarProcess).DataPlane().(*hostapi.Session)

	if err := session.SendConfig(ctx, hostapi.Config{Revision: 1, Values: map[string]any{"policy_epoch": 7}}); err != nil {
		t.Fatalf("config: %v", err)
	}
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	// Keep the original reduced host payload (no rule_family) working.
	for i := range 10 {
		event := edr.Event{
			EventID: "evt-" + string(rune('a'+i)), EventType: "auth_failure",
			ObservedAt: now.Add(time.Duration(i) * time.Second),
			TenantRef:  "tenant-1", SiteRef: "site-1", RouteRef: "/login",
			SubjectHash: strings.Repeat("e", 64), Severity: "medium", Count: 1,
			WindowSeconds: 60, EvidenceRefs: []string{"evidence:evt"},
		}
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if err := session.SendEvent(ctx, raw); err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
	}
	checkHint := func(subject string, score int, disposition string, evidence string) {
		t.Helper()
		select {
		case result, ok := <-session.Results():
			if !ok || result.Kind != hostapi.ResultHint {
				t.Fatalf("unexpected result %q (open=%v)", result.Kind, ok)
			}
			var decoded edr.Hint
			if err := json.Unmarshal(result.Payload, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.PluginID != edr.PluginID || decoded.PluginVersion != edr.PluginVersion || decoded.PolicyEpoch != 7 ||
				decoded.Subject.SubjectHash != subject || decoded.Risk.Score != score || decoded.Risk.ProposedDisposition != disposition ||
				len(decoded.EvidenceRefs) != 1 || decoded.EvidenceRefs[0] != evidence {
				t.Fatalf("unexpected advisory hint: %+v", decoded)
			}
			if err := session.SendHintReceipt(ctx, result.Sequence, true, ""); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("no hint produced before the deadline")
		}
	}
	checkHint(strings.Repeat("e", 64), 60, "review", "evidence:evt")

	// A rejected event must not terminate the session or contribute to hints.
	if err := session.SendEvent(ctx, json.RawMessage(`{"raw_request":"forbidden"}`)); !errors.Is(err, hostapi.ErrAckRejected) {
		t.Fatalf("invalid event accepted: %v", err)
	}

	// Exercise both new correlations over the real fd3/fd4 session using the
	// full v1 shape. The host supplies an authenticated, ordered source stream.
	seq := 0
	for _, tc := range []struct {
		subject     string
		families    []string
		score       int
		disposition string
	}{
		{"a", []string{"injection", "protocol"}, 80, "review"},
		{"b", []string{"injection", "bot", "injection", "bot", "injection"}, 85, "contain"},
	} {
		subject := strings.Repeat(tc.subject, 64)
		var ref string
		for _, family := range tc.families {
			seq++
			kind, challenge := "waf_rule_hit", "not-applicable"
			if family == "bot" {
				kind, challenge = "challenge_failed", "failed"
			}
			ref = fmt.Sprintf("evidence:waf:%d", seq)
			raw, err := json.Marshal(map[string]any{
				"api_version": "cheesewaf/waf-security-event/v1", "event_id": fmt.Sprintf("event:waf:%d", seq),
				"event_type": kind, "observed_at": now.Add(time.Duration(seq) * time.Second),
				"tenant_ref": "tenant-1", "site_ref": "site-1", "route_ref": "route:login",
				"source_instance_ref": "instance:waf", "stream_ref": "stream:waf", "sequence": seq,
				"subject_hash": subject, "severity": "medium", "count": 1, "window_seconds": 60,
				"evidence_refs": []string{ref},
				"metadata": map[string]string{
					"rule_family": family, "method_class": "write", "status_class": "4xx",
					"challenge_result": challenge, "auth_factor": "not-applicable",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := session.SendEvent(ctx, raw); err != nil {
				t.Fatalf("event %d: %v", seq, err)
			}
		}
		checkHint(subject, tc.score, tc.disposition, ref)
	}
}
