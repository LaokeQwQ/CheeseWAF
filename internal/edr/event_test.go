package edr

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDecodeEventAcceptsLegacyAndV1(t *testing.T) {
	event := testEvent(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), "auth_failure", "visitor")
	event.Metadata.RuleFamily = ""
	var full map[string]any
	wire := func(v any) []byte {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	legacy := wire(event)
	if _, err := DecodeEvent(legacy); err != nil {
		t.Fatalf("legacy payload: %v", err)
	}
	if err := json.Unmarshal(legacy, &full); err != nil {
		t.Fatal(err)
	}
	full["api_version"] = "cheesewaf/waf-security-event/v1"
	full["stream_ref"] = "stream:waf"
	full["source_instance_ref"] = "instance:waf"
	full["sequence"] = 1
	full["metadata"] = map[string]string{
		"rule_family": "auth", "method_class": "write", "status_class": "4xx", "challenge_result": "not-applicable", "auth_factor": "password",
	}
	if ev, err := DecodeEvent(wire(full)); err != nil || ev.Metadata.RuleFamily != "auth" {
		t.Fatalf("full payload: %v", err)
	}
	// Keep the wire boundary aligned with the store's v1 schema, including
	// the distinction between a full event and a reduced legacy payload.
	refs := make([]string, 65)
	for i := range refs {
		refs[i] = "evidence:" + strconv.Itoa(i)
	}
	original := full["evidence_refs"]
	for _, n := range []int{0, 1, 64, 65} {
		full["evidence_refs"] = refs[:n]
		got, err := DecodeEvent(wire(full))
		if n == 0 || n == 65 {
			if err != errInvalidEvent {
				t.Fatalf("expected %d references to be rejected, got %v", n, err)
			}
		} else if err != nil || !slices.Equal(got.EvidenceRefs, refs[:n]) {
			t.Fatalf("expected %d intact references, got %d: %v", n, len(got.EvidenceRefs), err)
		}
	}
	full["evidence_refs"] = original
	for field, value := range map[string]any{
		"event_id": "id?secret", "source_instance_ref": "bad..id", "stream_ref": "", "site_ref": "site\nsecret", "tenant_ref": "tenant\x00ref",
		"sequence": 0, "count": 0, "window_seconds": 86401, "api_version": "wrong", "observed_at": "invalid",
		"route_ref": "/a?secret", "subject_hash": "192.0.2.1", "event_type": "request", "severity": "debug",
		"evidence_refs": []string{"evidence:ok", "evidence:ok"}, "metadata": map[string]any{"rule_family": "other"},
		"raw_body": "secret",
	} {
		old, exists := full[field]
		full[field] = value
		if _, err := DecodeEvent(wire(full)); err != errInvalidEvent {
			t.Fatalf("invalid %q: %v", field, err)
		}
		if exists {
			full[field] = old
		} else {
			delete(full, field)
		}
	}
	if _, err := DecodeEvent(append(legacy, []byte("{}")...)); err != errInvalidEvent {
		t.Fatal("trailing object accepted")
	}
}

func TestBoundedEvidenceDoesNotEchoRawMetadata(t *testing.T) {
	refs := []string{"evidence:ok", "evidence:ok", "evidence:raw?secret", "cookie=secret", "evidence:" + strings.Repeat("a", 129)}
	if got := boundedEvidenceRefs("evt", refs); !slices.Equal(got, []string{"evidence:ok"}) {
		t.Fatalf("bad evidence: %v", got)
	}
	for i := range 9 {
		refs = append(refs, "evidence:"+strconv.Itoa(i))
	}
	got := boundedEvidenceRefs("evt", refs)
	refs[0] = "modified"
	if len(got) != 8 || got[0] != "evidence:ok" || got[7] != "evidence:6" {
		t.Fatalf("bad evidence cap: %v", got)
	}
	fallback := boundedEvidenceRefs("evt/private", nil)
	if len(fallback) != 1 || !evidencePattern.MatchString(fallback[0]) || strings.Contains(fallback[0], "private") {
		t.Fatalf("invalid fallback evidence: %v", fallback)
	}
}
