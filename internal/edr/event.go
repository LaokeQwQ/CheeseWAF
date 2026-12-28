package edr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	maxIDBytes      = 128
	maxEvidenceRefs = 64
	maxHintEvidence = 8
)

var (
	errInvalidEvent = errors.New("invalid EDR event metadata")
	evidencePattern = regexp.MustCompile(`^evidence:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// DecodeEvent accepts the host's existing reduced payload and complete v1
// events. hostapi has already rejected duplicate keys and oversized frames.
// Source authentication, per-stream sequence checks and gap reconciliation
// belong to the host; no identity is established by the JSON envelope itself.
func DecodeEvent(raw []byte) (Event, error) {
	var payload struct {
		Event
		APIVersion        string `json:"api_version"`
		SourceInstanceRef string `json:"source_instance_ref"`
		StreamRef         string `json:"stream_ref"`
		Sequence          uint64 `json:"sequence"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil || len(bytes.TrimSpace(raw[dec.InputOffset():])) != 0 {
		return Event{}, errInvalidEvent
	}
	ev := payload.Event
	if !validCorrelationEvent(&ev) || ev.kind() == unknownEvent || ev.kind() == request || ev.ObservedAt.IsZero() {
		return Event{}, errInvalidEvent
	}
	full := payload.APIVersion != "" || payload.SourceInstanceRef != "" || payload.StreamRef != "" || payload.Sequence != 0
	if full && (payload.APIVersion != "cheesewaf/waf-security-event/v1" ||
		!validID(payload.SourceInstanceRef) || !validID(payload.StreamRef) || payload.Sequence == 0 ||
		ev.RouteRef == "" || ev.Count == 0 || ev.WindowSeconds == 0 || len(ev.EvidenceRefs) == 0 || ev.Metadata.RuleFamily == "") {
		return Event{}, errInvalidEvent
	}
	allowed := func(value string, values ...string) bool {
		return (!full && value == "") || slices.Contains(values, value)
	}
	m := ev.Metadata
	if ev.Count < 0 || ev.Count > 1000000 || ev.WindowSeconds < 0 || ev.WindowSeconds > 86400 ||
		!allowed(ev.Severity, "info", "low", "medium", "high", "critical") ||
		!allowed(m.MethodClass, "read", "write", "other") ||
		!allowed(m.StatusClass, "1xx", "2xx", "3xx", "4xx", "5xx", "none") ||
		!allowed(m.ChallengeResult, "not-applicable", "passed", "failed", "expired") ||
		!allowed(m.AuthFactor, "not-applicable", "password", "totp", "token", "mfa", "unknown") {
		return Event{}, errInvalidEvent
	}
	for i, ref := range ev.EvidenceRefs {
		if !evidencePattern.MatchString(ref) || slices.Contains(ev.EvidenceRefs[:i], ref) {
			return Event{}, errInvalidEvent
		}
	}
	return ev, nil
}

func validCorrelationEvent(event *Event) bool {
	if !validID(event.EventID) || !validID(event.TenantRef) || !validID(event.SiteRef) ||
		len(event.SubjectHash) != 64 || (event.RouteRef != "" && !validID(event.RouteRef)) || len(event.EvidenceRefs) > maxEvidenceRefs {
		return false
	}
	for i := range len(event.SubjectHash) {
		c := event.SubjectHash[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	switch event.Metadata.RuleFamily {
	// Reduced metadata from older hosts omitted rule_family.
	case "", "none", "injection", "bot", "protocol", "custom", "auth", "rate-limit", "origin":
		return true
	default:
		return false
	}
}

func validID(value string) bool {
	if value == "" || len(value) > maxIDBytes || strings.Contains(value, "..") {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(":/._@+-", c) >= 0) {
			return false
		}
	}
	return true
}

func boundedEvidenceRefs(eventID string, refs []string) []string {
	result := make([]string, 0, min(len(refs), maxHintEvidence))
	for _, ref := range refs {
		if len(result) == maxHintEvidence {
			break
		}
		if len(ref) <= len("evidence:")+128 && evidencePattern.MatchString(ref) && !slices.Contains(result, ref) {
			result = append(result, ref)
		}
	}
	if len(result) == 0 {
		// Legacy event IDs can contain characters not permitted in evidence refs.
		// Derive a stable reference without copying an arbitrary ID into a hint.
		digest := sha256.Sum256([]byte(eventID))
		return []string{"evidence:" + hex.EncodeToString(digest[:16])}
	}
	return result
}
