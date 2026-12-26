// Package adapterapi re-exports the versioned adapter contract maintained by
// CheeseWAF-Adapters. Keeping these aliases avoids a second implementation of
// the security-sensitive request and decision validators in the core server.
package adapterapi

import (
	"fmt"
	"strings"
	"unicode/utf8"

	inspectionv1 "github.com/LaokeQwQ/CheeseWAF-Adapters/contracts/inspection/v1"
)

const Version = inspectionv1.Version

type Action = inspectionv1.Action

const (
	ActionAllow     = inspectionv1.ActionAllow
	ActionLog       = inspectionv1.ActionLog
	ActionBlock     = inspectionv1.ActionBlock
	ActionChallenge = inspectionv1.ActionChallenge
)

type BodyState = inspectionv1.BodyState

const (
	BodyStateAbsent      = inspectionv1.BodyStateAbsent
	BodyStateWithheld    = inspectionv1.BodyStateWithheld
	BodyStateForwarded   = inspectionv1.BodyStateForwarded
	BodyStateTruncated   = inspectionv1.BodyStateTruncated
	BodyStateUnsupported = inspectionv1.BodyStateUnsupported
)

type Source = inspectionv1.Source

const (
	SourceGeneric      = inspectionv1.SourceGeneric
	SourceNginxAuth    = inspectionv1.SourceNginxAuth
	SourceEnvoyAuth    = inspectionv1.SourceEnvoyAuth
	SourceEnvoyExtProc = inspectionv1.SourceEnvoyExtProc
	SourceOOBMirror    = inspectionv1.SourceOOBMirror
)

type Request = inspectionv1.Request
type ClientContext = inspectionv1.ClientContext
type TLSContext = inspectionv1.TLSContext
type ResponseContext = inspectionv1.ResponseContext
type Decision = inspectionv1.Decision

// TelemetryEvent is the adapter telemetry envelope. It is not part of the
// inspection request/decision contract yet, so its current v1 shape remains
// local until the adapter repository publishes a canonical telemetry schema.
type TelemetryEvent struct {
	ContractVersion string `json:"contract_version"`
	RequestID       string `json:"request_id,omitempty"`
	Source          Source `json:"source"`
	Action          Action `json:"action"`
	Path            string `json:"path,omitempty"`
	StatusCode      int    `json:"status_code,omitempty"`
	LatencyNanos    int64  `json:"latency_ns,omitempty"`
	PolicyVersion   string `json:"policy_version,omitempty"`
}

const (
	maxTelemetryRequestIDBytes = 256
	maxTelemetryPathBytes      = 16 * 1024
)

func (e TelemetryEvent) Validate() error {
	if e.ContractVersion != Version {
		return fmt.Errorf("unsupported contract version %q", e.ContractVersion)
	}
	if !validSource(e.Source) {
		return fmt.Errorf("unsupported source %q", e.Source)
	}
	switch e.Action {
	case ActionAllow, ActionLog, ActionBlock, ActionChallenge:
	default:
		return fmt.Errorf("unsupported action %q", e.Action)
	}
	if e.StatusCode != 0 && (e.StatusCode < 200 || e.StatusCode > 599) {
		return fmt.Errorf("invalid status code")
	}
	if e.RequestID != "" && !validText(e.RequestID, maxTelemetryRequestIDBytes) {
		return fmt.Errorf("invalid request id")
	}
	if e.Path != "" {
		if !strings.HasPrefix(e.Path, "/") || !validText(e.Path, maxTelemetryPathBytes) {
			return fmt.Errorf("invalid path")
		}
	}
	if e.PolicyVersion != "" && !validText(e.PolicyVersion, 256) {
		return fmt.Errorf("invalid policy version")
	}
	if e.LatencyNanos < 0 {
		return fmt.Errorf("latency must be non-negative")
	}
	return nil
}

func validSource(source Source) bool {
	switch source {
	case SourceGeneric, SourceNginxAuth, SourceEnvoyAuth, SourceEnvoyExtProc, SourceOOBMirror:
		return true
	default:
		return false
	}
}

func validText(value string, maxBytes int) bool {
	if len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < ' ' || r == 127 {
			return false
		}
	}
	return true
}

// validateInspectionRequest applies the core service's local field/body
// resource budgets before the shared contract's semantic checks. The adapter
// contract itself is transport-neutral and intentionally has no size caps.
func validateInspectionRequest(request Request, maxBodyBytes int) error {
	if maxBodyBytes < 0 {
		return fmt.Errorf("inspection body limit is invalid")
	}
	if len(request.Path) > maxInspectPathBytes {
		return fmt.Errorf("request path exceeds %d bytes", maxInspectPathBytes)
	}
	if len(request.Query) > maxInspectQueryBytes {
		return fmt.Errorf("request query exceeds %d bytes", maxInspectQueryBytes)
	}
	if len(request.Body) > maxBodyBytes {
		return fmt.Errorf("request body exceeds %d bytes", maxBodyBytes)
	}
	return request.Validate()
}
