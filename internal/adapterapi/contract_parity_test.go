package adapterapi

import (
	"strings"
	"testing"
	"time"

	inspectionv1 "github.com/LaokeQwQ/CheeseWAF-Adapters/contracts/inspection/v1"
)

// These compile-time assignments are intentional: changing an alias into a
// local copy must be a conscious contract change, not a silent fork.
var (
	_ inspectionv1.Request         = Request{}
	_ Request                      = inspectionv1.Request{}
	_ inspectionv1.Decision        = Decision{}
	_ Decision                     = inspectionv1.Decision{}
	_ inspectionv1.ClientContext   = ClientContext{}
	_ inspectionv1.ResponseContext = ResponseContext{}
)

func TestRequestValidationMatchesPublishedContract(t *testing.T) {
	base := Request{ContractVersion: Version, Source: SourceGeneric, Method: "POST", Path: "/", BodyState: BodyStateAbsent}
	cases := []struct {
		name   string
		mutate func(*Request)
	}{
		{name: "scheme", mutate: func(r *Request) { r.Scheme = "ftp" }},
		{name: "body encoding without forwarding", mutate: func(r *Request) { r.BodyEncoding = "gzip" }},
		{name: "client port", mutate: func(r *Request) { r.Client.Port = "70000" }},
		{name: "TLS fingerprint", mutate: func(r *Request) { r.TLS.JA3 = strings.Repeat("a", 257) }},
		{name: "response context", mutate: func(r *Request) { r.Response = &ResponseContext{Latency: -time.Nanosecond} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.mutate(&request)
			if err := request.Validate(); err == nil {
				t.Fatal("canonical contract unexpectedly accepted request")
			}
		})
	}
}

func TestDecisionValidationMatchesPublishedContract(t *testing.T) {
	cases := []struct {
		name     string
		decision Decision
	}{
		{
			name:     "reason limit",
			decision: Decision{Action: ActionBlock, Reason: strings.Repeat("r", 4*1024+1)},
		},
		{
			name: "case-folded duplicate headers",
			decision: Decision{Action: ActionAllow, Headers: map[string]string{
				"X-Result": "one", "x-result": "two",
			}},
		},
		{
			name:     "hop-by-hop header",
			decision: Decision{Action: ActionAllow, Headers: map[string]string{"Connection": "close"}},
		},
		{
			name:     "invalid metadata",
			decision: Decision{Action: ActionAllow, Metadata: map[string]string{"bad name": "value"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.decision.Validate(); err == nil {
				t.Fatal("canonical contract unexpectedly accepted decision")
			}
		})
	}
}

func TestInspectionBodyBudgetRemainsCoreLocal(t *testing.T) {
	request := Request{
		ContractVersion: Version,
		Source:          SourceGeneric,
		Method:          "POST",
		Path:            "/upload",
		BodyState:       BodyStateForwarded,
		BodyForwarded:   true,
		Body:            []byte("12345"),
	}
	if err := validateInspectionRequest(request, 5); err != nil {
		t.Fatalf("request at local body budget was rejected: %v", err)
	}
	request.Body = append(request.Body, '6')
	if err := validateInspectionRequest(request, 5); err == nil {
		t.Fatal("request above local body budget was accepted")
	}
}
