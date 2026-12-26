package semantic

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

// Tests that inspect every candidate use the detailed report path without
// changing the process-wide debug setting.
func (a *Analyzer) analyzeAllCandidates(ctx context.Context, candidates []semanticCandidate) (AnalysisReport, Hit, bool, bool) {
	merged, incomplete := a.scanCandidates(ctx, candidates)
	return merged.fullReport(candidates), merged.best, merged.haveBest, incomplete
}

// All sources compete in the same fair traversal. Filtering a parameter
// must not move the other fields between the head and tail of each source.
func TestSemanticReportOrderAndSummary(t *testing.T) {
	a := NewAnalyzer("block", 2)
	a.SetAllowlists(nil, []string{"skip"})
	run := func(t *testing.T, debug string, cancel bool) map[string]any {
		t.Helper()
		t.Setenv("CHEESEWAF_SEMANTIC_DEBUG_METADATA", debug)
		r := httptest.NewRequest("POST", "/items?size=large&skip=quiet&color=green", strings.NewReader("item=tea&skip=unused&unit=box"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Locale", "english")
		r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
		req, err := engine.NewRequestContext(r, "catalog")
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		if cancel {
			stop()
		}
		result, err := a.Detect(ctx, req)
		if err != nil || result != nil {
			t.Fatalf("analysis: result=%v err=%v", result, err)
		}
		if req.Metadata["semantic_skipped"] != "param_allowlist" {
			t.Fatal("missing allowlist count")
		}
		if cancel && req.Metadata["semantic_analysis_incomplete"] != true {
			t.Fatal("canceled request reported complete")
		}
		return req.Metadata
	}
	expected := []string{
		"uri:/items", "query:color", "header:theme=light", "cookie:light", "body.form:item",
		"query:large", "header:english", "body.form:box",
		"query:green", "body.form:tea", "query:size", "body.form:unit",
	}
	for _, cancel := range []bool{false, true} {
		detail := run(t, "1", cancel)
		report, ok := detail["semantic_analysis"].(AnalysisReport)
		if !ok {
			t.Fatal("missing debug report")
		}
		var got []string
		for _, input := range report.Inputs {
			got = append(got, input.Source+":"+input.Raw)
		}
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("order=%q want=%q", got, expected)
		}
		normal := run(t, "0", cancel)
		summary, ok := normal["semantic_analysis_summary"].(map[string]any)
		if !ok || summary["inputs"] != len(report.Inputs) || summary["hits"] != len(report.Hits) || summary["anomaly_score"] != report.AnomalyScore || normal["semantic_analysis"] != nil {
			t.Fatalf("summary/detail disagreement: %+v", summary)
		}
	}
}

func controlGRPCFrame(text string) []byte {
	data := append([]byte{10, byte(len(text))}, text...)
	ret := make([]byte, 5, 5+len(data))
	binary.BigEndian.PutUint32(ret[1:], uint32(len(data)))
	return append(ret, data...)
}

func TestGRPCFrameTraversalKeepsOrderAndRawFallback(t *testing.T) {
	body := append(controlGRPCFrame("tea"), make([]byte, 5)...)
	body = append(body, controlGRPCFrame("milk")...)
	in, st := grpcInputs(body)
	if st.omitted || len(in) != 3 || in[0].Source != "body.grpc.raw" || in[1].Name != "frame_0.1" || in[1].Raw != "tea" || in[2].Name != "frame_2.1" || in[2].Raw != "milk" {
		t.Fatalf("inputs=%+v status=%+v", in, st)
	}
	in, st = grpcInputs(body[:len(body)-1])
	if st.omitted || len(in) != 1 || in[0].Source != "body.grpc.raw" {
		t.Fatalf("partial frame kept stale fields: %+v, %+v", in, st)
	}
	in, st = grpcInputs(body[5:10])
	if st.omitted || len(in) != 2 || in[1].Raw != "tea" {
		t.Fatal("unframed protobuf was not read")
	}
	many := bytes.Repeat(controlGRPCFrame("tea"), maxCandidates+1)
	in, st = grpcInputs(many)
	if len(in) != maxCandidates || st.reason != bodyInputLimitReason {
		t.Fatalf("count=%d status=%+v", len(in), st)
	}
}

func TestSemanticProfileMediaTypes(t *testing.T) {
	for raw, want := range map[string]string{
		"": "", " application/json ": "application/json",
		" APPLICATION/GRPC+PROTO ; charset=UTF-8":    "application/grpc+proto",
		"application/soap+xml; action=\"news;list\"": "application/soap+xml",
		"application/graphql; unknown":               "application/graphql",
		"; charset=UTF-8":                            "",
	} {
		if got := semanticMediaType(raw); got != want {
			t.Errorf("%q -> %q, want %q", raw, got, want)
		}
	}
}

func TestCandidateBudgetChecksLastFieldsRemainingVariants(t *testing.T) {
	for _, tc := range []struct {
		value   string
		omitted bool
	}{
		{"fresh tea", false},
		{"fresh%20tea", true},
		{"fresh+tea", true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for i := range maxCandidates {
				r.Header.Set(fmt.Sprintf("X-Item-%02d", i), "tea")
			}
			// The fair cursor consumes head then tail, so the final
			// field is in the middle of this even-sized group.
			last := fmt.Sprintf("X-Item-%02d", maxCandidates/2)
			r.Header.Set(last, tc.value)
			c := &engine.RequestContext{Request: r, Metadata: map[string]any{}}
			inputs := extractCandidatesWithOptions(c, nil, 2)
			if len(inputs) != maxCandidates || inputs[len(inputs)-1].input.Name != last {
				t.Fatalf("unexpected candidates: count=%d", len(inputs))
			}
			if got := c.Metadata["semantic_input_incomplete_reason"]; (got == "candidate_budget_exhausted") != tc.omitted {
				t.Fatalf("reason=%v, omission expected=%t", got, tc.omitted)
			}
		})
	}
}

// Use a full stable sort as a reference for the bounded selection. Ties
// across different groups must still favor the earlier field.
func TestPriorityInputPointsMatchesStableSort(t *testing.T) {
	groups := make([][]InputPoint, 4)
	var want []InputPoint
	for i := range 511 {
		g := i / 128
		in := InputPoint{Source: "query", Name: fmt.Sprintf("k%d", i), Raw: "tea"}
		if i%3 == 0 {
			in.Name = "file" + in.Name
		}
		if i%7 == 0 {
			in.Raw = "green%20tea"
		}
		groups[g] = append(groups[g], in)
		if inputCoverageScore(in) > 0 {
			want = append(want, in)
		}
	}
	sort.SliceStable(want, func(i, j int) bool { return inputCoverageScore(want[i]) > inputCoverageScore(want[j]) })
	got := priorityInputPoints(groups)
	if !reflect.DeepEqual(got, want[:maxCandidates]) {
		t.Fatal("bounded ranking changed priority or tie order")
	}
}

func TestGRPCManyFieldsRetainEdgesAndPriority(t *testing.T) {
	var frame []byte
	var full []InputPoint
	for i := range 2048 {
		word := fmt.Sprintf("item%04d", i)
		if i >= 500 && i <= 600 {
			word += "%20tea"
		}
		frame = append(frame, 10, byte(len(word)))
		frame = append(frame, word...)
		full = append(full, InputPoint{Source: "body.grpc", Name: "frame_0.1", Raw: word, Layers: rawLayersOnly})
	}
	body := make([]byte, 5, len(frame)+5)
	binary.BigEndian.PutUint32(body[1:], uint32(len(frame)))
	body = append(body, frame...)
	in, st := grpcInputs(body)
	if !st.omitted || st.reason != bodyInputLimitReason || len(in) > 4*maxCandidates || len(in) < maxCandidates {
		t.Fatalf("single frame retained %d points, status=%+v", len(in), st)
	}
	if in[0].Source != "body.grpc.raw" || in[1].Raw != "item0000" || in[len(in)-1].Raw != "item2047" {
		t.Fatal("lost frame edges")
	}
	if got, want := priorityInputPoints([][]InputPoint{in[1:]}), priorityInputPoints([][]InputPoint{full}); !reflect.DeepEqual(got, want) {
		t.Fatal("lost a prioritized middle field")
	}
	r := httptest.NewRequest("POST", "/catalog", nil)
	r.Header.Set("Content-Type", "application/grpc")
	ctx := &engine.RequestContext{Request: r, DecodedBody: body}
	candidates := extractCandidates(ctx)
	if len(candidates) > maxCandidates || ctx.Metadata["semantic_input_incomplete"] != true {
		t.Fatal("final candidate budget or incomplete status changed")
	}
}

func TestGRPCMiddleSampleSurvivesRepeatedPriorityFields(t *testing.T) {
	var frame []byte
	add := func(text string) { frame = append(frame, 10, byte(len(text))); frame = append(frame, text...) }
	for range 2 * maxCandidates {
		add("tea")
	}
	for range 2 * maxCandidates {
		add("green%20tea")
	}
	add("jasmine")
	for range 2 * maxCandidates {
		add("tea")
	}
	body := make([]byte, 5, len(frame)+5)
	binary.BigEndian.PutUint32(body[1:], uint32(len(frame)))
	body = append(body, frame...)
	in, st := grpcInputs(body)
	if !st.omitted || len(in) > 4*maxCandidates {
		t.Fatalf("intermediate limit: len=%d status=%+v", len(in), st)
	}
	n := 0
	for _, field := range in {
		if field.Source == "body.grpc" && field.Raw == "jasmine" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("retained %d independent middle fields, want 1", n)
	}
}
