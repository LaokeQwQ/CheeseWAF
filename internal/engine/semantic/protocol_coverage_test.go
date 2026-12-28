package semantic

import (
	"bytes"
	"encoding/binary"
	"maps"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

func TestGraphQLRetainsJSONFieldContext(t *testing.T) {
	body := []byte(`{"query":"query { catalog { title } }","variables":{"cmd":"catalogPreview"}}`)
	var baseline map[[2]string]bool
	for _, tc := range []struct{ path, media string }{
		{"/items", "application/json"},
		{"/graphql", "application/json; charset=utf-8"},
		{"/api/graphql-v2", "application/vnd.api+json"},
		{"/graphql", ""},
	} {
		r := httptest.NewRequest("POST", tc.path, nil)
		r.Header.Set("Content-Type", tc.media)
		ctx := &engine.RequestContext{Request: r, DecodedBody: body}
		fields := make(map[[2]string]bool)
		var document, variable bool
		for _, c := range extractCandidates(ctx) {
			v := c.input
			switch v.Source {
			case "body.json":
				fields[[2]string{v.Name, v.Raw}] = true
				if v.Name == "variables.cmd" && v.Raw == "catalogPreview" {
					variable = rceExecutionSinkForSource(v.Source, v.Name)
				}
			case "body.graphql":
				document = v.Name == "document" && v.Raw == string(body)
			}
		}
		if !variable || document != (tc.path != "/items") || ctx.Metadata["semantic_input_incomplete"] == true {
			t.Fatalf("%+v: document=%v variable=%v metadata=%+v", tc, document, variable, ctx.Metadata)
		}
		// The fair cursor alternates head and tail. Compare field identities
		// rather than order since the document participates in that cursor.
		if baseline == nil {
			baseline = fields
		} else if !maps.Equal(fields, baseline) {
			t.Fatalf("%+v: JSON fields %v, want %v", tc, fields, baseline)
		}
	}
}

func TestGraphQLMatchesJSONRCEVerdict(t *testing.T) {
	detect := func(t *testing.T, path, body string) *engine.DetectionResult {
		t.Helper()
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		ctx, err := engine.NewRequestContext(req, "default")
		if err != nil {
			t.Fatal(err)
		}
		got, err := NewAnalyzer("block", 5, "rce").Detect(t.Context(), ctx)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return got
	}

	// Check the final decision, not just the presence of a JSON candidate.
	// Both requests carry the same bytes; only the routing path differs.
	for _, tc := range []struct {
		name, body string
		block      bool
	}{
		{"command field", `{"query":"query { catalog { title } }","variables":{"cmd":"id"}}`, true},
		{"escaped key", `{"query":"query { catalog { title } }","variables":{"c\u006dd":"id"}}`, true},
		{"localized value", `{"query":"query { catalog { title } }","variables":{"cmd":"预览"}}`, false},
		{"ordinary field", `{"query":"query { catalog { title } }","variables":{"title":"id"}}`, false},
		{"ordinary value", `{"query":"query { catalog { title } }","variables":{"cmd":"catalogPreview"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := detect(t, "/items", tc.body)
			graphql := detect(t, "/graphql", tc.body)
			if !tc.block {
				if plain != nil || graphql != nil {
					t.Fatalf("expected no findings: JSON=%+v GraphQL=%+v", plain, graphql)
				}
				return
			}
			if plain == nil || !plain.Detected || plain.Category != "rce" || plain.Action != engine.ActionBlock || plain.Payload != "id" {
				t.Fatalf("expected RCE block for JSON: %+v", plain)
			}
			if graphql == nil || *graphql != *plain {
				t.Fatalf("different RCE verdicts: JSON=%+v GraphQL=%+v", plain, graphql)
			}
		})
	}
}

func TestJSONKeyAndValueSurviveCandidateDedup(t *testing.T) {
	// Place the pair near the middle so the wider input reaches map-based
	// deduplication before either member of the pair is visited.
	const extra = `"a":"01","b":"02","c":"03","d":"04","e":"05","f":"06","g":"07",`
	for _, body := range []string{
		`{"title":"title"}`,
		`{` + extra + `"title":"title","items":{` + extra + `"tail":"08"}}`,
	} {
		r := httptest.NewRequest("POST", "/items", nil)
		r.Header.Set("Content-Type", "application/json")
		ctx := &engine.RequestContext{Request: r, DecodedBody: []byte(body)}
		var keys, values int
		for _, c := range extractCandidates(ctx) {
			if c.input.Source != "body.json" || c.input.Name != "title" || c.text != "title" {
				continue
			}
			if c.input.jsonKey {
				keys++
			} else {
				values++
			}
		}
		if keys != 1 || values != 1 || ctx.Metadata["semantic_input_incomplete"] == true {
			t.Fatalf("body=%s keys=%d values=%d metadata=%+v", body, keys, values, ctx.Metadata)
		}
	}
}

func TestGraphQLSharesJSONTraversalStatus(t *testing.T) {
	req := httptest.NewRequest("POST", "/graphql", nil)
	req.Header.Set("Content-Type", "application/json")
	for _, tc := range []struct{ body, reason string }{
		{`{"variables":{"color":"blue","color":"green"}}`, jsonDuplicateKeyReason},
		{`[` + strings.Repeat(`"tea",`, maxCandidates) + `"tea"]`, jsonCollectorLimitReason},
	} {
		inputs, st := bodyInputsWithTraversalStatus(req, []byte(tc.body))
		if !st.omitted || st.reason != tc.reason || len(inputs) < 2 || inputs[0].Source != "body.raw" || inputs[1].Source != "body.graphql" {
			t.Fatalf("points=%d status=%+v, want %q with raw and document", len(inputs), st, tc.reason)
		}
		if tc.reason == jsonDuplicateKeyReason && inputs[len(inputs)-1].Source != "body.json.raw" {
			t.Fatal("duplicate keys lost JSON raw coverage")
		}
	}
}

func grpcTextFields(text string, count int) []byte {
	field := binary.AppendUvarint([]byte{10}, uint64(len(text)))
	field = append(field, text...)
	payload := bytes.Repeat(field, count)
	frame := binary.BigEndian.AppendUint32([]byte{0}, uint32(len(payload)))
	return append(frame, payload...)
}

func TestProtocolValueClipBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, media string
		body        func(string) []byte
	}{
		{"document", "application/graphql", func(s string) []byte { return []byte(s) }},
		{"json-document", "application/graphql", func(s string) []byte { return []byte(`{"query":"` + s + `"}`) }},
		{"text", "application/soap+xml", func(s string) []byte { return []byte("<a>" + s + "</a>") }},
		{"attribute", "application/soap+xml", func(s string) []byte { return []byte(`<a name="` + s + `"/>`) }},
		{"field", "application/grpc", func(s string) []byte { return grpcTextFields(s, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range []int{maxInputRawBytes, maxInputRawBytes + 1} {
				body := tc.body(strings.Repeat("a", n))
				req := httptest.NewRequest("POST", "/catalog", nil)
				req.Header.Set("Content-Type", tc.media)
				ctx := &engine.RequestContext{Request: req, DecodedBody: body}
				candidates := extractCandidates(ctx)
				for _, c := range candidates {
					if len(c.input.Raw) > maxInputRawBytes {
						t.Fatalf("raw value has %d bytes", len(c.input.Raw))
					}
				}
				want := n > maxInputRawBytes
				if (ctx.Metadata["semantic_input_incomplete"] == true) != want || (want && ctx.Metadata["semantic_input_incomplete_reason"] != jsonRawClippedReason) {
					t.Fatalf("value=%d metadata=%+v", n, ctx.Metadata)
				}
			}
		})
	}
	opaque := bytes.Repeat([]byte{0}, maxInputRawBytes+1)
	for _, walk := range []func([]byte) ([]InputPoint, traversalStatus){soapInputs, grpcInputs} {
		if _, st := walk(opaque); st.reason != jsonRawClippedReason {
			t.Fatalf("opaque fallback status=%+v", st)
		}
	}
}

func TestProtocolCandidateBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, media string
		body        func(int) []byte
	}{
		{"text", "application/soap+xml", func(n int) []byte { return []byte("<b>" + strings.Repeat("<a>tea</a>", n) + "<empty/></b>") }},
		{"attribute", "application/soap+xml", func(n int) []byte {
			return []byte("<b>" + strings.Repeat(`<a label="tea"/>`, n) + `<a label=" "/></b>`)
		}},
		{"field", "application/grpc", func(n int) []byte { return append(grpcTextFields("tea", n), make([]byte, 5)...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, count := range []int{maxCandidates - 1, maxCandidates} {
				req := httptest.NewRequest("POST", "/catalog", nil)
				req.Header.Set("Content-Type", tc.media)
				ctx := &engine.RequestContext{Request: req, DecodedBody: tc.body(count)}
				candidates := extractCandidates(ctx)
				want := count == maxCandidates // the first slot holds the envelope
				if len(candidates) >= maxCandidates || (ctx.Metadata["semantic_input_incomplete"] == true) != want || (want && ctx.Metadata["semantic_input_incomplete_reason"] != bodyInputLimitReason) {
					t.Fatalf("count=%d after dedup=%d metadata=%+v", count, len(candidates), ctx.Metadata)
				}
			}
		})
	}
}

func TestGRPCExactCapTrailingFrames(t *testing.T) {
	body := grpcTextFields("tea", maxCandidates-1)
	body = append(body, 0, 0, 0, 0, 2, 8, 17) // only a numeric field
	body = append(body, grpcTextFields(" ", 1)...)
	if inputs, st := grpcInputs(body); st.omitted || len(inputs) != maxCandidates {
		t.Fatalf("no extra values: points=%d status=%+v", len(inputs), st)
	}
	body = append(body, grpcTextFields("milk", 1)...)
	if inputs, st := grpcInputs(body); st.reason != bodyInputLimitReason || len(inputs) != maxCandidates {
		t.Fatalf("extra value: points=%d status=%+v", len(inputs), st)
	}
}

func TestSOAPTraversalBounds(t *testing.T) {
	depth := func(n int) string { return strings.Repeat("<a>", n) + "tea" + strings.Repeat("</a>", n) }
	nodes := func(n int) string { return "<b>" + strings.Repeat("<a/>", n-2) + "tea</b>" }
	name := func(n int) string { v := strings.Repeat("x", n-2); return "<b><" + v + ">tea</" + v + "></b>" }
	attr := func(n int) string { return "<b " + strings.Repeat("x", n-3) + `="tea"/>` }
	for _, tc := range []struct {
		reason string
		limit  int
		build  func(int) string
	}{
		{"soap_depth_limit", maxSOAPDepth, depth},
		{"soap_node_limit", maxSOAPNodes, nodes},
		{"soap_name_limit", maxSOAPNameBytes, name},
		{"soap_name_limit", maxSOAPNameBytes, attr},
	} {
		for _, n := range []int{tc.limit, tc.limit + 1} {
			inputs, st := soapInputs([]byte(tc.build(n)))
			if st.omitted != (n > tc.limit) || (st.omitted && st.reason != tc.reason) {
				t.Fatalf("%s n=%d status=%+v", tc.reason, n, st)
			}
			for _, in := range inputs {
				if len(in.Name) > maxSOAPNameBytes {
					t.Fatalf("name has %d bytes", len(in.Name))
				}
			}
		}
	}
}
