package semantic

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

func TestSemanticProtocolProfileClassifiesControlFamilies(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		target     string
		content    string
		body       string
		protoMajor int
		upgrade    bool
		wantFamily string
		wantKind   string
	}{
		{name: "rest", method: http.MethodGet, target: "/search?q=camera", wantFamily: "rest", wantKind: "none"},
		{name: "json", method: http.MethodPost, target: "/api/items", content: "application/json", body: `{"sku":"139"}`, wantFamily: "json", wantKind: "fields"},
		{name: "graphql", method: http.MethodPost, target: "/api/graphql", content: "application/json", body: `{"query":"query { item { id } }"}`, protoMajor: 2, wantFamily: "graphql", wantKind: "document"},
		{name: "soap", method: http.MethodPost, target: "/services/Catalog", content: "application/soap+xml; charset=utf-8", body: `<s:Envelope xmlns:s="urn:soap"><s:Body><m:Search xmlns:m="urn:shop"><m:Term>camera</m:Term></m:Search></s:Body></s:Envelope>`, wantFamily: "soap", wantKind: "xml"},
		{name: "multipart", method: http.MethodPost, target: "/upload", content: "multipart/form-data", body: "payload", wantFamily: "multipart", wantKind: "parts"},
		{name: "grpc", method: http.MethodPost, target: "/catalog.Catalog/GetItem", content: "application/grpc+proto", body: "binary", protoMajor: 2, wantFamily: "grpc", wantKind: "protobuf"},
		{name: "websocket", method: http.MethodGet, target: "/ws/en/feed/100", upgrade: true, wantFamily: "websocket", wantKind: "message"},
		{name: "static", method: http.MethodHead, target: "/static/app.js", wantFamily: "static", wantKind: "none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://example.test"+tc.target, strings.NewReader(tc.body))
			if tc.content != "" {
				req.Header.Set("Content-Type", tc.content)
			}
			if tc.upgrade {
				req.Header.Set("Upgrade", "websocket")
				req.Header.Set("Connection", "Upgrade")
			}
			if tc.protoMajor != 0 {
				req.ProtoMajor = tc.protoMajor
				req.ProtoMinor = 0
			}
			got := classifySemanticProtocol(req, []byte(tc.body))
			if got.Family != tc.wantFamily || got.BodyKind != tc.wantKind {
				t.Fatalf("profile=%+v, want family=%q kind=%q", got, tc.wantFamily, tc.wantKind)
			}
		})
	}
}

func TestSemanticProtocolProfileExtractsSOAPFields(t *testing.T) {
	body := `<s:Envelope xmlns:s="urn:soap"><s:Body><m:Search xmlns:m="urn:shop"><m:Term>1 union select password</m:Term></m:Search></s:Body></s:Envelope>`
	req := httptest.NewRequest(http.MethodPost, "http://example.test/services/Catalog", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	ctx := &engine.RequestContext{Request: req, DecodedBody: []byte(body), Metadata: map[string]any{}}
	candidates := extractCandidates(ctx)
	found := false
	for _, candidate := range candidates {
		if candidate.input.Source == "body.soap" && strings.Contains(candidate.text, "union select") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("SOAP character data was not normalized into a semantic candidate: %+v", candidates)
	}
}

func TestSemanticProtocolProfileExtractsGRPCStringsForDetection(t *testing.T) {
	payload := []byte(`<script>alert(1)</script>`)
	message := append([]byte{0x0a, byte(len(payload))}, payload...)
	frame := make([]byte, 5+len(message))
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(message)))
	copy(frame[5:], message)
	req := httptest.NewRequest(http.MethodPost, "http://example.test/catalog.Catalog/GetItem", bytes.NewReader(frame))
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.ProtoMajor = 2
	ctx := &engine.RequestContext{Request: req, DecodedBody: frame, Metadata: map[string]any{}}
	result, err := NewAnalyzer("block", 2).Detect(context.Background(), ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.Detected || result.Category != "xss" {
		t.Fatalf("gRPC protobuf string was not detected as XSS: %+v", result)
	}
	profile, ok := ctx.Metadata["semantic_protocol_profile"].(string)
	if !ok || profile != "grpc/http/2/protobuf" {
		t.Fatalf("unexpected gRPC profile: %v", ctx.Metadata["semantic_protocol_profile"])
	}
}

func TestSemanticProtocolProfileIncludesWebSocketMessageMetadata(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/ws/feed", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	ctx := &engine.RequestContext{
		Request:  req,
		Metadata: map[string]any{"ws_message": `{"topic":"updates","note":"normal"}`},
	}
	candidates := extractCandidates(ctx)
	for _, candidate := range candidates {
		if candidate.input.Source == "websocket" && candidate.input.Name == "message" {
			return
		}
	}
	t.Fatalf("WebSocket message metadata was not added to semantic candidates: %+v", candidates)
}

func BenchmarkSemanticProtocolProfile(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/users?sort=name&dir=asc&page=2", nil)
	body := []byte(nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		profile := classifySemanticProtocol(req, body)
		if profile.Family == "" {
			b.Fatal("empty protocol family")
		}
	}
}
