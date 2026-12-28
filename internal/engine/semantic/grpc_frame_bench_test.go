package semantic

import (
	"bytes"
	"encoding/binary"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

func BenchmarkGRPCEmptyFrames(b *testing.B) {
	// Zero-length messages can occur in a streaming response. Walking the
	// frame boundaries should not require a separate slice for every frame.
	body := make([]byte, 5*2048)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		inputs, status := grpcInputs(body)
		if status.omitted || len(inputs) != 1 {
			b.Fatal("empty frames must retain the raw input only")
		}
	}
}

func BenchmarkGRPCSingleMessage(b *testing.B) {
	body := []byte{0, 0, 0, 0, 5, 10, 3, 't', 'e', 'a'}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		inputs, status := grpcInputs(body)
		if status.omitted || len(inputs) != 2 || inputs[1].Raw != "tea" {
			b.Fatal("missing field")
		}
	}
}

// One client message containing repeated, ordinary catalog tags.
func BenchmarkGRPCRepeatedFields(b *testing.B) {
	payload := bytes.Repeat([]byte{10, 3, 't', 'e', 'a'}, 4096)
	body := make([]byte, 5, 5+len(payload))
	binary.BigEndian.PutUint32(body[1:], uint32(len(payload)))
	body = append(body, payload...)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		in, st := grpcInputs(body)
		if !st.omitted || len(in) < maxCandidates || in[len(in)-1].Raw != "tea" {
			b.Fatal("missing coverage metadata or repeated field")
		}
	}
}

func BenchmarkGRPCCatalogFields(b *testing.B) {
	for _, tc := range []struct {
		name  string
		kinds int
	}{{"rotating", 8}, {"unique", 4096}} {
		b.Run(tc.name, func(b *testing.B) {
			body := make([]byte, 5, 40960)
			for i := range 4096 {
				tag := "item" + strconv.Itoa(i%tc.kinds)
				body = append(body, 10, byte(len(tag)))
				body = append(body, tag...)
			}
			binary.BigEndian.PutUint32(body[1:], uint32(len(body)-5))
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				in, st := grpcInputs(body)
				if !st.omitted || len(in) < maxCandidates || in[1].Raw != "item0" {
					b.Fatal("missing field or coverage metadata")
				}
			}
		})
	}
}

// BenchmarkCatalogCandidates includes ranking and decoding after the wire
// walk. Keep controls which force the full regexp for ordinary data:
// attribute labels carry "=" and the documentation frame length happens
// to contain a semicolon. Both the envelope and fields must be considered.
func BenchmarkCatalogCandidates(b *testing.B) {
	for _, tc := range []struct {
		name, prefix string
		count, kinds int
	}{
		{"small", "item", 32, 32},
		{"rotating", "item", 4096, 8},
		{"unique", "item", 4096, 4096},
		{"product", "product-", 4096, 4096},
		{"dotted", "product.", 4096, 4096},
		{"order", "order-", 4096, 4096},
		{"warehouse", "inventory/stock/", 4096, 4096},
		{"device", "device-data.", 4096, 4096},
		{"standby", "standby-", 4096, 4096},
		{"document", "documentation-", 4096, 4096},
		{"attribute", "color=green-", 4096, 4096},
	} {
		b.Run(tc.name, func(b *testing.B) {
			body := make([]byte, 5, 5+14*tc.count)
			for i := range tc.count {
				tag := tc.prefix + strconv.Itoa(i%tc.kinds)
				body = append(body, 10, byte(len(tag)))
				body = append(body, tag...)
			}
			binary.BigEndian.PutUint32(body[1:], uint32(len(body)-5))
			req := httptest.NewRequest("POST", "/catalog.Catalog/List", nil)
			req.ProtoMajor, req.ProtoMinor = 2, 0
			req.Header.Set("Content-Type", "application/grpc")
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			var count int
			for b.Loop() {
				ctx := &engine.RequestContext{Request: req, DecodedBody: body}
				got := extractCandidates(ctx)
				if len(got) == 0 || len(got) > maxCandidates || tc.count > maxCandidates && ctx.Metadata["semantic_input_incomplete"] != true {
					b.Fatalf("unexpected candidate accounting %d", len(got))
				}
				if count != 0 && count != len(got) {
					b.Fatalf("unstable count %d vs %d", count, len(got))
				}
				count = len(got)
			}
			b.ReportMetric(float64(count), "candidates/op")
		})
	}
}
