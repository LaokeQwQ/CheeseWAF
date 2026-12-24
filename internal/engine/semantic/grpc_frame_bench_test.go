package semantic

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"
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
