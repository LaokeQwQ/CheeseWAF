package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

type copyBenchmarkTransport []byte

func (body copyBenchmarkTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		Request: req, StatusCode: http.StatusOK, Header: make(http.Header),
		ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)),
	}, nil
}

type copyBenchmarkWriter struct {
	header  http.Header
	written int
}

func (w *copyBenchmarkWriter) Header() http.Header { return w.header }
func (w *copyBenchmarkWriter) WriteHeader(int)     {}
func (w *copyBenchmarkWriter) Write(p []byte) (int, error) {
	w.written += len(p)
	return len(p), nil
}

// BenchmarkReverseProxyCopy includes per-attempt proxy construction, rewriting
// and the full response copy, without socket latency or a growing recorder.
func BenchmarkReverseProxyCopy(b *testing.B) {
	target := &url.URL{Scheme: "http", Host: "origin.example.test"}
	for _, tc := range []struct {
		name string
		size int
	}{
		{"1KiB", 1 << 10},
		{"128KiB", 128 << 10},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var origin http.RoundTripper = copyBenchmarkTransport(bytes.Repeat([]byte("x"), tc.size))
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				req := httptest.NewRequest(http.MethodGet, "http://app.example.test/assets/item", nil)
				w := &copyBenchmarkWriter{header: make(http.Header)}
				for pb.Next() {
					clear(w.header)
					w.written = 0
					rp := NewReverseProxyForSite(target, time.Second, "192.0.2.1", "http", true, "")
					rp.Transport = origin
					rp.ServeHTTP(w, req)
					if w.written != tc.size {
						b.Errorf("copied %d bytes, want %d", w.written, tc.size)
						return
					}
				}
			})
		})
	}
}
