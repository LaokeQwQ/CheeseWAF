package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/semantic"
	"github.com/LaokeQwQ/CheeseWAF/internal/proxy"
	"github.com/LaokeQwQ/CheeseWAF/internal/realtime"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage/log_sink"
)

type discardDeliveryLogs struct{}

func (discardDeliveryLogs) Write(context.Context, *storage.LogEntry) error { return nil }
func (discardDeliveryLogs) Query(context.Context, storage.LogFilter) ([]storage.LogEntry, int64, error) {
	return nil, 0, nil
}
func (discardDeliveryLogs) Flush(context.Context) error { return nil }
func (discardDeliveryLogs) Close() error                { return nil }

type deliverySink struct {
	storage.LogSink
	b     *testing.B
	count atomic.Uint64
}

func (s *deliverySink) Write(ctx context.Context, e *storage.LogEntry) error {
	if err := s.LogSink.Write(ctx, e); err != nil {
		s.b.Errorf("write access log: %v", err)
		return err
	}
	s.count.Add(1)
	if e.StatusCode != http.StatusOK || e.Action != "pass" ||
		e.Metadata["detection_analysis_incomplete"] == true || e.Metadata["response_finding"] != nil {
		s.b.Errorf("unexpected %s %s: HTTP %d (%s / %s / %v)", e.Method, e.URI, e.StatusCode, e.Action, e.Category, e.Metadata["detection_analysis_incomplete_reason"])
	}
	return nil
}

// BenchmarkHTTPDelivery measures client-observed HTTP/1.1 latency, not a
// percentile of Go benchmark averages. Both hops stay on loopback. Use
// -cpu=4 -benchtime=10000x to hold the concurrency and sample size fixed.
// Allocations and GC counts include the client and the origin.
func BenchmarkHTTPDelivery(b *testing.B) {
	benchmarkDelivery(b, false, []string{"origin", "proxy", "semantic", "semantic_varied"})
}

// BenchmarkHTTPSDelivery uses a verified TLS test certificate and a warm
// HTTP/2 connection on the public hop. The origin hop stays HTTP/1.1.
// The file case includes local buffered logging, not a per-request fsync.
func BenchmarkHTTPSDelivery(b *testing.B) {
	benchmarkDelivery(b, true, []string{"origin", "semantic_varied", "semantic_varied_file"})
}

func benchmarkDelivery(b *testing.B, tlsFront bool, cases []string) {
	startServer := func(h http.Handler, secure bool) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		if secure {
			s.EnableHTTP2 = true
			s.StartTLS()
		} else {
			s.Start()
		}
		return s
	}
	reply := bytes.Repeat([]byte("catalog "), 128)
	order := []byte("{\"item\":\"tea\",\"quantity\":2,\"delivery\":\"standard\"}")
	var served atomic.Uint64
	upstream := startServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			got, err := io.ReadAll(io.LimitReader(r.Body, int64(len(order)+1)))
			if err != nil || !bytes.Equal(got, order) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		served.Add(1)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(reply)
	}), false)
	defer upstream.Close()
	// Build the same site-scoped detectors as the CLI, including switches,
	// allowlists and decode depth. Keep setup outside measured subtests.
	base := config.Default()
	site := &base.Sites[0]
	site.Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	site.WAF.HealthCheck.Enabled = false
	site.WAF.Enabled = true
	site.WAF.Mode = "block"
	site.WAF.Response.Enabled = true
	site.WAF.AccessLogEnabled = new(true)
	base.Edge.Cache.Enabled = false
	base.Edge.Compression.Enabled = false
	base.Protection.IP.Whitelist = nil
	base.Protection.IP.Blacklist = nil
	base.Protection.Policy = config.ProtectionPolicyConfig{
		WebAttack: config.ProtectionLevelSmart, APISecurity: config.ProtectionLevelOff,
		BotCC: config.ProtectionLevelOff, ThreatIntel: config.ProtectionLevelOff,
	}
	base.APISec.Enabled = false
	p, err := buildPipeline(&base)
	if err != nil {
		b.Fatal(err)
	}
	for _, name := range cases {
		b.Run(name, func(b *testing.B) {
			// In particular, repeated -count runs and calibration must not
			// pre-populate unique terms for the measured varied workload.
			semantic.ResetProcessCacheForTest()
			public := upstream
			logs := &deliverySink{b: b, LogSink: discardDeliveryLogs{}}
			var file *log_sink.FileSink
			if name == "semantic_varied_file" {
				var err error
				file, err = log_sink.NewFileSink(filepath.Join(b.TempDir(), "access.log"))
				if err != nil {
					b.Fatal(err)
				}
				defer func() {
					if err := file.Close(); err != nil {
						b.Error(err)
					}
				}()
				logs.LogSink = file
			}
			// All TLS cases, including the direct origin, use the same
			// per-request search term sequence.
			varied := tlsFront || name == "semantic_varied"
			inspect := name != "origin" && name != "proxy"
			if name != "origin" {
				cfg := base
				cfg.Sites = append([]config.SiteConfig(nil), base.Sites...)
				cfg.Sites[0].WAF.Enabled = inspect
				cfg.Sites[0].WAF.Response.Enabled = inspect
				sink := realtime.NewPublishingLogSink(logs, realtime.NewHub())
				server, err := proxy.NewServer(&cfg, p, sink)
				if err != nil {
					b.Fatal(err)
				}
				defer server.Close()
				public = startServer(server.Handler(), tlsFront)
				defer public.Close()
			} else if tlsFront {
				public = startServer(upstream.Config.Handler, true)
				defer public.Close()
			}
			target := public.URL
			workers := runtime.GOMAXPROCS(0)
			tr := public.Client().Transport.(*http.Transport).Clone()
			tr.DisableCompression = true
			tr.MaxIdleConnsPerHost = workers
			tr.MaxIdleConns = workers
			tr.MaxConnsPerHost = workers
			tr.ForceAttemptHTTP2 = tlsFront
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			send := func(i int, buf []byte) error {
				var req *http.Request
				var err error
				// Vary a normal search term without changing response size.
				query := ""
				if varied {
					query = "q=green+tea+" + strconv.Itoa(i)
				}
				if i%4 == 3 {
					if varied {
						query = "?" + query
					}
					req, err = http.NewRequest(http.MethodPost, target+"/orders"+query, bytes.NewReader(order))
					if err == nil {
						req.Header.Set("Content-Type", "application/json")
					}
				} else {
					if varied {
						query = "&" + query
					}
					req, err = http.NewRequest(http.MethodGet, target+"/catalog?category=tea&page=2"+query, nil)
				}
				if err != nil {
					return err
				}
				req.Host = "localhost"
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				if tlsFront && (resp.TLS == nil || resp.ProtoMajor != 2) || !tlsFront && (resp.TLS != nil || resp.ProtoMajor != 1) {
					return fmt.Errorf("unexpected protocol %s (tls=%t)", resp.Proto, resp.TLS != nil)
				}
				n, err := io.ReadFull(resp.Body, buf)
				// One spare byte makes ReadFull consume EOF, enabling keep-alive
				// and detecting both short and overlong responses.
				if resp.StatusCode != http.StatusOK || err != io.ErrUnexpectedEOF || !bytes.Equal(buf[:n], reply) {
					return fmt.Errorf("status=%d bytes=%d read=%v", resp.StatusCode, n, err)
				}
				return nil
			}
			buffers := make([][]byte, workers)
			var warm sync.WaitGroup
			for i := range buffers {
				buffers[i] = make([]byte, len(reply)+1)
				warm.Go(func() {
					for j := range 4 {
						if err := send(b.N+4*i+j, buffers[i]); err != nil {
							b.Error(err)
							return
						}
					}
				})
			}
			warm.Wait()
			if b.Failed() {
				return
			}
			latencies := make([]time.Duration, b.N)
			before := semantic.ProcessMetrics().Snapshot()
			n0 := served.Load()
			logStart := logs.count.Load()
			var start, end runtime.MemStats
			runtime.ReadMemStats(&start)
			b.ReportAllocs()
			b.ResetTimer()
			var wg sync.WaitGroup
			for w := range workers {
				wg.Go(func() {
					// Use contiguous ranges so each client sees the same mix.
					n, extra := b.N/workers, b.N%workers
					first, last := w*n+min(w, extra), (w+1)*n+min(w+1, extra)
					for i := first; i < last; i++ {
						t := time.Now()
						err := send(i, buffers[w])
						latencies[i] = time.Since(t)
						if err != nil {
							b.Error(err)
							return
						}
					}
				})
			}
			wg.Wait()
			b.StopTimer()
			runtime.ReadMemStats(&end)
			after := semantic.ProcessMetrics().Snapshot()
			if got := served.Load() - n0; got != uint64(b.N) {
				b.Fatalf("origin served %d requests, want %d", got, b.N)
			}
			if got := logs.count.Load() - logStart; name != "origin" && got != uint64(b.N) {
				b.Fatalf("logged %d requests, want %d", got, b.N)
			}
			if file != nil {
				total, ok, err := file.Count(b.Context(), storage.LogFilter{})
				if err != nil || !ok || total != int64(logs.count.Load()) {
					b.Fatalf("file count=%d ok=%t err=%v", total, ok, err)
				}
			}
			var want uint64
			if inspect {
				want = uint64(b.N)
			}
			if got := after.Analyzed - before.Analyzed; got != want || after.Passed-before.Passed != want {
				b.Fatalf("analyzed=%d passed=%d want=%d", got, after.Passed-before.Passed, want)
			}
			if inspect {
				b.ReportMetric(float64(after.CacheHits-before.CacheHits)/float64(b.N), "cache-hit/op")
				b.ReportMetric(float64(after.CacheMisses-before.CacheMisses)/float64(b.N), "cache-miss/op")
			}
			slices.Sort(latencies)
			for _, q := range []int{50, 95, 99} {
				at := (int64(q)*int64(b.N) - 1) / 100
				// Some host clocks cannot resolve sub-millisecond requests.
				// Omit an unresolvable percentile instead of claiming zero latency.
				if latencies[at] > 0 {
					b.ReportMetric(float64(latencies[at])/1e3, fmt.Sprintf("p%d-us", q))
				}
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			b.ReportMetric(float64(end.NumGC-start.NumGC)*1e4/float64(b.N), "GC/10k")
			b.ReportMetric(float64(end.PauseTotalNs-start.PauseTotalNs)*10/float64(b.N), "GCpause-us/10k")
		})
	}
}
