package engine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestEmptyTransportBodyNeedsNoWorker(t *testing.T) {
	for _, enc := range []string{"", " Identity "} {
		req := httptest.NewRequest(http.MethodGet, "/catalog", nil)
		req.Header.Set("Content-Encoding", enc)
		c, err := NewRequestContextDeferredBody(req, "empty-snapshot", nil, 128)
		if err != nil {
			t.Fatal(err)
		}
		// A transport sentinel is authoritative; stale embedder data cannot
		// become a replay body. A nil transport has a separate contract.
		c.DecodedBody = []byte("stale")
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if err := c.EnsureBody(); err != nil {
					t.Errorf("EnsureBody: %v", err)
				}
			})
		}
		wg.Wait()
		if c.bodyReadDone != nil || c.bodyReadAbort != nil || c.bodyReservationHeld || !c.bodyLoaded {
			t.Fatal("empty body started an asynchronous read or retained a budget")
		}
		if c.DecodedBody != nil || c.rawBody != nil || req.ContentLength != 0 || req.Body != http.NoBody || req.GetBody == nil {
			t.Fatal("empty body did not publish an empty replay")
		}
		if replay, err := req.GetBody(); err != nil || replay != http.NoBody {
			t.Fatalf("empty replay=%T err=%v", replay, err)
		}
	}
}

func TestEmptyTransportBodyKeepsEncodingAndCancellationErrors(t *testing.T) {
	for _, enc := range []string{"gzip", "unknown-coding"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Content-Encoding", enc)
		_, err := NewRequestContext(req, "empty-encoded")
		if err == nil || (enc == "unknown-coding" && !errors.Is(err, ErrUnsupportedContentEncoding)) {
			t.Fatalf("encoding=%q err=%v", enc, err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c, err := NewRequestContextDeferredBody(req, "empty-cancelled", nil, 128)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.EnsureBodyContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled empty request: %v", err)
	}
	if err := c.EnsureBody(); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request retried: %v", err)
	}
}

func TestBodyLengthIsOnlyAnAllocationHint(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		declared, actual, limit int64
	}{
		{"unknown", -1, 31, 512},
		{"zero_with_reader", 0, 64, 512},
		{"underreported", 64, 256, 512},
		{"overreported", 128, 37, 512},
		{"exact_limit", 64, 64, 64},
		{"exceeds_limit", 32, 65, 64},
		{"chunk_boundary", bodyReadChunkBytes, bodyReadChunkBytes, defaultRequestBodyLimit},
		{"second_chunk", 2 * bodyReadChunkBytes, 2 * bodyReadChunkBytes, defaultRequestBodyLimit},
		{"short_boundary", bodyReadChunkBytes, bodyReadChunkBytes + 129, defaultRequestBodyLimit},
		{"long_boundary", 2 * bodyReadChunkBytes, bodyReadChunkBytes + 29, defaultRequestBodyLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := strings.Repeat("x", int(tc.actual))
			req := httptest.NewRequest(http.MethodPost, "/items", strings.NewReader(want))
			req.ContentLength = tc.declared
			c, err := NewRequestContextWithLimits(req, "hint-"+tc.name, nil, tc.limit)
			if tc.actual > tc.limit {
				if !errors.Is(err, ErrRequestBodyTooLarge) {
					t.Fatalf("got %v; expected size error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(c.DecodedBody) != want || req.ContentLength != tc.actual {
				t.Fatal("snapshot differs from reader")
			}
			replay, err := req.GetBody()
			if err != nil {
				t.Fatal(err)
			}
			defer replay.Close()
			if got, err := io.ReadAll(replay); err != nil || string(got) != want {
				t.Fatalf("replay bytes=%d err=%v", len(got), err)
			}
		})
	}
}

func TestBodyHintFitsExactBudget(t *testing.T) {
	for _, size := range []int{64, bodyReadChunkBytes, 2 * bodyReadChunkBytes} {
		for _, eofWithData := range []bool{false, true} {
			const site = "exact-body-budget"
			occupied := int64(maxBodyBytesPerSite - size)
			if !reserveBodyBudget(site, occupied) {
				t.Fatal("could not reserve site capacity")
			}
			c := &RequestContext{SiteID: site}
			data := strings.Repeat("x", size)
			var final error
			if eofWithData {
				final = io.EOF
			}
			reader := &bodyEmptyReadReader{steps: []bodyEmptyReadStep{{data: data, err: final}}}
			got, err := c.readBodyWithBudget(reader, defaultRequestBodyLimit, int64(size))
			c.bodyMu.Lock()
			c.releaseBodyBudgetLocked()
			c.bodyMu.Unlock()
			releaseRetainedBodyBudget(bodyBudgetRelease{site, occupied})
			if err != nil || string(got) != data || cap(got) != size {
				t.Fatalf("size=%d eofWithData=%t: read %d bytes cap=%d err=%v", size, eofWithData, len(got), cap(got), err)
			}
		}
	}
}

func TestLiveZeroLengthBodyUsesMinimumInitialBudget(t *testing.T) {
	// HTTP/2 can supply a live body even for an empty GET. An embedder
	// may also set ContentLength to zero despite having bytes to read.
	for _, size := range []int{0, 16, 32} {
		const site = "live-empty-budget"
		const occupied = maxBodyBytesPerSite - 32
		if !reserveBodyBudget(site, occupied) {
			t.Fatal("could not reserve site capacity")
		}
		c := &RequestContext{SiteID: site}
		data := strings.Repeat("x", size)
		r := &budgetProbeBody{Reader: strings.NewReader(data)}
		got, err := c.readBodyWithBudget(r, defaultRequestBodyLimit, 0)
		c.bodyMu.Lock()
		c.releaseBodyBudgetLocked()
		c.bodyMu.Unlock()
		releaseRetainedBodyBudget(bodyBudgetRelease{site, occupied})
		if r.reads == 0 || err != nil || string(got) != data || cap(got) > 32 {
			t.Fatalf("size=%d: read count=%d cap=%d err=%v", size, r.reads, cap(got), err)
		}
	}
}
