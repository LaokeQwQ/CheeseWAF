package realtime

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Block one write until Close interrupts it, then hold it in the deferred
// deadline reset so the test can verify the handler still owns the writer.
type sseLifecycleWriter struct {
	*httptest.ResponseRecorder
	blockWrite    int
	writes        int
	started       chan struct{}
	interrupted   chan struct{}
	reset         chan struct{}
	release       chan struct{}
	interruptOnce sync.Once
	returned      atomic.Bool
	late          atomic.Bool
}

func (w *sseLifecycleWriter) Write(data []byte) (int, error) {
	w.writes++
	if w.writes == w.blockWrite {
		close(w.started)
		select {
		case <-w.interrupted:
		case <-w.release:
		}
		return 0, errors.New("interrupted write")
	}
	return w.ResponseRecorder.Write(data)
}

func (w *sseLifecycleWriter) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		w.interruptOnce.Do(func() { close(w.interrupted) })
	}
	if deadline.IsZero() && w.writes == w.blockWrite {
		close(w.reset)
		<-w.release
	}
	if w.returned.Load() {
		w.late.Store(true)
	}
	return nil
}

func TestSSEHandlerJoinsWriter(t *testing.T) {
	for _, tc := range []struct {
		name              string
		initial, shutdown bool
	}{
		{"cancel_initial", true, false},
		{"shutdown_initial", true, true},
		{"cancel_broadcast", false, false},
		{"shutdown_broadcast", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := NewHub()
			writer := &sseLifecycleWriter{
				ResponseRecorder: httptest.NewRecorder(),
				blockWrite:       2,
				started:          make(chan struct{}),
				interrupted:      make(chan struct{}),
				reset:            make(chan struct{}),
				release:          make(chan struct{}),
			}
			if tc.initial {
				writer.blockWrite = 1
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var once sync.Once
			release := func() { once.Do(func() { close(writer.release) }) }
			defer release()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/events", nil)
			done := make(chan struct{})
			go func() {
				hub.SSEHandler(writer, req)
				writer.returned.Store(true)
				close(done)
			}()
			if !tc.initial {
				deadline := time.Now().Add(time.Second)
				for {
					hub.mu.RLock()
					added := len(hub.clients) > 0
					hub.mu.RUnlock()
					if added {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("SSE client did not register")
					}
					time.Sleep(time.Millisecond)
				}
				hub.Broadcast(context.Background(), &Message{Type: MsgStats})
			}
			select {
			case <-writer.started:
			case <-time.After(time.Second):
				t.Fatal("write did not start")
			}
			shutdownDone := make(chan error, 1)
			shutdownCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if tc.shutdown {
				go func() { shutdownDone <- hub.Shutdown(shutdownCtx) }()
			} else {
				cancel()
			}
			select {
			case <-writer.reset:
			case <-time.After(time.Second):
				t.Fatal("pending write was not interrupted")
			}
			select {
			case <-done:
				t.Fatal("SSE handler returned during a writer operation")
			case <-time.After(10 * time.Millisecond):
			}
			release()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("SSE handler did not return")
			}
			if tc.shutdown {
				if err := <-shutdownDone; err != nil {
					t.Fatal(err)
				}
			} else if err := hub.Shutdown(shutdownCtx); err != nil {
				t.Fatal(err)
			}
			if !tc.initial && !strings.Contains(writer.Body.String(), "\"connected\":true") {
				t.Fatal("broadcast overtook the initial connected event")
			}
			if writer.late.Load() {
				t.Fatal("writer used after handler returned")
			}
		})
	}
}

func TestSSEHandlerDoesNotStartAfterShutdown(t *testing.T) {
	hub := NewHub()
	if err := hub.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	hub.SSEHandler(writer, httptest.NewRequest(http.MethodGet, "/events", nil))
	if writer.Flushed || writer.Body.Len() != 0 {
		t.Fatal("closed hub sent a connected event")
	}
}

func TestSSEHandlerDoesNotStartAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	writer := httptest.NewRecorder()
	NewHub().SSEHandler(writer, httptest.NewRequestWithContext(ctx, http.MethodGet, "/events", nil))
	if writer.Flushed || writer.Body.Len() != 0 {
		t.Fatal("canceled request sent a connected event")
	}
}
