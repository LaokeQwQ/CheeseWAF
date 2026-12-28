package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type SSETransport struct {
	w         http.ResponseWriter
	flusher   http.Flusher
	done      <-chan struct{}
	closed    chan struct{}
	mu        sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

func (h *Hub) SSEHandler(w http.ResponseWriter, r *http.Request) {
	if h == nil || r.Context().Err() != nil {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	transport := &SSETransport{
		w:       w,
		flusher: flusher,
		done:    r.Context().Done(),
		closed:  make(chan struct{}),
	}
	h.add(transport, ConnectedMessage("sse"))
	select {
	case <-r.Context().Done():
	case <-transport.closed:
	}
	h.Remove(transport)
	// Remove, eviction and shutdown initiate Close asynchronously. Join both
	// Close and the in-flight Send (including Flush and its deadline reset)
	// before net/http reclaims the writer. Later sends see closed under mu.
	_ = transport.Close()
	transport.mu.Lock()
	transport.w, transport.flusher = nil, nil
	transport.mu.Unlock()
}

func (t *SSETransport) Send(ctx context.Context, msg *Message) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.done:
		return context.Canceled
	case <-t.closed:
		return context.Canceled
	default:
	}
	deadline := time.Now().Add(defaultSendTimeout)
	if value, ok := ctx.Deadline(); ok {
		deadline = value
	}
	controller := http.NewResponseController(t.w)
	if err := controller.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
	// Close may have interrupted us just before we armed the write deadline.
	select {
	case <-t.closed:
		return context.Canceled
	default:
	}
	if _, err := fmt.Fprintf(t.w, "event: %s\ndata: %s\n\n", msg.Type, data); err != nil {
		return err
	}
	if err := controller.Flush(); err != nil {
		if !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		t.flusher.Flush()
	}
	return nil
}

func (t *SSETransport) Receive(context.Context) (*Message, error) {
	return nil, errors.New("sse transport does not support receive")
}

func (t *SSETransport) Close() error {
	t.closeOnce.Do(func() {
		if t.closed != nil {
			close(t.closed)
		}
		// An idle stream needs no interrupt. Setting an expired deadline
		// would also affect the server's final response flush.
		if t.mu.TryLock() {
			t.mu.Unlock()
			return
		}
		if t.w != nil {
			err := http.NewResponseController(t.w).SetWriteDeadline(time.Now())
			if err != nil && !errors.Is(err, http.ErrNotSupported) {
				t.closeErr = err
			}
		}
	})
	return t.closeErr
}

func (t *SSETransport) Type() string { return "sse" }
