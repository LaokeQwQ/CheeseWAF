package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/controlplane"
	"github.com/LaokeQwQ/CheeseWAF/internal/controlplane/nativeraft"
)

func startLoopbackRuntime(t *testing.T, r *Runtime, ctx context.Context) (net.Listener, *http.Server, <-chan error) {
	t.Helper()
	return runLoopbackRuntime(t, r, func() error { return r.Serve(ctx) })
}

func runLoopbackRuntime(t *testing.T, r *Runtime, serve func() error) (net.Listener, *http.Server, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- serve() }()
	t.Cleanup(func() { _ = r.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.RLock()
		ln, srv := r.listener, r.httpServer
		r.mu.RUnlock()
		if ln != nil {
			return ln, srv, done
		}
		select {
		case err := <-done:
			t.Fatalf("Serve exited during startup: %v", err)
		case <-time.After(time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("listener not published")
			}
		}
	}
}

func awaitServeResult(t *testing.T, ch <-chan error, want error) {
	t.Helper()
	select {
	case err := <-ch:
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for HTTP lifecycle operation")
	}
}

// Hold an actual /status handler inside a dependency until the test releases it.
type blockingConsensusStatus struct {
	controlplane.ConsensusBootstrap
	entered chan struct{}
	release chan struct{}
}

func (s *blockingConsensusStatus) Status() nativeraft.Status {
	close(s.entered)
	<-s.release
	return nativeraft.Status{}
}

func TestServeJoinsShutdownBeforeReturningOrReleasingDependencies(t *testing.T) {
	machine, err := controlplane.NewStateMachine("cluster-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := &blockingConsensusStatus{entered: make(chan struct{}), release: make(chan struct{})}
	var closes atomic.Int32
	closeErr := errors.New("dependency close")
	r := &Runtime{
		opts:      Options{Listen: "127.0.0.1:0"},
		machine:   machine,
		consensus: backend,
		closeDeps: func() error { closes.Add(1); return closeErr },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, srv, served := startLoopbackRuntime(t, r, ctx)
	unblock := sync.OnceFunc(func() { close(backend.release) })
	defer unblock()

	shuttingDown := make(chan struct{}, 2)
	srv.RegisterOnShutdown(func() { shuttingDown <- struct{}{} })
	request := make(chan error, 1)
	go func() {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
		resp, err := client.Get("http://" + ln.Addr().String() + "/status")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("status=%d, want 200", resp.StatusCode)
			}
		}
		request <- err
	}()
	select {
	case <-backend.entered:
	case err := <-request:
		t.Fatalf("status did not reach backend: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("status handler did not start")
	}

	cancel()
	select {
	case <-shuttingDown:
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not initiate shutdown")
	}
	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-served:
		t.Fatalf("Serve returned before the active request drained: %v", err)
	case err := <-closed:
		t.Fatalf("Close returned before the active request drained: %v", err)
	case <-shuttingDown:
		t.Fatal("concurrent Close started a second shutdown")
	case <-time.After(50 * time.Millisecond):
	}
	if closes.Load() != 0 {
		t.Fatal("dependencies closed during handler")
	}
	unblock()
	awaitServeResult(t, request, nil)
	awaitServeResult(t, served, nil)
	awaitServeResult(t, closed, closeErr)
	if err := r.Close(); err != nil || closes.Load() != 1 {
		t.Fatalf("repeated Close: err=%v calls=%d", err, closes.Load())
	}
	if err := r.Serve(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve after Close: %v", err)
	}
}

func TestForcedShutdownDefersDependenciesUntilHandlerExits(t *testing.T) {
	for _, mode := range []string{"Close", "cancel before Close"} {
		t.Run(mode, func(t *testing.T) {
			machine, err := controlplane.NewStateMachine("cluster-a", nil)
			if err != nil {
				t.Fatal(err)
			}
			backend := &blockingConsensusStatus{entered: make(chan struct{}), release: make(chan struct{})}
			unblock := sync.OnceFunc(func() { close(backend.release) })
			defer unblock()
			released := make(chan struct{})
			r := &Runtime{
				opts:      Options{Listen: "127.0.0.1:0"},
				machine:   machine,
				consensus: backend,
				closeDeps: func() error { close(released); return nil },
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ln, srv, served := runLoopbackRuntime(t, r, func() error {
				return r.serve(ctx, 50*time.Millisecond)
			})
			request := make(chan error, 1)
			go func() {
				client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
				resp, err := client.Get("http://" + ln.Addr().String() + "/status")
				if err == nil {
					_ = resp.Body.Close()
				}
				request <- err
			}()
			select {
			case <-backend.entered:
			case err := <-request:
				t.Fatalf("status did not reach backend: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("status handler did not start")
			}
			if mode == "cancel before Close" {
				cancel()
				awaitServeResult(t, served, context.DeadlineExceeded)
			}
			closed := make(chan error, 1)
			go func() { closed <- r.Close() }()
			awaitServeResult(t, closed, context.DeadlineExceeded)
			if mode == "Close" {
				awaitServeResult(t, served, context.DeadlineExceeded)
			}
			select {
			case err := <-request:
				if err == nil {
					t.Fatal("forced close did not interrupt the connection")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("connection still open after timeout")
			}
			select {
			case <-released:
				t.Fatal("dependencies closed with handler still in backend")
			default:
			}
			late := httptest.NewRecorder()
			srv.Handler.ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/status", nil))
			if late.Code != http.StatusServiceUnavailable {
				t.Fatalf("accepted a late handler: status=%d", late.Code)
			}
			unblock()
			select {
			case <-released:
			case <-time.After(2 * time.Second):
				t.Fatal("last handler did not release dependencies")
			}
			if err := r.Close(); err != nil {
				t.Fatalf("repeated Close: %v", err)
			}
		})
	}
}

// Expose registration lifetime without relying on process-wide goroutine counts.
type trackedServeContext struct {
	context.Context
	done    chan struct{}
	stopped chan struct{}
}

func (c trackedServeContext) Done() <-chan struct{} { return c.done }
func (c trackedServeContext) AfterFunc(func()) func() bool {
	return func() bool { close(c.stopped); return true }
}

func TestServeDetachesCancellationOnExit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failListener bool
	}{{"Close", false}, {"accept failure", true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runtime{opts: Options{Listen: "127.0.0.1:0"}}
			ctx := trackedServeContext{context.Background(), make(chan struct{}), make(chan struct{})}
			ln, _, served := startLoopbackRuntime(t, r, ctx)
			var want error
			if tc.failListener {
				if err := ln.Close(); err != nil {
					t.Fatal(err)
				}
				want = net.ErrClosed
			} else if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			awaitServeResult(t, served, want)
			select {
			case <-ctx.stopped:
			default:
				t.Fatal("Serve retained its context registration")
			}
		})
	}
}

func TestServeAlreadyCanceledCanRestart(t *testing.T) {
	r := &Runtime{opts: Options{Listen: "127.0.0.1:0"}}
	defer r.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 2 {
		served := make(chan error, 1)
		go func() { served <- r.Serve(ctx) }()
		awaitServeResult(t, served, nil)
	}
	_, _, served := startLoopbackRuntime(t, r, context.Background())
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	awaitServeResult(t, served, nil)
}
