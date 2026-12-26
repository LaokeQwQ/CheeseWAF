package log_sink

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestFileSinkScanRotation(t *testing.T) {
	row := func(id string) *storage.LogEntry {
		return &storage.LogEntry{ID: id, Action: "pass", Timestamp: time.Unix(100, 0).UTC()}
	}
	encoded, _, err := marshalBoundedLogEntry(*row("a"), 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		backups, rotations int
		want               string
	}{
		{"rename", 1, 1, "bc"},
		{"truncate", 0, 1, "c"},
		{"retry_exhausted", 1, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each segment holds exactly one row.
			s, err := NewFileSinkWithRotation(filepath.Join(t.TempDir(), "access.log"), int64(len(encoded)+1), tc.backups)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for _, id := range []string{"a", "b"} {
				if err := s.Write(ctx, row(id)); err != nil {
					t.Fatal(err)
				}
			}

			// Stop inside visit while the first segment is still open. Hold
			// it until the writer has actually requested cancellation.
			reading := make(chan struct{})
			resume := make(chan struct{})
			done := make(chan error, 1)
			var rows string
			var retries int
			go func() {
				done <- s.scanDisk(ctx, func() {
					retries++
					rows = ""
				}, func(entry storage.LogEntry, _ int) {
					rows += entry.ID
					if len(rows) == 1 && retries < tc.rotations {
						select {
						case reading <- struct{}{}:
						case <-ctx.Done():
							return
						}
						select {
						case <-resume:
						case <-ctx.Done():
						}
					}
				})
			}()
			for i := range tc.rotations {
				select {
				case <-reading:
				case err := <-done:
					t.Fatalf("scan ended before rotation %d: %v", i, err)
				case <-ctx.Done():
					t.Fatal("scan did not reach first record")
				}
				s.mu.Lock()
				stop := s.scanStop
				s.mu.Unlock()
				written := make(chan error, 1)
				go func() { written <- s.Write(ctx, row([]string{"c", "d"}[i])) }()
				select {
				case <-stop:
				case <-ctx.Done():
					t.Fatal("rotation did not interrupt the scan")
				}
				select {
				case resume <- struct{}{}:
				case <-ctx.Done():
					t.Fatal("could not release scanner")
				}
				select {
				case err := <-written:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("rotation deadlocked with scanner")
				}
			}
			select {
			case err = <-done:
			case <-ctx.Done():
				t.Fatal("scanner did not finish")
			}
			if retries != 1 {
				t.Fatalf("retried %d times, want exactly one retry", retries)
			}
			if tc.rotations == 2 {
				if !errors.Is(err, errLogScanRotated) {
					t.Fatalf("second rotation returned %v", err)
				}
			} else if err != nil || rows != tc.want {
				t.Fatalf("retained rows %q, want %q, err=%v", rows, tc.want, err)
			}
		})
	}
}

func TestFileSinkScanStopsAtFlushedSize(t *testing.T) {
	s, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if err := s.Write(ctx, &storage.LogEntry{ID: "before"}); err != nil {
		t.Fatal(err)
	}
	var rows []string
	err = s.scanDisk(ctx, func() { t.Fatal("ordinary append retried the scan") }, func(entry storage.LogEntry, _ int) {
		rows = append(rows, entry.ID)
		if entry.ID == "before" {
			if err := s.Write(ctx, &storage.LogEntry{ID: "after"}); err != nil {
				t.Fatal(err)
			}
			if err := s.Flush(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	if err != nil || strings.Join(rows, ",") != "before" {
		t.Fatalf("snapshot extended past its original size: %v err=%v", rows, err)
	}
	if got, ok, err := s.LogTotals(ctx); !ok || err != nil || got.Requests != 2 {
		t.Fatalf("following read missed the append: %+v ok=%v err=%v", got, ok, err)
	}
}

func TestFileSinkShortScanDoesNotReturnPartialTotals(t *testing.T) {
	s, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if err := s.Write(ctx, &storage.LogEntry{ID: "first", Action: "block"}); err != nil {
		t.Fatal(err)
	}
	// Simulate an active segment one byte shorter than recorded, after a
	// valid row has already been decoded and counted.
	s.indexValid = false
	s.currentSize++
	remoteErr := errors.New("remote unavailable")
	multi := &MultiSink{sinks: []storage.LogSink{s, countedQuerySink{
		queryOnlySink: queryOnlySink{err: remoteErr}, countErr: remoteErr,
	}}}
	for _, sink := range []storage.LogSink{s, multi} {
		if page, n, err := sink.Query(ctx, storage.LogFilter{}); !errors.Is(err, io.ErrUnexpectedEOF) || page != nil || n != 0 {
			t.Fatalf("%T query: %v total=%d err=%v", sink, page, n, err)
		}
		if n, ok, err := sink.(storage.LogCounter).Count(ctx, storage.LogFilter{}); !errors.Is(err, io.ErrUnexpectedEOF) || ok || n != 0 {
			t.Fatalf("%T count: %d ok=%v err=%v", sink, n, ok, err)
		}
		if totals, ok, err := storage.ReadLogTotals(ctx, sink); !errors.Is(err, io.ErrUnexpectedEOF) || ok || totals != (storage.LogTotals{}) {
			t.Fatalf("%T totals: %+v ok=%v err=%v", sink, totals, ok, err)
		}
	}

	multi.sinks = append(multi.sinks, queryOnlySink{})
	if _, n, err := multi.Query(ctx, storage.LogFilter{}); err != nil || n != 0 {
		t.Fatalf("successful empty query should survive other failures: total=%d err=%v", n, err)
	}
}
