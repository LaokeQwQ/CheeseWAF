package log_sink

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestRotationIndexMatchesRetainedFiles(t *testing.T) {
	for _, tc := range []struct{ backups, cache int }{{0, 10}, {2, 0}, {2, 3}, {2, 50}} {
		t.Run(fmt.Sprintf("backups_%d_cache_%d", tc.backups, tc.cache), func(t *testing.T) {
			t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", strconv.Itoa(tc.cache))
			t.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "65536")
			path := filepath.Join(t.TempDir(), "access.log")
			ctx := context.Background()
			open := func() *FileSink {
				sink, err := NewFileSinkWithRotation(path, 1024, tc.backups)
				if err != nil {
					t.Fatal(err)
				}
				return sink
			}
			sink := open()
			defer func() {
				if err := sink.Close(); err != nil {
					t.Error(err)
				}
			}()
			for i := range 23 {
				// Exercise cache eviction, ties, out-of-order appends and
				// a restart with a hole in the backup numbering.
				if i == 11 {
					if err := sink.Close(); err != nil {
						t.Fatal(err)
					}
					if tc.backups > 0 {
						if err := os.Remove(path + ".1"); err != nil {
							t.Fatal(err)
						}
					}
					sink = open()
				}
				entry := storage.LogEntry{ID: strconv.Itoa(i % 5), Timestamp: time.Unix(int64((i*7)%9), 0).UTC(), Message: strconv.Itoa(i), Action: []string{"pass", "challenge", "pass", "block", "other"}[i%5]}
				if err := sink.Write(ctx, &entry); err != nil {
					t.Fatal(err)
				}
				for _, filter := range []storage.LogFilter{
					{Limit: 2}, {Limit: 3, Ascending: true}, {Limit: 1, Action: "block"}, {Limit: 2, Offset: 1, Action: "pass"},
					{Limit: 2, StartTime: time.Unix(5, 0).UTC()},
				} {
					checkIndexedLogFilter(t, sink, filter)
				}
				got, ok, err := sink.LogTotals(ctx)
				if !ok || err != nil {
					t.Fatalf("totals: ok=%t err=%v", ok, err)
				}
				sink.indexValid = false
				want, ok, err := sink.LogTotals(ctx)
				sink.indexValid = true
				if !ok || err != nil || want != got {
					t.Fatalf("row %d: indexed %+v scan %+v (%t,%v)", i, got, want, ok, err)
				}
			}
		})
	}
}

func TestRotationIndexRebuildsChangedBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	ctx := context.Background()
	entry := storage.LogEntry{ID: "a", Action: "pass", Timestamp: time.Unix(12, 0).UTC()}
	record, _, err := marshalBoundedLogEntry(entry, 1024)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := NewFileSinkWithRotation(path, int64(len(record)+1), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	for _, id := range []string{"a", "b", "c"} {
		if id == "c" {
			if err := os.Truncate(path+".1", 0); err != nil {
				t.Fatal(err)
			}
		}
		entry.ID = id
		if err := sink.Write(ctx, &entry); err != nil {
			t.Fatal(err)
		}
	}
	checkIndexedLogFilter(t, sink, storage.LogFilter{Limit: 3})
	if sink.total != 2 {
		t.Fatalf("retained %d rows, want only b and c", sink.total)
	}
}

func TestRotationSeparatesUnterminatedLastRecord(t *testing.T) {
	entry := storage.LogEntry{ID: "a", Action: "pass", Timestamp: time.Unix(12, 0).UTC()}
	record, _, err := marshalBoundedLogEntry(entry, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		first []byte
		want  int64
	}{
		{"complete", record, 3},
		{"partial", record[:len(record)/2], 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "access.log")
			if err := os.WriteFile(path, test.first, 0600); err != nil {
				t.Fatal(err)
			}
			open := func() *FileSink {
				s, err := NewFileSinkWithRotation(path, 2*int64(len(record)+1), 1)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open()
			defer func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			}()
			for _, id := range []string{"b", "c"} {
				row := entry
				row.ID = id
				if err := s.Write(context.Background(), &row); err != nil {
					t.Fatal(err)
				}
				checkIndexedLogFilter(t, s, storage.LogFilter{Limit: 4})
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = open()
			if s.total != test.want {
				t.Fatalf("after restart: rows %d, want %d", s.total, test.want)
			}
		})
	}
}

func TestRotationForgetsExpiredFutureTimestamp(t *testing.T) {
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "1")
	row := storage.LogEntry{ID: "a", Timestamp: time.Unix(600, 0).UTC()}
	record, _, err := marshalBoundedLogEntry(row, 1024)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewFileSinkWithRotation(filepath.Join(t.TempDir(), "access.log"), 2*int64(len(record)+1), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, sec := range []int64{600, 10, 20, 30, 40} {
		row.Timestamp = time.Unix(sec, 0).UTC()
		if err := s.Write(context.Background(), &row); err != nil {
			t.Fatal(err)
		}
	}
	if !s.maxEvictedTime.Before(row.Timestamp) {
		t.Fatalf("expired future row still forces a scan: %v", s.maxEvictedTime)
	}
	checkIndexedLogFilter(t, s, storage.LogFilter{Limit: 1})
}
