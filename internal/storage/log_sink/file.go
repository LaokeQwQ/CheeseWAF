package log_sink

import (
	"bufio"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

const (
	defaultFileSinkRecentCache = 20000
	defaultFileSinkCacheBytes  = 64 << 20
	maxFileSinkCacheBytes      = 256 << 20
	maxFileSinkQueryLimit      = 1000
	maxFileSinkBackups         = 100
	maxFileSinkWriteLineBytes  = 1 << 20
	maxFileSinkScanLineBytes   = 4 << 20
	maxFileSinkQueryWindow     = maxFileSinkQueryLimit
)

const truncatedLogValue = "[truncated]"

type FileSink struct {
	// Registration and cancellation are serialized by mu. Scanners must
	// release their registration without taking mu, including on error.
	scanWG         sync.WaitGroup
	scanStop       chan struct{}
	mu             sync.Mutex
	path           string
	file           *os.File
	writer         *bufio.Writer
	maxSizeBytes   int64
	maxBackups     int
	currentSize    int64
	needsSeparator bool
	recent         []storage.LogEntry
	recentSizes    []int
	recentStart    int
	recentCount    int
	recentMax      int
	recentBytes    int64
	recentMaxBytes int64
	// The cache follows write order, not event time. Bound the timestamps
	// outside its suffix so late writes cannot hide earlier, newer rows.
	maxEvictedTime time.Time
	// One-based position of the left row in the last non-increasing pair.
	// The remaining suffix is strictly chronological once that row leaves.
	lastOrderBreak int64
	total          int64
	actionTotals   map[string]int64
	kindTotals     logKindCounts
	indexValid     bool
	// Only sinks with rotation or backups need per-segment counts. Slot 0 is the active
	// file; slot i describes the sealed .i backup, including gaps.
	segments []logSegmentIndex
}

type logSegmentIndex struct {
	actions map[string]int64
	kinds   logKindCounts
	sealed  os.FileInfo
	latest  time.Time
}

// Some actions belong to neither group, so neither count is the complement
// of the other. Store only the two queryable kinds, not arbitrary labels.
type logKindCounts struct {
	security, access int64
}

func (c *logKindCounts) add(kind string) {
	switch kind {
	case "security":
		c.security++
	case "access":
		c.access++
	}
}

func NewFileSink(path string) (*FileSink, error) {
	return NewFileSinkWithRotation(path, 0, 0)
}

func NewFileSinkWithRotation(path string, maxSizeBytes int64, maxBackups int) (*FileSink, error) {
	if path == "" {
		return nil, fmt.Errorf("log path is required")
	}
	if maxSizeBytes < 0 {
		return nil, fmt.Errorf("maximum log size must be non-negative")
	}
	if maxBackups < 0 || maxBackups > maxFileSinkBackups {
		return nil, fmt.Errorf("maximum log backups must be between 0 and %d", maxFileSinkBackups)
	}
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if maxSizeBytes > 0 {
		if err := pruneFileSinkBackups(path, maxBackups); err != nil {
			return nil, err
		}
	}
	sink := &FileSink{
		path:           path,
		maxSizeBytes:   maxSizeBytes,
		maxBackups:     maxBackups,
		recentMax:      fileSinkRecentCacheLimit(),
		recentMaxBytes: fileSinkRecentCacheByteLimit(),
		actionTotals:   map[string]int64{},
	}
	if err := sink.openActiveLocked(); err != nil {
		return nil, err
	}
	if err := sink.loadIndex(); err != nil {
		_ = sink.file.Close()
		return nil, err
	}
	return sink, nil
}

func (s *FileSink) Write(_ context.Context, entry *storage.LogEntry) error {
	if entry == nil {
		return nil
	}
	s.mu.Lock()
	if s.file == nil || s.writer == nil {
		s.mu.Unlock()
		return fmt.Errorf("file sink is closed")
	}
	lineLimit := int64(maxFileSinkWriteLineBytes)
	if s.maxSizeBytes > 0 && s.maxSizeBytes-1 < lineLimit {
		lineLimit = s.maxSizeBytes - 1
	}
	s.mu.Unlock()
	if lineLimit <= 0 {
		return fmt.Errorf("maximum log size is too small")
	}
	data, stored, err := marshalBoundedLogEntry(*entry, int(lineLimit))
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil || s.writer == nil {
		return fmt.Errorf("file sink is closed")
	}
	recordSize := int64(len(data) + 1)
	projected := s.currentSize + recordSize
	if s.needsSeparator {
		projected++
	}
	if s.maxSizeBytes > 0 && s.currentSize > 0 && projected > s.maxSizeBytes {
		if err := s.rotateLocked(); err != nil {
			return err
		}
	}
	// A crash may leave a complete or partial JSON record without a
	// newline. Never concatenate the next record onto that tail.
	if s.needsSeparator {
		if err := s.writer.WriteByte('\n'); err != nil {
			return err
		}
		s.currentSize++
		s.needsSeparator = false
	}
	if _, err := s.writer.Write(data); err != nil {
		return err
	}
	if err := s.writer.WriteByte('\n'); err != nil {
		return err
	}
	s.currentSize += recordSize
	if s.indexValid {
		s.indexEntryLocked(stored, len(data), 0)
	}
	return nil
}

func (s *FileSink) Query(ctx context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	if s == nil {
		return nil, 0, fmt.Errorf("file sink is closed")
	}
	snap, err := s.snapshot(ctx, filter, normalizedLimit(filter.Limit))
	if err != nil {
		return nil, 0, err
	}

	if snap.page != nil {
		return snap.page, snap.total, nil
	}
	window := snap.window
	matched := &logQueryHeap{ascending: filter.Ascending}
	var total int64
	if snap.complete || len(snap.recent) > 0 {
		matched.entries = make([]retainedLogEntry, 0, min(window, len(snap.recent)))
		// Start at the likely best end to minimize heap replacements. Use the
		// original write position as the tie-breaker in both scan directions.
		for position := range snap.recent {
			i := position
			if !filter.Ascending {
				i = len(snap.recent) - 1 - i
			}
			entry := snap.recent[i]
			if matches(entry, filter) {
				matched.retain(retainedLogEntry{entry: entry, sequence: int64(i)}, window)
				total++
			}
		}
		if snap.complete || total == snap.total {
			// For an indexed unfiltered page the snapshot can omit
			// rows known to rank outside the requested window.
			if snap.hasTotal {
				total = snap.total
			}
			return matched.page(filter.Offset), total, nil
		}
		// For a partial descending page, every row in the requested window
		// must strictly outrank the discarded prefix. A tied time isn't proof.
		if matched.Len() == window && matched.entries[0].entry.Timestamp.After(snap.maxEvictedTime) {
			return matched.page(filter.Offset), snap.total, nil
		}
		matched.entries = matched.entries[:0]
		total = 0
	}
	err = s.scanDisk(ctx, func() {
		clear(matched.entries)
		matched.entries = matched.entries[:0]
		total = 0
	}, func(entry storage.LogEntry, _ int) {
		if matches(entry, filter) {
			// Allocate the bounded disk window only on the first hit. A
			// partial cache miss can reuse its existing window instead.
			if matched.entries == nil {
				matched.entries = make([]retainedLogEntry, 0, window)
			}
			matched.retain(retainedLogEntry{entry: entry, sequence: total}, window)
			total++
		}
	})
	if err != nil {
		return nil, 0, err
	}
	return matched.page(filter.Offset), total, nil
}

func (s *FileSink) Count(ctx context.Context, filter storage.LogFilter) (int64, bool, error) {
	if s == nil {
		return 0, false, fmt.Errorf("file sink is closed")
	}
	snap, err := s.snapshot(ctx, filter, 0)
	if err != nil {
		return 0, false, err
	}
	if snap.hasTotal {
		return snap.total, true, nil
	}
	if snap.complete {
		var count int64
		for _, entry := range snap.recent {
			if matches(entry, filter) {
				count++
			}
		}
		return count, true, nil
	}
	var count int64
	err = s.scanDisk(ctx, func() { count = 0 }, func(entry storage.LogEntry, _ int) {
		if matches(entry, filter) {
			count++
		}
	})
	if err != nil {
		return 0, false, err
	}
	return count, true, nil
}

// LogTotals snapshots all three counters under the same lock as Write and
// rotation. If the index is unavailable, scan the segments once, not per action.
func (s *FileSink) LogTotals(ctx context.Context) (storage.LogTotals, bool, error) {
	var totals storage.LogTotals
	if s == nil {
		return totals, false, fmt.Errorf("file sink is closed")
	}
	if err := ctx.Err(); err != nil {
		return totals, false, err
	}
	s.mu.Lock()
	if err := s.flushLocked(); err != nil {
		s.mu.Unlock()
		return totals, false, err
	}
	if s.indexValid {
		totals.Requests = s.total
		totals.Blocked = s.actionTotals["block"]
		totals.Challenges = s.actionTotals["challenge"]
		s.mu.Unlock()
		return totals, true, nil
	}
	s.mu.Unlock()
	err := s.scanDisk(ctx, func() { totals = storage.LogTotals{} }, func(entry storage.LogEntry, _ int) {
		totals.Requests++
		switch entry.Action {
		case "block":
			totals.Blocked++
		case "challenge":
			totals.Challenges++
		}
	})
	if err != nil {
		return storage.LogTotals{}, false, err
	}
	return totals, true, nil
}

type fileLogSnapshot struct {
	window int                // validated offset + limit, or zero for counts
	page   []storage.LogEntry // non-nil if the index can answer the page directly
	// Only populated for a registered disk scan, never for an index read.
	paths          []string
	activeSize     int64
	stop           <-chan struct{}
	recent         []storage.LogEntry
	maxEvictedTime time.Time
	complete       bool // recent suffices to answer the query without a disk scan
	hasTotal       bool // total is exact for this filter, even if recent is partial
	total          int64
}

// A zero limit requests a count only. Common monitor totals do not need a
// copy of either the recent rows or the action map, or any segment stats.
func (s *FileSink) snapshot(ctx context.Context, filter storage.LogFilter, limit int) (fileLogSnapshot, error) {
	var snap fileLogSnapshot
	if err := ctx.Err(); err != nil {
		return snap, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.flushLocked(); err != nil {
		return snap, err
	}
	if limit > 0 {
		window, err := boundedQueryWindow(filter.Offset, limit)
		if err != nil {
			return snap, err
		}
		snap.window = window
	}
	if s.indexValid {
		unfiltered := filter.Action == "" && filter.Kind == ""
		snap.total, snap.hasTotal = s.indexedCountLocked(&filter)
		if snap.hasTotal {
			if snap.window == 0 {
				return snap, nil
			}
			if int64(max(0, filter.Offset)) >= snap.total {
				snap.page = []storage.LogEntry{}
				return snap, nil
			}
			if unfiltered {
				snap.page = s.orderedPageLocked(filter, snap.window)
				if snap.page != nil {
					return snap, nil
				}
			}
		}
		snap.complete = int64(s.recentCount) == s.total ||
			(!filter.StartTime.IsZero() && filter.StartTime.After(s.maxEvictedTime))
		if snap.complete || (snap.hasTotal && !filter.Ascending && snap.window <= s.recentCount) {
			if snap.hasTotal && unfiltered && snap.window > 0 && !filter.Ascending {
				snap.recent = s.latestCandidatesLocked(snap.window)
			} else {
				snap.recent = s.recentSnapshotLocked()
			}
			snap.maxEvictedTime = s.maxEvictedTime
		}
	}
	return snap, nil
}

// orderedPageLocked copies only the requested rows for an unfiltered,
// strictly chronological cache. A nil result requests the general path.
func (s *FileSink) orderedPageLocked(filter storage.LogFilter, window int) []storage.LogEntry {
	evicted := s.total - int64(s.recentCount)
	if s.lastOrderBreak > evicted {
		return nil
	}
	recent := s.recent[s.recentStart:]
	if evicted > 0 {
		if filter.Ascending || window > len(recent) || !recent[len(recent)-window].Timestamp.After(s.maxEvictedTime) {
			return nil
		}
	}
	start, end := max(0, filter.Offset), min(window, len(recent))
	if start >= end {
		return []storage.LogEntry{}
	}
	if filter.Ascending {
		return slices.Clone(recent[start:end])
	}
	page := slices.Clone(recent[len(recent)-end : len(recent)-start])
	slices.Reverse(page)
	return page
}

// latestCandidatesLocked handles concurrent writes with out-of-order or
// equal timestamps. The last window rows give a lower bound for the newest
// window. Earlier rows below that bound cannot enter the page. Keep ties
// (the ID and write sequence matter) and sort the copied suffix outside the
// writer lock. The caller still checks the evicted prefix separately.
func (s *FileSink) latestCandidatesLocked(window int) []storage.LogEntry {
	recent := s.recent[s.recentStart:]
	if window >= len(recent) {
		return slices.Clone(recent)
	}
	start := len(recent) - window
	cut := recent[start].Timestamp
	for i := start + 1; i < len(recent); i++ {
		if recent[i].Timestamp.Before(cut) {
			cut = recent[i].Timestamp
		}
	}
	i := 0
	for i < start && recent[i].Timestamp.Before(cut) {
		i++
	}
	return slices.Clone(recent[i:])
}

// Keep only the best offset+limit rows in both the cache and disk paths.
// When full, the root is the least desirable row in the window.
type logQueryHeap struct {
	entries   []retainedLogEntry
	ascending bool
}

func (h *logQueryHeap) retain(candidate retainedLogEntry, window int) {
	if len(h.entries) < window {
		h.entries = append(h.entries, candidate)
		if len(h.entries) == window {
			heap.Init(h)
		}
	} else if preferableLogEntry(candidate, h.entries[0], h.ascending) {
		h.entries[0] = candidate
		heap.Fix(h, 0)
	}
}

func (h *logQueryHeap) page(offset int) []storage.LogEntry {
	start := max(0, offset)
	if start >= len(h.entries) {
		return []storage.LogEntry{}
	}
	sort.Slice(h.entries, func(i, j int) bool { return preferableLogEntry(h.entries[i], h.entries[j], h.ascending) })
	page := make([]storage.LogEntry, len(h.entries)-start)
	for i := range page {
		page[i] = h.entries[start+i].entry
	}
	return page
}

type retainedLogEntry struct {
	entry    storage.LogEntry
	sequence int64
}

func (h logQueryHeap) Len() int { return len(h.entries) }

func (h logQueryHeap) Less(i, j int) bool {
	comparison := compareRetainedLogEntries(h.entries[i], h.entries[j])
	if h.ascending {
		// An ascending query retains the oldest rows, so its newest row is
		// the least desirable item and stays at the root.
		return comparison > 0
	}
	// A descending query retains the newest rows, so its oldest row is
	// the least desirable item and stays at the root.
	return comparison < 0
}

func (h logQueryHeap) Swap(i, j int) { h.entries[i], h.entries[j] = h.entries[j], h.entries[i] }

func (h *logQueryHeap) Push(value any) {
	h.entries = append(h.entries, value.(retainedLogEntry))
}

func (h *logQueryHeap) Pop() any {
	old := h.entries
	last := len(old) - 1
	value := old[last]
	old[last] = retainedLogEntry{}
	h.entries = old[:last]
	return value
}

func preferableLogEntry(candidate, current retainedLogEntry, ascending bool) bool {
	comparison := compareRetainedLogEntries(candidate, current)
	if ascending {
		return comparison < 0
	}
	return comparison > 0
}

func compareRetainedLogEntries(left, right retainedLogEntry) int {
	if left.entry.Timestamp.Before(right.entry.Timestamp) {
		return -1
	}
	if left.entry.Timestamp.After(right.entry.Timestamp) {
		return 1
	}
	leftID := logEntryKeyID(left.entry)
	rightID := logEntryKeyID(right.entry)
	if leftID < rightID {
		return -1
	}
	if leftID > rightID {
		return 1
	}
	if left.sequence > right.sequence {
		return -1
	}
	if left.sequence < right.sequence {
		return 1
	}
	return 0
}

func (s *FileSink) loadIndex() error {
	recentMax := max(0, s.recentMax)
	indexed := FileSink{
		recentMax:      recentMax,
		recentMaxBytes: s.recentMaxBytes,
		actionTotals:   map[string]int64{},
	}
	s.indexValid = false
	if s.maxSizeBytes > 0 || s.maxBackups > 0 {
		indexed.segments = make([]logSegmentIndex, s.maxBackups+1)
	}
	for _, path := range s.segmentPathsLocked() {
		slot := 0
		if path != s.path {
			n, err := strconv.Atoi(strings.TrimPrefix(path, s.path+"."))
			if err != nil || n <= 0 || n >= len(indexed.segments) {
				return fmt.Errorf("invalid log backup slot: %q", path)
			}
			info, err := os.Stat(path)
			if err != nil {
				return err
			}
			slot = n
			indexed.segments[slot].sealed = info
		}
		scan := fileLogSnapshot{paths: []string{path}}
		if err := scan.scan(context.Background(), func(entry storage.LogEntry, size int) {
			indexed.indexEntryLocked(entry, size, slot)
		}); err != nil {
			return err
		}
	}
	s.segments = indexed.segments
	s.recent = indexed.recent
	s.recentSizes = indexed.recentSizes
	s.recentStart = indexed.recentStart
	s.recentCount = indexed.recentCount
	s.recentMax = recentMax
	s.recentBytes = indexed.recentBytes
	s.maxEvictedTime = indexed.maxEvictedTime
	s.lastOrderBreak = indexed.lastOrderBreak
	s.total = indexed.total
	s.actionTotals = indexed.actionTotals
	s.kindTotals = indexed.kindTotals
	s.indexValid = true
	return nil
}

func (s *FileSink) noteEvictionLocked(timestamp time.Time) {
	if timestamp.After(s.maxEvictedTime) {
		s.maxEvictedTime = timestamp
	}
}

func (s *FileSink) indexEntryLocked(entry storage.LogEntry, size, slot int) {
	kind := logEntryKind(&entry)
	if s.segments != nil {
		segment := &s.segments[slot]
		if segment.actions == nil {
			segment.actions = make(map[string]int64)
		}
		segment.actions[entry.Action]++
		segment.kinds.add(kind)
		if entry.Timestamp.After(segment.latest) {
			segment.latest = entry.Timestamp
		}
	}
	s.total++
	s.actionTotals[entry.Action]++
	s.kindTotals.add(kind)
	if s.recentMax <= 0 || s.recentMaxBytes <= 0 {
		s.noteEvictionLocked(entry.Timestamp)
		return
	}
	if size <= 0 {
		size = 1
	}
	if int64(size) > s.recentMaxBytes {
		// The cache must remain a contiguous suffix of the log. Keeping older
		// rows while omitting this row could make a time-range query incomplete.
		s.noteEvictionLocked(entry.Timestamp)
		for i := s.recentStart; i < len(s.recent); i++ {
			s.noteEvictionLocked(s.recent[i].Timestamp)
		}
		s.clearRecentLocked()
		return
	}
	for s.recentCount > 0 && (s.recentCount >= s.recentMax || s.recentBytes+int64(size) > s.recentMaxBytes) {
		s.evictOldestRecentLocked()
	}
	if s.recentCount > 0 && !entry.Timestamp.After(s.recent[len(s.recent)-1].Timestamp) {
		s.lastOrderBreak = s.total - 1
	}
	s.recent = append(s.recent, entry)
	s.recentSizes = append(s.recentSizes, size)
	s.recentCount++
	s.recentBytes += int64(size)
}

func (s *FileSink) recentSnapshotLocked() []storage.LogEntry {
	if s.recentCount == 0 {
		return nil
	}
	out := make([]storage.LogEntry, s.recentCount)
	copy(out, s.recent[s.recentStart:s.recentStart+s.recentCount])
	return out
}

func (s *FileSink) evictOldestRecentLocked() {
	if s.recentCount <= 0 || s.recentStart >= len(s.recent) {
		s.clearRecentLocked()
		return
	}
	s.noteEvictionLocked(s.recent[s.recentStart].Timestamp)
	s.recentBytes -= int64(s.recentSizes[s.recentStart])
	s.recent[s.recentStart] = storage.LogEntry{}
	s.recentSizes[s.recentStart] = 0
	s.recentStart++
	s.recentCount--
	if s.recentCount == 0 {
		s.clearRecentLocked()
		return
	}
	if s.recentStart >= 1024 && s.recentStart*2 >= len(s.recent) {
		copy(s.recent, s.recent[s.recentStart:])
		copy(s.recentSizes, s.recentSizes[s.recentStart:])
		clear(s.recent[s.recentCount:])
		s.recent = s.recent[:s.recentCount]
		s.recentSizes = s.recentSizes[:s.recentCount]
		s.recentStart = 0
	}
}

func (s *FileSink) clearRecentLocked() {
	clear(s.recent)
	clear(s.recentSizes)
	s.recent = s.recent[:0]
	s.recentSizes = s.recentSizes[:0]
	s.recentStart = 0
	s.recentCount = 0
	s.recentBytes = 0
}

func (s *FileSink) Flush(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

func (s *FileSink) flushLocked() error {
	if s.file == nil || s.writer == nil {
		return fmt.Errorf("file sink is closed")
	}
	return s.writer.Flush()
}

func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil || s.writer == nil {
		return nil
	}
	if err := s.writer.Flush(); err != nil {
		return err
	}
	s.stopScansLocked()
	err := s.file.Close()
	s.file = nil
	s.writer = nil
	return err
}

func (s *FileSink) openActiveLocked() error {
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o640)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	var last [1]byte
	if info.Size() > 0 {
		if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
			_ = file.Close()
			return err
		}
	}
	s.needsSeparator = info.Size() > 0 && last[0] != '\n'
	s.file = file
	s.writer = bufio.NewWriterSize(file, 64*1024)
	s.currentSize = info.Size()
	return nil
}

func (s *FileSink) segmentPathsLocked() []string {
	paths := make([]string, 0, s.maxBackups+1)
	for index := s.maxBackups; index >= 1; index-- {
		path := fileSinkBackupPath(s.path, index)
		info, err := os.Stat(path)
		// Skip unused slots and non-file entries, not inaccessible segments.
		// Open below will report the latter instead of returning a short total.
		if (err == nil && info.Mode().IsRegular()) || (err != nil && !os.IsNotExist(err)) {
			paths = append(paths, path)
		}
	}
	// The active file is required and always last.
	return append(paths, s.path)
}

func (s *FileSink) rotateLocked() error {
	if s.maxSizeBytes <= 0 {
		return nil
	}
	if err := s.writer.Flush(); err != nil {
		return err
	}
	s.stopScansLocked()
	if err := s.file.Close(); err != nil {
		return err
	}
	s.file = nil
	s.writer = nil

	// Snapshot the sealed file after close (Windows can defer timestamp
	// updates until the last writing handle is closed).
	if s.indexValid && s.maxBackups > 0 {
		info, err := os.Stat(s.path)
		if err != nil || info.Size() != s.currentSize {
			s.indexValid = false
		} else {
			s.segments[0].sealed = info
		}
	}
	var rotateErr error
	if s.maxBackups == 0 {
		rotateErr = os.Truncate(s.path, 0)
	} else {
		for index := s.maxBackups; index >= 1; index-- {
			destination := fileSinkBackupPath(s.path, index)
			if err := os.Remove(destination); err != nil && !os.IsNotExist(err) {
				rotateErr = err
				break
			}
			source := s.path
			if index > 1 {
				source = fileSinkBackupPath(s.path, index-1)
			}
			if err := os.Rename(source, destination); err != nil && !os.IsNotExist(err) {
				rotateErr = err
				break
			}
		}
	}
	if err := s.openActiveLocked(); err != nil {
		if rotateErr == nil {
			rotateErr = err
		}
		return rotateErr
	}
	if rotateErr == nil && s.advanceIndexLocked() {
		return nil
	}
	indexErr := s.loadIndex()
	if rotateErr != nil {
		return rotateErr
	}
	return indexErr
}

// The retained segments form the same ordered stream minus a prefix.
// A normal rotation must not decode every backup under the writer lock.
// The active file has a single writer. A changed size or modification
// time on a retained backup triggers a full rebuild.
func (s *FileSink) advanceIndexLocked() bool {
	if !s.indexValid || s.currentSize != 0 || len(s.segments) != s.maxBackups+1 {
		return false
	}
	var newestRetained time.Time
	for slot := 1; slot <= s.maxBackups; slot++ {
		if t := s.segments[slot-1].latest; t.After(newestRetained) {
			newestRetained = t
		}
		want := s.segments[slot-1].sealed
		got, err := os.Stat(fileSinkBackupPath(s.path, slot))
		if want == nil && os.IsNotExist(err) {
			continue
		}
		if err != nil || want == nil || !got.Mode().IsRegular() || want.Size() != got.Size() || !want.ModTime().Equal(got.ModTime()) {
			return false
		}
	}

	expired := &s.segments[s.maxBackups]
	s.kindTotals.security -= expired.kinds.security
	s.kindTotals.access -= expired.kinds.access
	var dropped int64
	for action, n := range expired.actions {
		dropped += n
		s.actionTotals[action] -= n
		if s.actionTotals[action] == 0 {
			delete(s.actionTotals, action)
		}
	}
	copy(s.segments[1:], s.segments)
	s.segments[0] = logSegmentIndex{}
	s.total -= dropped
	s.lastOrderBreak = max(0, s.lastOrderBreak-dropped)
	for int64(s.recentCount) > s.total {
		s.evictOldestRecentLocked()
	}
	// A future-dated row must not force disk scans after its segment
	// expires. Both bounds are conservative for the evicted prefix.
	if int64(s.recentCount) == s.total {
		s.maxEvictedTime = time.Time{}
	} else if newestRetained.Before(s.maxEvictedTime) {
		s.maxEvictedTime = newestRetained
	}
	return true
}

func fileSinkBackupPath(path string, index int) string {
	return fmt.Sprintf("%s.%d", path, index)
}

func pruneFileSinkBackups(path string, maxBackups int) error {
	directory := filepath.Dir(path)
	base := filepath.Base(path) + "."
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, base) {
			continue
		}
		index, err := strconv.Atoi(strings.TrimPrefix(name, base))
		if err != nil || index <= maxBackups {
			continue
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func fileSinkRecentCacheLimit() int {
	raw := strings.TrimSpace(os.Getenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT"))
	if raw == "" {
		return defaultFileSinkRecentCache
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return defaultFileSinkRecentCache
	}
	return value
}

func fileSinkRecentCacheByteLimit() int64 {
	raw := strings.TrimSpace(os.Getenv("CHEESEWAF_FILE_SINK_CACHE_BYTES"))
	if raw == "" {
		return defaultFileSinkCacheBytes
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 0 {
		return defaultFileSinkCacheBytes
	}
	return min(value, int64(maxFileSinkCacheBytes))
}

func normalizedLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	if limit > maxFileSinkQueryLimit {
		return maxFileSinkQueryLimit
	}
	return limit
}

func (s *FileSink) indexedCountLocked(filter *storage.LogFilter) (int64, bool) {
	if hasTimeFilter(*filter) || hasKeysetFilter(*filter) || filter.SiteID != "" ||
		filter.ClientIP != "" || filter.Category != "" || filter.TraceID != "" ||
		filter.ID != "" || filter.Search != "" || len(filter.Tags) != 0 {
		return 0, false
	}
	if filter.Kind == "" {
		if filter.Action != "" {
			return s.actionTotals[filter.Action], true
		}
		return s.total, true
	}
	// Separate counts do not describe the intersection of action and kind.
	if filter.Action != "" {
		return 0, false
	}
	switch strings.ToLower(strings.TrimSpace(filter.Kind)) {
	case "security":
		return s.kindTotals.security, true
	case "access":
		return s.kindTotals.access, true
	default:
		return 0, false
	}
}

func hasTimeFilter(filter storage.LogFilter) bool {
	return !filter.StartTime.IsZero() || !filter.EndTime.IsZero()
}

func hasKeysetFilter(filter storage.LogFilter) bool {
	return !filter.WatermarkTime.IsZero() || filter.WatermarkID != "" ||
		!filter.BeforeTime.IsZero() || filter.BeforeID != "" ||
		!filter.AfterTime.IsZero() || filter.AfterID != ""
}

func boundedQueryWindow(offset, limit int) (int, error) {
	if offset < 0 {
		offset = 0
	}
	if limit < 0 {
		limit = 0
	}
	if limit > maxFileSinkQueryLimit {
		limit = maxFileSinkQueryLimit
	}
	if offset > maxFileSinkQueryWindow-limit {
		return 0, fmt.Errorf("log query offset exceeds maximum window of %d rows", maxFileSinkQueryWindow)
	}
	return offset + limit, nil
}

func pageLogs(matched []storage.LogEntry, total int64, offset, limit int) []storage.LogEntry {
	start := offset
	if start < 0 {
		start = 0
	}
	if start >= len(matched) {
		return []storage.LogEntry{}
	}
	end := start + limit
	if end > len(matched) {
		end = len(matched)
	}
	return append([]storage.LogEntry(nil), matched[start:end]...)
}

var errLogScanRotated = errors.New("log segments rotated during scan")

// Rotation needs every reader to release its handle before renaming or
// truncating any segment. In particular, Windows may reject a rename while
// an ordinary read handle is open. Normal appends don't wait for scans.
func (s *FileSink) stopScansLocked() {
	if s.scanStop != nil {
		close(s.scanStop)
		s.scanWG.Wait()
		s.scanStop = nil
	}
}

func (s *FileSink) scanDisk(ctx context.Context, reset func(), visit func(storage.LogEntry, int)) error {
	err := s.scanDiskOnce(ctx, visit)
	if !errors.Is(err, errLogScanRotated) {
		return err
	}
	// Discard all partial results before retrying, and never chase rotations
	// indefinitely. A second interruption is returned to the caller.
	reset()
	return s.scanDiskOnce(ctx, visit)
}

func (s *FileSink) scanDiskOnce(ctx context.Context, visit func(storage.LogEntry, int)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	if err := s.flushLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	if s.scanStop == nil {
		s.scanStop = make(chan struct{})
	}
	snap := fileLogSnapshot{paths: s.segmentPathsLocked(), activeSize: s.currentSize, stop: s.scanStop}
	s.scanWG.Add(1)
	s.mu.Unlock()
	defer s.scanWG.Done()
	return snap.scan(ctx, visit)
}

func (snap fileLogSnapshot) scan(ctx context.Context, visit func(storage.LogEntry, int)) error {
	for i, path := range snap.paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		var source io.Reader = file
		var active io.LimitedReader
		if snap.stop != nil && i == len(snap.paths)-1 {
			active = io.LimitedReader{R: file, N: snap.activeSize}
			source = &active
		}
		reader := bufio.NewReaderSize(source, 64*1024)
		for {
			line, oversized, readErr := readBoundedLogLine(ctx, reader, maxFileSinkScanLineBytes, snap.stop)
			if readErr != nil {
				if readErr == io.EOF {
					break
				}
				_ = file.Close()
				return fmt.Errorf("scan log segment %q: %w", path, readErr)
			}
			if oversized {
				continue
			}
			var entry storage.LogEntry
			if err := json.Unmarshal(line, &entry); err != nil {
				continue
			}
			visit(entry, len(line))
		}
		if err := file.Close(); err != nil {
			return err
		}
		if active.N > 0 {
			return fmt.Errorf("scan log segment %q: %w", path, io.ErrUnexpectedEOF)
		}
	}
	return nil
}

func readBoundedLogLine(ctx context.Context, reader *bufio.Reader, maxBytes int, stop <-chan struct{}) ([]byte, bool, error) {
	if maxBytes <= 0 {
		return nil, false, fmt.Errorf("maximum scan line size must be positive")
	}
	var line []byte
	oversized := false
	readAny := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		select {
		case <-stop:
			return nil, false, errLogScanRotated
		default:
		}
		fragment, err := reader.ReadSlice('\n')
		if len(fragment) > 0 {
			readAny = true
		}
		if err == io.EOF && !readAny {
			return nil, false, io.EOF
		}
		content := fragment
		if err == nil && len(content) > 0 {
			content = content[:len(content)-1]
		}
		if !oversized {
			if len(line) == 0 && (err == nil || err == io.EOF) && len(content) <= maxBytes {
				return content, false, nil
			}
			if len(content) > maxBytes-len(line) {
				oversized = true
				line = nil
			} else {
				line = append(line, content...)
			}
		}
		switch err {
		case nil:
			return line, oversized, nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			return line, oversized, nil
		default:
			return nil, false, err
		}
	}
}

func marshalBoundedLogEntry(entry storage.LogEntry, maxBytes int) ([]byte, storage.LogEntry, error) {
	if maxBytes <= 0 {
		return nil, storage.LogEntry{}, fmt.Errorf("maximum log line size must be positive")
	}
	fieldLimit := min(64<<10, max(16, maxBytes/8))
	for fieldLimit >= 16 {
		bounded := boundLogEntry(entry, fieldLimit)
		data, err := json.Marshal(&bounded)
		if err != nil {
			return nil, storage.LogEntry{}, err
		}
		if len(data) <= maxBytes {
			var stored storage.LogEntry
			if err := json.Unmarshal(data, &stored); err != nil {
				return nil, storage.LogEntry{}, err
			}
			return data, stored, nil
		}
		fieldLimit /= 2
	}
	minimal := storage.LogEntry{
		ID:         truncateUTF8(entry.ID, 16),
		Timestamp:  entry.Timestamp,
		TraceID:    truncateUTF8(entry.TraceID, 16),
		SiteID:     truncateUTF8(entry.SiteID, 16),
		StatusCode: entry.StatusCode,
		Action:     truncateUTF8(entry.Action, 16),
		Category:   truncateUTF8(entry.Category, 16),
		Severity:   truncateUTF8(entry.Severity, 16),
		Message:    truncatedLogValue,
		Latency:    entry.Latency,
		Metadata:   map[string]any{"file_sink_truncated": true},
	}
	data, err := json.Marshal(&minimal)
	if err != nil {
		return nil, storage.LogEntry{}, err
	}
	if len(data) > maxBytes {
		return nil, storage.LogEntry{}, fmt.Errorf("maximum log size %d is too small for a log record", maxBytes+1)
	}
	return data, minimal, nil
}

func boundLogEntry(entry storage.LogEntry, fieldLimit int) storage.LogEntry {
	identityLimit := min(4<<10, max(16, fieldLimit/4))
	entry.ID = truncateUTF8(entry.ID, identityLimit)
	entry.TraceID = truncateUTF8(entry.TraceID, identityLimit)
	entry.SiteID = truncateUTF8(entry.SiteID, identityLimit)
	entry.ClientIP = truncateUTF8(entry.ClientIP, identityLimit)
	entry.Method = truncateUTF8(entry.Method, identityLimit)
	entry.Action = truncateUTF8(entry.Action, identityLimit)
	entry.DetectorID = truncateUTF8(entry.DetectorID, identityLimit)
	entry.Category = truncateUTF8(entry.Category, identityLimit)
	entry.Severity = truncateUTF8(entry.Severity, identityLimit)
	entry.Country = truncateUTF8(entry.Country, identityLimit)
	entry.URI = truncateUTF8(entry.URI, fieldLimit)
	entry.Message = truncateUTF8(entry.Message, fieldLimit)
	entry.Payload = truncateUTF8(entry.Payload, fieldLimit)
	entry.UserAgent = truncateUTF8(entry.UserAgent, fieldLimit)
	if len(entry.Tags) > 32 {
		entry.Tags = entry.Tags[:32]
	}
	entry.Tags = append([]string(nil), entry.Tags...)
	for index := range entry.Tags {
		entry.Tags[index] = truncateUTF8(entry.Tags[index], min(1024, identityLimit))
	}
	metadataBudget := min(32<<10, fieldLimit*2)
	entry.Metadata = boundMetadata(entry.Metadata, &metadataBudget, 0)
	return entry
}

func boundMetadata(metadata map[string]any, budget *int, depth int) map[string]any {
	if len(metadata) == 0 || budget == nil || *budget <= 0 {
		return nil
	}
	out := make(map[string]any, min(len(metadata), 32)+1)
	count := 0
	for key, value := range metadata {
		if count >= 32 || *budget <= 0 {
			out["file_sink_truncated"] = true
			break
		}
		boundedKey := takeMetadataString(key, budget, 1024)
		if boundedKey == "" {
			boundedKey = truncatedLogValue
		}
		out[boundedKey] = boundMetadataValue(reflect.ValueOf(value), budget, depth+1)
		count++
	}
	return out
}

func boundMetadataValue(value reflect.Value, budget *int, depth int) any {
	if !value.IsValid() {
		return nil
	}
	if depth > 4 || budget == nil || *budget <= 0 {
		return truncatedLogValue
	}
	*budget = *budget - 1
	if value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil
		}
		return boundMetadataValue(value.Elem(), budget, depth+1)
	}
	if value.Type() == reflect.TypeOf(time.Time{}) && value.CanInterface() {
		return value.Interface()
	}
	switch value.Kind() {
	case reflect.String:
		return takeMetadataString(value.String(), budget, min(4096, *budget))
	case reflect.Bool:
		return value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return value.Uint()
	case reflect.Float32, reflect.Float64:
		number := value.Float()
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return truncatedLogValue
		}
		return number
	case reflect.Slice, reflect.Array:
		length := min(value.Len(), 32)
		out := make([]any, 0, length+1)
		for index := 0; index < length && *budget > 0; index++ {
			out = append(out, boundMetadataValue(value.Index(index), budget, depth+1))
		}
		if value.Len() > length {
			out = append(out, truncatedLogValue)
		}
		return out
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return truncatedLogValue
		}
		out := make(map[string]any, min(value.Len(), 32)+1)
		iterator := value.MapRange()
		count := 0
		for iterator.Next() && count < 32 && *budget > 0 {
			key := takeMetadataString(iterator.Key().String(), budget, 1024)
			out[key] = boundMetadataValue(iterator.Value(), budget, depth+1)
			count++
		}
		if value.Len() > count {
			out["file_sink_truncated"] = true
		}
		return out
	case reflect.Struct:
		typeInfo := value.Type()
		out := make(map[string]any, min(value.NumField(), 32))
		for index := 0; index < value.NumField() && len(out) < 32 && *budget > 0; index++ {
			fieldInfo := typeInfo.Field(index)
			field := value.Field(index)
			if fieldInfo.PkgPath != "" || !field.CanInterface() {
				continue
			}
			name := strings.Split(fieldInfo.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = fieldInfo.Name
			}
			name = takeMetadataString(name, budget, 1024)
			out[name] = boundMetadataValue(field, budget, depth+1)
		}
		return out
	default:
		return truncatedLogValue
	}
}

func takeMetadataString(value string, budget *int, limit int) string {
	if budget == nil || *budget <= 0 || limit <= 0 {
		return truncatedLogValue
	}
	limit = min(limit, *budget)
	bounded := truncateUTF8(value, limit)
	*budget -= min(*budget, len(bounded))
	return bounded
}

func truncateUTF8(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		if utf8.ValidString(value) {
			return value
		}
		return strings.ToValidUTF8(value, "?")
	}
	if limit <= len(truncatedLogValue) {
		return truncatedLogValue[:limit]
	}
	prefixLimit := limit - len(truncatedLogValue)
	for prefixLimit > 0 && !utf8.RuneStart(value[prefixLimit]) {
		prefixLimit--
	}
	prefix := strings.ToValidUTF8(value[:prefixLimit], "?")
	return prefix + truncatedLogValue
}

func matches(entry storage.LogEntry, filter storage.LogFilter) bool {
	if filter.ID != "" && logEntryKeyID(entry) != filter.ID {
		return false
	}
	if filter.SiteID != "" && entry.SiteID != filter.SiteID {
		return false
	}
	if filter.ClientIP != "" && entry.ClientIP != filter.ClientIP {
		return false
	}
	if filter.Category != "" && entry.Category != filter.Category {
		return false
	}
	if filter.Action != "" && entry.Action != filter.Action {
		return false
	}
	if filter.TraceID != "" && entry.TraceID != filter.TraceID {
		return false
	}
	if !filter.StartTime.IsZero() && entry.Timestamp.Before(filter.StartTime) {
		return false
	}
	if !filter.EndTime.IsZero() && entry.Timestamp.After(filter.EndTime) {
		return false
	}
	if !withinLogKeyset(entry, filter) {
		return false
	}
	if !matchesLogKind(entry, filter.Kind) {
		return false
	}
	if filter.Search != "" && !matchesLogSearch(entry, filter.Search) {
		return false
	}
	for _, tag := range filter.Tags {
		if !hasTag(entry.Tags, tag) {
			return false
		}
	}
	return true
}

func withinLogKeyset(entry storage.LogEntry, filter storage.LogFilter) bool {
	if !filter.WatermarkTime.IsZero() || filter.WatermarkID != "" {
		comparison := compareLogFilterKey(entry, filter.WatermarkTime, filter.WatermarkID)
		if filter.Ascending {
			if comparison <= 0 {
				return false
			}
		} else if comparison >= 0 {
			return false
		}
	}
	if (!filter.BeforeTime.IsZero() || filter.BeforeID != "") && compareLogFilterKey(entry, filter.BeforeTime, filter.BeforeID) >= 0 {
		return false
	}
	if (!filter.AfterTime.IsZero() || filter.AfterID != "") && compareLogFilterKey(entry, filter.AfterTime, filter.AfterID) <= 0 {
		return false
	}
	return true
}

func compareLogFilterKey(entry storage.LogEntry, timestamp time.Time, id string) int {
	if timestamp.IsZero() {
		entryID := logEntryKeyID(entry)
		if entryID < id {
			return -1
		}
		if entryID > id {
			return 1
		}
		return 0
	}
	// Without an ID the cursor covers the entire timestamp, including rows
	// whose ID (or fallback trace ID) sorts after the empty string.
	if id == "" {
		return entry.Timestamp.Compare(timestamp)
	}
	return compareLogEntryKey(entry, timestamp, id)
}

func compareLogEntries(left, right storage.LogEntry) int {
	return compareLogEntryKey(left, right.Timestamp, logEntryKeyID(right))
}

func compareLogEntryKey(entry storage.LogEntry, timestamp time.Time, id string) int {
	if entry.Timestamp.Before(timestamp) {
		return -1
	}
	if entry.Timestamp.After(timestamp) {
		return 1
	}
	entryID := logEntryKeyID(entry)
	if entryID < id {
		return -1
	}
	if entryID > id {
		return 1
	}
	return 0
}

func logEntryKeyID(entry storage.LogEntry) string {
	if entry.ID != "" {
		return entry.ID
	}
	return entry.TraceID
}

// File and Loki filter decoded rows here. Keep the other sinks' query
// predicates in sync so counts and page boundaries agree across backends.
func matchesLogKind(entry storage.LogEntry, kind string) bool {
	kind = strings.ToLower(strings.TrimSpace(kind))
	return kind == "" || kind == "all" || kind == logEntryKind(&entry)
}

func logEntryKind(entry *storage.LogEntry) string {
	if entry.IsOriginCapacityRejection() {
		return "access"
	}
	if entry.Category != "" || entry.DetectorID != "" || entry.Severity != "" ||
		entry.StatusCode == 403 || entry.StatusCode == 429 {
		return "security"
	}
	switch strings.ToLower(strings.TrimSpace(entry.Action)) {
	case "block", "challenge", "log", "monitor":
		return "security"
	case "", "pass", "cache_hit", "redirect":
		return "access"
	default:
		return ""
	}
}

func matchesLogSearch(entry storage.LogEntry, search string) bool {
	search = strings.ToLower(strings.TrimSpace(search))
	if search == "" {
		return true
	}
	fields := [...]string{
		logEntryKeyID(entry), entry.TraceID, entry.SiteID, entry.ClientIP, entry.Method,
		entry.URI, entry.Action, entry.DetectorID, entry.Category, entry.Severity,
		entry.Message, entry.Payload, entry.UserAgent, entry.Country,
	}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), search) {
			return true
		}
	}
	return false
}

func hasTag(tags []string, want string) bool {
	for _, tag := range tags {
		if strings.EqualFold(tag, want) {
			return true
		}
	}
	return false
}
