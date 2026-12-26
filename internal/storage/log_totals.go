package storage

import (
	"context"
	"errors"
)

// LogTotals describes one sink's default monitoring window.
type LogTotals struct {
	Requests, Blocked, Challenges int64
}

// LogTotalsReader is optional. Composite sinks must choose one source for the
// entire group, not fill missing fields with counts from another backend.
type LogTotalsReader interface {
	LogTotals(context.Context) (LogTotals, bool, error)
}

// LogCounter supports exact counts for individual filters when available.
type LogCounter interface {
	Count(context.Context, LogFilter) (int64, bool, error)
}

// ReadLogTotals prefers a grouped read. Never retry individual counts when
// that read fails: a composite sink might switch sources on each Count.
func ReadLogTotals(ctx context.Context, sink LogSink) (LogTotals, bool, error) {
	if err := ctx.Err(); err != nil {
		return LogTotals{}, false, err
	}
	if reader, ok := sink.(LogTotalsReader); ok {
		totals, supported, err := reader.LogTotals(ctx)
		if err != nil || !supported {
			return LogTotals{}, false, err
		}
		return checkedLogTotals(totals)
	}
	counter, ok := sink.(LogCounter)
	if !ok {
		return LogTotals{}, false, nil
	}
	return CountLogTotals(ctx, counter, LogFilter{})
}

// CountLogTotals reads a single backend with the same filter for each count.
// Callers with a relative time window should pin it before counting.
func CountLogTotals(ctx context.Context, counter LogCounter, filter LogFilter) (LogTotals, bool, error) {
	var totals LogTotals
	for _, field := range []struct {
		action string
		value  *int64
	}{
		{"", &totals.Requests},
		{"block", &totals.Blocked},
		{"challenge", &totals.Challenges},
	} {
		if err := ctx.Err(); err != nil {
			return LogTotals{}, false, err
		}
		filter.Action = field.action
		count, supported, err := counter.Count(ctx, filter)
		if err != nil || !supported {
			return LogTotals{}, false, err
		}
		*field.value = count
	}
	return checkedLogTotals(totals)
}

func checkedLogTotals(t LogTotals) (LogTotals, bool, error) {
	// Subtract only after checking signs so even MaxInt64 counts are safe.
	if t.Requests < 0 || t.Blocked < 0 || t.Challenges < 0 || t.Blocked > t.Requests-t.Challenges {
		return LogTotals{}, false, errors.New("inconsistent log totals")
	}
	return t, true, nil
}
