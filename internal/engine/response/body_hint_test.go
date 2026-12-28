package response

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

func TestInspectionLengthHintOnlySizesBuffers(t *testing.T) {
	in, err := New(config.ResponseInspectionConfig{Enabled: true, MaxBodyBytes: 4096, SensitivePatterns: []string{"end-marker"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		declared   int64
		size       int
		incomplete bool
	}{
		{"short", 16, 97, false},
		{"long", 256, 48, false},
		{"unknown", -1, 64, false},
		{"zero", 0, 200, false},
		{"exact", 4096, 4096, false},
		{"over-limit", 52, 4097, true},
		{"huge-declaration", 1 << 62, 19, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := inspectionMemory.Load()
			data := strings.Repeat("a", tc.size-len("end-marker")) + "end-marker"
			resp := &http.Response{Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data)), ContentLength: tc.declared}
			finding, err := in.InspectHTTP(resp)
			if err != nil || finding == nil || finding.Incomplete != tc.incomplete {
				t.Fatalf("finding=%+v err=%v", finding, err)
			}
			if !tc.incomplete && (finding.Pattern != "end-marker" || resp.ContentLength != int64(tc.size)) {
				t.Fatalf("unexpected match or size: %+v, %d", finding, resp.ContentLength)
			}
			if tc.incomplete && finding.Reason != "size_limit" {
				t.Fatalf("unexpected incomplete finding %+v", finding)
			}
			replay, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || !bytes.Equal(replay, []byte(data)) {
				t.Fatalf("replay len=%d, err=%v", len(replay), err)
			}
			if inspectionMemory.Load() != before {
				t.Fatal("leaked inspection reservation")
			}
		})
	}
}

func TestInspectionSmallKnownBodyFitsAvailableMemory(t *testing.T) {
	// A 1 KiB wire body fits the remaining 2 KiB. The inspector must not
	// reserve a full 32 KiB transfer chunk before consulting the size hint.
	const available = 2048
	data := strings.Repeat("x", 1024)
	reserved := int64(maxInspectionMemory - available)
	before := inspectionMemory.Add(reserved)
	defer inspectionMemory.Add(-reserved)
	in, err := New(config.ResponseInspectionConfig{Enabled: true, MaxBodyBytes: 1 << 20, SensitivePatterns: []string{"xxx"}})
	if err != nil {
		t.Fatal(err)
	}
	resp := &http.Response{Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data)), ContentLength: int64(len(data))}
	finding, err := in.InspectHTTP(resp)
	defer resp.Body.Close()
	if err != nil || finding == nil || finding.Pattern != "xxx" || finding.Incomplete {
		t.Fatalf("small response not inspected: finding=%+v err=%v", finding, err)
	}
	if inspectionMemory.Load() != before {
		t.Fatal("leaked inspection reservation")
	}
}

type inspectionFinalRead struct{ *strings.Reader }

func (r inspectionFinalRead) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if err == nil && r.Len() == 0 {
		err = io.EOF
	}
	return n, err
}

func TestInspectionHintAtExactBudget(t *testing.T) {
	for _, size := range []int64{1024, 32 << 10, 64 << 10} {
		available := size
		if size > 32<<10 {
			available += 32 << 10
		} // charge the old allocation during growth
		other := maxInspectionMemory - available
		start := inspectionMemory.Add(other)
		r := &inspectionReservation{}
		data := strings.Repeat("k", int(size))
		got, err := readInspectionBytes(inspectionFinalRead{strings.NewReader(data)}, 1<<20, size, r)
		r.release(r.held)
		used := inspectionMemory.Load()
		inspectionMemory.Add(-other)
		if err != nil || string(got) != data || start != used {
			t.Fatalf("size %d: bytes=%d err=%v budget delta=%d", size, len(got), err, used-start)
		}
	}
}

func TestInspectionHintProbePreservesReplayOnExhaustion(t *testing.T) {
	const size = 1024
	in, err := New(config.ResponseInspectionConfig{Enabled: true, MaxBodyBytes: 1 << 20, SensitivePatterns: []string{"end-marker"}})
	if err != nil {
		t.Fatal(err)
	}
	other := int64(maxInspectionMemory - size)
	start := inspectionMemory.Add(other)
	defer inspectionMemory.Add(-other)
	for _, suffix := range []string{"", "!", "more catalog items"} {
		data := strings.Repeat("k", size-len("end-marker")) + "end-marker" + suffix
		resp := &http.Response{Header: make(http.Header), ContentLength: size, Body: io.NopCloser(strings.NewReader(data))}
		f, err := in.InspectHTTP(resp)
		if err != nil || f == nil || (suffix == "" && (f.Incomplete || f.Pattern != "end-marker")) || (suffix != "" && (!f.Incomplete || f.Reason != "memory_budget")) {
			t.Fatalf("suffix=%q: finding=%+v err=%v", suffix, f, err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(got) != data || inspectionMemory.Load() != start {
			t.Fatalf("suffix=%q replay=%d err=%v", suffix, len(got), err)
		}
	}
}
