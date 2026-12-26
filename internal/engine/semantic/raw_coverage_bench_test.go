package semantic

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

var rawCoverageBenchmarkMatches int

// BenchmarkRawCoverageControlCorpus compares the safe byte prefilter plus the
// ranking regexp with running the regexp over every field. Each operation is
// one pass over the checked-in WAF 2026 normal-control corpus.
func BenchmarkRawCoverageControlCorpus(b *testing.B) {
	fields, totalBytes := loadRawCoverageBenchmarkFields(b)
	for _, mode := range []struct {
		name string
		hint bool
	}{
		{name: "regexp"},
		{name: "prefilter_then_regexp", hint: true},
	} {
		b.Run(mode.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(totalBytes))
			b.ResetTimer()
			matches := 0
			for i := 0; i < b.N; i++ {
				matches = 0
				for _, field := range fields {
					if mode.hint && !mayHaveRawCoverage(field) {
						continue
					}
					if rawCoverageSignal.MatchString(field) {
						matches++
					}
				}
			}
			rawCoverageBenchmarkMatches = matches
		})
	}
}

func loadRawCoverageBenchmarkFields(b *testing.B) ([]string, int) {
	b.Helper()
	file, err := os.Open(filepath.Join("testdata", "waf2026_normal_controls.jsonl.gz"))
	if err != nil {
		b.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		b.Fatal(err)
	}
	defer reader.Close()
	fields := make([]string, 0, 30000)
	totalBytes := 0
	appendField := func(value string) {
		fields = append(fields, value)
		totalBytes += len(value)
	}
	decoder := json.NewDecoder(reader)
	for {
		var row waf2026Control
		if err := decoder.Decode(&row); err != nil {
			if err == io.EOF {
				break
			}
			b.Fatal(err)
		}
		appendField(row.Target)
		body := row.Body
		if row.BodyEncoding == "base64" {
			decoded, err := base64.StdEncoding.DecodeString(body)
			if err != nil {
				b.Fatal(err)
			}
			body = string(decoded)
		}
		appendField(body)
		if row.WSMessage != nil {
			appendField(*row.WSMessage)
		}
		for key, value := range row.Headers {
			appendField(key)
			appendField(value)
		}
	}
	if len(fields) == 0 || totalBytes == 0 {
		b.Fatal("WAF 2026 controls benchmark fixture is empty")
	}
	return fields, totalBytes
}
