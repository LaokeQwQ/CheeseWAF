package semantic

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Validate the ranking optimization only. No live requests and no input bytes emitted.
func TestLocalRankingParity(t *testing.T) {
	if fmt.Sprintf("%x", sha256.Sum256([]byte(rawCoverageSignal.String()))) != "300c58cb04a623c17244ed7d42fe73fa6ae0759cde12198016b1b5f3f1878906" {
		t.Fatal("expression drift")
	}
	var count, calls, rawBytes, matched, saved int
	check := func(v string) {
		calls++
		rawBytes += len(v)
		first := mayHaveRawCoverage(v)
		if first != mayHaveRawCoverage([]byte(v)) {
			t.Fatalf("byte/text hint difference at field %d", calls)
		}
		ref := rawCoverageSignal.MatchString(v)
		if ref {
			matched++
		}
		if !first && ref {
			t.Fatalf("ranking disagreement at field %d", calls)
		}
		if !first {
			saved++
		}
	}
	reader, closeReader := openWAF2026Controls(t)
	defer closeReader()
	decoder := json.NewDecoder(reader)
	for {
		var row waf2026Control
		err := decoder.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		count++
		check(row.Target)
		if row.BodyEncoding == "base64" {
			b, e := base64.StdEncoding.DecodeString(row.Body)
			if e != nil {
				t.Fatal(e)
			}
			check(string(b))
		} else {
			check(row.Body)
		}
		if row.WSMessage != nil {
			check(*row.WSMessage)
		}
		for k, v := range row.Headers {
			check(k)
			check(v)
		}
	}
	if count != 12000 {
		t.Fatalf("count %d", count)
	}
	fmt.Printf("NEGATIVE_FIELDS controls=%d calls=%d bytes=%d ranking_matches=%d skipped=%d\n", count, calls, rawBytes, matched, saved)
	// Delimiter and encoding variations of benign fields.
	for i := range 256 {
		for _, s := range []string{";", "=", "region=", "=5", "notes;", ";Blue", "note;ſ", "data:", "Tea", "order-", "bar|", "7="} {
			check(s + string([]byte{byte(i)}))
			check(string([]byte{byte(i)}) + s)
		}
	}
	for _, v := range []string{"catalog;Blue", "row=seven", "code=42", "post;today", "size 1=2", "catalog:42"} {
		check(strings.Repeat(v, 4096))
	}
	fmt.Printf("ALL_FIELDS calls=%d bytes=%d ranking_matches=%d skipped=%d\n", calls, rawBytes, matched, saved)
}
