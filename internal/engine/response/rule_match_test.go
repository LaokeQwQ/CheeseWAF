package response

import (
	"regexp"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

// A prefix may only reject a non-match. Preserve regexp.Match's behaviour
// for folding, mixed case, alternate starts, empty matches and non-UTF-8.
func TestInspectionRuleMatchesRegexp(t *testing.T) {
	samples := []string{"", "TEA", "cofFee", "milk", "tool", "book", "boo\u212a", "ſale", "sales", "green tea", "抹茶", "\xffCOFFEE", "coffee\000menu"}
	for _, pattern := range []string{"(?i)coffee", "(?i)coffee.*menu", "(?i)(coffee|tea)", "(?i)cof(fee)?", "(?i)coffee|milk", "(?i)tee|", "(?i)booK", "(?i)sale", "(?i)tea[0-9]*", "(?i)^green", "(?i)抹茶", "(?i)tool(?-i:box)", "tea", "(?i:mil)k", "[Aa]pple", "(?i)[a-z]+", "(?i)coff(e|a)e"} {
		re := regexp.MustCompile(pattern)
		in, err := New(config.ResponseInspectionConfig{Enabled: true, SensitivePatterns: []string{pattern}})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range samples {
			for _, pad := range []int{0, 63, 256} {
				for _, s := range []string{strings.Repeat(".", pad) + v, v + strings.Repeat(".", pad)} {
					raw := []byte(s)
					if got, want := in.Inspect(raw) != nil, re.Match(raw); got != want {
						t.Fatalf("%q on %q pad=%d: match=%v, want %v", pattern, v, pad, got, want)
					}
				}
			}
		}
	}
}

func TestInspectionRuleOrder(t *testing.T) {
	in, err := New(config.ResponseInspectionConfig{Enabled: true, SensitivePatterns: []string{"(?i)coffee", "(?i)tea"}})
	if err != nil {
		t.Fatal(err)
	}
	if hit := in.Inspect([]byte(strings.Repeat("tea ", 100) + "CoFfEe")); hit == nil || hit.Pattern != "(?i)coffee" {
		t.Fatalf("first rule should win, got %+v", hit)
	}
}
