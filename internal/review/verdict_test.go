package review

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
)

func TestFormatVerdictBoundsEncodedJSON(t *testing.T) {
	if got := formatVerdict(nil); got != "" {
		t.Fatalf("nil analysis produced %q", got)
	}
	for _, tc := range []struct {
		name, summary string
	}{
		{"short", "  日常检查  "},
		{"ASCII", strings.Repeat("a", 3000)},
		{"multibyte", strings.Repeat("观察🙂", 500)},
		{"escaped", strings.Repeat("<>&\"\\\n\u2028", 200)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := ai.AttackAnalysis{
				Risk: " medium ", Summary: tc.summary, AIUsed: true,
				PromptInjectionSuspected: true, PromptInjectionSignals: []string{"signal-a", "signal-b"},
			}
			raw := formatVerdict(&input)
			if len(raw) > 2000 || !utf8.ValidString(raw) {
				t.Fatalf("invalid stored verdict: bytes=%d valid UTF-8=%v", len(raw), utf8.ValidString(raw))
			}
			var got ai.AttackAnalysis
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatal(err)
			}
			if !got.AIUsed || !got.PromptInjectionSuspected || got.Risk != "medium" || !slices.Equal(got.PromptInjectionSignals, input.PromptInjectionSignals) {
				t.Fatalf("lost verdict metadata: %+v", got)
			}
			want := strings.TrimSpace(tc.summary)
			if got.Summary == "" || !strings.HasPrefix(want, got.Summary) {
				t.Fatalf("summary is not a complete-rune prefix: %q", got.Summary)
			}
			if got.Summary != want {
				next, _ := utf8.DecodeRuneInString(want[len(got.Summary):])
				encoded, _ := json.Marshal(string(next))
				if len(raw)+len(encoded)-2 <= 2000 {
					t.Fatalf("summary was truncated too early: %d bytes", len(raw))
				}
			}
		})
	}
}

func TestFormatVerdictBoundsOversizedMetadata(t *testing.T) {
	input := &ai.AttackAnalysis{
		Risk: "low", Summary: "complete", AIUsed: true, PromptInjectionSuspected: true,
		PromptInjectionSignals: []string{strings.Repeat("large field", 300)},
	}
	raw := formatVerdict(input)
	var got ai.AttackAnalysis
	if err := json.Unmarshal([]byte(raw), &got); err != nil || len(raw) > 2000 || got.Risk != "low" || !got.AIUsed || !got.PromptInjectionSuspected || got.Summary != "complete" {
		t.Fatalf("unexpected fallback: bytes=%d decoded=%+v error=%v", len(raw), got, err)
	}
}
