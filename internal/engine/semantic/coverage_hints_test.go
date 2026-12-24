package semantic

import (
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The masks describe necessary evidence, not whether a value matches.
// A concatenation guarantees the union of required masks; alternatives
// guarantee only their intersection. Optional and unfamiliar operations
// contribute nothing. The precheck is monotone under concatenation.
func TestRawCoverageHints(t *testing.T) {
	for key, hints := range rawCoverageHints {
		for _, h := range hints {
			hint := h.text
			if hint == "" || int(hint[0]) != key || strings.ToLower(hint) != hint ||
				h.evidence == 0 || h.evidence&^coverageReady != 0 {
				t.Fatalf("unexpected hint %v at index %d", h, key)
			}
			// If any rune can fold out of ASCII, a byte mask cannot
			// prove a necessary condition for case-insensitive matching.
			for _, first := range hint {
				for c := first; ; {
					if c >= utf8.RuneSelf || rune(coverageLower(byte(c))) != first {
						t.Fatalf("hint %q has unsupported fold %U", hint, c)
					}
					c = unicode.SimpleFold(c)
					if c == first {
						break
					}
				}
			}
			for _, value := range []string{hint, "123" + strings.ToUpper(hint), "商品" + hint + "42"} {
				if rawCoverageEvidence(value)&h.evidence != h.evidence ||
					rawCoverageEvidence([]byte(value))&h.evidence != h.evidence {
					t.Errorf("missed %q in %q", hint, value)
				}
			}
		}
	}

	re, err := syntax.Parse(rawCoverageSignal.String(), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	var required func(*syntax.Regexp) coverageEvidence
	required = func(r *syntax.Regexp) coverageEvidence {
		switch r.Op {
		case syntax.OpLiteral:
			return rawCoverageEvidence(string(r.Rune))
		case syntax.OpConcat:
			var bits coverageEvidence
			for _, sub := range r.Sub {
				bits |= required(sub)
			}
			return bits
		case syntax.OpAlternate:
			bits := coverageReady
			for _, sub := range r.Sub {
				bits &= required(sub)
			}
			return bits
		case syntax.OpCapture, syntax.OpPlus:
			return required(r.Sub[0])
		case syntax.OpRepeat:
			if r.Min > 0 {
				return required(r.Sub[0])
			}
		}
		return 0
	}
	if required(re) != coverageReady {
		if re.Op == syntax.OpAlternate {
			for _, sub := range re.Sub {
				if required(sub) != coverageReady {
					t.Errorf("insufficient evidence for %v", sub)
				}
			}
		}
		t.Fatal("not every coverage anchor requires both bits")
	}
}

func TestRawCoverageHintCombinations(t *testing.T) {
	// Hints may span literals and may occur in either order. Prove that
	// splitting any of these values cannot add a bit not present in the
	// complete value, which the concatenation check relies on.
	for _, tc := range []struct {
		want   coverageEvidence
		values []string
	}{
		{0, []string{"inventory/stock/123", "item-123", "version.89"}},
		{coverageWord, []string{"order-123", "team-group", "documentation-1", "Java", "product.data", "fromYou", "table_3", "union2", "when"}},
		{coverageCompanion, []string{"ca-123", "standby-", "name:tea", "picker.7"}},
		{coverageReady, []string{"ORDER-by-category", "DOC-picker.7", "color=green", "By: group", "catalog-when", "java:tea", "file.env", "drop tablecloth", "Order:123"}},
	} {
		for _, value := range tc.values {
			got := rawCoverageEvidence(value)
			if got != tc.want || got != rawCoverageEvidence([]byte(value)) {
				t.Errorf("%q: got %b; want %b", value, got, tc.want)
			}
			if got != coverageReady && rawCoverageSignal.MatchString(value) {
				t.Errorf("missing ranking evidence in %q", value)
			}
			for i := 0; i <= len(value); i++ {
				parts := rawCoverageEvidence(value[:i]) | rawCoverageEvidence(value[i:])
				if got&parts != parts {
					t.Errorf("split %q at %d: got %b, want at least %b", value, i, got, parts)
				}
			}
		}
	}
}

func TestRawCoverageHintBoundaries(t *testing.T) {
	for _, value := range []string{"", "tea", "item.123.456", "size:XL", "edition-7", "商品-028", "item-123", "about the trip", "informal", "unio", "0", "whe", "-confi"} {
		if mayHaveRawCoverage(value) || mayHaveRawCoverage([]byte(value)) || rawCoverageSignal.MatchString(value) {
			t.Errorf("unexpected coverage hint for %q", value)
		}
	}
}
