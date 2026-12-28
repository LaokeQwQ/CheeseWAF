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
	type neighbors struct{ beforeNumber, afterNumber, afterCommand bool }
	var required func(*syntax.Regexp, neighbors) coverageEvidence
	required = func(r *syntax.Regexp, around neighbors) coverageEvidence {
		switch r.Op {
		case syntax.OpLiteral:
			text := string(r.Rune)
			if text == ";" && around.afterCommand || text == "=" && around.beforeNumber && around.afterNumber {
				return coverageReady
			}
			return rawCoverageEvidence(text)
		case syntax.OpConcat:
			var bits coverageEvidence
			for i, sub := range r.Sub {
				// The suffix may begin (or the prefix end) with optional
				// spacing. Fold the farthest neighbors into the nearer ones.
				n := around
				for _, prev := range r.Sub[:i] {
					n.beforeNumber = coverageEdgeMatches(prev, false, coverageNumberEdge, n.beforeNumber)
				}
				for j := len(r.Sub) - 1; j > i; j-- {
					n.afterNumber = coverageEdgeMatches(r.Sub[j], true, coverageNumberStart, n.afterNumber)
					n.afterCommand = coverageEdgeMatches(r.Sub[j], true, coverageCommandStart, n.afterCommand)
				}
				bits |= required(sub, n)
			}
			return bits
		case syntax.OpAlternate:
			bits := coverageReady
			for _, sub := range r.Sub {
				bits &= required(sub, around)
			}
			return bits
		case syntax.OpCapture:
			return required(r.Sub[0], around)
		case syntax.OpPlus:
			return required(r.Sub[0], neighbors{})
		case syntax.OpRepeat:
			if r.Min > 0 {
				return required(r.Sub[0], neighbors{})
			}
		}
		return 0
	}
	if required(re, neighbors{}) != coverageReady {
		if re.Op == syntax.OpAlternate {
			for _, sub := range re.Sub {
				if required(sub, neighbors{}) != coverageReady {
					t.Errorf("insufficient evidence for %v", sub)
				}
			}
		}
		t.Fatal("not every coverage anchor requires both bits")
	}
}

// coverageEdgeMatches reports whether every possible first (or last) byte passes ok.
// If the expression can be empty we must also prove the adjacent context.
// An unsupported construct, or RuneError with its many possible byte
// encodings, cannot establish a necessary byte condition.
func coverageEdgeMatches(r *syntax.Regexp, first bool, ok func(byte) bool, empty bool) bool {
	accept := func(c rune) bool {
		if c == utf8.RuneError {
			return false
		}
		s := string(c)
		if first {
			return ok(s[0])
		}
		return ok(s[len(s)-1])
	}
	switch r.Op {
	case syntax.OpLiteral:
		c := r.Rune[0]
		if !first {
			c = r.Rune[len(r.Rune)-1]
		}
		for f := c; ; {
			if !accept(f) {
				return false
			}
			f = unicode.SimpleFold(f)
			if r.Flags&syntax.FoldCase == 0 || f == c {
				return true
			}
		}
	case syntax.OpCharClass:
		for i := 0; i < len(r.Rune); i += 2 {
			for c := r.Rune[i]; c <= r.Rune[i+1]; c++ {
				if !accept(c) {
					return false
				}
			}
		}
		return true
	case syntax.OpConcat:
		for i := range r.Sub {
			j := i
			if first {
				j = len(r.Sub) - 1 - i
			}
			empty = coverageEdgeMatches(r.Sub[j], first, ok, empty)
		}
		return empty
	case syntax.OpAlternate:
		for _, sub := range r.Sub {
			if !coverageEdgeMatches(sub, first, ok, empty) {
				return false
			}
		}
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return coverageEdgeMatches(r.Sub[0], first, ok, empty)
	case syntax.OpQuest, syntax.OpStar:
		return empty && coverageEdgeMatches(r.Sub[0], first, ok, empty)
	case syntax.OpRepeat:
		return (r.Min > 0 || empty) && coverageEdgeMatches(r.Sub[0], first, ok, empty)
	}
	return false
}

func TestRawCoverageHintCombinations(t *testing.T) {
	// Hints may span literals and may occur in either order. Prove that
	// splitting any of these values cannot add a bit not present in the
	// complete value, which the concatenation check relies on.
	for _, tc := range []struct {
		want   coverageEvidence
		values []string
	}{
		{0, []string{"inventory/stock/123", "item-123", "version.89", "color=green", "id=42", "7=green", "name;", ";\xaa", "=", "7="}},
		{coverageWord, []string{"order-123", "team-group", "documentation-1", "Java", "product.data", "fromYou", "table_3", "union2", "when"}},
		{coverageCompanion, []string{"ca-123", "standby-", "name:tea", "picker.7"}},
		{coverageReady, []string{"ORDER-by-category", "DOC-picker.7", "1=2", "2=%20", ";a", ";\n", ";ſ", "1\f=\t7", "By: group", "catalog-when", "java:tea", "file.env", "drop tablecloth", "Order:123"}},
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

func TestCoverageOperatorNeighbors(t *testing.T) {
	check := func(raw []byte, want bool) {
		if mayHaveRawCoverage(raw) != want || mayHaveRawCoverage(string(raw)) != want {
			t.Fatalf("hint for %x: want %t", raw, want)
		}
	}
	// A single-byte hint elsewhere is independently sufficient.
	var solo [256]bool
	for i := range solo {
		solo[i] = mayHaveRawCoverage([]byte{byte(i)})
	}
	for i := range 256 {
		b := byte(i)
		check([]byte{';', b}, solo[i] || coverageCommandStart(b))
		for j := range 256 {
			check([]byte{b, '=', byte(j)}, solo[i] || solo[j] || coverageNumberEdge(b) && coverageNumberStart(byte(j)))
		}
	}
}
