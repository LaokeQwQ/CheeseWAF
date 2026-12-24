package semantic

import (
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Each literal must be matched by the byte filter under every Unicode
// simple fold allowed by the regexp. In particular a character that also
// folds to a non-ASCII rune is not suitable for an ASCII-only hint.
func TestRawCoverageHints(t *testing.T) {
	for key, hints := range rawCoverageHints {
		for _, hint := range hints {
			if hint == "" || int(hint[0]) != key || strings.ToLower(hint) != hint {
				t.Fatalf("unexpected hint %q at index %d", hint, key)
			}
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
				if !mayHaveRawCoverage(value) || !mayHaveRawCoverage([]byte(value)) {
					t.Errorf("missed hint in %q", value)
				}
			}
		}
	}

	// Prove the necessary condition on all alternatives, not just examples.
	// Optional terms, character classes and unfamiliar operations cannot
	// justify skipping a scan. Update hints or remove the optimization when
	// a new pattern cannot be proved here.
	re, err := syntax.Parse(rawCoverageSignal.String(), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	var required func(*syntax.Regexp) bool
	required = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpLiteral:
			return mayHaveRawCoverage(string(r.Rune))
		case syntax.OpConcat:
			for _, sub := range r.Sub {
				if required(sub) {
					return true
				}
			}
		case syntax.OpAlternate:
			for _, sub := range r.Sub {
				if !required(sub) {
					return false
				}
			}
			return true
		case syntax.OpCapture, syntax.OpPlus:
			return required(r.Sub[0])
		case syntax.OpRepeat:
			return r.Min > 0 && required(r.Sub[0])
		}
		return false
	}
	if !required(re) {
		if re.Op == syntax.OpAlternate {
			for _, sub := range re.Sub {
				if !required(sub) {
					t.Errorf("no required hint for %v", sub)
				}
			}
		}
		t.Fatal("not every coverage anchor requires a hint")
	}
}

func TestRawCoverageHintBoundaries(t *testing.T) {
	for _, value := range []string{"", "tea", "item.123.456", "size:XL", "edition-7", "商品-028", "item-123", "about the trip", "informal", "unio", "0", "whe", "-confi"} {
		if mayHaveRawCoverage(value) || mayHaveRawCoverage([]byte(value)) || rawCoverageSignal.MatchString(value) {
			t.Errorf("unexpected coverage hint for %q", value)
		}
	}
}
