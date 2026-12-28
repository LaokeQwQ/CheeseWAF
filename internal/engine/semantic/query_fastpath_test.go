package semantic

import (
	"net/url"
	"reflect"
	"testing"
)

func TestParseSimpleQueryMatchesURLQueryForOrdinaryInputs(t *testing.T) {
	cases := []string{
		"q=wireless+headphones&sort=price",
		"id=42&id=43&mode=compact",
		"term=union%20select%20username&limit=10",
		"flag&empty=",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			want := url.Values{}
			for key, values := range mustParseQuery(t, raw) {
				want[key] = append([]string(nil), values...)
			}
			pairs, ok := parseSimpleQuery(raw, make([]simpleQueryPair, 0, maxSimpleQueryPairs))
			if !ok {
				t.Fatalf("ordinary query did not use fast path: %q", raw)
			}
			got := url.Values{}
			for _, pair := range pairs {
				got.Add(pair.key, pair.value)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("fast query=%v, url.Query=%v", got, want)
			}
		})
	}
}

func TestParseSimpleQueryFallsBackForComplexSeparators(t *testing.T) {
	for _, raw := range []string{"cmd=cat;/etc/passwd", "a=1&&b=2", "x=$(id)", "bad=%zz"} {
		if _, ok := parseSimpleQuery(raw, make([]simpleQueryPair, 0, maxSimpleQueryPairs)); ok {
			t.Fatalf("complex query incorrectly used fast path: %q", raw)
		}
	}
}

func mustParseQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	values, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatalf("parse query %q: %v", raw, err)
	}
	return values
}
