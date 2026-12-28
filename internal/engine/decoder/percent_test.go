package decoder

import "testing"

func TestDecodePercentLayer(t *testing.T) {
	for _, tc := range []struct{ in, out string }{
		{"one+two", "one+two"}, {"%41%42+%43", "AB+C"}, {"%xx%2Fa%", "%xx/a%"}, {"%2525", "%25"}, {"%ad", "\xad"}, {"%00", "\x00"}, {"%", "%"}, {"%fG", "%fG"}, {"%%61", "%a"},
	} {
		got, changed := DecodePercentLayer(tc.in)
		if got != tc.out || changed != (tc.in != tc.out) {
			t.Errorf("DecodePercentLayer(%q) = %q, %v; want %q", tc.in, got, changed, tc.out)
		}
	}
}
