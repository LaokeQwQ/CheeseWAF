package decoder

import "strings"

// DecodePercentLayer decodes valid percent escapes once without treating +
// as a space or dropping adjacent malformed escapes. The caller bounds the
// input and layer count for the request component being inspected.
func DecodePercentLayer(source string) (string, bool) {
	var out strings.Builder
	start := 0
	for i := strings.IndexByte(source, '%'); i >= 0 && i+2 < len(source); {
		hi, hOK := hexNibble(source[i+1])
		lo, lOK := hexNibble(source[i+2])
		if hOK && lOK {
			if start == 0 {
				out.Grow(len(source))
			}
			out.WriteString(source[start:i])
			out.WriteByte(hi<<4 | lo)
			i += 3
			start = i
		} else {
			i++
		}
		next := strings.IndexByte(source[i:], '%')
		if next < 0 {
			break
		}
		i += next
	}
	if start == 0 {
		return source, false
	}
	out.WriteString(source[start:])
	return out.String(), true
}

func hexNibble(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}
