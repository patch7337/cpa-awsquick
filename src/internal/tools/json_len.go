package tools

import "unicode/utf8"

// JSONEncodedLen returns the byte length of s once serialized as a JSON string value by Go's
// standard encoding/json.Marshal (including quotes and escapes for `"`, `\`, control chars,
// `<`, `>`, `&` and U+2028/U+2029), and never underestimates it. For valid UTF-8 input the
// result is exact. Each invalid UTF-8 byte is counted as the 6-byte escape `\ufffd`: Go 1.26
// toolchains emit that form while Go 1.27 emits the raw 3-byte U+FFFD rune, and callers only
// compare the result against a budget, so the larger of the two is the safe toolchain-independent
// choice. Returns 0 for the empty string.
func JSONEncodedLen(s string) int {
	if s == "" {
		return 0
	}
	n := 2 // surrounding quotes
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' || c == '\b' || c == '\f':
				n += 2
			case c == '<' || c == '>' || c == '&' || c < 0x20:
				n += 6 // 6-byte unicode escape
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			n += 6 // `\ufffd`: see the doc comment for why the escape form is counted
		case r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

// jsonWireLen is the number of bytes s contributes inside an already-quoted JSON string value.
func jsonWireLen(s string) int {
	if s == "" {
		return 0
	}
	return JSONEncodedLen(s) - 2
}
