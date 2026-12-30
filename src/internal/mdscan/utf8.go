package mdscan

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SplitCompleteUTF8 splits b into a prefix containing only complete UTF-8 sequences
// (plus any already-complete invalid bytes) and a trailing slice of 0..3 bytes that
// form the start of an incomplete multibyte UTF-8 sequence.
func SplitCompleteUTF8(b []byte) (valid, tail []byte) {
	if len(b) == 0 {
		return b, nil
	}
	maxCheck := 3
	if len(b) < maxCheck {
		maxCheck = len(b)
	}
	for back := 1; back <= maxCheck; back++ {
		i := len(b) - back
		lead := b[i]
		// Valid UTF-8 multibyte starter bytes are in [0xC2, 0xF4].
		if lead >= 0xC2 && lead <= 0xF4 {
			if !utf8.FullRune(b[i:]) {
				allCont := true
				for j := i + 1; j < len(b); j++ {
					if (b[j] & 0xC0) != 0x80 {
						allCont = false
						break
					}
				}
				if allCont {
					return b[:i], b[i:]
				}
			}
			// A complete rune (or broken sequence) was found; do not look further back.
			return b, nil
		}
		if (lead & 0xC0) != 0x80 {
			// ASCII or invalid non-continuation byte ends any possible incomplete sequence.
			return b, nil
		}
	}
	return b, nil
}

// SplitCompleteUTF8String splits s into a complete prefix and an incomplete trailing
// multibyte UTF-8 sequence of 0..3 bytes.
func SplitCompleteUTF8String(s string) (valid, tail string) {
	if len(s) == 0 {
		return s, ""
	}
	maxCheck := 3
	if len(s) < maxCheck {
		maxCheck = len(s)
	}
	for back := 1; back <= maxCheck; back++ {
		i := len(s) - back
		lead := s[i]
		if lead >= 0xC2 && lead <= 0xF4 {
			if !utf8.FullRuneInString(s[i:]) {
				allCont := true
				for j := i + 1; j < len(s); j++ {
					if (s[j] & 0xC0) != 0x80 {
						allCont = false
						break
					}
				}
				if allCont {
					return s[:i], s[i:]
				}
			}
			return s, ""
		}
		if (lead & 0xC0) != 0x80 {
			return s, ""
		}
	}
	return s, ""
}

// FoldLowerWithByteMap converts s to lowercase using full Unicode rune lowercasing
// (supporting length-changing folds like İ -> i, ẞ -> ß, K -> k) and returns a mapping
// lowerToOrig of length len(lower)+1 where lowerToOrig[j] is the byte offset in s that
// starts the rune producing lower[j], and lowerToOrig[len(lower)] == len(s).
func FoldLowerWithByteMap(s string) (lower string, lowerToOrig []int) {
	if len(s) == 0 {
		return "", []int{0}
	}
	var sb strings.Builder
	sb.Grow(len(s))
	mapping := make([]int, 0, len(s)+1)

	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			lb := b
			if lb >= 'A' && lb <= 'Z' {
				lb += 'a' - 'A'
			}
			sb.WriteByte(lb)
			mapping = append(mapping, i)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			sb.WriteByte(b)
			mapping = append(mapping, i)
			i++
			continue
		}
		lr := unicode.ToLower(r)
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], lr)
		sb.Write(buf[:n])
		for k := 0; k < n; k++ {
			mapping = append(mapping, i)
		}
		i += size
	}
	mapping = append(mapping, len(s))
	return sb.String(), mapping
}

// FoldLower returns the full Unicode lowercase string matching FoldLowerWithByteMap.
func FoldLower(s string) string {
	lower, _ := FoldLowerWithByteMap(s)
	return lower
}
