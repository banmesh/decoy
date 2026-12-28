package util

import "unicode/utf8"

func Clip(s string) string {
	return ClipN(s, 512)
}

// clipN truncates s to at most n bytes without splitting a UTF-8 rune.
func ClipN(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	// back up to a rune boundary
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
