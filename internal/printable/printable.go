// Package printable makes text from outside the process - a certificate's subject, a server's error, a
// name from configuration - safe to put in an error message. Messages are logged, often as plain
// lines: a line break in one starts what looks like another record, and an escape sequence can rewrite
// what a terminal shows. It needs only the standard library, so no module takes a dependency for it.
package printable

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text is s with every character that isn't printable - control and formatting characters, line
// separators, and bytes that aren't UTF-8 - written as its Go escape. Text without any is unchanged.
func Text(s string) string {
	clean := true
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var out strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if unicode.IsPrint(r) && (r != utf8.RuneError || size > 1) {
			out.WriteString(s[:size])
		} else {
			quoted := strconv.Quote(s[:size])
			out.WriteString(quoted[1 : len(quoted)-1])
		}
		s = s[size:]
	}
	return out.String()
}

// Limited is Text(s) cut to at most limit characters, "..." marking the cut.
func Limited(s string, limit int) string {
	// Each character of s makes at least one of the result, so the rest needn't be read.
	count := 0
	for i := range s {
		if count++; count > limit {
			s = s[:i]
			break
		}
	}
	text := []rune(Text(s))
	if count <= limit && len(text) <= limit {
		return string(text)
	}
	return string(text[:min(len(text), limit)]) + "..."
}
