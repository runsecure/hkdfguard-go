package diagnostics

import (
	"net/url"
	"slices"
	"strings"
)

// RedactedName replaces a secret's name in a failure that is logged or traced while sensitive
// logging is off.
const RedactedName = "[redacted]"

// LoggedError is err as a failure log record or span may show it: err itself while c's sensitive
// logging is on; otherwise an error whose message is err's with every occurrence of each of names
// replaced by RedactedName, so a failure never names a secret unless sensitive logging is on.
// Pass every name the failure could quote: the name looked up, and any secret or member name it
// involved. nil for a nil err.
//
// A name is matched ignoring ASCII case, as written and as URL path- or query-escaped (an SDK's
// error may quote the request URL), wherever it appears - also inside a longer word, since a
// service may quote a name with something of its own attached (AWS Secrets Manager's ARNs end
// "name-AbCdEf"). So a message can lose more than the name: "db-password" becomes
// "[redacted]-password" for a secret named "pass". Only a name of one or two bytes is matched as
// a whole token - where neither neighbouring byte is an ASCII letter, digit, '-' or '_' - because
// replacing it everywhere would leave nothing of the message to read. Longer names are replaced
// first, so one name inside another doesn't leave the rest of it behind.
//
// The result does not wrap err: a handler that walks the chain (errors.Unwrap, %+v of a wrapping
// type) would find the original message. Keep err for errors.Is and errors.As; log and trace what
// LoggedError returns.
func (c *Component) LoggedError(err error, names ...string) error {
	if err == nil || c.SensitiveLoggingEnabled() {
		return err
	}
	longestFirst := slices.Clone(names)
	slices.SortStableFunc(longestFirst, func(a, b string) int { return len(b) - len(a) })
	message := err.Error()
	for _, name := range longestFirst {
		message = redactName(message, name)
	}
	return &redactedError{message: message}
}

// NameDeriver is implemented by a source of named values that looks a name up under others it
// derives from it - a secret's name and a key within it, say, or the name with a prefix - any of
// which a failure may quote in place of the name it was asked for.
type NameDeriver interface {
	// LoggedNames returns every name a failure looking name up could quote, for LoggedError.
	LoggedNames(name string) []string
}

// LoggedNames is every name a failure looking name up in sources could quote: name, and whatever
// each source that is a NameDeriver derives from it. Pass the result to LoggedError.
func LoggedNames[S any](name string, sources ...S) []string {
	names := []string{name}
	for _, source := range sources {
		if deriver, ok := any(source).(NameDeriver); ok {
			for _, derived := range deriver.LoggedNames(name) {
				if !slices.Contains(names, derived) {
					names = append(names, derived)
				}
			}
		}
	}
	return names
}

// redactedError is a failure's message with the names it quoted removed. It deliberately has no
// Unwrap: see LoggedError.
type redactedError struct{ message string }

func (e *redactedError) Error() string { return e.message }

// wholeTokenBelow is the name length under which a name is replaced only as a whole token.
const wholeTokenBelow = 3

// redactName replaces each occurrence of name in message, in every spelling an error may carry
// it, with RedactedName.
func redactName(message, name string) string {
	if name == "" {
		return message
	}
	wholeToken := len(name) < wholeTokenBelow
	message = redactToken(message, name, wholeToken)
	for _, escaped := range []string{url.PathEscape(name), url.QueryEscape(name)} {
		if escaped != name {
			message = redactToken(message, escaped, wholeToken)
		}
	}
	return message
}

// redactToken replaces each occurrence of token in message, ignoring ASCII case, with
// RedactedName - when wholeToken is set, only an occurrence that is a whole token (see
// LoggedError).
func redactToken(message, token string, wholeToken bool) string {
	lowerMessage, lowerToken := asciiLower(message), asciiLower(token)
	var b strings.Builder
	from := 0
	for {
		at := strings.Index(lowerMessage[from:], lowerToken)
		if at < 0 {
			break
		}
		at += from
		end := at + len(token)
		if !wholeToken || (isTokenEdge(message, at-1) && isTokenEdge(message, end)) {
			b.WriteString(message[from:at])
			b.WriteString(RedactedName)
			from = end
		} else {
			b.WriteString(message[from : at+1])
			from = at + 1
		}
	}
	if from == 0 {
		return message
	}
	b.WriteString(message[from:])
	return b.String()
}

// isTokenEdge reports whether message[i] - or the start or end of message - can border a whole
// name: anything but an ASCII letter, digit, '-' or '_'.
func isTokenEdge(message string, i int) bool {
	if i < 0 || i >= len(message) {
		return true
	}
	c := message[i]
	return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_')
}

// asciiLower lower-cases only ASCII letters, so every byte keeps its offset.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
