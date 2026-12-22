// Package answercheck holds the rule the AWS Secrets Manager and Azure Key Vault secret modules -
// the caches and the pipeline writers - apply to each response: it must be for the secret asked
// for. A response for another secret, from a misrouted request or a proxy answering wrongly, would
// otherwise be cached or written under the name asked for. It needs only the standard library, so
// no module takes a dependency for it; each function returns why it refuses ("" when it accepts),
// which the module wraps in its own error.
package answercheck

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/runsecure/hkdfguard-go/internal/secretjson"
)

// SecretsManager returns why a GetSecretValue response for the secret name is refused: its Name,
// answered (nil when it has none), isn't name exactly. Secrets Manager's names are case-sensitive,
// and these modules ask by name, never by ARN.
func SecretsManager(name string, answered *string) string {
	if answered == nil || *answered != name {
		return fmt.Sprintf("Secrets Manager answered a request for secret '%s' with '%s'.", name, deref(answered))
	}
	return ""
}

// KeyVault returns why a Get Secret response for the secret name is refused: its id (nil when it
// has none) isn't a secret's, https://{vault}/secrets/{name}[/{version}], or names another secret.
// Key Vault's names ignore case, so the answer may differ from name in ASCII case only.
func KeyVault(name string, id *string) string {
	answered, ok := KeyVaultSecretName(deref(id))
	if !ok || !asciiEqualFold(answered, name) {
		shown := answered
		if !ok {
			shown = deref(id)
		}
		return fmt.Sprintf("Key Vault answered a request for secret '%s' with '%s'.", name, shown)
	}
	return ""
}

// KeyVaultSecretName is the secret's name in a Get Secret id, https://{vault}/secrets/{name} or
// https://{vault}/secrets/{name}/{version}; ok is false for anything else - a key's or a
// certificate's id included.
func KeyVaultSecretName(id string) (string, bool) {
	u, err := url.Parse(id)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 || !asciiEqualFold(parts[0], "secrets") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

// TopLevelString is the string value of property in body's top-level object - Secrets Manager's
// "Name", Key Vault's "id" - for a writer that hands the SDK an empty object and so must read it
// from the raw body; nil when body isn't a JSON object, or property is missing, isn't a string, or
// appears more than once (which would make the answer ambiguous). Neither property is secret.
func TopLevelString(body []byte, property string) *string {
	if !secretjson.IsObject(body) {
		return nil
	}
	var value *string
	count := 0
	secretjson.Members(body, secretjson.SkipSpace(body, 0), func(m secretjson.Member) bool {
		if !m.NameIs(property) {
			return true
		}
		count++
		if secretjson.KindAt(body, m.Start) != secretjson.String {
			return true
		}
		raw := secretjson.StringContent(body, m.Start, m.End)
		buffer := make([]byte, len(raw))
		text := string(buffer[:secretjson.Unescape(buffer, raw)])
		value = &text
		return true
	})
	if count != 1 {
		return nil
	}
	return value
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// asciiEqualFold is a == b ignoring ASCII case only: Key Vault's names are ASCII, and Unicode
// folding would let the Kelvin sign stand for k.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
