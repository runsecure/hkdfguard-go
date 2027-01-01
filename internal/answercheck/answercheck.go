// Package answercheck holds the rule the AWS Secrets Manager and Azure Key Vault secret modules -
// the caches and the pipeline writers - apply to each response: it must be for the secret asked
// for. A response for another secret, from a misrouted request or a proxy answering wrongly, would
// otherwise be cached or written under the name asked for. It needs only the standard library, so
// no module takes a dependency for it; each function returns why it refuses ("" when it accepts),
// which the module wraps in its own error.
package answercheck

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/runsecure/hkdfguard-go/internal/secretjson"
)

// The reasons never quote what the response answered with - another secret's name, or a Key Vault
// id or resource name holding one - only the name asked for, which the callers' logged errors
// redact. A misrouted answer names a secret this lookup was never about.

// SecretsManager returns why a GetSecretValue response for the secret name is refused: its Name,
// answered (nil when it has none), isn't name exactly. Secrets Manager's names are case-sensitive,
// and these modules ask by name, never by ARN.
func SecretsManager(name string, answered *string) string {
	switch {
	case answered == nil || *answered == "":
		return fmt.Sprintf("Secrets Manager answered a request for secret '%s' with no secret name.", name)
	case *answered != name:
		return fmt.Sprintf("Secrets Manager answered a request for secret '%s' with another secret.", name)
	}
	return ""
}

// KeyVaultHost is the host of the vault at vaultURL as KeyVault compares it - lowercased, without
// the https default port - and reason is why vaultURL isn't a vault's https URL alone ("" when it
// is). User information, a path but "/", a query and a fragment are refused, empty ones too: the SDK
// appends each request's path to the URL, so any of them would send requests, and the bearer token,
// somewhere other than the vault's API. The reason names a URL that isn't https by scheme, host and
// path alone, and doesn't quote any other.
func KeyVaultHost(vaultURL string) (host, reason string) {
	u, err := url.Parse(vaultURL)
	if err != nil {
		return "", "the vault URL isn't one (it isn't quoted here, since it may hold credentials): https://{vault}.vault.azure.net/"
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Sprintf("the vault URL '%s' isn't one: https://{vault}.vault.azure.net/",
			(&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String())
	}
	// A URL ending in a bare '#' parses the same as one without it.
	if u.User != nil || u.Path != "" && u.Path != "/" || u.ForceQuery || u.RawQuery != "" || strings.Contains(vaultURL, "#") {
		return "", "the vault URL must be https://{vault}.vault.azure.net/ (or a sovereign cloud's) alone, with no path, query, fragment or credentials (it isn't quoted here, since it may hold credentials)"
	}
	return canonicalHost(u), ""
}

// canonicalHost is u's host lowercased, with the https default port dropped.
func canonicalHost(u *url.URL) string {
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" || port == "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

// KeyVault returns why a Get Secret response for the secret name, asked of the vault whose host is
// vaultHost (from KeyVaultHost), is refused: its id (nil when it has none) isn't a secret's,
// https://{vault}/secrets/{name}[/{version}], is another vault's or isn't https, or names another
// secret. Key Vault's names and hosts ignore case, so the answer may differ from name in ASCII case
// only.
func KeyVault(vaultHost, name string, id *string) string {
	u, answered, ok := keyVaultSecretID(deref(id))
	switch {
	case !ok:
		return fmt.Sprintf("Key Vault answered a request for secret '%s' with an id that isn't a secret's.", name)
	case u.Scheme != "https" || canonicalHost(u) != vaultHost:
		return fmt.Sprintf("Key Vault answered a request for secret '%s' with an id from another vault, or not https.", name)
	case !asciiEqualFold(answered, name):
		return fmt.Sprintf("Key Vault answered a request for secret '%s' with another secret.", name)
	}
	return ""
}

// keyVaultSecretID parses a Get Secret id, https://{vault}/secrets/{name} or
// https://{vault}/secrets/{name}/{version}, into the URL and the secret's name; ok is false for
// anything else - a key's or a certificate's id included.
func keyVaultSecretID(id string) (*url.URL, string, bool) {
	u, err := url.Parse(id)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, "", false
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 || !asciiEqualFold(parts[0], "secrets") || parts[1] == "" {
		return nil, "", false
	}
	return u, parts[1], true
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
		if n, ok := secretjson.UnescapeValue(buffer, raw); ok {
			text := string(buffer[:n])
			value = &text
		}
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

// IsKeyVaultSecretNotFound reports whether an error answer's status and error code are Key Vault saying
// itself that the secret doesn't exist. Any other 404 - a proxy's page, a gateway's error, a wrong host -
// says nothing about the secret.
func IsKeyVaultSecretNotFound(status int, code string) bool {
	return status == http.StatusNotFound && code == "SecretNotFound"
}
