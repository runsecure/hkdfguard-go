// Package gsmcheck holds the rules the Google Secret Manager secret modules -
// cache/googlesecretmanager and pipeline/googlesecretmanager - apply to names, project IDs and
// Secret Manager's responses. It needs only the standard library, so neither module takes a
// dependency for it; Response returns why it refuses ("" when it accepts), which the module wraps in
// its own error.
package gsmcheck

import (
	"fmt"
	"hash/crc32"
	"regexp"
	"strings"
)

// MaxSecretNameLength is the longest ID Secret Manager accepts for a secret.
const MaxSecretNameLength = 255

// MaxResponseBytes is the most of an answer over gRPC the client receives: a payload is at most 64 KiB,
// where gRPC's own default would take 4 MiB, and the Secret Manager client's any size.
const MaxResponseBytes = 1 << 20

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// IsValidSecretName reports whether Secret Manager accepts name as a secret ID: 1-255 ASCII letters,
// digits, hyphens and underscores.
func IsValidSecretName(name string) bool {
	if name == "" || len(name) > MaxSecretNameLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !isASCIILetterOrDigit(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// IsProjectID reports whether id is a project's number or ID, as it is spliced into a resource name:
// digits alone; or a lowercase letter, then lowercase letters, digits and hyphens, not ending in a
// hyphen - after a domain and ':' in a legacy domain-scoped ID ("example.com:my-project").
func IsProjectID(id string) bool { return projectID.MatchString(id) }

var projectID = regexp.MustCompile(`^(?:[0-9]+|(?:[a-z0-9]+(?:[.-][a-z0-9]+)*:)?[a-z](?:[a-z0-9-]*[a-z0-9])?)$`)

func isASCIILetterOrDigit(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// Response returns why an AccessSecretVersion response for the secret name is refused: its resource
// name, responseName, isn't a version of that secret (its project comes back as a number, so only
// the secret ID can be compared), or its payload doesn't match checksum, the payload's DataCrc32C
// (nil when the response has none). Secret Manager sends a checksum with every payload, so a payload
// without one is refused too - nothing would show it corrupted; only a response with no payload, or
// an empty one, may come without.
func Response(name, responseName string, checksum *int64, payload []byte) string {
	// Never quoting the answered resource name: it names a secret this lookup was never about.
	if secret, ok := SecretOfVersion(responseName); !ok {
		return fmt.Sprintf("Secret Manager answered a request for secret '%s' with a resource name that isn't a secret version's.", name)
	} else if secret != name {
		return fmt.Sprintf("Secret Manager answered a request for secret '%s' with a version of another secret.", name)
	}
	if checksum == nil && len(payload) > 0 {
		return fmt.Sprintf("The payload of secret '%s' came without its CRC32C, so it can't be checked for corruption in transit.", name)
	}
	if checksum != nil && *checksum != CRC32C(payload) {
		return fmt.Sprintf("The payload of secret '%s' doesn't match its CRC32C: it was corrupted in transit.", name)
	}
	return ""
}

// SecretOfVersion is the secret ID in a secret version's resource name,
// projects/{project}/secrets/{secret}/versions/{version}; ok is false for anything else.
func SecretOfVersion(resourceName string) (string, bool) {
	parts := strings.Split(resourceName, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "secrets" || parts[4] != "versions" ||
		parts[1] == "" || parts[3] == "" || parts[5] == "" {
		return "", false
	}
	return parts[3], true
}

// CRC32C is the CRC32C (Castagnoli) checksum of data, as Secret Manager checksums payloads.
func CRC32C(data []byte) int64 { return int64(crc32.Checksum(data, castagnoli)) }
