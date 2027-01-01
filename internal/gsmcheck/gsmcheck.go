// Package gsmcheck holds the rules the Google Secret Manager secret modules -
// cache/googlesecretmanager and pipeline/googlesecretmanager - apply to names, project IDs and
// Secret Manager's responses. It needs only the standard library, so neither module takes a
// dependency for it; Response returns why it refuses ("" when it accepts), which the module wraps in
// its own error.
package gsmcheck

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/runsecure/hkdfguard-go/internal/ctxend"
	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// MaxSecretNameLength is the longest ID Secret Manager accepts for a secret.
const MaxSecretNameLength = 255

// MaxResponseBytes is the most of an answer the client receives, over gRPC or REST: a payload is at most
// 64 KiB (88 KiB as REST's base64), where gRPC's own default would take 4 MiB, and the Secret Manager
// client's any size.
const MaxResponseBytes = 1 << 20

// MaxErrorBytes is the most of an error answer's body read over REST: Google's own are a few hundred bytes.
const MaxErrorBytes = 64 * 1024

// ErrResponseTooLarge is what reading a REST answer longer than MaxResponseBytes fails with.
var ErrResponseTooLarge = fmt.Errorf("the response is longer than %d bytes, far more than a secret can be", MaxResponseBytes)

// LimitResponses is a copy of client - which the REST client reads each answer of whole, into memory -
// whose answers are limited, after any decompression: reading a 2xx answer fails with
// ErrResponseTooLarge past MaxResponseBytes, and any other is cut at MaxErrorBytes, so that its status
// is still reported.
func LimitResponses(client *http.Client) *http.Client {
	limited := *client
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	limited.Transport = limitedTransport{base}
	return &limited
}

type limitedTransport struct{ base http.RoundTripper }

func (t limitedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if response == nil || response.Body == nil {
		return response, err
	}
	var reader io.Reader = &limitedReader{reader: response.Body, left: MaxResponseBytes}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		reader = io.LimitReader(response.Body, MaxErrorBytes)
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{reader, response.Body}
	return response, err
}

// limitedReader reads at most left bytes of reader, and fails if it holds more.
type limitedReader struct {
	reader io.Reader
	left   int
}

func (r *limitedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.left < 0 {
		return 0, ErrResponseTooLarge
	}
	// One byte more than is left tells an answer that ends there from one that goes on.
	if len(p) > r.left+1 {
		p = p[:r.left+1]
	}
	n, err := r.reader.Read(p)
	if n <= r.left {
		r.left -= n
		return n, err
	}
	n, r.left = r.left, -1
	return n, ErrResponseTooLarge
}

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

// Failed is a failed AccessSecretVersion call, the client's error wrapped so that errors.As still
// reaches its *apierror.APIError and status.Code its gRPC status (over REST too, mapped from the
// HTTP status). When ctx itself has ended, or its deadline has passed (see ctxend.Err), it also matches
// ctx's error (context.Canceled or context.DeadlineExceeded), which gRPC reports only as a CANCELLED or
// DEADLINE_EXCEEDED status.
//
// The message quotes the server's, made printable and cut short (see printable.Error).
func Failed(ctx context.Context, name string, err error) error {
	err = printable.Error(err)
	if ctxErr := ctxend.Err(ctx); ctxErr != nil && !errors.Is(err, ctxErr) {
		return fmt.Errorf("googlesecretmanager: AccessSecretVersion of secret '%s' failed: %w (%w)", name, err, ctxErr)
	}
	return fmt.Errorf("googlesecretmanager: AccessSecretVersion of secret '%s' failed: %w", name, err)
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
