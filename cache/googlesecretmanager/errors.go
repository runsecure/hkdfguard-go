package googlesecretmanager

import (
	"errors"

	"github.com/runsecure/hkdfguard-go/internal/printable"
)

var (
	// ErrInvalidArgument reports an argument New refuses: no client, no key ring, or a project that
	// isn't a Google Cloud project ID or number.
	ErrInvalidArgument = errors.New("googlesecretmanager: invalid argument")

	// ErrInvalidResponse reports an AccessSecretVersion response the cache refuses rather than
	// cache: one naming a secret other than the one asked for, or whose payload doesn't match the
	// CRC32C Google returned with it - corrupted in transit. Nothing it held is cached, and its
	// payload is zeroed. The .NET cache throws a CryptographicException for the same.
	ErrInvalidResponse = errors.New("googlesecretmanager: invalid Secret Manager response")
)

// invalidArgument returns an error wrapping ErrInvalidArgument with a formatted reason.
func invalidArgument(format string, args ...any) error {
	return printable.Errorf(ErrInvalidArgument, format, args...)
}
