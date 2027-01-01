package googlesecretmanager

import (
	"errors"

	"github.com/runsecure/hkdfguard-go/internal/printable"
)

var (
	// ErrInvalidArgument reports an argument New refuses: no client, or a project that isn't a
	// Google Cloud project ID or number - and, matching pipeline.ErrInvalidArgument too, whatever
	// pipeline.New refuses of the protector and the secret names.
	ErrInvalidArgument = errors.New("googlesecretmanager: invalid argument")

	// ErrInvalidResponse reports an AccessSecretVersion response the writer refuses: one naming a
	// secret other than the one asked for, or whose payload doesn't match the CRC32C Google returned
	// with it - corrupted in transit. Nothing it held is kept, and its payload is zeroed. The .NET
	// writer throws a CryptographicException for the same.
	ErrInvalidResponse = errors.New("googlesecretmanager: invalid Secret Manager response")
)

// invalidArgument returns an error wrapping ErrInvalidArgument with a formatted reason.
func invalidArgument(format string, args ...any) error {
	return printable.Errorf(ErrInvalidArgument, format, args...)
}

// argumentError is what pipeline.New refused, matching both ErrInvalidArgument and
// pipeline.ErrInvalidArgument, with pipeline.New's message.
type argumentError struct{ err error }

func (e *argumentError) Error() string   { return e.err.Error() }
func (e *argumentError) Unwrap() []error { return []error{ErrInvalidArgument, e.err} }
