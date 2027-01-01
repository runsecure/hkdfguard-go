package dek

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel/trace"
)

// DefaultMaxEncryptedLength is the longest formatted value, in characters, a DefaultFormatProvider
// produces or accepts unless configured otherwise - room for about 3 KB of UTF-8 plaintext.
const DefaultMaxEncryptedLength = 4096

// ErrInvalidFormat reports a stored value that isn't in the enc::v<version>::<base64> form, or is
// over the provider's length limit.
var ErrInvalidFormat = errors.New("dek: invalid encrypted format")

const (
	encPrefix     = "enc"
	delimiter     = "::"
	versionPrefix = "v"
)

// DefaultFormatProvider is the enc::v<version>::<base64> wire format, identical across ports. A
// KeyTrackingValue's Value is already the <base64> text (the value form), so formatting and parsing
// only copy it. Parse accepts only canonical, padded, standard base64 (hkdfguard.IsCanonicalValue),
// the form the native library accepts, so a value the library would call malformed fails here.
// Formatted values are capped at MaxEncryptedLength characters: Parse rejects anything longer
// before decoding it, so oversized input can't force a large allocation ahead of any
// cryptographic check, and Format refuses to produce a value Parse would then reject.
type DefaultFormatProvider struct {
	maxEncryptedLength int
}

var _ hkdfguard.EncryptedFormatProvider = (*DefaultFormatProvider)(nil)

// NewDefaultFormatProvider returns a provider limited to DefaultMaxEncryptedLength characters.
func NewDefaultFormatProvider() *DefaultFormatProvider {
	return &DefaultFormatProvider{maxEncryptedLength: DefaultMaxEncryptedLength}
}

// NewDefaultFormatProviderWithLimit returns a provider limited to maxEncryptedLength characters,
// which must be positive.
func NewDefaultFormatProviderWithLimit(maxEncryptedLength int) (*DefaultFormatProvider, error) {
	if maxEncryptedLength <= 0 {
		return nil, fmt.Errorf("dek: the maximum encrypted length must be positive, got %d", maxEncryptedLength)
	}
	return &DefaultFormatProvider{maxEncryptedLength: maxEncryptedLength}, nil
}

// MaxEncryptedLength is the longest formatted value, in characters, Format produces or Parse
// accepts.
func (f *DefaultFormatProvider) MaxEncryptedLength() int { return f.maxEncryptedLength }

// Format renders value as enc::v<version>::<base64>.
func (f *DefaultFormatProvider) Format(ctx context.Context, value hkdfguard.KeyTrackingValue) (string, error) {
	_, span := diagnostics.DataProtection.Start(ctx, diagnostics.SpanDataProtectionFormatProviderFormat)
	defer span.End()
	diagnostics.DataProtection.LogSensitiveOperation(span, diagnostics.SpanDataProtectionFormatProviderFormat,
		diagnostics.AttrKeyVersion.Int(value.KeyVersion), diagnostics.AttrValueLength.Int(len(value.Value)))

	if value.KeyVersion < math.MinInt32 || value.KeyVersion > math.MaxInt32 {
		return "", recordError(span, fmt.Errorf("%w: key version %d doesn't fit 32 bits, so nothing could parse the value", ErrInvalidFormat, value.KeyVersion))
	}
	formatted := encPrefix + delimiter + versionPrefix + strconv.Itoa(value.KeyVersion) + delimiter + string(value.Value)
	if len(formatted) > f.maxEncryptedLength {
		return "", recordError(span, fmt.Errorf("%w: the formatted value would be %d characters, over the %d-character limit", ErrInvalidFormat, len(formatted), f.maxEncryptedLength))
	}
	return formatted, nil
}

// Parse reads a stored value back into the version and value it was formatted from.
func (f *DefaultFormatProvider) Parse(ctx context.Context, encrypted string) (hkdfguard.KeyTrackingValue, error) {
	_, span := diagnostics.DataProtection.Start(ctx, diagnostics.SpanDataProtectionFormatProviderParse)
	defer span.End()
	diagnostics.DataProtection.LogSensitiveOperation(span, diagnostics.SpanDataProtectionFormatProviderParse,
		diagnostics.AttrEncryptedLength.Int(len(encrypted)))

	version, payload, err := f.parseSegments(encrypted)
	if err != nil {
		return hkdfguard.KeyTrackingValue{}, recordError(span, err)
	}
	return hkdfguard.KeyTrackingValue{KeyVersion: version, Value: []byte(payload)}, nil
}

// MaxDecryptedLength returns hkdfguard.MaxPlaintextLength of the value - an upper bound on the
// plaintext - without decoding it.
func (f *DefaultFormatProvider) MaxDecryptedLength(ctx context.Context, encrypted string) (int, error) {
	_, span := diagnostics.DataProtection.Start(ctx, diagnostics.SpanDataProtectionFormatProviderGetMaxDecryptedLength)
	defer span.End()
	diagnostics.DataProtection.LogSensitiveOperation(span, diagnostics.SpanDataProtectionFormatProviderGetMaxDecryptedLength,
		diagnostics.AttrEncryptedLength.Int(len(encrypted)))

	_, payload, err := f.parseSegments(encrypted)
	if err != nil {
		return 0, recordError(span, err)
	}
	return hkdfguard.MaxPlaintextLength(len(payload)), nil
}

// parseSegments splits a value into its version and base64 payload, accepting only the canonical
// form Format writes - shared by Parse and MaxDecryptedLength so both agree on what is well-formed.
func (f *DefaultFormatProvider) parseSegments(encrypted string) (int, string, error) {
	if len(encrypted) > f.maxEncryptedLength {
		return 0, "", fmt.Errorf("%w: the encrypted value is %d characters, over the %d-character limit", ErrInvalidFormat, len(encrypted), f.maxEncryptedLength)
	}

	malformed := fmt.Errorf("%w: expected '%s%s%s<version>%s<base64>'", ErrInvalidFormat, encPrefix, delimiter, versionPrefix, delimiter)
	prefix, rest, ok := strings.Cut(encrypted, delimiter)
	if !ok || prefix != encPrefix {
		return 0, "", malformed
	}
	versionSegment, payload, ok := strings.Cut(rest, delimiter)
	if !ok || !strings.HasPrefix(versionSegment, versionPrefix) {
		return 0, "", malformed
	}

	// ASCII digits with an optional leading '-', within the 32-bit range every port shares - no
	// whitespace, '+', leading zero or "-0": each version has exactly one spelling, the one Format
	// writes, so two stored values of one version never differ in it.
	digits := versionSegment[len(versionPrefix):]
	if !isCanonicalInteger(digits) {
		return 0, "", malformed
	}
	version, err := strconv.ParseInt(digits, 10, 32)
	if err != nil {
		return 0, "", malformed
	}

	// Canonical base64 only: padding present, unused trailing bits zero, no whitespace or URL-safe
	// alphabet - what the native library requires.
	if !hkdfguard.IsCanonicalValue(payload) {
		return 0, "", fmt.Errorf("%w: the encrypted value is not canonical, padded, standard base64", ErrInvalidFormat)
	}
	return int(version), payload, nil
}

func isCanonicalInteger(s string) bool {
	if s == "-0" {
		return false
	}
	s = strings.TrimPrefix(s, "-")
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func recordError(span trace.Span, err error) error {
	diagnostics.RecordError(span, err)
	return err
}
