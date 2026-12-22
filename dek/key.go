// Package dek is the data-encryption-key layer every HkdfGuard store sits on - the Go port of the
// .NET HkdfGuard.DataEncryptionKey library: Key (one DEK and its algorithm, over a CryptoProvider),
// KeyRing (keys by version, with ephemeral-key rotation), its DataProtectors, DefaultFormatProvider
// (the enc::v<version>::<base64> wire format), and Build, which assembles a KeyRing from key files
// and ephemeral keys.
//
// It depends only on the hkdfguard interfaces: the CryptoProviderFactory - the native module's for
// key files and native ephemeral keys, or cryptoprovider/managed's for managed ephemeral keys alone
// - is supplied by the caller, and this package never reads a key file itself.
package dek

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel/trace"
)

// Key is a hkdfguard.DataEncryptionKey backed by a hkdfguard.CryptoProvider, which holds the key -
// inside the native library for a key file - and performs the AEAD with the provider's one
// algorithm. Key sizes the output via the provider, trims it to exactly the value, and records
// telemetry for every operation. It owns its provider: Close closes it.
type Key struct {
	provider  hkdfguard.CryptoProvider
	algorithm hkdfguard.AeadAlgorithm
	closed    atomic.Bool

	// onLimit, set by the ring for its ephemeral keys, hears of every Encrypt that fails with
	// hkdfguard.ErrEncryptionLimitReached, so the ring can rotate early.
	onLimit atomic.Pointer[func(error)]
}

var _ hkdfguard.DataEncryptionKey = (*Key)(nil)

// NewKey returns a Key that owns provider, used with the provider's algorithm.
func NewKey(provider hkdfguard.CryptoProvider) *Key {
	return &Key{provider: provider, algorithm: provider.Algorithm()}
}

// Algorithm is the one algorithm this key is used with: its provider's.
func (k *Key) Algorithm() hkdfguard.AeadAlgorithm { return k.algorithm }

// ValueBufferLength is the buffer EncryptTo needs for plaintextLength bytes of plaintext.
func (k *Key) ValueBufferLength(plaintextLength int) int {
	return k.provider.ValueBufferLength(plaintextLength)
}

// Encrypt encrypts plaintext bound to aad (nil for none) and returns its value, sized exactly.
// plaintext is zeroed before Encrypt returns, whether or not it succeeds. A key that can no longer
// encrypt fails with hkdfguard.ErrEncryptionLimitReached; decryption still works.
func (k *Key) Encrypt(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	buffer := make([]byte, k.provider.ValueBufferLength(len(plaintext)))
	n, err := k.EncryptTo(ctx, plaintext, aad, buffer)
	if err != nil {
		return nil, err
	}
	// A provider that needs working room past the value (the native NUL) over-allocates by it.
	return buffer[:n:n], nil
}

// EncryptTo encrypts plaintext bound to aad into value, of at least ValueBufferLength bytes, and
// returns the value's length. plaintext is zeroed whether or not it succeeds.
func (k *Key) EncryptTo(ctx context.Context, plaintext, aad, value []byte) (int, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionKeyWrappedKeyEncrypt,
		trace.WithAttributes(diagnostics.AttrAlgorithm.String(k.algorithm.String())))
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionKeyWrappedKeyEncrypt,
		diagnostics.AttrPlaintextLength.Int(len(plaintext)), diagnostics.AttrAADLength.Int(len(aad)))

	n, err := k.provider.Encrypt(ctx, plaintext, aad, value)
	if err != nil {
		hkdfguard.Wipe(plaintext) // the provider's promise; kept here too, whatever it did
		diagnostics.RecordError(span, err)
		if errors.Is(err, hkdfguard.ErrEncryptionLimitReached) {
			k.reportLimit(err)
		}
		return 0, err
	}
	return n, nil
}

// reportLimit tells the ring, quietly: the caller must see why its Encrypt failed, not a panic from
// the report.
func (k *Key) reportLimit(err error) {
	report := k.onLimit.Load()
	if report == nil {
		return
	}
	defer func() { _ = recover() }()
	(*report)(err)
}

// Decrypt authenticates and decrypts a value encrypted with the same aad into result - of at least
// hkdfguard.MaxPlaintextLength(len(value)) bytes - and returns the number of bytes written.
func (k *Key) Decrypt(ctx context.Context, value, aad, result []byte) (int, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionKeyWrappedKeyDecrypt,
		trace.WithAttributes(diagnostics.AttrAlgorithm.String(k.algorithm.String())))
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionKeyWrappedKeyDecrypt,
		diagnostics.AttrValueLength.Int(len(value)), diagnostics.AttrAADLength.Int(len(aad)))

	n, err := k.provider.Decrypt(ctx, value, aad, result)
	if err != nil {
		diagnostics.RecordError(span, err)
	}
	return n, err
}

// Close closes the provider. Safe to call more than once; only the first call reaches it.
func (k *Key) Close() error {
	if k.closed.Swap(true) {
		return nil
	}
	return k.provider.Close()
}
