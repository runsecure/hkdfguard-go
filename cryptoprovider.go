package hkdfguard

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// AeadAlgorithm is the AEAD a data encryption key is used with. Each DEK has exactly one, for its
// whole life and everywhere it is used: a key ring version, the key file a pipeline delivered with
// it, and the host that reads its values. The value format doesn't record it, so a key configured
// with the wrong one fails authentication on every value and never yields wrong plaintext.
//
// The numbers are the native library's HKDFGUARD_AEAD_* constants, passed through unchanged.
type AeadAlgorithm int

const (
	// AES256GCM is AES-256-GCM keyed by the DEK itself - the format every earlier release wrote.
	AES256GCM AeadAlgorithm = 1

	// ChaCha20Poly1305 is ChaCha20-Poly1305 keyed by K_chacha, a subkey every implementation
	// derives from the DEK the same way (SP 800-108 HMAC-SHA256 counter mode, label
	// "hkdfguard-aead-v1", context 0x02). The DEK, never K_chacha, is what a pipeline delivers.
	ChaCha20Poly1305 AeadAlgorithm = 2
)

// DefaultAeadAlgorithm is the algorithm a key ring uses for a key that names none.
const DefaultAeadAlgorithm = AES256GCM

// Valid reports whether a is one of the defined algorithms.
func (a AeadAlgorithm) Valid() bool { return a == AES256GCM || a == ChaCha20Poly1305 }

// String is the algorithm's configuration name - "Aes256Gcm" or "ChaCha20Poly1305", as the .NET
// port's AeadAlgorithm names it - or "AeadAlgorithm(n)" for an undefined value.
func (a AeadAlgorithm) String() string {
	switch a {
	case AES256GCM:
		return "Aes256Gcm"
	case ChaCha20Poly1305:
		return "ChaCha20Poly1305"
	default:
		return fmt.Sprintf("AeadAlgorithm(%d)", int(a))
	}
}

// ParseAeadAlgorithm reads an algorithm's configuration name, ignoring ASCII case: "Aes256Gcm" or
// "ChaCha20Poly1305", the names the .NET port's options bind. Anything else fails with
// ErrInvalidAlgorithm.
func ParseAeadAlgorithm(name string) (AeadAlgorithm, error) {
	for _, a := range []AeadAlgorithm{AES256GCM, ChaCha20Poly1305} {
		if strings.EqualFold(name, a.String()) {
			return a, nil
		}
	}
	return 0, fmt.Errorf("%w: '%s' is not Aes256Gcm or ChaCha20Poly1305", ErrInvalidAlgorithm, printable.Text(name))
}

// CheckAeadAlgorithm returns nil for a defined algorithm and an error wrapping ErrInvalidAlgorithm
// otherwise.
func CheckAeadAlgorithm(a AeadAlgorithm) error {
	if a.Valid() {
		return nil
	}
	return fmt.Errorf("%w: %d is not an AeadAlgorithm", ErrInvalidAlgorithm, int(a))
}

// EphemeralKeyStorage says where a key ring's ephemeral keys live.
type EphemeralKeyStorage int

const (
	// EphemeralKeysManaged keeps each ephemeral DEK in this process's memory: a random key with no
	// KEK and no refresh, protected only by the process's memory. It works with or without a
	// native library. The default.
	EphemeralKeysManaged EphemeralKeyStorage = iota

	// EphemeralKeysNative has the native library generate, wrap and keep each ephemeral DEK. The
	// ring holds only the wrapped payload, in memory; the DEK never reaches this process. Needs a
	// service name and that service's KEK on the host.
	EphemeralKeysNative
)

// String is the storage's configuration name: "Managed" or "Native".
func (s EphemeralKeyStorage) String() string {
	switch s {
	case EphemeralKeysManaged:
		return "Managed"
	case EphemeralKeysNative:
		return "Native"
	default:
		return fmt.Sprintf("EphemeralKeyStorage(%d)", int(s))
	}
}

// ParseEphemeralKeyStorage reads "Managed" or "Native", ignoring ASCII case.
func ParseEphemeralKeyStorage(name string) (EphemeralKeyStorage, error) {
	for _, s := range []EphemeralKeyStorage{EphemeralKeysManaged, EphemeralKeysNative} {
		if strings.EqualFold(name, s.String()) {
			return s, nil
		}
	}
	return 0, fmt.Errorf("hkdfguard: '%s' is not an ephemeral key storage: use Managed or Native", printable.Text(name))
}

// CryptoProvider performs the AEAD with one data encryption key and one AeadAlgorithm. A key
// file's provider (the native factory's) does the AEAD inside the native library, where the DEK
// stays; a managed ephemeral provider holds its DEK in this process.
//
// Every provider speaks the value form: a ciphertext's value is the canonical, padded, standard
// base64 of nonce(12) ‖ ciphertext ‖ tag(16), as ASCII bytes, exactly the text a stored value holds
// after enc::v<n>::. See AeadValueLength.
//
// Implementations must zero plaintext in every Encrypt, before returning and on every failure path
// - including when the provider is closed and the call fails before any encryption happens.
// DataEncryptionKey promises its callers exactly this and relies on the provider to keep it.
// Decrypt never modifies its value. A nil aad means no Additional Authenticated Data; for AEAD
// ciphers that is identical to an empty one.
type CryptoProvider interface {
	io.Closer

	// Algorithm is the one algorithm this provider's key is used with; fixed when it is created.
	Algorithm() AeadAlgorithm

	// Encrypt encrypts plaintext, bound to aad, and writes its value into value, returning the
	// value's length, AeadValueLength(len(plaintext)). value must hold at least
	// ValueBufferLength(len(plaintext)) bytes. plaintext is zeroed before this returns, whether or
	// not it succeeds.
	Encrypt(ctx context.Context, plaintext, aad, value []byte) (int, error)

	// Decrypt authenticates and decrypts a value bound to aad, writing the plaintext into result
	// and returning its length. result must hold at least MaxPlaintextLength(len(value)) bytes. On
	// failure result is zeroed.
	Decrypt(ctx context.Context, value, aad, result []byte) (int, error)

	// ValueBufferLength is the buffer Encrypt needs for plaintextLength bytes of plaintext:
	// AeadValueLength(plaintextLength), plus any working room the provider needs (one byte, for the
	// native library's NUL).
	ValueBufferLength(plaintextLength int) int

	// MaxPlaintextLength is an upper bound on the plaintext in a value of valueLength bytes; see
	// MaxPlaintextLength.
	MaxPlaintextLength(valueLength int) int
}

// CryptoProviderFactory mints a key ring's CryptoProviders.
type CryptoProviderFactory interface {
	// OpenKeyFile opens the native session for the key file at keyFilePath, a fully qualified path,
	// whose DEK was wrapped for serviceName, and returns a provider bound to it. Opening runs every
	// check a first encryption would - the key file's trust, the KEK, the policy - so a bad key file
	// fails here. Only the native library ever reads a key file.
	OpenKeyFile(ctx context.Context, serviceName, keyFilePath string, algorithm AeadAlgorithm) (CryptoProvider, error)

	// CreateNativeEphemeral has the native library generate and wrap a new DEK for serviceName and
	// returns a provider holding only the wrapped payload, in memory. A factory with no native
	// library fails with an error wrapping ErrUnsupported.
	CreateNativeEphemeral(ctx context.Context, serviceName string, algorithm AeadAlgorithm) (CryptoProvider, error)

	// CreateEphemeral returns a provider over a new random DEK held in this process's memory.
	CreateEphemeral(algorithm AeadAlgorithm) (CryptoProvider, error)
}
