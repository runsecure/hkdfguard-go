// Package hkdfguard holds the abstractions every HkdfGuard library is built against - the Go port
// of the .NET HkdfGuard.Abstractions library. It defines the interfaces implementations satisfy
// (CryptoProvider, CryptoProviderFactory, DataEncryptionKey, KeyRing, ...), the shared rules every port
// applies identically (configuration purposes, service names), and the limits and defaults they
// share.
//
// Implementation packages (crypto providers, key wrappers, key rings) import this package and
// never each other, so any one of them can be swapped for another implementation of the same
// interface without touching the rest.
//
// Operations that may perform I/O or emit telemetry take a context.Context first, which carries
// cancellation and the parent span. Pure computations (allocation lengths) and accessors don't.
package hkdfguard

import "errors"

// Sentinel errors shared across implementations. Implementations wrap them with detail
// (fmt.Errorf("...: %w", ErrKeyNotFound)); callers test for them with errors.Is.
var (
	// ErrKeyNotFound reports that no key is registered for a requested key version.
	ErrKeyNotFound = errors.New("hkdfguard: no key is registered for this version")

	// ErrNoCurrentKey reports that a KeyRing has no key registered yet.
	ErrNoCurrentKey = errors.New("hkdfguard: no key has been registered")

	// ErrAlreadyExists reports that a ProtectedCache already holds a value under a name.
	ErrAlreadyExists = errors.New("hkdfguard: a value is already stored under this name")

	// ErrInvalidConfigurationKey reports a configuration key that is empty or not valid UTF-8.
	ErrInvalidConfigurationKey = errors.New("hkdfguard: invalid configuration key")

	// ErrInvalidServiceName reports a service name that breaks a ValidateServiceName rule.
	ErrInvalidServiceName = errors.New("hkdfguard: invalid service name")

	// ErrInvalidAlgorithm reports a value that is not an AeadAlgorithm.
	ErrInvalidAlgorithm = errors.New("hkdfguard: invalid AEAD algorithm")

	// ErrAuthenticationFailed reports a value that failed AEAD authentication: it was altered, its
	// Additional Authenticated Data differs, or it was encrypted under another algorithm or DEK
	// than the key decrypting it - a key configured with the wrong AeadAlgorithm fails this way on
	// every value. Every CryptoProvider reports it, whatever its cipher.
	ErrAuthenticationFailed = errors.New("hkdfguard: message authentication failed")

	// ErrKeyAccessSuspended reports a key whose native session is suspended: the native library
	// could not refresh it against the KEK and its policy fails closed, so its cached key is wiped
	// and every operation fails until a refresh succeeds. The library's audit log says why. The
	// refresh interval, failure limit and fail-open setting are the native policy's alone.
	ErrKeyAccessSuspended = errors.New("hkdfguard: key access is suspended")

	// ErrEncryptionLimitReached reports a key that no longer encrypts: it has performed as many
	// encryptions as its cipher safely allows, or its DEK is older than the native policy's
	// [payloads] encrypt_max_age_seconds. Rotate it - a key ring rotates an ephemeral key early on
	// its own; a key file needs a new key file at a higher version. Decryption under it still
	// works.
	ErrEncryptionLimitReached = errors.New("hkdfguard: the key's encryption limit has been reached")

	// ErrKeyExpired reports a key whose DEK is older than the native policy's [payloads]
	// max_age_seconds, or dated in the future while an age limit is set: it neither encrypts nor
	// decrypts.
	ErrKeyExpired = errors.New("hkdfguard: the key's DEK has passed its maximum age")

	// ErrUnsupported reports a feature this platform, or the installed native library, lacks: key
	// files and native ephemeral keys without the native library, protected secrets off Linux, or
	// a native library older than 0.9.4. It is errors.ErrUnsupported.
	ErrUnsupported = errors.ErrUnsupported

	// ErrClosed reports an operation on a CryptoProvider or protector that has been closed.
	ErrClosed = errors.New("hkdfguard: closed")
)
