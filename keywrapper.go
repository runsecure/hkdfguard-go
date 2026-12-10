package hkdfguard

import (
	"context"
	"time"
)

// MaxWrappedKeyBytes is the largest wrapped DEK, in bytes, this library will read from a key file
// or let a key wrapper generate. Today's native payloads are far smaller (125 bytes on macOS); the
// headroom allows larger keys for other symmetric algorithms and additional fingerprinting. Raise
// this one value to allow bigger payloads: key-file checks and the buffer CryptoProviderFactory
// implementations generate into both follow it.
const MaxWrappedKeyBytes = 512

// KeyWrapper protects (Wrap) and reveals (Unwrap) an encryption key against a single, implicitly
// identified KEK (e.g. a native KMS-backed key, identified by service name at construction, or a
// remote KMS/HSM key). Unwrap takes the wrapped payload as an explicit argument on every call, so
// one instance can reveal any number of different wrapped keys sharing the same KEK - it holds no
// wrapped payload of its own. Network-backed implementations (e.g. AWS KMS, CloudHSM) should
// honor ctx's cancellation and deadline; local implementations may ignore it.
type KeyWrapper interface {
	// Wrap protects the plaintext key, writing the wrapped key into result and returning the
	// number of bytes written.
	Wrap(ctx context.Context, plaintext, result []byte) (int, error)

	// Unwrap reveals a previously-wrapped key into result and returns the number of bytes
	// written. Implementations must write the complete key and return its exact length -
	// consumers reject any other count rather than use a partially-filled buffer - must fail
	// (never return unauthenticated bytes) when wrapped has been tampered with, and should zero
	// result on failure.
	Unwrap(ctx context.Context, wrapped, result []byte) (int, error)

	// GenerateAndWrap generates a fresh key and immediately protects it against the same KEK this
	// instance wraps/reveals against, writing the wrapped key into result and returning the number
	// of bytes written - the plaintext key never leaves this call.
	GenerateAndWrap(ctx context.Context, result []byte) (int, error)

	// ReadKeyFile reads a key file holding a key this wrapper wrapped, returning its bytes still
	// wrapped - ready for Unwrap. Every key file a key ring uses is read here, never with
	// ordinary file I/O, because whoever can replace a key file chooses the key new data is
	// encrypted under. An implementation must refuse a file another account could have written
	// or replaced; the native key wrapper does so through the native library's
	// hkdfguard_open_file, which also refuses one holding what looks like an unwrapped key.
	//
	// A missing file's error satisfies errors.Is(err, fs.ErrNotExist); one this account may not
	// read, or whose location the wrapper doesn't trust, errors.Is(err, fs.ErrPermission); one
	// that is not a wrapped key, errors.Is(err, ErrInvalidKeyFile).
	ReadKeyFile(ctx context.Context, path string) ([]byte, error)
}

// KeyFileModTimeReader is implemented by a KeyWrapper that can also say when a key file was last
// modified, taken from the same open file ReadKeyFile's checks passed and its bytes came from. A
// key ring uses that time as the key file's age; for a wrapper without it, the key ring looks the
// path up again after the read, which is only as good as the path still naming the same file.
type KeyFileModTimeReader interface {
	// ReadKeyFileWithModTime reads as KeyWrapper.ReadKeyFile does, and fails as it does.
	ReadKeyFileWithModTime(ctx context.Context, path string) (wrapped []byte, modified time.Time, err error)
}
