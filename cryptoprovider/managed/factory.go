package managed

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"sync"

	"github.com/runsecure/hkdfguard-go"
)

// InMemoryProvider is a managed ephemeral key: a random 32-byte DEK generated in this process's
// memory, with no KEK and no refresh, used with one hkdfguard.AeadAlgorithm. It counts its
// encryptions (Encrypt fails with hkdfguard.ErrEncryptionLimitReached past MaxEncryptionsPerKey)
// and zeroes the DEK - or K_chacha, for ChaCha20-Poly1305 - on Close.
//
// Unlike a key file's key, it is protected only by the process's memory: anything that can read
// that memory can read the key. Where that matters, use native ephemeral keys
// (hkdfguard.EphemeralKeysNative), whose DEK never leaves the native library's protected memory.
//
// It speaks the value form: it seals into scratch memory and encodes that into the value, and on
// decrypt it decodes the value strictly into scratch before opening it; the scratch is zeroed after
// each call. Safe for concurrent use.
type InMemoryProvider struct {
	algorithm hkdfguard.AeadAlgorithm
	budget    *encryptionBudget

	mu      sync.Mutex
	session *session // nil once closed
}

var _ hkdfguard.CryptoProvider = (*InMemoryProvider)(nil)

// NewInMemoryProvider returns a provider over a fresh random DEK, used with algorithm. logger,
// which may be nil, receives a warning when the key nears its encryption limit.
func NewInMemoryProvider(algorithm hkdfguard.AeadAlgorithm, logger *slog.Logger) (*InMemoryProvider, error) {
	if err := hkdfguard.CheckAeadAlgorithm(algorithm); err != nil {
		return nil, err
	}
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	return newInMemoryProvider(algorithm, dek, defaultBudget(), logger)
}

// newInMemoryProvider takes ownership of dek (see newSession). Tests use it to read what a
// pipeline protector wrote, as a key file's provider would.
func newInMemoryProvider(algorithm hkdfguard.AeadAlgorithm, dek []byte, budget *encryptionBudget, logger *slog.Logger) (*InMemoryProvider, error) {
	s, err := newSession(algorithm, dek, budget, logger)
	if err != nil {
		return nil, err
	}
	return &InMemoryProvider{algorithm: algorithm, budget: budget, session: s}, nil
}

func (p *InMemoryProvider) current() *session {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.session
}

// Algorithm is the one algorithm this provider's DEK is used with.
func (p *InMemoryProvider) Algorithm() hkdfguard.AeadAlgorithm { return p.algorithm }

// EncryptionCount is the number of encryptions performed under this key so far.
func (p *InMemoryProvider) EncryptionCount() int64 { return p.budget.count.Load() }

// Encrypt encrypts plaintext bound to aad and writes its value into value, which must hold
// ValueBufferLength(len(plaintext)) bytes, returning the value's length. plaintext is zeroed on
// every path, including after Close (hkdfguard.ErrClosed).
func (p *InMemoryProvider) Encrypt(ctx context.Context, plaintext, aad, value []byte) (int, error) {
	if s := p.current(); s != nil {
		if n, ok, err := s.seal(ctx, plaintext, aad, value); ok {
			return n, err
		}
	}
	hkdfguard.Wipe(plaintext)
	return 0, hkdfguard.ErrClosed
}

// Decrypt authenticates and decrypts value, bound to aad, into result. A value that isn't
// canonical fails with ErrMalformedValue; one altered, under another AAD, algorithm or DEK, with
// hkdfguard.ErrAuthenticationFailed.
func (p *InMemoryProvider) Decrypt(ctx context.Context, value, aad, result []byte) (int, error) {
	if s := p.current(); s != nil {
		if n, ok, err := s.open(ctx, value, aad, result); ok {
			return n, err
		}
	}
	return 0, hkdfguard.ErrClosed
}

// ValueBufferLength is hkdfguard.AeadValueLength(plaintextLength).
func (p *InMemoryProvider) ValueBufferLength(plaintextLength int) int {
	return hkdfguard.AeadValueLength(plaintextLength)
}

// MaxPlaintextLength is hkdfguard.MaxPlaintextLength(valueLength).
func (p *InMemoryProvider) MaxPlaintextLength(valueLength int) int {
	return hkdfguard.MaxPlaintextLength(valueLength)
}

// Close zeroes the key, waiting for any operation in progress. Safe to call more than once.
func (p *InMemoryProvider) Close() error {
	p.mu.Lock()
	s := p.session
	p.session = nil
	p.mu.Unlock()
	if s != nil {
		s.close()
	}
	return nil
}

// Factory is a hkdfguard.CryptoProviderFactory with no native library: it mints managed ephemeral
// keys (InMemoryProvider) and nothing else. For rings of ephemeral keys alone, such as protected
// in-memory caches, on any platform. Key files and native ephemeral keys need the native library:
// use the native module's factory for those, which mints managed ephemeral keys too.
type Factory struct {
	logger *slog.Logger
}

var _ hkdfguard.CryptoProviderFactory = (*Factory)(nil)

// Option configures a Factory.
type Option func(*Factory)

// WithLogger sets where every provider the factory creates logs an approaching encryption limit.
func WithLogger(logger *slog.Logger) Option { return func(f *Factory) { f.logger = logger } }

// NewFactory returns a Factory configured with opts.
func NewFactory(opts ...Option) *Factory {
	f := &Factory{}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// OpenKeyFile always fails with an error wrapping hkdfguard.ErrUnsupported: only the native library
// reads key files.
func (f *Factory) OpenKeyFile(_ context.Context, _, keyFilePath string, _ hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	return nil, fmt.Errorf("%w: key file '%s' can't be opened: only the native library reads key files; use the native module's factory", hkdfguard.ErrUnsupported, keyFilePath)
}

// CreateNativeEphemeral always fails with an error wrapping hkdfguard.ErrUnsupported: native
// ephemeral keys need the native library.
func (f *Factory) CreateNativeEphemeral(context.Context, string, hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	return nil, fmt.Errorf("%w: native ephemeral keys need the native library; use the native module's factory, or managed ephemeral keys", hkdfguard.ErrUnsupported)
}

// CreateEphemeral returns an InMemoryProvider over a fresh random DEK.
func (f *Factory) CreateEphemeral(algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	return NewInMemoryProvider(algorithm, f.logger)
}
