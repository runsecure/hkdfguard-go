package dek

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

// testProvider is a real AES-256-GCM hkdfguard.CryptoProvider in the value form, so these tests
// exercise this package against working crypto without depending on a cipher module. Its
// algorithm is only a label: it lets the tests see which algorithm each key was given.
type testProvider struct {
	algorithm  hkdfguard.AeadAlgorithm
	aead       cipher.AEAD
	extra      int // working room ValueBufferLength asks for past the value, as the native NUL
	limitErr   atomic.Pointer[error]
	closeCount int
	closeErr   error
	mu         sync.Mutex

	// What it was made for, when a factory made it.
	service, path string
	native        bool
}

func newTestProvider(t *testing.T) *testProvider {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	block, _ := aes.NewCipher(key)
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return &testProvider{algorithm: hkdfguard.AES256GCM, aead: aead}
}

func (p *testProvider) Algorithm() hkdfguard.AeadAlgorithm { return p.algorithm }

func (p *testProvider) Encrypt(_ context.Context, plaintext, aad, value []byte) (int, error) {
	defer hkdfguard.Wipe(plaintext)
	if p.isClosed() {
		return 0, hkdfguard.ErrClosed
	}
	if err := p.limitErr.Load(); err != nil {
		return 0, *err
	}
	sealed := p.aead.Seal(nil, nil, plaintext, aad)
	return hkdfguard.EncodeValue(sealed, value), nil
}

func (p *testProvider) Decrypt(_ context.Context, value, aad, result []byte) (int, error) {
	if p.isClosed() {
		return 0, hkdfguard.ErrClosed
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(string(value))
	if err != nil {
		return 0, errors.New("malformed")
	}
	out, err := p.aead.Open(result[:0], nil, sealed, aad)
	if err != nil {
		return 0, hkdfguard.ErrAuthenticationFailed
	}
	return len(out), nil
}

func (p *testProvider) ValueBufferLength(n int) int  { return hkdfguard.AeadValueLength(n) + p.extra }
func (p *testProvider) MaxPlaintextLength(m int) int { return hkdfguard.MaxPlaintextLength(m) }

// refuseToEncrypt makes every later Encrypt fail with hkdfguard.ErrEncryptionLimitReached.
func (p *testProvider) refuseToEncrypt() {
	err := fmt.Errorf("%w: test limit", hkdfguard.ErrEncryptionLimitReached)
	p.limitErr.Store(&err)
}

func (p *testProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeCount++
	return p.closeErr
}

func (p *testProvider) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closeCount > 0
}

func (p *testProvider) closes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closeCount
}

func newTestKey(t *testing.T) (*Key, *testProvider) {
	t.Helper()
	provider := newTestProvider(t)
	return NewKey(provider), provider
}

// recordingFactory creates testProviders, recording what it was asked for. It never looks at a
// key file: only the native library may.
type recordingFactory struct {
	t *testing.T

	mu         sync.Mutex
	created    []*testProvider
	ephemerals int
	natives    int
	failNext   error
	onCreate   func() // called inside an ephemeral creation, before it returns
}

func (f *recordingFactory) record(algorithm hkdfguard.AeadAlgorithm, service, path string, native bool) (hkdfguard.CryptoProvider, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failNext; err != nil {
		f.failNext = nil
		return nil, err
	}
	provider := newTestProvider(f.t)
	provider.algorithm, provider.service, provider.path, provider.native = algorithm, service, path, native
	f.created = append(f.created, provider)
	return provider, nil
}

func (f *recordingFactory) OpenKeyFile(ctx context.Context, service, path string, algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.record(algorithm, service, path, false)
}

func (f *recordingFactory) CreateNativeEphemeral(ctx context.Context, service string, algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.natives++
	onCreate := f.onCreate
	f.mu.Unlock()
	if onCreate != nil {
		onCreate()
	}
	return f.record(algorithm, service, "", true)
}

func (f *recordingFactory) CreateEphemeral(algorithm hkdfguard.AeadAlgorithm) (hkdfguard.CryptoProvider, error) {
	f.mu.Lock()
	f.ephemerals++
	onCreate := f.onCreate
	f.mu.Unlock()
	if onCreate != nil {
		onCreate()
	}
	return f.record(algorithm, "", "", false)
}

func (f *recordingFactory) providers() []*testProvider {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*testProvider(nil), f.created...)
}

func (f *recordingFactory) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext = err
}

// capturingHandler records slog records.
type capturingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *capturingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *capturingHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *capturingHandler) WithGroup(string) slog.Handler            { return h }
func (h *capturingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}

func (h *capturingHandler) withEventID(id int64) []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var matched []slog.Record
	for _, r := range h.records {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "event.id" && a.Value.Int64() == id {
				matched = append(matched, r)
				return false
			}
			return true
		})
	}
	return matched
}

func newCapturingLogger() (*slog.Logger, *capturingHandler) {
	h := &capturingHandler{}
	return slog.New(h), h
}

func protect(t *testing.T, p hkdfguard.DataProtector, plaintext string) string {
	t.Helper()
	formatted, err := p.Encrypt(context.Background(), []byte(plaintext))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return formatted
}

func unprotect(p hkdfguard.DataProtector, formatted string) (string, error) {
	n, err := p.MaxDecryptedLength(context.Background(), formatted)
	if err != nil {
		return "", err
	}
	result := make([]byte, n)
	n, err = p.Decrypt(context.Background(), formatted, result)
	return string(result[:n]), err
}

func baseConfig(f *recordingFactory) Config {
	return Config{CryptoProviderFactory: f, ServiceName: "com.example.orders"}
}

func mustBuild(t *testing.T, config Config) *KeyRing {
	t.Helper()
	ring, err := Build(context.Background(), config)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	t.Cleanup(func() { _ = ring.Close() })
	return ring
}

func ephemeral(versions ...int) []EphemeralKey {
	keys := make([]EphemeralKey, len(versions))
	for i, v := range versions {
		keys[i] = EphemeralKey{Version: v}
	}
	return keys
}
