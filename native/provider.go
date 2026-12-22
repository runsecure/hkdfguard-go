package native

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
)

// ErrInvalidValue reports a value Decrypt can't take: its length isn't a multiple of 4, or is
// below the 40 characters the shortest value takes. The format provider refuses anything that
// isn't canonical base64 before a key sees it, so this is a backstop.
var ErrInvalidValue = errors.New("native: value malformed")

// ErrBufferTooSmall reports an output buffer smaller than ValueBufferLength or MaxPlaintextLength
// asks for, or a plaintext over AeadMaxPlaintextLength.
var ErrBufferTooSmall = errors.New("native: buffer too small")

// openAAD is the session-opening probe's AAD: it matches no purpose a protector or cache produces.
var openAAD = []byte("HkdfGuard.Native:open")

// Provider is a key held by the native HkdfGuard library: a key file's DEK, or a native ephemeral
// key's (a payload the library generated and wrapped, kept here in memory only). The DEK - and,
// for ChaCha20-Poly1305, K_chacha - never enters this process's memory: every call hands the
// caller's buffers straight to the library, which encrypts into the value form (see
// hkdfguard.EncodeValue) and decrypts from it. Nothing is copied or base64-encoded here.
//
// Created only by Factory, which opens the key's native session first. Safe for concurrent use.
// A call that has to reopen the session (after an idle eviction, or a key file change) does so on
// the calling goroutine, which on a TPM takes tens to hundreds of milliseconds; every other call is
// in-memory AEAD.
type Provider struct {
	library     kmsLibrary
	service     string
	keyFilePath string
	algorithm   hkdfguard.AeadAlgorithm
	identity    keyIdentity
	logger      *slog.Logger

	// A native ephemeral key's payload: never exposed, logged or written anywhere. Nil for a key
	// file.
	payload []byte

	// 1 while the provider is open, plus one per call in flight. Close takes the 1 away; whoever
	// brings it to 0 releases a native ephemeral key's session and zeroes its payload - so neither
	// happens under a call still using them, and Close never waits.
	references atomic.Int64
	closed     atomic.Bool

	// Logged once per change, never per call.
	suspended              atomic.Bool
	loggedEncryptionLimit  atomic.Bool
	loggedRotationRequired atomic.Bool
	loggedPayloadExpired   atomic.Bool

	// releaseFinished, when set (tests only), is called once a native ephemeral key's payload has
	// been released and zeroed.
	releaseFinished func()
}

var _ hkdfguard.CryptoProvider = (*Provider)(nil)

func newProvider(library kmsLibrary, service, keyFilePath string, payload []byte, algorithm hkdfguard.AeadAlgorithm, logger *slog.Logger) *Provider {
	p := &Provider{
		library: library, service: service, keyFilePath: keyFilePath, payload: payload, algorithm: algorithm, logger: logger,
		identity: keyIdentity{service: service, keyFilePath: keyFilePath, algorithm: algorithm},
	}
	p.references.Store(1)
	return p
}

// ServiceName is the service whose KEK the key is wrapped under.
func (p *Provider) ServiceName() string { return p.service }

// KeyFilePath is the key file's absolute path; "" for a native ephemeral key.
func (p *Provider) KeyFilePath() string { return p.keyFilePath }

// IsNativeEphemeral reports whether this is a native ephemeral key, whose payload lives only in
// this provider.
func (p *Provider) IsNativeEphemeral() bool { return p.payload != nil }

// Algorithm is the key's one algorithm, fixed when it was opened.
func (p *Provider) Algorithm() hkdfguard.AeadAlgorithm { return p.algorithm }

// ValueBufferLength is the value form's length plus one byte, for the NUL the library writes
// after it.
func (p *Provider) ValueBufferLength(plaintextLength int) int {
	return AeadValueLength(plaintextLength) + 1
}

// MaxPlaintextLength is an upper bound on the plaintext of a value of valueLength characters.
func (p *Provider) MaxPlaintextLength(valueLength int) int {
	return hkdfguard.MaxPlaintextLength(valueLength)
}

// Encrypt encrypts plaintext, bound to aad, into value in the value form and returns the number of
// characters written; value must hold ValueBufferLength(len(plaintext)) bytes. plaintext is zeroed
// on every path, including the ones that never reach the library.
//
// It fails with an error wrapping hkdfguard.ErrClosed once the provider is closed;
// ErrBufferTooSmall for a plaintext over AeadMaxPlaintextLength or a value buffer too small; and an
// *Error for a native refusal - hkdfguard.ErrEncryptionLimitReached for a key at its budget or past
// the policy's encrypt_max_age_seconds, hkdfguard.ErrKeyAccessSuspended, hkdfguard.ErrKeyExpired
// and the rest (see Error). ctx is checked before the native call, which can't be cancelled.
func (p *Provider) Encrypt(ctx context.Context, plaintext, aad, value []byte) (int, error) {
	defer hkdfguard.Wipe(plaintext)
	if !p.enter() {
		return 0, fmt.Errorf("%w: %s", hkdfguard.ErrClosed, p.identity)
	}
	defer p.exit()
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if len(plaintext) > AeadMaxPlaintextLength {
		return 0, fmt.Errorf("%w: the plaintext is over the native maximum of %d bytes", ErrBufferTooSmall, AeadMaxPlaintextLength)
	}
	expected := AeadValueLength(len(plaintext))
	if len(value) < expected+1 {
		return 0, fmt.Errorf("%w: a %d-byte plaintext needs a value buffer of %d bytes, got %d", ErrBufferTooSmall, len(plaintext), expected+1, len(value))
	}

	var status, written int32
	if p.payload == nil {
		status, written = p.library.encrypt(p.service, p.keyFilePath, int32(p.algorithm), aad, plaintext, value)
	} else {
		status, written = p.library.encryptWrapped(p.service, p.payload, int32(p.algorithm), aad, plaintext, value)
	}
	if status != statusOK {
		// Whatever the library wrote is cleared, rather than relying on it to have left nothing.
		hkdfguard.Wipe(value)
		return 0, p.failed(ctx, status, phaseEncrypt)
	}
	p.succeeded(ctx)
	if int(written) != expected {
		hkdfguard.Wipe(value)
		return 0, fmt.Errorf("native: %s: the native library reported writing %d characters, not the %d a value of %d bytes takes", p.identity, written, expected, len(plaintext))
	}
	return expected, nil
}

// Decrypt decrypts value (the value form, as ASCII bytes) bound to aad into result and returns the
// number of bytes written; result must hold MaxPlaintextLength(len(value)) bytes. value is never
// modified, and result is zeroed on every failure, including the ones that never reach the library.
//
// It fails with an error wrapping hkdfguard.ErrClosed once the provider is closed; ErrInvalidValue
// for a value of an impossible length; ErrBufferTooSmall for a result too small; and an *Error for a
// native refusal - hkdfguard.ErrAuthenticationFailed for a value altered, under another AAD, or
// encrypted under another algorithm or DEK, and the rest (see Error).
func (p *Provider) Decrypt(ctx context.Context, value, aad, result []byte) (int, error) {
	if !p.enter() {
		hkdfguard.Wipe(result)
		return 0, fmt.Errorf("%w: %s", hkdfguard.ErrClosed, p.identity)
	}
	defer p.exit()
	if err := ctx.Err(); err != nil {
		hkdfguard.Wipe(result)
		return 0, err
	}

	if len(value)%4 != 0 || len(value) < hkdfguard.AeadMinValueLength {
		hkdfguard.Wipe(result)
		return 0, fmt.Errorf("%w: a value is a multiple of 4 characters, and at least %d; got %d", ErrInvalidValue, hkdfguard.AeadMinValueLength, len(value))
	}
	maximum := p.MaxPlaintextLength(len(value))
	if len(result) < maximum {
		hkdfguard.Wipe(result)
		return 0, fmt.Errorf("%w: a %d-character value needs a result buffer of %d bytes, got %d", ErrBufferTooSmall, len(value), maximum, len(result))
	}

	var status, written int32
	if p.payload == nil {
		status, written = p.library.decrypt(p.service, p.keyFilePath, int32(p.algorithm), aad, value, result)
	} else {
		status, written = p.library.decryptWrapped(p.service, p.payload, int32(p.algorithm), aad, value, result)
	}
	if status != statusOK {
		// Whatever the library wrote - plaintext of a value that failed authentication, say - is
		// cleared, rather than relying on it to have left nothing.
		hkdfguard.Wipe(result)
		return 0, p.failed(ctx, status, phaseDecrypt)
	}
	p.succeeded(ctx)
	if written < 0 || int(written) > maximum {
		hkdfguard.Wipe(result)
		return 0, fmt.Errorf("native: %s: the native library reported %d bytes of plaintext, outside the 0-%d a value of %d characters holds", p.identity, written, maximum, len(value))
	}
	return int(written), nil
}

// open is the session-opening probe: an empty plaintext under openAAD, its value discarded. It
// runs every check a first call runs - key file trust, KEK access, policy, memory locking, the
// algorithm - so a bad key fails when it is opened rather than at its first Encrypt. It uses one
// unit of the algorithm's encryption budget.
func (p *Provider) open() error {
	value := make([]byte, hkdfguard.AeadMinValueLength+1)
	var status int32
	if p.payload == nil {
		status, _ = p.library.encrypt(p.service, p.keyFilePath, int32(p.algorithm), openAAD, nil, value)
	} else {
		status, _ = p.library.encryptWrapped(p.service, p.payload, int32(p.algorithm), openAAD, nil, value)
	}
	hkdfguard.Wipe(value)
	if status != statusOK {
		return mapStatus(status, phaseOpen, p.identity, p.library.describeStatus)
	}
	return nil
}

func (p *Provider) failed(ctx context.Context, status int32, during phase) error {
	err := mapStatus(status, during, p.identity, p.library.describeStatus)
	p.logChange(ctx, status)
	return err
}

func (p *Provider) succeeded(ctx context.Context) {
	if p.suspended.Load() && p.suspended.CompareAndSwap(true, false) {
		quietly(func() { diagnostics.NativeKeyAccessResumed(ctx, p.logger, p.identity.String()) })
	}
}

// logChange logs a state change once per change, never per call: suspended (until a success),
// and the first encryption limit, rotation required and payload expired.
func (p *Provider) logChange(ctx context.Context, status int32) {
	key := p.identity.String()
	switch {
	case status == errSessionSuspended && p.suspended.CompareAndSwap(false, true):
		quietly(func() { diagnostics.NativeKeyAccessSuspended(ctx, p.logger, key) })
	case status == errEncryptionLimitReached && p.loggedEncryptionLimit.CompareAndSwap(false, true):
		quietly(func() { diagnostics.NativeEncryptionLimitReached(ctx, p.logger, key) })
	case status == errKeyRotationRequired && p.loggedRotationRequired.CompareAndSwap(false, true):
		remedy := "Deploy a new key file at a higher version."
		if p.payload != nil {
			remedy = "The ring rotates to a new ephemeral key."
		}
		quietly(func() { diagnostics.NativeKeyRotationRequired(ctx, p.logger, key, remedy) })
	case status == errPayloadExpired && p.loggedPayloadExpired.CompareAndSwap(false, true):
		quietly(func() { diagnostics.NativePayloadExpired(ctx, p.logger, key) })
	}
}

// quietly runs the application's logger so that a panic from it can never replace the error a
// call is about to return, nor fail a call that succeeded.
func quietly(f func()) {
	defer func() { _ = recover() }()
	f()
}

// enter takes a reference for one call, and reports false once the provider is closed - even while
// calls already in flight hold the count above zero, so that steady overlapping traffic can never
// keep a closed key working (or its native session and payload from being released).
func (p *Provider) enter() bool {
	for {
		if p.closed.Load() {
			return false
		}
		current := p.references.Load()
		if current <= 0 {
			return false
		}
		if p.references.CompareAndSwap(current, current+1) {
			// Close may have run between the check and the swap: give the reference back.
			if p.closed.Load() {
				p.exit()
				return false
			}
			return true
		}
	}
}

func (p *Provider) exit() {
	if p.references.Add(-1) == 0 {
		p.release()
	}
}

// release runs once the last reference is gone: a native ephemeral key's session is ended now
// rather than at its idle timeout, and its payload zeroed. A key file's session is the library's
// to end: it wipes it after its idle timeout, when the file changes, or at process exit.
func (p *Provider) release() {
	if p.payload == nil {
		return
	}
	defer func() {
		hkdfguard.Wipe(p.payload)
		if p.releaseFinished != nil {
			p.releaseFinished()
		}
	}()
	// Idle eviction ends the session anyway, and the payload is about to be gone: a failure is
	// logged and ignored.
	if status := p.library.releaseWrappedKey(p.service, p.payload); status != statusOK {
		err := mapStatus(status, phaseOpen, p.identity, p.library.describeStatus)
		quietly(func() {
			diagnostics.OperationFailed(context.Background(), p.logger, "hkdfguard.native.release_wrapped_key", err)
		})
	}
}

// Close marks the provider closed; later calls fail with hkdfguard.ErrClosed, with the plaintext
// zeroed. It never blocks. A key file's native session is left to the library. A native ephemeral
// key's session is released, and its payload zeroed, as soon as calls already in flight finish.
// Safe to call more than once; it always returns nil.
func (p *Provider) Close() error {
	if p.closed.CompareAndSwap(false, true) {
		p.exit()
	}
	return nil
}
