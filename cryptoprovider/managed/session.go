package managed

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySize is the length of a DEK, and of K_chacha, in bytes.
	KeySize = 32

	// NonceSize and TagSize are the random nonce before, and the tag after, every sealed message:
	// nonce ‖ ciphertext ‖ tag, for both algorithms.
	NonceSize = hkdfguard.AeadNonceSize
	TagSize   = hkdfguard.AeadTagSize

	// Overhead is how many bytes longer a sealed message is than its plaintext.
	Overhead = hkdfguard.AeadOverhead
)

// ErrInvalidLength reports a buffer of the wrong size: a value or result too small for the output,
// a value too short to hold a nonce and tag, or a key that isn't KeySize bytes.
var ErrInvalidLength = errors.New("managed: invalid length")

// ErrMalformedValue reports a value that isn't canonical, padded, standard base64, or is too short
// to hold a nonce and tag.
var ErrMalformedValue = errors.New("managed: value malformed")

// chachaLabel and chachaContext are native §3.2's derivation of K_chacha from a DEK.
var (
	chachaLabel   = []byte("hkdfguard-aead-v1")
	chachaContext = []byte{0x02}
)

// deriveChaChaKey writes K_chacha, the ChaCha20-Poly1305 key every implementation derives from a
// DEK, into destination: SP 800-108 HMAC-SHA256 in counter mode, one block, over
// [1]_32 ‖ "hkdfguard-aead-v1" ‖ 0x00 ‖ 0x02 ‖ [256]_32 - the 27-byte input native §3.2 specifies,
// checked against the shared vectors' chachapoly_key.
func deriveChaChaKey(dek, destination []byte) error {
	if len(dek) != KeySize || len(destination) != KeySize {
		return fmt.Errorf("%w: K_chacha is derived from a %d-byte DEK into %d bytes", ErrInvalidLength, KeySize, KeySize)
	}
	mac := hmac.New(sha256.New, dek)
	mac.Write(chachaKDFInput())
	sum := mac.Sum(nil)
	copy(destination, sum)
	hkdfguard.Wipe(sum)
	return nil
}

// chachaKDFInput is the counter-mode KDF's input for K_chacha: the counter (1), the label, a zero
// byte, the context and the output length in bits (256), counter and length big-endian 32-bit.
func chachaKDFInput() []byte {
	input := make([]byte, 0, 4+len(chachaLabel)+1+len(chachaContext)+4)
	input = binary.BigEndian.AppendUint32(input, 1)
	input = append(input, chachaLabel...)
	input = append(input, 0x00)
	input = append(input, chachaContext...)
	return binary.BigEndian.AppendUint32(input, KeySize*8)
}

// session is one AEAD bound to one key, held until it is closed - by an InMemoryProvider or a
// PipelineDataProtector for its whole life. For AES-256-GCM the key is the DEK; for
// ChaCha20-Poly1305 it is K_chacha, and the DEK it came from is not kept.
//
// Go's AEADs keep no per-call state, so one cipher.AEAD serves every concurrent operation; the read
// lock only keeps close (which zeroes the key) from overlapping an operation. Go can't zero the key
// schedule a cipher derives from its key: it stays in the heap until collected.
type session struct {
	algorithm hkdfguard.AeadAlgorithm

	mu     sync.RWMutex
	closed bool
	key    []byte
	aead   cipher.AEAD
	budget *encryptionBudget
	logger *slog.Logger
}

// String describes the session without its key, which fmt would otherwise print.
func (s *session) String() string {
	if s == nil {
		return "managed.session(nil)"
	}
	return fmt.Sprintf("managed.session(%v, key redacted)", s.algorithm)
}

// GoString is String, for %#v.
func (s *session) GoString() string { return s.String() }

// Format writes String whatever the verb, so none of them prints the key.
func (s *session) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, s.String()) }

// LogValue is String, for log/slog.
func (s *session) LogValue() slog.Value { return slog.StringValue(s.String()) }

// newSession builds a session for algorithm over dek, taking ownership of dek: it is zeroed before
// this returns or fails when the session doesn't keep it (ChaCha20-Poly1305 keeps K_chacha only),
// and on close when it does. A caller that must keep the DEK passes a copy.
func newSession(algorithm hkdfguard.AeadAlgorithm, dek []byte, budget *encryptionBudget, logger *slog.Logger) (*session, error) {
	if err := hkdfguard.CheckAeadAlgorithm(algorithm); err != nil {
		hkdfguard.Wipe(dek)
		return nil, err
	}
	if len(dek) != KeySize {
		hkdfguard.Wipe(dek)
		return nil, fmt.Errorf("%w: a DEK must be exactly %d bytes, got %d", ErrInvalidLength, KeySize, len(dek))
	}
	if hkdfguard.IsZero(dek) {
		return nil, errors.New("managed: a DEK must not be all zero")
	}

	key := dek
	var aead cipher.AEAD
	var err error
	switch algorithm {
	case hkdfguard.AES256GCM:
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	case hkdfguard.ChaCha20Poly1305:
		key = make([]byte, KeySize)
		err = deriveChaChaKey(dek, key)
		hkdfguard.Wipe(dek)
		if err == nil {
			aead, err = chacha20poly1305.New(key)
		}
	}
	if err != nil {
		hkdfguard.Wipe(key)
		return nil, err
	}
	return &session{algorithm: algorithm, key: key, aead: aead, budget: budget, logger: logger}, nil
}

// trySeal encrypts plaintext into sealed as nonce ‖ ciphertext ‖ tag, unless the session is closed -
// then it reports ok == false having touched nothing (no encryption counted). Once it starts, it
// zeroes plaintext on success and on every failure.
func (s *session) trySeal(ctx context.Context, plaintext, aad, sealed []byte) (n int, ok bool, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, false, nil
	}
	defer hkdfguard.Wipe(plaintext)

	telemetry := diagnostics.CryptoProviderManaged
	ctx, span := telemetry.Start(ctx, diagnostics.SpanCryptoProviderManagedEncrypt,
		trace.WithAttributes(diagnostics.AttrAlgorithm.String(s.algorithm.String())))
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanCryptoProviderManagedEncrypt,
		diagnostics.AttrPlaintextLength.Int(len(plaintext)), diagnostics.AttrAADLength.Int(len(aad)))

	if len(sealed) < len(plaintext)+Overhead {
		err := fmt.Errorf("%w: the buffer holds %d bytes; sealing %d bytes needs %d", ErrInvalidLength, len(sealed), len(plaintext), len(plaintext)+Overhead)
		diagnostics.RecordError(span, err)
		return 0, true, err
	}

	warn, err := s.budget.consume()
	if err != nil {
		diagnostics.RecordError(span, err)
		return 0, true, err
	}
	if warn {
		count, limit := s.budget.count.Load(), s.budget.limit
		span.AddEvent(diagnostics.EventEncryptionBudgetWarning, trace.WithAttributes(
			diagnostics.AttrEncryptionCount.Int64(count), diagnostics.AttrEncryptionLimit.Int64(limit)))
		// A span event alone is lost without a tracer provider; the log is not.
		diagnostics.EncryptionBudgetWarning(ctx, s.logger, count, limit)
	}

	nonce := sealed[:NonceSize]
	if _, err := rand.Read(nonce); err != nil {
		diagnostics.RecordError(span, err)
		return 0, true, err
	}
	// sealed has room, so Seal writes after the nonce rather than allocating.
	return NonceSize + len(s.aead.Seal(sealed[NonceSize:NonceSize], nonce, plaintext, aad)), true, nil
}

// tryOpen decrypts a sealed message into result, unless the session is closed - then it reports
// ok == false, having done nothing. On an authentication failure result is zeroed.
func (s *session) tryOpen(ctx context.Context, sealed, aad, result []byte) (n int, ok bool, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, false, nil
	}

	telemetry := diagnostics.CryptoProviderManaged
	_, span := telemetry.Start(ctx, diagnostics.SpanCryptoProviderManagedDecrypt,
		trace.WithAttributes(diagnostics.AttrAlgorithm.String(s.algorithm.String())))
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanCryptoProviderManagedDecrypt,
		diagnostics.AttrCiphertextLength.Int(len(sealed)), diagnostics.AttrAADLength.Int(len(aad)))

	if len(sealed) < Overhead {
		err := fmt.Errorf("%w: a sealed message of %d bytes is shorter than the %d-byte nonce and tag", ErrMalformedValue, len(sealed), Overhead)
		diagnostics.RecordError(span, err)
		return 0, true, err
	}
	if plaintextLength := len(sealed) - Overhead; len(result) < plaintextLength {
		err := fmt.Errorf("%w: the result buffer holds %d bytes; this value decrypts to %d", ErrInvalidLength, len(result), plaintextLength)
		diagnostics.RecordError(span, err)
		return 0, true, err
	}

	// Open zeroes what it wrote if authentication fails.
	plaintext, err := s.aead.Open(result[:0], sealed[:NonceSize], sealed[NonceSize:], aad)
	if err != nil {
		hkdfguard.Wipe(result)
		err = fmt.Errorf("%w: the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK than this key's (%s)", hkdfguard.ErrAuthenticationFailed, s.algorithm)
		diagnostics.RecordError(span, err)
		return 0, true, err
	}
	return len(plaintext), true, nil
}

// seal is trySeal in the value form: it seals into scratch memory, encodes that into value as
// canonical base64, and zeroes the scratch. It zeroes plaintext on every path, and reports
// ok == false - with plaintext still zeroed - when the session is closed.
func (s *session) seal(ctx context.Context, plaintext, aad, value []byte) (int, bool, error) {
	if needed := hkdfguard.AeadValueLength(len(plaintext)); len(value) < needed {
		hkdfguard.Wipe(plaintext)
		return 0, true, fmt.Errorf("%w: the value buffer holds %d bytes; encrypting %d bytes needs %d", ErrInvalidLength, len(value), len(plaintext), needed)
	}
	if len(plaintext) > hkdfguard.AeadMaxPlaintextLength {
		hkdfguard.Wipe(plaintext)
		return 0, true, fmt.Errorf("%w: a plaintext of %d bytes is over the %d-byte maximum", ErrInvalidLength, len(plaintext), hkdfguard.AeadMaxPlaintextLength)
	}
	sealed := make([]byte, len(plaintext)+Overhead)
	defer hkdfguard.Wipe(sealed)
	n, ok, err := s.trySeal(ctx, plaintext, aad, sealed)
	if !ok {
		hkdfguard.Wipe(plaintext)
		return 0, false, nil
	}
	if err != nil {
		return 0, true, err
	}
	return hkdfguard.EncodeValue(sealed[:n], value), true, nil
}

// open is tryOpen in the value form: it decodes value strictly into scratch memory, opens that
// into result, and zeroes the scratch.
func (s *session) open(ctx context.Context, value, aad, result []byte) (int, bool, error) {
	if len(value) < hkdfguard.AeadMinValueLength {
		return 0, true, fmt.Errorf("%w: a value of %d characters is shorter than the %d an empty plaintext takes", ErrMalformedValue, len(value), hkdfguard.AeadMinValueLength)
	}
	sealed := make([]byte, len(value)/4*3)
	defer hkdfguard.Wipe(sealed)
	n, canonical := hkdfguard.DecodeValue(value, sealed)
	if !canonical {
		return 0, true, fmt.Errorf("%w: it is not canonical, padded, standard base64", ErrMalformedValue)
	}
	return s.tryOpen(ctx, sealed[:n], aad, result)
}

// close zeroes the key and drops the cipher, waiting for any operation in progress to finish.
// Safe to call more than once.
func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	hkdfguard.Wipe(s.key)
	s.aead = nil
}
