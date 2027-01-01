package managed

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sync"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
)

// PipelineDataProtector is the hkdfguard.PipelineDataProtector for a pipeline runner: it generates a
// random 32-byte DEK in memory and uses it, with one hkdfguard.AeadAlgorithm, for its whole life -
// no native library, no KeyRing, no refresh. Each Encrypt/Decrypt binds the secret identifier as
// Additional Authenticated Data (via hkdfguard.ConfigurationAAD); output is the value form,
// formatted by the supplied hkdfguard.EncryptedFormatProvider and stamped with the key version.
//
// The DEK leaves the process only through WriteDEK or KeyBase64, to the hkdfguard tool that wraps
// it on the host or seals it for the host. No public API accepts a DEK. For ChaCha20-Poly1305 the
// protector encrypts under K_chacha, derived from the DEK, but hands over the DEK itself: the host
// derives K_chacha the same way. Close zeroes the DEK, K_chacha and the base64 form; every later
// operation fails with hkdfguard.ErrClosed. Safe for concurrent use.
//
// Printing or logging a protector, with any fmt verb or through log/slog, shows its algorithm and key
// version, never the DEK.
type PipelineDataProtector struct {
	formatProvider hkdfguard.EncryptedFormatProvider
	keyVersion     int
	algorithm      hkdfguard.AeadAlgorithm
	key            []byte // the DEK, kept to hand over; the session holds its own key
	budget         *encryptionBudget
	session        *session

	mu       sync.Mutex
	base64   []byte
	isClosed bool
}

var _ hkdfguard.PipelineDataProtector = (*PipelineDataProtector)(nil)

// NewPipelineDataProtector returns a protector with a fresh random DEK, used with algorithm
// (hkdfguard.AES256GCM unless the pipeline chose otherwise), that stamps every value with
// keyVersion - the version the host registers this DEK's key file under, with the same algorithm.
// keyVersion must fit 32 bits, signed, as every port reads it and a KeyRing takes it.
func NewPipelineDataProtector(formatProvider hkdfguard.EncryptedFormatProvider, keyVersion int, algorithm hkdfguard.AeadAlgorithm) (*PipelineDataProtector, error) {
	if err := hkdfguard.CheckAeadAlgorithm(algorithm); err != nil {
		return nil, err
	}
	if keyVersion < math.MinInt32 || keyVersion > math.MaxInt32 {
		return nil, fmt.Errorf("managed: the key version must be between %d and %d, got %d: no host could read the values it stamps", math.MinInt32, math.MaxInt32, keyVersion)
	}
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return newPipelineDataProtector(formatProvider, keyVersion, algorithm, key, defaultBudget())
}

// newPipelineDataProtector takes ownership of key, which it zeroes on Close. Only tests pass a DEK
// of their own; no exported API ever accepts one.
func newPipelineDataProtector(formatProvider hkdfguard.EncryptedFormatProvider, keyVersion int, algorithm hkdfguard.AeadAlgorithm, key []byte, budget *encryptionBudget) (*PipelineDataProtector, error) {
	if formatProvider == nil {
		hkdfguard.Wipe(key)
		return nil, errors.New("managed: a format provider is required")
	}
	// The session takes ownership of what it is given (K_chacha replaces it for ChaCha20-Poly1305),
	// so it gets a copy: the DEK itself is what the pipeline hands over.
	sessionKey := make([]byte, len(key))
	copy(sessionKey, key)
	s, err := newSession(algorithm, sessionKey, budget, nil)
	if err != nil {
		hkdfguard.Wipe(sessionKey)
		hkdfguard.Wipe(key)
		return nil, err
	}
	return &PipelineDataProtector{formatProvider: formatProvider, keyVersion: keyVersion, algorithm: algorithm, key: key, budget: budget, session: s}, nil
}

// String describes the protector without its key: fmt prints a struct's unexported fields, the DEK
// among them, unless the type says otherwise.
func (p *PipelineDataProtector) String() string {
	if p == nil {
		return "managed.PipelineDataProtector(nil)"
	}
	return fmt.Sprintf("managed.PipelineDataProtector(%v, key version %d, key redacted)", p.algorithm, p.keyVersion)
}

// GoString is String, for %#v.
func (p *PipelineDataProtector) GoString() string { return p.String() }

// Format writes String whatever the verb, so none of them - %x and %d included - prints the key.
func (p *PipelineDataProtector) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, p.String())
}

// LogValue is String, for log/slog.
func (p *PipelineDataProtector) LogValue() slog.Value { return slog.StringValue(p.String()) }

// Algorithm is the one algorithm the DEK is used with - the one the host must configure for its
// key file.
func (p *PipelineDataProtector) Algorithm() hkdfguard.AeadAlgorithm { return p.algorithm }

// KeyVersion is the version stamped on every value.
func (p *PipelineDataProtector) KeyVersion() int { return p.keyVersion }

// EncryptionCount is the number of encryptions performed under this key so far - see
// MaxEncryptionsPerKey.
func (p *PipelineDataProtector) EncryptionCount() int64 { return p.budget.count.Load() }

// KeyBase64 returns the DEK, base64-encoded, for handing to the hkdfguard tool at the end of the
// pipeline. It is encoded once, into a buffer this protector owns and zeroes on
// Close, and the same slice is returned on every call; nil after Close. Never convert it to a
// string, and pass it to the wrap tool on standard input, never as an argument or environment
// variable.
func (p *PipelineDataProtector) KeyBase64() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isClosed {
		return nil
	}
	if p.base64 == nil {
		p.base64 = make([]byte, base64.StdEncoding.EncodedLen(len(p.key)))
		base64.StdEncoding.Encode(p.base64, p.key)
	}
	return p.base64
}

// WriteDEK writes the DEK - never K_chacha - to destination exactly as the hkdfguard tool's
// --dek-stdin reads it (seal-dek in the pipeline, or wrap on the host) - its
// base64 form as ASCII (44 bytes), with no line ending - and then flushes destination if it has a
// Flush() error method. The base64 is encoded straight from the key into a buffer of its own,
// never through a string or the buffer KeyBase64 returns, and zeroed once the write and flush
// complete. Pass the pipe itself, never a buffering writer such as a *bufio.Writer or
// bytes.Buffer: its copy of the key is out of reach, and nothing wipes it. destination is left
// open: close it afterwards, so the tool sees the end of its input.
//
// It fails when destination is nil, with ctx's error when ctx has ended (nothing is written), with
// hkdfguard.ErrClosed after Close, and with the error the write or flush returns.
func (p *PipelineDataProtector) WriteDEK(ctx context.Context, destination io.Writer) error {
	if destination == nil {
		return errors.New("managed: a destination for the key is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ascii := make([]byte, base64.StdEncoding.EncodedLen(KeySize))
	defer hkdfguard.Wipe(ascii)
	p.mu.Lock()
	if p.isClosed {
		p.mu.Unlock()
		return hkdfguard.ErrClosed
	}
	base64.StdEncoding.Encode(ascii, p.key)
	p.mu.Unlock()

	if _, err := destination.Write(ascii); err != nil {
		return err
	}
	if flusher, ok := destination.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}

// Encrypt encrypts plaintext bound to secretIdentifier (the configuration key the value will be
// stored under) and formats the result. plaintext is not zeroed: the caller owns it.
func (p *PipelineDataProtector) Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionProtectorEncrypt)
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionProtectorEncrypt,
		diagnostics.AttrName.String(secretIdentifier), diagnostics.AttrPlaintextLength.Int(len(plaintext)))

	formatted, err := p.encrypt(ctx, plaintext, secretIdentifier)
	if err != nil {
		diagnostics.RecordError(span, telemetry.LoggedError(err, secretIdentifier))
	}
	return formatted, err
}

func (p *PipelineDataProtector) encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error) {
	aad, err := hkdfguard.ConfigurationAAD(secretIdentifier)
	if err != nil {
		return "", err
	}

	// The session zeroes what it encrypts; the caller's plaintext is theirs to keep.
	scratch := make([]byte, len(plaintext))
	copy(scratch, plaintext)
	defer hkdfguard.Wipe(scratch)

	value := make([]byte, hkdfguard.AeadValueLength(len(plaintext)))
	n, ok, err := p.session.seal(ctx, scratch, aad, value)
	if !ok {
		return "", hkdfguard.ErrClosed
	}
	if err != nil {
		return "", err
	}
	return p.formatProvider.Format(ctx, hkdfguard.KeyTrackingValue{KeyVersion: p.keyVersion, Value: value[:n]})
}

// Decrypt parses encrypted and decrypts it into result, verifying it was encrypted for
// secretIdentifier, and returns the number of bytes written. A value stamped with another key
// version fails with hkdfguard.ErrKeyNotFound; one encrypted for another identifier with
// hkdfguard.ErrAuthenticationFailed.
func (p *PipelineDataProtector) Decrypt(ctx context.Context, encrypted, secretIdentifier string, result []byte) (int, error) {
	telemetry := diagnostics.DataProtection
	ctx, span := telemetry.Start(ctx, diagnostics.SpanDataProtectionProtectorDecrypt)
	defer span.End()
	telemetry.LogSensitiveOperation(span, diagnostics.SpanDataProtectionProtectorDecrypt,
		diagnostics.AttrName.String(secretIdentifier), diagnostics.AttrEncryptedLength.Int(len(encrypted)))

	n, err := p.decrypt(ctx, encrypted, secretIdentifier, result)
	if err != nil {
		diagnostics.RecordError(span, telemetry.LoggedError(err, secretIdentifier))
	}
	return n, err
}

func (p *PipelineDataProtector) decrypt(ctx context.Context, encrypted, secretIdentifier string, result []byte) (int, error) {
	aad, err := hkdfguard.ConfigurationAAD(secretIdentifier)
	if err != nil {
		return 0, err
	}
	value, err := p.formatProvider.Parse(ctx, encrypted)
	if err != nil {
		return 0, err
	}
	if value.KeyVersion != p.keyVersion {
		return 0, fmt.Errorf("%w: version %d", hkdfguard.ErrKeyNotFound, value.KeyVersion)
	}

	n, ok, err := p.session.open(ctx, value.Value, aad, result)
	if !ok {
		return 0, hkdfguard.ErrClosed
	}
	return n, err
}

// MaxDecryptedLength is an upper bound on how many bytes Decrypt will write for encrypted.
func (p *PipelineDataProtector) MaxDecryptedLength(ctx context.Context, encrypted string) (int, error) {
	return p.formatProvider.MaxDecryptedLength(ctx, encrypted)
}

// Close zeroes the DEK, the session's key and the base64 form. Safe to call more than once.
func (p *PipelineDataProtector) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isClosed {
		return nil
	}
	p.isClosed = true
	p.session.close()
	hkdfguard.Wipe(p.key)
	hkdfguard.Wipe(p.base64)
	return nil
}
