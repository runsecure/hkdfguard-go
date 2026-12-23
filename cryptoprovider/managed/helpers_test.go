package managed

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func mustEncrypt(t *testing.T, p hkdfguard.CryptoProvider, plaintext, aad []byte) []byte {
	t.Helper()
	ciphertext := make([]byte, p.ValueBufferLength(len(plaintext)))
	n, err := p.Encrypt(context.Background(), bytes.Clone(plaintext), aad, ciphertext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return ciphertext[:n]
}

func mustDecrypt(t *testing.T, p hkdfguard.CryptoProvider, ciphertext, aad []byte) []byte {
	t.Helper()
	plaintext := make([]byte, p.MaxPlaintextLength(len(ciphertext)))
	n, err := p.Decrypt(context.Background(), ciphertext, aad, plaintext)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	return plaintext[:n]
}

func requireRoundTrip(t *testing.T, p hkdfguard.CryptoProvider) {
	t.Helper()
	plaintext := []byte("top secret")
	if got := mustDecrypt(t, p, mustEncrypt(t, p, plaintext, nil), nil); !bytes.Equal(got, plaintext) {
		t.Errorf("round trip gave %q", got)
	}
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

// withEventID returns the records carrying event.id == id.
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

func (h *capturingHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.records)
}

func newCapturingLogger() (*slog.Logger, *capturingHandler) {
	h := &capturingHandler{}
	return slog.New(h), h
}

// useSpanRecorder installs a global tracer provider recording every span for this test.
func useSpanRecorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	otel.SetTracerProvider(provider)
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	return recorder
}

// testFormatProvider formats values as "enc::v<version>::<value>", like the DefaultFormatProvider:
// the value form is already the base64 text.
type testFormatProvider struct{}

func (testFormatProvider) Format(_ context.Context, value hkdfguard.KeyTrackingValue) (string, error) {
	return fmt.Sprintf("enc::v%d::%s", value.KeyVersion, value.Value), nil
}

func (testFormatProvider) Parse(_ context.Context, encrypted string) (hkdfguard.KeyTrackingValue, error) {
	parts := strings.Split(encrypted, "::")
	if len(parts) != 3 || parts[0] != "enc" || !strings.HasPrefix(parts[1], "v") {
		return hkdfguard.KeyTrackingValue{}, errors.New("malformed value")
	}
	version, err := strconv.Atoi(parts[1][1:])
	if err != nil {
		return hkdfguard.KeyTrackingValue{}, err
	}
	return hkdfguard.KeyTrackingValue{KeyVersion: version, Value: []byte(parts[2])}, nil
}

func (testFormatProvider) MaxDecryptedLength(_ context.Context, encrypted string) (int, error) {
	parts := strings.Split(encrypted, "::")
	if len(parts) != 3 {
		return 0, errors.New("malformed value")
	}
	return hkdfguard.MaxPlaintextLength(len(parts[2])), nil
}
