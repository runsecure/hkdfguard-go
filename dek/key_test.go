package dek

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
)

func TestKey_RoundTrips_WithAndWithoutAAD(t *testing.T) {
	key, _ := newTestKey(t)
	for _, aad := range [][]byte{nil, []byte("purpose")} {
		ciphertext, err := key.Encrypt(context.Background(), []byte("hello"), aad)
		if err != nil {
			t.Fatal(err)
		}
		result := make([]byte, 5)
		if n, err := key.Decrypt(context.Background(), ciphertext, aad, result); err != nil || string(result[:n]) != "hello" {
			t.Errorf("aad %q: %q, %v", aad, result[:n], err)
		}
	}
}

func TestKey_AMismatchedAAD_FailsAuthentication(t *testing.T) {
	key, _ := newTestKey(t)
	ciphertext, _ := key.Encrypt(context.Background(), []byte("hello"), []byte("right"))

	if _, err := key.Decrypt(context.Background(), ciphertext, []byte("wrong"), make([]byte, 5)); !errors.Is(err, hkdfguard.ErrAuthenticationFailed) {
		t.Errorf("error = %v", err)
	}
}

func TestKey_ZeroesThePlaintext(t *testing.T) {
	key, _ := newTestKey(t)
	plaintext := []byte("top secret")

	_, _ = key.Encrypt(context.Background(), plaintext, nil)

	if !hkdfguard.IsZero(plaintext) {
		t.Errorf("plaintext left as %q", plaintext)
	}
}

func TestKey_TrimsToWhatTheProviderWrote(t *testing.T) {
	provider := newTestProvider(t)
	provider.extra = 10 // over-allocates
	ciphertext, err := NewKey(provider).Encrypt(context.Background(), []byte("hello"), nil)

	if err != nil || len(ciphertext) != hkdfguard.AeadValueLength(5) || cap(ciphertext) != len(ciphertext) {
		t.Errorf("ciphertext len %d cap %d, %v", len(ciphertext), cap(ciphertext), err)
	}
}

func TestKey_Close_ClosesTheProviderOnce(t *testing.T) {
	key, provider := newTestKey(t)

	_ = key.Close()
	_ = key.Close()

	if provider.closes() != 1 {
		t.Errorf("provider closed %d times", provider.closes())
	}
}

func TestKey_WithSensitiveLoggingEnabled_StillRoundTrips(t *testing.T) {
	telemetry := diagnostics.DataProtection
	original := telemetry.SensitiveLoggingEnabled()
	telemetry.SetSensitiveLogging(true)
	t.Cleanup(func() { telemetry.SetSensitiveLogging(original) })

	key, _ := newTestKey(t)
	ciphertext, _ := key.Encrypt(context.Background(), []byte("hello"), nil)
	result := make([]byte, 5)
	if n, err := key.Decrypt(context.Background(), ciphertext, nil, result); err != nil || !bytes.Equal(result[:n], []byte("hello")) {
		t.Errorf("%q, %v", result[:n], err)
	}
}

func TestKey_HasItsProvidersAlgorithm(t *testing.T) {
	provider := newTestProvider(t)
	provider.algorithm = hkdfguard.ChaCha20Poly1305
	if got := NewKey(provider).Algorithm(); got != hkdfguard.ChaCha20Poly1305 {
		t.Errorf("Algorithm() = %v", got)
	}
}

func TestKey_EncryptAndEncryptTo_GiveTheSameForm_AndBothDecrypt(t *testing.T) {
	key, _ := newTestKey(t)
	whole, _ := key.Encrypt(bg, []byte("hello"), nil)

	buffer := make([]byte, key.ValueBufferLength(5))
	n, err := key.EncryptTo(bg, []byte("hello"), nil, buffer)
	if err != nil || n != len(whole) || n != hkdfguard.AeadValueLength(5) {
		t.Fatalf("EncryptTo = %d, %v; Encrypt gave %d", n, err, len(whole))
	}
	for _, value := range [][]byte{whole, buffer[:n]} {
		result := make([]byte, hkdfguard.MaxPlaintextLength(len(value)))
		if m, err := key.Decrypt(bg, value, nil, result); err != nil || string(result[:m]) != "hello" {
			t.Errorf("%q, %v", result[:m], err)
		}
	}
}

func TestKey_AnEncryptionLimit_IsReported_AndStillFails(t *testing.T) {
	key, provider := newTestKey(t)
	var reports atomic.Int32
	report := func(error) { reports.Add(1); panic("a faulty report is ignored") }
	key.onLimit.Store(&report)
	provider.refuseToEncrypt()

	plaintext := []byte("secret")
	if _, err := key.Encrypt(bg, plaintext, nil); !errors.Is(err, hkdfguard.ErrEncryptionLimitReached) {
		t.Errorf("error = %v", err)
	}
	if reports.Load() != 1 || !hkdfguard.IsZero(plaintext) {
		t.Errorf("reports %d, plaintext %q", reports.Load(), plaintext)
	}
	if _, err := key.Encrypt(bg, []byte("x"), nil); errors.Is(err, hkdfguard.ErrAuthenticationFailed) {
		t.Error("unexpected")
	}
}
