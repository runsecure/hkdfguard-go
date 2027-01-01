package hkdfguard_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

func TestAeadAlgorithm_NativeConstants(t *testing.T) {
	// The numbers are HKDFGUARD_AEAD_*, passed to the native library unchanged.
	if hkdfguard.AES256GCM != 1 || hkdfguard.ChaCha20Poly1305 != 2 {
		t.Fatalf("AES256GCM = %d, ChaCha20Poly1305 = %d; want 1 and 2", hkdfguard.AES256GCM, hkdfguard.ChaCha20Poly1305)
	}
	if hkdfguard.DefaultAeadAlgorithm != hkdfguard.AES256GCM {
		t.Errorf("DefaultAeadAlgorithm = %v", hkdfguard.DefaultAeadAlgorithm)
	}
}

func TestParseAeadAlgorithm_ReadsTheConfigurationNamesIgnoringCase(t *testing.T) {
	for name, want := range map[string]hkdfguard.AeadAlgorithm{
		"Aes256Gcm": hkdfguard.AES256GCM, "aes256gcm": hkdfguard.AES256GCM,
		"ChaCha20Poly1305": hkdfguard.ChaCha20Poly1305, "CHACHA20POLY1305": hkdfguard.ChaCha20Poly1305,
	} {
		got, err := hkdfguard.ParseAeadAlgorithm(name)
		if err != nil || got != want {
			t.Errorf("ParseAeadAlgorithm(%q) = %v, %v; want %v", name, got, err, want)
		}
		if got.String() != map[hkdfguard.AeadAlgorithm]string{hkdfguard.AES256GCM: "Aes256Gcm", hkdfguard.ChaCha20Poly1305: "ChaCha20Poly1305"}[want] {
			t.Errorf("String() = %q", got.String())
		}
	}
	for _, name := range []string{"", "AesGcm", "1", "ChaCha20"} {
		if _, err := hkdfguard.ParseAeadAlgorithm(name); !errors.Is(err, hkdfguard.ErrInvalidAlgorithm) {
			t.Errorf("ParseAeadAlgorithm(%q) = %v; want ErrInvalidAlgorithm", name, err)
		}
	}
	if err := hkdfguard.CheckAeadAlgorithm(3); !errors.Is(err, hkdfguard.ErrInvalidAlgorithm) {
		t.Errorf("CheckAeadAlgorithm(3) = %v", err)
	}
}

func TestParseEphemeralKeyStorage(t *testing.T) {
	for name, want := range map[string]hkdfguard.EphemeralKeyStorage{"Managed": hkdfguard.EphemeralKeysManaged, "native": hkdfguard.EphemeralKeysNative} {
		if got, err := hkdfguard.ParseEphemeralKeyStorage(name); err != nil || got != want {
			t.Errorf("ParseEphemeralKeyStorage(%q) = %v, %v", name, got, err)
		}
	}
	if _, err := hkdfguard.ParseEphemeralKeyStorage("Disk"); err == nil {
		t.Error("ParseEphemeralKeyStorage(Disk) succeeded")
	}
}

func TestAeadValueLength_MatchesTheEncodingOfNonceCiphertextAndTag(t *testing.T) {
	for n := range 100 {
		want := base64.StdEncoding.EncodedLen(n + hkdfguard.AeadOverhead)
		if got := hkdfguard.AeadValueLength(n); got != want {
			t.Fatalf("AeadValueLength(%d) = %d, want %d", n, got, want)
		}
		if got := hkdfguard.MaxPlaintextLength(want); got < n || got > n+2 {
			t.Fatalf("MaxPlaintextLength(%d) = %d for a %d-byte plaintext", want, got, n)
		}
	}
	if hkdfguard.AeadValueLength(0) != hkdfguard.AeadMinValueLength {
		t.Errorf("AeadValueLength(0) = %d", hkdfguard.AeadValueLength(0))
	}
	for _, m := range []int{0, 3, 36, 39} {
		if got := hkdfguard.MaxPlaintextLength(m); got != 0 {
			t.Errorf("MaxPlaintextLength(%d) = %d, want 0", m, got)
		}
	}
}

func TestIsCanonicalValue(t *testing.T) {
	canonical := []string{"", "AAAA", "AA==", "AAA=", "QQ==", "QUI=", "QUJD", "+/+/"}
	for _, v := range canonical {
		if !hkdfguard.IsCanonicalValue(v) || !hkdfguard.IsCanonicalValue([]byte(v)) {
			t.Errorf("IsCanonicalValue(%q) = false", v)
		}
	}
	notCanonical := []string{
		"AA", "AAA", // missing padding
		"QR==", "QUJ=", // non-zero unused bits
		"AA=A", "A===", "====", // padding misplaced or too long
		"AAAA\n", "AA AA", "AAA\r", // whitespace
		"-_-_",   // URL alphabet
		"enc::v", // anything else
	}
	for _, v := range notCanonical {
		if hkdfguard.IsCanonicalValue(v) {
			t.Errorf("IsCanonicalValue(%q) = true", v)
		}
	}
}

func TestEncodeDecodeValue_RoundTrip_AndRefusesNonCanonical(t *testing.T) {
	sealed := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	value := make([]byte, base64.StdEncoding.EncodedLen(len(sealed)))
	n := hkdfguard.EncodeValue(sealed, value)
	if string(value[:n]) != base64.StdEncoding.EncodeToString(sealed) {
		t.Fatalf("EncodeValue = %q", value[:n])
	}
	out := make([]byte, n/4*3)
	m, ok := hkdfguard.DecodeValue(value[:n], out)
	if !ok || !bytes.Equal(out[:m], sealed) {
		t.Fatalf("DecodeValue = %q, %v", out[:m], ok)
	}
	if _, ok := hkdfguard.DecodeValue([]byte("QR=="), make([]byte, 3)); ok {
		t.Error("DecodeValue accepted non-zero unused bits")
	}
	if _, ok := hkdfguard.DecodeValue([]byte("AAAA"), make([]byte, 2)); ok {
		t.Error("DecodeValue accepted a destination too small")
	}
}

func TestUnknownConfigurationNames_AreQuotedEscaped(t *testing.T) {
	_, algorithm := hkdfguard.ParseAeadAlgorithm("a\nb")
	_, storage := hkdfguard.ParseEphemeralKeyStorage("a\nb")
	for _, err := range []error{algorithm, storage} {
		if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `'a\nb'`) {
			t.Errorf("got %q", err)
		}
	}
}
