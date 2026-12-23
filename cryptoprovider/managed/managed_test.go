package managed

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

var algorithms = []hkdfguard.AeadAlgorithm{hkdfguard.AES256GCM, hkdfguard.ChaCha20Poly1305}

type vectors struct {
	DEK           string `json:"dek"`
	ChaChaPolyKey struct {
		KDFInput string `json:"kdf_input"`
		Key      string `json:"key"`
	} `json:"chachapoly_key"`
	Valid, Invalid []struct {
		ID        string `json:"id"`
		Algorithm int    `json:"algorithm"`
		AAD       string `json:"aad"`
		Plaintext string `json:"plaintext"`
		Value     string `json:"value"`
		Expect    string `json:"expect"`
	}
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/aead-sessions-v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectors_ChaChaKeyDerivation_MatchesNativeExactly(t *testing.T) {
	v := loadVectors(t)
	if got := hex.EncodeToString(chachaKDFInput()); got != v.ChaChaPolyKey.KDFInput {
		t.Errorf("KDF input = %s, want %s", got, v.ChaChaPolyKey.KDFInput)
	}
	key := make([]byte, KeySize)
	if err := deriveChaChaKey(unhex(t, v.DEK), key); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key); got != v.ChaChaPolyKey.Key {
		t.Errorf("K_chacha = %s, want %s", got, v.ChaChaPolyKey.Key)
	}
}

func vectorProvider(t *testing.T, v vectors, algorithm int) *InMemoryProvider {
	t.Helper()
	p, err := newInMemoryProvider(hkdfguard.AeadAlgorithm(algorithm), unhex(t, v.DEK), defaultBudget(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestVectors_EveryValidValue_Decrypts(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Valid {
		p := vectorProvider(t, v, c.Algorithm)
		result := make([]byte, p.MaxPlaintextLength(len(c.Value)))
		n, err := p.Decrypt(t.Context(), []byte(c.Value), unhex(t, c.AAD), result)
		if err != nil || !bytes.Equal(result[:n], unhex(t, c.Plaintext)) {
			t.Errorf("%s: decrypted %x, %v", c.ID, result[:n], err)
		}
	}
}

func TestVectors_EveryByteLevelInvalidValue_Fails(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Invalid {
		if c.Expect == "ALGORITHM_UNSUPPORTED" {
			if _, err := newInMemoryProvider(hkdfguard.AeadAlgorithm(c.Algorithm), unhex(t, v.DEK), defaultBudget(), nil); !errors.Is(err, hkdfguard.ErrInvalidAlgorithm) {
				t.Errorf("%s: %v", c.ID, err)
			}
			continue
		}
		p := vectorProvider(t, v, c.Algorithm)
		result := make([]byte, max(64, p.MaxPlaintextLength(len(c.Value))))
		_, err := p.Decrypt(t.Context(), []byte(c.Value), unhex(t, c.AAD), result)
		want := map[string]error{"CIPHERTEXT_AUTH_FAILED": hkdfguard.ErrAuthenticationFailed, "CIPHERTEXT_MALFORMED": ErrMalformedValue}[c.Expect]
		if !errors.Is(err, want) {
			t.Errorf("%s: error = %v, want %v", c.ID, err, want)
		}
		if !hkdfguard.IsZero(result) {
			t.Errorf("%s: result not zeroed", c.ID)
		}
	}
}

func TestInMemoryProvider_RoundTripsInTheValueForm_ForEachAlgorithm(t *testing.T) {
	for _, algorithm := range algorithms {
		p, err := NewInMemoryProvider(algorithm, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p.Algorithm() != algorithm {
			t.Errorf("Algorithm() = %v", p.Algorithm())
		}
		for _, plaintext := range []string{"", "x", "hello, world", string(bytes.Repeat([]byte("k"), 1024))} {
			value := mustEncrypt(t, p, []byte(plaintext), []byte("aad"))
			if len(value) != hkdfguard.AeadValueLength(len(plaintext)) || !hkdfguard.IsCanonicalValue(value) {
				t.Errorf("%v: value %q is not the canonical value of %d bytes", algorithm, value, len(plaintext))
			}
			if got := mustDecrypt(t, p, value, []byte("aad")); string(got) != plaintext {
				t.Errorf("%v: round trip gave %q", algorithm, got)
			}
		}
		_ = p.Close()
	}
}

func TestInMemoryProvider_AValueFromTheOtherAlgorithm_FailsAuthentication(t *testing.T) {
	dek := randomKey(t)
	aes, _ := newInMemoryProvider(hkdfguard.AES256GCM, bytes.Clone(dek), defaultBudget(), nil)
	chacha, _ := newInMemoryProvider(hkdfguard.ChaCha20Poly1305, bytes.Clone(dek), defaultBudget(), nil)
	value := mustEncrypt(t, aes, []byte("secret"), nil)
	if _, err := chacha.Decrypt(t.Context(), value, nil, make([]byte, 64)); !errors.Is(err, hkdfguard.ErrAuthenticationFailed) {
		t.Errorf("error = %v", err)
	}
}

func TestInMemoryProvider_EncryptZeroesThePlaintextOnEveryPath(t *testing.T) {
	p, _ := NewInMemoryProvider(hkdfguard.ChaCha20Poly1305, nil)

	plaintext := []byte("secret")
	if _, err := p.Encrypt(t.Context(), plaintext, nil, make([]byte, 3)); !errors.Is(err, ErrInvalidLength) || !hkdfguard.IsZero(plaintext) {
		t.Errorf("small buffer: %v, plaintext %q", err, plaintext)
	}
	plaintext = []byte("secret")
	if _, err := p.Encrypt(t.Context(), plaintext, nil, make([]byte, 64)); err != nil || !hkdfguard.IsZero(plaintext) {
		t.Errorf("success: %v, plaintext %q", err, plaintext)
	}
	_ = p.Close()
	plaintext = []byte("secret")
	if _, err := p.Encrypt(t.Context(), plaintext, nil, make([]byte, 64)); !errors.Is(err, hkdfguard.ErrClosed) || !hkdfguard.IsZero(plaintext) {
		t.Errorf("closed: %v, plaintext %q", err, plaintext)
	}
	if _, err := p.Decrypt(t.Context(), make([]byte, 40), nil, nil); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Errorf("closed decrypt: %v", err)
	}
}

func TestInMemoryProvider_Close_ZeroesTheKey(t *testing.T) {
	for _, algorithm := range algorithms {
		p, _ := NewInMemoryProvider(algorithm, nil)
		key := p.session.key
		_ = p.Close()
		if !hkdfguard.IsZero(key) {
			t.Errorf("%v: key not zeroed", algorithm)
		}
		if err := p.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	}
}

func TestInMemoryProvider_PastItsBudget_RefusesToEncrypt(t *testing.T) {
	budget, _ := newEncryptionBudget(1, 2)
	p, _ := newInMemoryProvider(hkdfguard.AES256GCM, randomKey(t), budget, nil)
	for range 2 {
		mustEncrypt(t, p, []byte("x"), nil)
	}
	if _, err := p.Encrypt(t.Context(), []byte("x"), nil, make([]byte, 64)); !errors.Is(err, hkdfguard.ErrEncryptionLimitReached) {
		t.Errorf("error = %v", err)
	}
}

func TestFactory_MintsInMemoryKeys_AndRefusesNativeOnes(t *testing.T) {
	f := NewFactory()
	p, err := f.CreateEphemeral(hkdfguard.ChaCha20Poly1305)
	if err != nil || p.Algorithm() != hkdfguard.ChaCha20Poly1305 {
		t.Fatalf("CreateEphemeral = %v, %v", p, err)
	}
	_ = p.Close()
	if _, err := f.OpenKeyFile(t.Context(), "svc", "/etc/hkdfguard/keys/svc/v1.key", hkdfguard.AES256GCM); !errors.Is(err, hkdfguard.ErrUnsupported) {
		t.Errorf("OpenKeyFile: %v", err)
	}
	if _, err := f.CreateNativeEphemeral(t.Context(), "svc", hkdfguard.AES256GCM); !errors.Is(err, hkdfguard.ErrUnsupported) {
		t.Errorf("CreateNativeEphemeral: %v", err)
	}
	if _, err := f.CreateEphemeral(7); !errors.Is(err, hkdfguard.ErrInvalidAlgorithm) {
		t.Errorf("CreateEphemeral(7): %v", err)
	}
}

func TestPipeline_EachAlgorithm_WritesValuesTheHostDecryptsWithTheDeliveredDEK(t *testing.T) {
	for _, algorithm := range algorithms {
		p, err := NewPipelineDataProtector(testFormatProvider{}, 3, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		if p.Algorithm() != algorithm {
			t.Errorf("Algorithm() = %v", p.Algorithm())
		}
		formatted := pipelineEncrypt(t, p, "Server=db;Password=x", "ConnectionStrings:Db")

		var delivered bytes.Buffer
		if err := p.WriteDEK(t.Context(), &delivered); err != nil {
			t.Fatal(err)
		}
		dek, err := base64.StdEncoding.DecodeString(delivered.String())
		if err != nil {
			t.Fatal(err)
		}
		// The host: a key of the delivered DEK, with the algorithm delivered beside it.
		host, err := newInMemoryProvider(algorithm, dek, defaultBudget(), nil)
		if err != nil {
			t.Fatal(err)
		}
		value, _ := testFormatProvider{}.Parse(context.Background(), formatted)
		aad, _ := hkdfguard.ConfigurationAAD("ConnectionStrings:Db")
		if got := mustDecrypt(t, host, value.Value, aad); string(got) != "Server=db;Password=x" {
			t.Errorf("%v: host decrypted %q", algorithm, got)
		}
		_ = p.Close()
	}
}

func TestPipeline_ChaCha_HandsOverTheDEKNeverKChacha(t *testing.T) {
	key := randomKey(t)
	p, err := newPipelineDataProtector(testFormatProvider{}, 1, hkdfguard.ChaCha20Poly1305, bytes.Clone(key), defaultBudget())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// An independent derivation of K_chacha, from the KDF's definition.
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("\x00\x00\x00\x01hkdfguard-aead-v1\x00\x02\x00\x00\x01\x00"))
	kChacha := mac.Sum(nil)

	var delivered bytes.Buffer
	_ = p.WriteDEK(t.Context(), &delivered)
	for _, handed := range []string{delivered.String(), string(p.KeyBase64())} {
		if handed != base64.StdEncoding.EncodeToString(key) || handed == base64.StdEncoding.EncodeToString(kChacha) {
			t.Errorf("handed over %q, want the DEK", handed)
		}
	}
	if !bytes.Equal(p.session.key, kChacha) {
		t.Error("the session does not encrypt under K_chacha")
	}

	sessionKey := p.session.key
	_ = p.Close()
	if !hkdfguard.IsZero(sessionKey) || !hkdfguard.IsZero(p.key) {
		t.Error("Close left the DEK or K_chacha behind")
	}
}

func TestPipeline_NoExportedAPITakesADEK(t *testing.T) {
	// Every exported function or method: none may take a []byte, the only way a DEK could get in.
	check := func(name string, fn reflect.Type) {
		for i := range fn.NumIn() {
			if fn.In(i) == reflect.TypeFor[[]byte]() && name != "Encrypt" && name != "Decrypt" {
				t.Errorf("%s takes a []byte (argument %d)", name, i)
			}
		}
	}
	check("NewPipelineDataProtector", reflect.TypeOf(NewPipelineDataProtector))
	typ := reflect.TypeFor[*PipelineDataProtector]()
	for i := range typ.NumMethod() {
		check(typ.Method(i).Name, typ.Method(i).Type)
	}

	a, _ := NewPipelineDataProtector(testFormatProvider{}, 1, hkdfguard.AES256GCM)
	b, _ := NewPipelineDataProtector(testFormatProvider{}, 1, hkdfguard.AES256GCM)
	if bytes.Equal(a.KeyBase64(), b.KeyBase64()) {
		t.Error("two protectors share a DEK")
	}
}
