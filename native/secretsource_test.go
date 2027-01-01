package native

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

var secretPath = fakeAbsolutePath("/etc/hkdfguard/keys/test.service/tls-pfx-password.secret")

func secretSourceOver(t *testing.T, library *fakeLibrary, files map[string]string) *SecretSource {
	t.Helper()
	source, err := newSecretSource(func() (kmsLibrary, error) { return guarded{library}, nil }, "linux", "test.service", files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func secretsLibrary() *fakeLibrary {
	library := withCaps(CapabilityAead | CapabilitySecrets | CapabilityHardening | CapabilityWrapped)
	library.addSecret("test.service", "tls-pfx-password", secretPath, "correct horse battery staple")
	return library
}

func TestSecretSource_DecryptsAProtectedSecret_IgnoringASCIICase(t *testing.T) {
	source := secretSourceOver(t, secretsLibrary(), map[string]string{"tls-pfx-password": secretPath})
	ctx := context.Background()

	for _, name := range []string{"tls-pfx-password", "TLS-PFX-Password"} {
		length, ok, err := source.MaxDecryptedLength(ctx, name)
		if err != nil || !ok || length != SecretMaxLength {
			t.Fatalf("%s: MaxDecryptedLength = %d, %v, %v", name, length, ok, err)
		}
		result := make([]byte, length)
		n, err := source.Decrypt(ctx, name, result)
		if err != nil || string(result[:n]) != "correct horse battery staple" {
			t.Errorf("%s: Decrypt = %q, %v", name, result[:n], err)
		}
	}
}

func TestSecretSource_AnUnknownName_IsMissing(t *testing.T) {
	source := secretSourceOver(t, secretsLibrary(), map[string]string{"tls-pfx-password": secretPath})

	for _, name := range []string{"other", "tls-pfx-passwordK", "tls-pfx-passwor\u212a"} { // U+212A folds to k
		if _, ok, err := source.MaxDecryptedLength(context.Background(), name); ok || err != nil {
			t.Errorf("%q: MaxDecryptedLength = %v, %v", name, ok, err)
		}
		if n, err := source.Decrypt(context.Background(), name, make([]byte, 256)); n != 0 || err != nil {
			t.Errorf("%q: Decrypt = %d, %v", name, n, err)
		}
	}
}

// Names fold ASCII case only: under Unicode folding the Kelvin sign (U+212A) is a 'k', so
// "tls-\u212aey" would otherwise find tls-key.
func TestSecretSource_ANameWithNonASCII_IsMissing_EvenWhenUnicodeFoldsItOntoAKnownName(t *testing.T) {
	source := secretSourceOver(t, secretsLibrary(), map[string]string{"tls-key": secretPath})

	for _, name := range []string{"tls-\u212aey", "TLS-\u212aEY"} {
		if _, ok, err := source.MaxDecryptedLength(context.Background(), name); ok || err != nil {
			t.Errorf("%q: MaxDecryptedLength = %v, %v", name, ok, err)
		}
		if n, err := source.Decrypt(context.Background(), name, make([]byte, 256)); n != 0 || err != nil {
			t.Errorf("%q: Decrypt = %d, %v", name, n, err)
		}
	}
}

func TestSecretSource_BindsTheServiceAndName(t *testing.T) {
	library := secretsLibrary()
	// The file holds tls-pfx-password's payload, configured under another name: it doesn't unwrap.
	source := secretSourceOver(t, library, map[string]string{"other-name": secretPath})

	_, err := source.Decrypt(context.Background(), "other-name", make([]byte, 256))

	var nativeErr *Error
	if !errors.As(err, &nativeErr) || nativeErr.Status != errPayloadAuthFailed || !strings.Contains(err.Error(), "wrong service or secret name") {
		t.Errorf("error = %v", err)
	}
}

func TestSecretSource_AMissingFile_IsNotExist(t *testing.T) {
	source := secretSourceOver(t, secretsLibrary(), map[string]string{"pw": fakeAbsolutePath("/etc/hkdfguard/keys/test.service/missing.secret")})

	_, err := source.Decrypt(context.Background(), "pw", make([]byte, 256))

	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "missing.secret") || !strings.Contains(err.Error(), "(secret 'pw')") {
		t.Errorf("error = %v", err)
	}
}

func TestSecretSource_ResultTooSmall_IsZeroedAndRefused(t *testing.T) {
	source := secretSourceOver(t, secretsLibrary(), map[string]string{"tls-pfx-password": secretPath})
	result := bytes.Repeat([]byte{0xAA}, 4)

	_, err := source.Decrypt(context.Background(), "tls-pfx-password", result)

	if !errors.Is(err, ErrBufferTooSmall) || !hkdfguard.IsZero(result) {
		t.Errorf("error = %v; zeroed: %v", err, hkdfguard.IsZero(result))
	}
}

func TestSecretSource_ASecretThatIsNotUTF8_IsRefused(t *testing.T) {
	library := withCaps(CapabilitySecrets)
	library.addSecret("test.service", "pw", secretPath, "\xff\xfe")
	source := secretSourceOver(t, library, map[string]string{"pw": secretPath})
	result := bytes.Repeat([]byte{0xAA}, 256)

	_, err := source.Decrypt(context.Background(), "pw", result)

	if err == nil || !strings.Contains(err.Error(), "UTF-8") || !hkdfguard.IsZero(result) {
		t.Errorf("error = %v", err)
	}
}

func TestNewSecretSource_RefusesBadArguments(t *testing.T) {
	load := func() (kmsLibrary, error) { return guarded{secretsLibrary()}, nil }
	checks := []struct {
		service string
		files   map[string]string
		want    error
	}{
		{"bad..service", nil, hkdfguard.ErrInvalidServiceName},
		{"test.service", map[string]string{"UPPER": secretPath}, fs.ErrInvalid},
		{"test.service", map[string]string{"": secretPath}, fs.ErrInvalid},
		{"test.service", map[string]string{strings.Repeat("a", 65): secretPath}, fs.ErrInvalid},
		{"test.service", map[string]string{"has space": secretPath}, fs.ErrInvalid},
		{"test.service", map[string]string{"pw": "relative.secret"}, fs.ErrInvalid},
		{"test.service", map[string]string{"pw": ""}, fs.ErrInvalid},
		{"test.service", map[string]string{"pw": "/a\x00b"}, fs.ErrInvalid},
		{"test.service", map[string]string{"a\nb": secretPath}, fs.ErrInvalid},
	}
	for _, c := range checks {
		if _, err := newSecretSource(load, "linux", c.service, c.files); !errors.Is(err, c.want) || strings.ContainsAny(err.Error(), "\x00\n") {
			t.Errorf("%q %v: error = %v, want %v", c.service, c.files, err, c.want)
		}
	}
}

func TestNewSecretSource_IsLinuxOnly_AndNeedsTheSecretsGroup(t *testing.T) {
	loads := 0
	load := func() (kmsLibrary, error) { loads++; return guarded{secretsLibrary()}, nil }
	for _, goos := range []string{"darwin", "windows"} {
		_, err := newSecretSource(load, goos, "test.service", nil)
		if !errors.Is(err, hkdfguard.ErrUnsupported) || !strings.Contains(err.Error(), "keychain") {
			t.Errorf("%s: error = %v", goos, err)
		}
	}
	if loads != 0 {
		t.Errorf("%d loads off Linux", loads)
	}

	noSecrets := func() (kmsLibrary, error) { return guarded{&fakeLibrary{}}, nil }
	if _, err := newSecretSource(noSecrets, "linux", "test.service", nil); !errors.Is(err, hkdfguard.ErrUnsupported) || !strings.Contains(err.Error(), "0.9.4") {
		t.Errorf("without the Secrets group: error = %v", err)
	}

	failing := func() (kmsLibrary, error) { return nil, notInstalled("not here") }
	if _, err := newSecretSource(failing, "linux", "test.service", nil); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("load failure: error = %v", err)
	}
}

func TestNewSecretSource_CopiesTheMap(t *testing.T) {
	files := map[string]string{"tls-pfx-password": secretPath}
	source := secretSourceOver(t, secretsLibrary(), files)
	files["tls-pfx-password"] = "/elsewhere"

	if n, err := source.Decrypt(context.Background(), "tls-pfx-password", make([]byte, 256)); err != nil || n == 0 {
		t.Errorf("Decrypt = %d, %v", n, err)
	}
}

func TestIsValidSecretName(t *testing.T) {
	for name, want := range map[string]bool{
		"tls-pfx-password": true, "a": true, "a.b_c-9": true, strings.Repeat("a", 64): true,
		"": false, "A": false, "a b": false, "a/b": false, strings.Repeat("a", 65): false, "é": false,
	} {
		if IsValidSecretName(name) != want {
			t.Errorf("IsValidSecretName(%q) = %v", name, !want)
		}
	}
}
