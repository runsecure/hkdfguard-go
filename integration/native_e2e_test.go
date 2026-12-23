package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/encryptedconfig"
	"github.com/runsecure/hkdfguard-go/native"
)

// End to end over the real native library: the paths a deployment and a running application
// actually take, from a pipeline encrypting configuration and delivering its DEK with hkdfguard
// wrap, to the application reading it back through the key file - and the native ephemeral keys a
// process generates for itself.

const keyFileVersion = 3

var ctx = context.Background()

var algorithms = []hkdfguard.AeadAlgorithm{hkdfguard.AES256GCM, hkdfguard.ChaCha20Poly1305}

type ringOptions struct {
	keyFile   string
	algorithm hkdfguard.AeadAlgorithm
	ephemeral []int
	storage   hkdfguard.EphemeralKeyStorage
}

// buildRing assembles a ring over the native library for service, exactly as an application does.
func buildRing(t *testing.T, service string, o ringOptions) (*dek.KeyRing, error) {
	t.Helper()
	config := dek.Config{
		CryptoProviderFactory: native.NewFactory(),
		ServiceName:           service,
		Algorithm:             o.algorithm,
		EphemeralKeyStorage:   o.storage,
	}
	for _, version := range o.ephemeral {
		config.EphemeralKeys = append(config.EphemeralKeys, dek.EphemeralKey{Version: version})
	}
	if o.keyFile != "" {
		config.KeyFiles = []dek.KeyFile{{Version: keyFileVersion, Path: o.keyFile}}
	}
	ring, err := dek.Build(ctx, config)
	if err == nil {
		t.Cleanup(func() { _ = ring.Close() })
	}
	return ring, err
}

func mustBuildRing(t *testing.T, service string, o ringOptions) *dek.KeyRing {
	t.Helper()
	ring, err := buildRing(t, service, o)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return ring
}

// runPipeline does what the release pipeline does: protects configuration under a fresh in-memory
// DEK, then delivers that DEK with hkdfguard wrap --dek-stdin into the release's key file. It
// returns the key file's path and the configuration values.
func runPipeline(t *testing.T, service string, algorithm hkdfguard.AeadAlgorithm, secrets map[string]string) (string, map[string]string) {
	t.Helper()
	pipeline, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), keyFileVersion, algorithm)
	if err != nil {
		t.Fatal(err)
	}
	defer pipeline.Close()

	values := make(map[string]string, len(secrets))
	for key, secret := range secrets {
		if values[key], err = pipeline.Encrypt(ctx, []byte(secret), key); err != nil {
			t.Fatal(err)
		}
	}

	path := filepath.Join(keyFileDirectory(t), fmt.Sprintf("dek-v%d-%s.bin", keyFileVersion, algorithm))
	runTool(t, func(stdin io.Writer) error { return pipeline.WriteDEK(ctx, stdin) },
		"wrap", "--key-file-path", path, "--service-name", service, "--dek-stdin")
	return path, values
}

func configReader(t *testing.T, ring *dek.KeyRing, values map[string]string) *encryptedconfig.Reader {
	t.Helper()
	lookup, err := encryptedconfig.NewMapLookup(values)
	if err != nil {
		t.Fatal(err)
	}
	return encryptedconfig.New(ring, lookup)
}

// reveal decrypts name from source, as an application does: size the buffer, then decrypt.
func reveal(t *testing.T, source hkdfguard.ProtectedReadOnlyCache, name string) (string, error) {
	t.Helper()
	max, ok, err := source.MaxDecryptedLength(ctx, name)
	if err != nil {
		return "", err
	}
	if !ok {
		t.Fatalf("%q is not stored", name)
	}
	result := make([]byte, max)
	n, err := source.Decrypt(ctx, name, result)
	if err != nil {
		return "", err
	}
	return string(result[:n]), nil
}

func mustReveal(t *testing.T, source hkdfguard.ProtectedReadOnlyCache, name string) string {
	t.Helper()
	value, err := reveal(t, source, name)
	if err != nil {
		t.Fatalf("revealing %q: %v", name, err)
	}
	return value
}

func protect(t *testing.T, protector hkdfguard.DataProtector, plaintext string) string {
	t.Helper()
	formatted, err := protector.Encrypt(ctx, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	return formatted
}

func unprotect(t *testing.T, protector hkdfguard.DataProtector, formatted string) string {
	t.Helper()
	max, err := protector.MaxDecryptedLength(ctx, formatted)
	if err != nil {
		t.Fatal(err)
	}
	result := make([]byte, max)
	n, err := protector.Decrypt(ctx, formatted, result)
	if err != nil {
		t.Fatal(err)
	}
	return string(result[:n])
}

func TestADeployment_PipelineEncryptedConfiguration_DecryptsThroughItsDeliveredKeyFile(t *testing.T) {
	service := testServiceName(t)
	for _, algorithm := range algorithms {
		t.Run(algorithm.String(), func(t *testing.T) {
			keyFile, values := runPipeline(t, service, algorithm, map[string]string{
				"ConnectionStrings:Admin": "Server=db;User=admin;Password=s3cret",
				"Api:Key":                 "k-0123456789abcdef",
			})

			ring := mustBuildRing(t, service, ringOptions{keyFile: keyFile, algorithm: algorithm})
			reader := configReader(t, ring, values)

			if got := mustReveal(t, reader, "ConnectionStrings:Admin"); got != "Server=db;User=admin;Password=s3cret" {
				t.Errorf("ConnectionStrings:Admin = %q", got)
			}
			if got := mustReveal(t, reader, "Api:Key"); got != "k-0123456789abcdef" {
				t.Errorf("Api:Key = %q", got)
			}
		})
	}
}

func TestADeployment_ValuesMovedToAnotherKey_FailAuthentication(t *testing.T) {
	service := testServiceName(t)
	keyFile, values := runPipeline(t, service, hkdfguard.AES256GCM, map[string]string{"ConnectionStrings:Admin": "admin-only", "ConnectionStrings:Reports": "reports"})
	values["ConnectionStrings:Reports"] = values["ConnectionStrings:Admin"] // an edited configuration file

	ring := mustBuildRing(t, service, ringOptions{keyFile: keyFile})
	_, err := reveal(t, configReader(t, ring, values), "ConnectionStrings:Reports")

	if !errors.Is(err, hkdfguard.ErrAuthenticationFailed) {
		t.Errorf("error = %v, want ErrAuthenticationFailed", err)
	}
}

func TestARestart_OpeningTheSameKeyFile_RevealsTheSameValues(t *testing.T) {
	service := testServiceName(t)
	keyFile, values := runPipeline(t, service, hkdfguard.AES256GCM, map[string]string{"Secret": "survives a restart"})

	first := mustBuildRing(t, service, ringOptions{keyFile: keyFile})
	if got := mustReveal(t, configReader(t, first, values), "Secret"); got != "survives a restart" {
		t.Fatalf("before the restart: %q", got)
	}
	_ = first.Close()

	second := mustBuildRing(t, service, ringOptions{keyFile: keyFile})
	if got := mustReveal(t, configReader(t, second, values), "Secret"); got != "survives a restart" {
		t.Errorf("after the restart: %q", got)
	}
}

func TestAKeyFile_UnderAnotherAlgorithm_RefusesToBuild(t *testing.T) {
	service := testServiceName(t)
	keyFile, _ := runPipeline(t, service, hkdfguard.AES256GCM, map[string]string{"Secret": "value"})
	mustBuildRing(t, service, ringOptions{keyFile: keyFile, algorithm: hkdfguard.AES256GCM})

	_, err := buildRing(t, service, ringOptions{keyFile: keyFile, algorithm: hkdfguard.ChaCha20Poly1305})

	if !errors.Is(err, hkdfguard.ErrInvalidAlgorithm) {
		t.Errorf("error = %v, want ErrInvalidAlgorithm", err)
	}
}

func TestAKeyFile_UnderAnotherService_RefusesToBuild(t *testing.T) {
	service := testServiceName(t)
	keyFile, _ := runPipeline(t, service, hkdfguard.AES256GCM, map[string]string{"Secret": "value"})

	_, err := buildRing(t, otherServiceName(t), ringOptions{keyFile: keyFile})

	var nativeErr *native.Error
	if !errors.As(err, &nativeErr) {
		t.Errorf("error = %v, want a *native.Error", err)
	}
}

func TestATamperedKeyFile_RefusesToBuild(t *testing.T) {
	service := testServiceName(t)
	keyFile, _ := runPipeline(t, service, hkdfguard.AES256GCM, map[string]string{"Secret": "value"})
	wrapped, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// The last byte is part of the wrapped DEK's AEAD tag: the file is well formed, and the open
	// fails when the library unwraps it.
	wrapped[len(wrapped)-1] ^= 0x01
	if err := os.WriteFile(keyFile, wrapped, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = buildRing(t, service, ringOptions{keyFile: keyFile})

	var nativeErr *native.Error
	if !errors.As(err, &nativeErr) {
		t.Errorf("error = %v, want a *native.Error", err)
	}
}

func TestAPlaintextKeyFile_RefusesToBuild_AsAKeyExposure(t *testing.T) {
	// No KEK is needed: the native library refuses the file before anything is unwrapped.
	service := testServiceName(t)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(keyFileDirectory(t), "plaintext.bin")
	writeKeyFile(t, path, key)

	_, err := buildRing(t, service, ringOptions{keyFile: path})

	var nativeErr *native.Error
	if !errors.As(err, &nativeErr) {
		t.Fatalf("error = %v, want a *native.Error", err)
	}
	if runtime.GOOS == "windows" && nativeErr.Status == -39 {
		t.Skip("under the production security model the library refuses a key file without hkdfguard wrap's protected ACL first")
	}
	if nativeErr.Status != -37 || !errors.Is(err, dek.ErrInvalidKeyFile) {
		t.Errorf("error = %v; want the native library's plaintext-key refusal (-37)", err)
	}
}

func TestAKeyFileOutsideTheKeyFileRoots_IsRefused_SayingWhereKeyFilesMayLive(t *testing.T) {
	service := testServiceName(t)
	path := filepath.Join(outsideKeyRootsDirectory(t), "dek.bin")
	writeKeyFile(t, path, bytes.Repeat([]byte{1}, 100))

	_, err := buildRing(t, service, ringOptions{keyFile: path})

	var nativeErr *native.Error
	if !errors.As(err, &nativeErr) || nativeErr.Status != -40 || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("error = %v; want the native library's outside-roots refusal (-40)", err)
	}
	if !strings.Contains(err.Error(), "not beneath a folder the native policy allows") {
		t.Errorf("message = %q", err)
	}
}

func TestNativeEphemeralKeys_ProtectValuesAndTheCache_UnderEitherAlgorithm(t *testing.T) {
	service := testServiceName(t)
	for _, algorithm := range algorithms {
		t.Run(algorithm.String(), func(t *testing.T) {
			ring := mustBuildRing(t, service, ringOptions{ephemeral: []int{100}, algorithm: algorithm, storage: hkdfguard.EphemeralKeysNative})

			protector, err := ring.CreateProtector("session")
			if err != nil {
				t.Fatal(err)
			}
			formatted := protect(t, protector, "runtime value")
			if !strings.HasPrefix(formatted, "enc::v100::") {
				t.Errorf("formatted = %q", formatted)
			}
			if got := unprotect(t, protector, formatted); got != "runtime value" {
				t.Errorf("decrypted = %q", got)
			}

			protected := cache.New(ring)
			if err := protected.Add(ctx, "token", []byte("cached secret")); err != nil {
				t.Fatal(err)
			}
			if got := mustReveal(t, protected, "token"); got != "cached secret" {
				t.Errorf("cache token = %q", got)
			}
		})
	}
}

func TestADeployedAndANativeEphemeralKey_TogetherInOneRing_EachDoTheirJob(t *testing.T) {
	service := testServiceName(t)
	keyFile, values := runPipeline(t, service, hkdfguard.ChaCha20Poly1305, map[string]string{"Secret": "from the release"})

	ring := mustBuildRing(t, service, ringOptions{
		keyFile: keyFile, algorithm: hkdfguard.ChaCha20Poly1305, ephemeral: []int{100}, storage: hkdfguard.EphemeralKeysNative,
	})

	// Configuration decrypts under the release's key file; new values encrypt under the runtime key.
	if got := mustReveal(t, configReader(t, ring, values), "Secret"); got != "from the release" {
		t.Errorf("Secret = %q", got)
	}
	if current, err := ring.CurrentVersion(); err != nil || current != 100 {
		t.Errorf("CurrentVersion = %d, %v; want 100", current, err)
	}
	protector, err := ring.CreateProtector("new")
	if err != nil {
		t.Fatal(err)
	}
	if formatted := protect(t, protector, "value"); !strings.HasPrefix(formatted, "enc::v100::") {
		t.Errorf("a new value = %q, want version 100", formatted)
	}
}

func TestAManagedEphemeralKey_NeedsNoKEK(t *testing.T) {
	ring, err := dek.Build(ctx, dek.Config{
		CryptoProviderFactory: native.NewFactory(),
		EphemeralKeys:         []dek.EphemeralKey{{Version: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	protector, err := ring.CreateProtector("managed")
	if err != nil {
		t.Fatal(err)
	}
	if got := unprotect(t, protector, protect(t, protector, "value")); got != "value" {
		t.Errorf("decrypted = %q", got)
	}
}
