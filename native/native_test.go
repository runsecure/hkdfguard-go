//go:build (darwin && cgo) || (linux && cgo) || windows

package native

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
)

// Real encryption and decryption against this platform's installed native library (Windows
// Platform Crypto Provider / TPM, Linux TPM2, macOS Secure Enclave), through native ephemeral keys:
// a DEK the library generates and wraps under a service's KEK. No native library creates a KEK on
// its own, so the round trips run against an operator-provisioned service:
//
//	hkdfguard provision --service-name hkdfguard.integrationtest   (elevated on Windows)
//	HKDFGUARD_TEST_SERVICE=hkdfguard.integrationtest go test ./...
//
// Each platform's script under scripts/ provisions the same default test service,
// defaultTestService (com.hkdfguard.integration.test.221), after checking the installed tool: provision-windows-test-key.ps1 (elevated), provision-macos-test-key.sh, and
// provision-linux-test-key.sh (sudo). On Windows and macOS the tests find that service by
// themselves; on Linux they are run with the variables the script prints.
//
// Without the library installed every test here is skipped; without a service the round trips are
// - reported as skipped, never as passed. A library that is installed but fails verification, or a
// service that is named but doesn't answer, fails the run. The tests only use a service's existing
// KEK; they never create or delete one.
//
// macOS: in the library's legacy keychain mode the KEK's access list names the binary that created
// it (the provisioning tool), so the first call from any other binary - every freshly built test
// binary - is answered with a keychain dialog in a logged-in session (click "Always Allow"), or
// with KEK_ACCESS_DENIED (-18) in a session without one. awaitNativeAccess turns a dialog
// nobody answers into a failure that says so, rather than a hang.

// nativeCallTimeout bounds the first native call under the test service.
const nativeCallTimeout = 60 * time.Second

// testEnvironment is the outcome of choosing a service: one to run against, or why not.
type testEnvironment struct {
	service    string // "" when the native round trips are skipped
	skipReason string
}

var (
	resolveTestEnvironmentOnce sync.Once
	resolvedTestEnvironment    testEnvironment

	nativeAccessMu sync.Mutex
	nativeAccess   = map[string]error{} // by service: the outcome of its first native call
)

// installedLibrary loads the real library, skipping the test if it isn't installed (or this build
// can't load it); a library that fails verification fails the test.
func installedLibrary(t *testing.T) kmsLibrary {
	t.Helper()
	library, err := hostLibrary()
	if errors.Is(err, ErrNotInstalled) || errors.Is(err, ErrUnsupportedPlatform) {
		t.Skipf("the native library is not installed: %v", err)
	}
	if err != nil {
		t.Fatalf("the installed native library failed to load: %v", err)
	}
	return library
}

// testServiceName is the service the native round trips run against, chosen once per process:
// testServiceVariable if set, otherwise defaultTestService when the platform can
// confirm it is provisioned (platformTestEnvironment). Skips the test when there is none.
func testServiceName(t *testing.T) string {
	t.Helper()
	resolveTestEnvironmentOnce.Do(func() { resolvedTestEnvironment = resolveTestEnvironment() })
	if resolvedTestEnvironment.service == "" {
		t.Skip(resolvedTestEnvironment.skipReason)
	}
	return resolvedTestEnvironment.service
}

func resolveTestEnvironment() testEnvironment {
	if service := os.Getenv(testServiceVariable); service != "" {
		return testEnvironment{service: service}
	}

	if _, err := hostLibrary(); err != nil {
		if errors.Is(err, ErrNotInstalled) || errors.Is(err, ErrUnsupportedPlatform) {
			return testEnvironment{skipReason: fmt.Sprintf("the native library is not installed: %v", err)}
		}
		// Installed, but it couldn't even be loaded (it failed verification, say): run the tests
		// so that failure is reported.
		return testEnvironment{service: defaultTestService}
	}
	return platformTestEnvironment()
}

// otherServiceName is the second service for the isolation tests: testOtherServiceVariable, or a
// name that is never provisioned.
func otherServiceName() string {
	if other := os.Getenv(testOtherServiceVariable); other != "" {
		return other
	}
	return unprovisionedServiceName
}

// provisionedFactory returns a Factory over the installed library and the test service, skipping
// the test without one; the service's first native call has been made (awaitNativeAccess).
func provisionedFactory(t *testing.T) (*Factory, string) {
	t.Helper()
	service := testServiceName(t)
	factory := NewFactory()
	awaitNativeAccess(t, factory, service)
	return factory, service
}

// nativeEphemeral creates a native ephemeral key under the test service, closed with the test.
func nativeEphemeral(t *testing.T, algorithm hkdfguard.AeadAlgorithm) *Provider {
	t.Helper()
	factory, service := provisionedFactory(t)
	provider, err := factory.CreateNativeEphemeral(context.Background(), service, algorithm)
	if err != nil {
		t.Fatalf("CreateNativeEphemeral(%s) = %v", algorithm, err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	return provider.(*Provider)
}

// awaitNativeAccess makes the first native call under service with a deadline, once per service per
// process, so a keychain dialog nobody answers (see the file comment) fails the run with a message
// that says what to do instead of hanging it. What the call answers is left to each test.
func awaitNativeAccess(t *testing.T, factory *Factory, service string) {
	t.Helper()
	nativeAccessMu.Lock()
	defer nativeAccessMu.Unlock()
	err, done := nativeAccess[service]
	if !done {
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			if provider, err := factory.CreateNativeEphemeral(context.Background(), service, hkdfguard.AES256GCM); err == nil {
				_ = provider.Close()
			}
		}()
		select {
		case <-finished:
		case <-time.After(nativeCallTimeout):
			err = fmt.Errorf("the first native call under service '%s' has not returned after %v. "+
				"On macOS the KEK's keychain item is asking for access in a dialog: click \"Always Allow\" "+
				"(every freshly built test binary asks once). In a session with no UI the library reports "+
				"KEK_ACCESS_DENIED (-18) instead; run the tests from a logged-in session", service, nativeCallTimeout)
		}
		nativeAccess[service] = err
	}
	if err != nil {
		t.Fatal(err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// roundTrip encrypts a copy of plaintext under p and decrypts it back.
func roundTrip(t *testing.T, p *Provider, plaintext, aad []byte) (value []byte, recovered []byte) {
	t.Helper()
	ctx := context.Background()
	value = make([]byte, p.ValueBufferLength(len(plaintext)))
	n, err := p.Encrypt(ctx, bytes.Clone(plaintext), aad, value)
	if err != nil {
		t.Fatalf("Encrypt(%d bytes) = %v", len(plaintext), err)
	}
	value = value[:n]
	if !hkdfguard.IsCanonicalValue(value) {
		t.Fatalf("Encrypt wrote %q, not the value form", value)
	}
	result := make([]byte, p.MaxPlaintextLength(len(value)))
	m, err := p.Decrypt(ctx, value, aad, result)
	if err != nil {
		t.Fatalf("Decrypt = %v", err)
	}
	return value, result[:m]
}

func TestTheInstalledLibrary_LoadsOnce_AndAnswersCalls(t *testing.T) {
	first := installedLibrary(t)
	second, err := hostLibrary()
	if err != nil || second != first {
		t.Fatalf("second load = %v, %v; want the same binding", second, err)
	}

	// No KEK is provisioned for this name, so the library answers with an error status - which
	// proves it loaded and ran.
	status, _ := first.generateAndWrapDEK(unprovisionedServiceName, make([]byte, WrappedMaxLength))
	if status >= 0 {
		t.Errorf("generate under an unprovisioned service returned status %d", status)
	}
}

func TestTheInstalledLibrary_HasEveryGroup_AndSecretsOnLinuxOnly(t *testing.T) {
	installedLibrary(t)
	capabilities, err := LibraryCapabilities()
	if err != nil {
		t.Fatal(err)
	}

	if want := CapabilityAead | CapabilityHardening | CapabilityWrapped; !capabilities.Has(want) {
		t.Errorf("capabilities = %v, want at least %v", capabilities, want)
	}
	if capabilities.Has(CapabilitySecrets) != (runtime.GOOS == "linux") {
		t.Errorf("capabilities = %v on %s", capabilities, runtime.GOOS)
	}
}

func TestTheInstalledLibrary_RefusesAMissingKeyFile_WithADescribedError(t *testing.T) {
	// Opening a key file reads it before anything needs a KEK: a file that isn't there is refused
	// with a status this platform describes - which proves the binding reached the library. On Linux the
	// library needs a policy file before it does anything, and its package installs none: on a host
	// without one, that is the refusal.
	library := installedLibrary(t)
	path := filepath.Join(keyFileDirectory(t), "missing", "dek.bin")

	provider, err := NewFactory().OpenKeyFile(context.Background(), unprovisionedServiceName, path, hkdfguard.AES256GCM)

	var nativeErr *Error
	if provider != nil || !errors.As(err, &nativeErr) {
		t.Fatalf("OpenKeyFile = %v, %v; want an *Error", provider, err)
	}
	if _, statErr := os.Lstat("/etc/hkdfguard/policy.toml"); runtime.GOOS == "linux" && errors.Is(statErr, fs.ErrNotExist) {
		if nativeErr.Status != errPolicyInvalid || !strings.Contains(err.Error(), "missing") {
			t.Errorf("error = %v (status %d), want the library's refusal of a missing policy (%d)", err, nativeErr.Status, errPolicyInvalid)
		}
	} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
		t.Errorf("error = %v (status %d), want fs.ErrNotExist or fs.ErrPermission", err, nativeErr.Status)
	}
	if library.describeStatus(nativeErr.Status) == "" || !strings.Contains(err.Error(), path) {
		t.Errorf("error = %v; want the path and a described status", err)
	}
}

func TestTheInstalledLibrary_IsThisPlatformsBinding(t *testing.T) {
	library := installedLibrary(t)

	want := map[string]string{"windows": "*native.winLibrary", "linux": "*native.dlLibrary", "darwin": "*native.dlLibrary"}[runtime.GOOS]
	if got := fmt.Sprintf("%T", library.(guarded).kmsLibrary); got != want {
		t.Errorf("the host library on %s is a %s, want %s", runtime.GOOS, got, want)
	}
}

func TestNative_AnEphemeralKey_RoundTrips_UnderEitherAlgorithm(t *testing.T) {
	for _, algorithm := range []hkdfguard.AeadAlgorithm{hkdfguard.AES256GCM, hkdfguard.ChaCha20Poly1305} {
		t.Run(algorithm.String(), func(t *testing.T) {
			p := nativeEphemeral(t, algorithm)
			if !p.IsNativeEphemeral() || p.KeyFilePath() != "" || p.Algorithm() != algorithm {
				t.Errorf("provider = %v, %q, %v", p.IsNativeEphemeral(), p.KeyFilePath(), p.Algorithm())
			}

			for _, length := range []int{0, 1, 31, 32, 33, 4096, 1 << 20} {
				plaintext := randomBytes(t, length)
				value, recovered := roundTrip(t, p, plaintext, []byte("purpose"))
				if len(value) != AeadValueLength(length) || !bytes.Equal(recovered, plaintext) {
					t.Errorf("%d bytes: value of %d characters; recovered: %v", length, len(value), bytes.Equal(recovered, plaintext))
				}
			}
		})
	}
}

func TestNative_EncryptingTwice_GivesDifferentValues(t *testing.T) {
	p := nativeEphemeral(t, hkdfguard.AES256GCM)
	plaintext := []byte("the same plaintext")

	first, _ := roundTrip(t, p, plaintext, nil)
	second, _ := roundTrip(t, p, plaintext, nil)

	if bytes.Equal(first, second) {
		t.Error("two encryptions gave the same value")
	}
}

func TestNative_EncryptZeroesThePlaintext(t *testing.T) {
	p := nativeEphemeral(t, hkdfguard.AES256GCM)
	plaintext := []byte("secret plaintext")

	if _, err := p.Encrypt(context.Background(), plaintext, nil, make([]byte, p.ValueBufferLength(len(plaintext)))); err != nil {
		t.Fatal(err)
	}
	if !hkdfguard.IsZero(plaintext) {
		t.Error("Encrypt left the plaintext in place")
	}
}

func TestNative_AnotherAAD_AnotherKey_OrAnAlteredValue_FailsAuthentication_AndRevealsNothing(t *testing.T) {
	a := nativeEphemeral(t, hkdfguard.AES256GCM)
	b := nativeEphemeral(t, hkdfguard.AES256GCM)
	value, _ := roundTrip(t, a, []byte("plaintext"), []byte("aad"))

	altered := bytes.Clone(value)
	altered[len(altered)/2] ^= 0x01
	if !hkdfguard.IsCanonicalValue(altered) {
		altered[len(altered)/2] ^= 0x03
	}

	for name, attempt := range map[string]struct {
		provider *Provider
		value    []byte
		aad      []byte
	}{
		"another AAD":      {a, value, []byte("other")},
		"another key":      {b, value, []byte("aad")},
		"an altered value": {a, altered, []byte("aad")},
	} {
		result := bytes.Repeat([]byte{0xAA}, attempt.provider.MaxPlaintextLength(len(attempt.value)))
		_, err := attempt.provider.Decrypt(context.Background(), attempt.value, attempt.aad, result)
		var nativeErr *Error
		if !errors.As(err, &nativeErr) || nativeErr.Status != errCiphertextAuthFailed && nativeErr.Status != errCiphertextMalformed {
			t.Errorf("%s: error = %v, want an authentication failure", name, err)
		}
		if name != "an altered value" && !errors.Is(err, hkdfguard.ErrAuthenticationFailed) {
			t.Errorf("%s: error = %v, want ErrAuthenticationFailed", name, err)
		}
		if !hkdfguard.IsZero(result) {
			t.Errorf("%s: the failed decrypt left bytes in the result", name)
		}
	}
}

func TestNative_TheOtherAlgorithmsKey_CantOpenAValue(t *testing.T) {
	// One DEK, two algorithms: each algorithm's key is derived separately, so a value sealed under
	// one never opens under the other. Two native ephemeral keys can't share a DEK, so this goes to
	// the library directly with one payload.
	_, service := provisionedFactory(t)
	library := installedLibrary(t)
	payload := make([]byte, WrappedMaxLength)
	status, written := library.generateAndWrapDEK(service, payload)
	if status != statusOK {
		t.Fatalf("generateAndWrapDEK = %d", status)
	}
	payload = payload[:written]
	defer library.releaseWrappedKey(service, payload)

	plaintext := []byte("plaintext")
	value := make([]byte, AeadValueLength(len(plaintext))+1)
	status, n := library.encryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, bytes.Clone(plaintext), value)
	if status != statusOK {
		t.Fatalf("encryptWrapped = %d", status)
	}
	result := make([]byte, len(plaintext))
	if status, _ := library.decryptWrapped(service, payload, int32(hkdfguard.ChaCha20Poly1305), nil, value[:n], result); status != errCiphertextAuthFailed {
		t.Errorf("decrypting under the other algorithm = %d, want %d", status, errCiphertextAuthFailed)
	}
	if status, m := library.decryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, value[:n], result); status != statusOK || !bytes.Equal(result[:m], plaintext) {
		t.Errorf("decrypting under its own algorithm = %d", status)
	}
}

func TestNative_AClosedKey_RefusesCalls(t *testing.T) {
	p := nativeEphemeral(t, hkdfguard.AES256GCM)
	released := make(chan struct{})
	p.releaseFinished = func() { close(released) }

	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	<-released

	plaintext := []byte("plaintext")
	_, err := p.Encrypt(context.Background(), plaintext, nil, make([]byte, p.ValueBufferLength(len(plaintext))))
	if !errors.Is(err, hkdfguard.ErrClosed) || !hkdfguard.IsZero(plaintext) {
		t.Errorf("Encrypt after Close = %v; plaintext zeroed: %v", err, hkdfguard.IsZero(plaintext))
	}
	if !hkdfguard.IsZero(p.payload) {
		t.Error("Close left the payload in memory")
	}
}

func TestNative_ConcurrentCallers_EachGetTheirOwnPlaintextBack(t *testing.T) {
	p := nativeEphemeral(t, hkdfguard.ChaCha20Poly1305)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			plaintext := randomBytes(t, 64+i)
			value := make([]byte, p.ValueBufferLength(len(plaintext)))
			n, err := p.Encrypt(context.Background(), bytes.Clone(plaintext), nil, value)
			if err != nil {
				t.Error(err)
				return
			}
			result := make([]byte, p.MaxPlaintextLength(n))
			m, err := p.Decrypt(context.Background(), value[:n], nil, result)
			if err != nil || !bytes.Equal(result[:m], plaintext) {
				t.Errorf("Decrypt = %v; recovered: %v", err, bytes.Equal(result[:m], plaintext))
			}
		}()
	}
	wg.Wait()
}

func TestNative_AnEphemeralKeyUnderAnotherService_FailsToCreate(t *testing.T) {
	// A second provisioned service exercises a KEK this identity may use; without one, an
	// unprovisioned name has no KEK, and creating a key under it must fail.
	if os.Getenv(testOtherServiceVariable) != "" {
		t.Skip("the other service is provisioned")
	}
	provisionedFactory(t)

	provider, err := NewFactory().CreateNativeEphemeral(context.Background(), unprovisionedServiceName, hkdfguard.AES256GCM)

	var nativeErr *Error
	if provider != nil || !errors.As(err, &nativeErr) || !strings.Contains(err.Error(), unprovisionedServiceName) {
		t.Errorf("CreateNativeEphemeral = %v, %v; want an *Error naming the service", provider, err)
	}
}

func TestNative_TheLibraryDirectly_RefusesTooSmallBuffersAndCorruptPayloads(t *testing.T) {
	_, service := provisionedFactory(t)
	library := installedLibrary(t)

	if status, _ := library.generateAndWrapDEK(service, make([]byte, 1)); status >= 0 {
		t.Errorf("generateAndWrapDEK into 1 byte = %d; want an error status", status)
	}

	payload := make([]byte, WrappedMaxLength)
	status, written := library.generateAndWrapDEK(service, payload)
	if status != statusOK || written <= 0 || int(written) > WrappedMaxLength {
		t.Fatalf("generateAndWrapDEK = %d, %d", status, written)
	}
	payload = payload[:written]
	defer library.releaseWrappedKey(service, payload)

	if status, _ := library.encryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, []byte("x"), make([]byte, 8)); status >= 0 {
		t.Errorf("encryptWrapped into 8 bytes = %d; want an error status", status)
	}

	corrupt := bytes.Clone(payload)
	corrupt[len(corrupt)/2] ^= 0xFF
	value := make([]byte, AeadValueLength(1)+1)
	if status, _ := library.encryptWrapped(service, corrupt, int32(hkdfguard.AES256GCM), nil, []byte("x"), value); status >= 0 {
		t.Errorf("encryptWrapped with a corrupted payload = %d; want an error status", status)
	}
}
