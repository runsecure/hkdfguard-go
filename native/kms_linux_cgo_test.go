//go:build linux && cgo

package native

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/runsecure/hkdfguard-go"
)

// The Linux loader against this machine's dynamic linker, and the Linux native library's contract
// against the real KEK provider - on a TPM host, provisioned by scripts/provision-linux-test-key.sh:
//
//	sudo scripts/provision-linux-test-key.sh
//	HKDFGUARD_TEST_SERVICE=com.hkdfguard.integration.test.221 \
//	CGO_ENABLED=1 go test ./...
//
// native_test.go covers what every platform shares; these pin down the exact Linux status codes,
// the native library's own input checks (which Factory's validation normally keeps it from
// seeing), its zeroing on failure, and the deployment path through hkdfguard.

const (
	linuxPolicyPath = "/etc/hkdfguard/policy.toml"
	linuxCLI        = "/usr/bin/hkdfguard"
)

// platformTestEnvironment: the Linux library has no non-prompting way to ask whether a KEK exists
// that the tests rely on, so the round trips run only with the variables the provisioning script
// prints.
func platformTestEnvironment() testEnvironment {
	return testEnvironment{skipReason: fmt.Sprintf("Set %s to a service provisioned with hkdfguard to run native integration tests. On a Linux TPM host, sudo scripts/provision-linux-test-key.sh provisions %s.", testServiceVariable, defaultTestService)}
}

// --- The dynamic linker -----------------------------------------------------------------------

func TestLinuxSystem_ThisProcesssLibc_IsLoadedFromATrustedFile(t *testing.T) {
	requireRootOwnedFileSystem(t)
	libc, ok := linuxLoadedPath("libc.so.6")
	if !ok {
		t.Fatal("libc.so.6 is not loaded")
	}

	resolved, err := linuxTrustedFile(libc)

	if err != nil || !strings.HasPrefix(resolved, "/") {
		t.Errorf("libc at %q resolves to %q, %v", libc, resolved, err)
	}
}

func TestLinuxSystem_ANameNothingIsLoadedUnder_HasNoLoadedPath(t *testing.T) {
	if path, ok := linuxLoadedPath("libhkdfguard-never-loaded.so.0"); ok {
		t.Errorf("got %q", path)
	}
}

func TestLinuxSystem_ThisProcesssLibc_PassesTheLoadedImageAndDependencyChecks(t *testing.T) {
	requireRootOwnedFileSystem(t)
	// The post-load checks (dladdr, DT_NEEDED parsing, dlopen(RTLD_NOLOAD) + dlinfo, the path
	// checks) against a real loaded library, so they run on any Linux host, package or not.
	loaded, ok := linuxLoadedPath("libc.so.6")
	if !ok {
		t.Fatal("libc.so.6 is not loaded")
	}
	libc, err := linuxTrustedFile(loaded)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := dlOpen(libc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dlClose(handle) })

	// dladdr places a libc export in libc.
	image := dlImagePath(dlSym(handle, "getpid"))
	if image == "" {
		t.Fatal("dladdr does not know getpid")
	}
	resolved, err := linuxTrustedFile(image)
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxVerifyLoadedImage(libc, resolved); err != nil {
		t.Errorf("loaded image: %v", err)
	}
	if dlImagePath(nil) != "" {
		t.Error("dladdr placed a nil address")
	}

	needed, err := elfReadNeededFile(libc)
	if err != nil || !slices.ContainsFunc(needed, func(name string) bool { return strings.HasPrefix(name, "ld-linux") }) {
		t.Errorf("DT_NEEDED of %s = %v, %v; want the dynamic linker among them", libc, needed, err)
	}
	if err := linuxVerifyDependencies(libc, elfReadNeededFile, linuxLoadedPath, linuxTrustedFile); err != nil {
		t.Errorf("dependencies: %v", err)
	}
}

func TestLinuxSystem_WithoutThePackage_LoadingReportsItIsNotInstalled(t *testing.T) {
	// Where the package is absent, the real loader must say so, naming the package, rather than
	// fall back to any search.
	candidates, err := linuxCandidatePaths(runtime.GOARCH)
	if err != nil {
		t.Skipf("no package for this architecture: %v", err)
	}
	for _, candidate := range candidates {
		if linuxProbe(candidate) == 0 {
			t.Skip("the libhkdfguard1 package is installed")
		}
	}

	library, err := loadPlatformLibrary()

	if library != nil || !errors.Is(err, ErrNotInstalled) || !strings.Contains(err.Error(), "libhkdfguard1") {
		t.Errorf("loadPlatformLibrary = %v, %v; want ErrNotInstalled naming libhkdfguard1", library, err)
	}
	if _, err := NewFactory().CreateNativeEphemeral(context.Background(), "hkdfguard.loadertest.unprovisioned", hkdfguard.AES256GCM); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("CreateNativeEphemeral = %v; want ErrNotInstalled", err)
	}
}

func TestLinuxSystem_TheInstalledLibrary_LoadsThroughTheVerifiedLoader_AndItsDependenciesAreTrusted(t *testing.T) {
	installed := installedLinuxLibraryPath(t)
	library := installedLibrary(t)

	// Through the binding: a key for a service nobody provisioned. Whatever this host's providers
	// say, the answer is a status code the binding can describe.
	status, _ := library.generateAndWrapDEK("hkdfguard.loadertest.unprovisioned", make([]byte, WrappedMaxLength))
	if status != statusOK && library.describeStatus(status) == "" {
		t.Errorf("undescribed status %d", status)
	}

	// What the dynamic linker mapped is the verified file, and every dependency it pulled in
	// came from a trusted file.
	dl, ok := library.(guarded).kmsLibrary.(*dlLibrary)
	if !ok {
		t.Fatalf("loaded library is a %T", library)
	}
	expected, err := linuxTrustedFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := linuxTrustedFile(dlImagePath(dlSym(dl.handle, probeExport)))
	if err != nil || loaded != expected {
		t.Errorf("the linker mapped %q, %v; want %q", loaded, err, expected)
	}
	if err := linuxVerifyDependencies(expected, elfReadNeededFile, linuxLoadedPath, linuxTrustedFile); err != nil {
		t.Errorf("dependencies: %v", err)
	}
}

// --- The library's contract --------------------------------------------------------------------

func linuxProvisionedLibrary(t *testing.T) (kmsLibrary, string) {
	t.Helper()
	installedLinuxLibraryPath(t)
	_, service := provisionedFactory(t)
	return installedLibrary(t), service
}

// linuxGenerate is a fresh wrapped DEK under service, its session released with the test.
func linuxGenerate(t *testing.T, library kmsLibrary, service string) []byte {
	t.Helper()
	payload := make([]byte, WrappedMaxLength)
	status, written := library.generateAndWrapDEK(service, payload)
	if status != statusOK {
		t.Fatalf("generateAndWrapDEK = %d (%s)", status, library.describeStatus(status))
	}
	payload = payload[:written]
	t.Cleanup(func() { library.releaseWrappedKey(service, payload) })
	return payload
}

// linuxSeal encrypts plaintext under payload with AES-256-GCM and no AAD.
func linuxSeal(t *testing.T, library kmsLibrary, service string, payload, plaintext []byte) []byte {
	t.Helper()
	value := make([]byte, AeadValueLength(len(plaintext))+1)
	status, written := library.encryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, bytes.Clone(plaintext), value)
	if status != statusOK {
		t.Fatalf("encryptWrapped = %d (%s)", status, library.describeStatus(status))
	}
	if int(written) != AeadValueLength(len(plaintext)) || value[written] != 0 {
		t.Fatalf("encryptWrapped wrote %d characters, then %d", written, value[written])
	}
	return value[:written]
}

// requireLinuxStatus checks a status, and that the binding describes it when it is a failure:
// describeStatus covers non-zero statuses only, so success has no description.
func requireLinuxStatus(t *testing.T, library kmsLibrary, expected, actual int32) {
	t.Helper()
	if actual != expected {
		t.Errorf("status = %d (%s), want %d (%s)", actual, library.describeStatus(actual), expected, library.describeStatus(expected))
	}
	if actual != statusOK && library.describeStatus(actual) == "" {
		t.Errorf("status %d has no description", actual)
	}
}

func requireZero(t *testing.T, what string, b []byte) {
	t.Helper()
	if !hkdfguard.IsZero(b) {
		t.Errorf("%s was not zeroed: %v", what, b)
	}
}

func repeat(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func TestLinuxNative_AWrappedDEK_RoundTrips_AndFitsTheLimit(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)
	payload := linuxGenerate(t, library, service)
	plaintext := []byte("the plaintext")

	value := linuxSeal(t, library, service, payload, plaintext)
	recovered := make([]byte, len(plaintext))
	status, written := library.decryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, value, recovered)

	requireLinuxStatus(t, library, statusOK, status)
	if !bytes.Equal(recovered[:written], plaintext) {
		t.Errorf("decryptWrapped recovered %q", recovered[:written])
	}
	if len(payload) <= 32 || len(payload) > WrappedMaxLength {
		t.Errorf("payload is %d bytes", len(payload))
	}
}

func TestLinuxNative_GeneratedDEKs_AreDistinct(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)
	a, b := linuxGenerate(t, library, service), linuxGenerate(t, library, service)

	value := linuxSeal(t, library, service, a, []byte("x"))
	result := repeat(0xAA, 8)
	status, _ := library.decryptWrapped(service, b, int32(hkdfguard.AES256GCM), nil, value, result)

	if bytes.Equal(a, b) {
		t.Error("two generated payloads are equal")
	}
	requireLinuxStatus(t, library, errCiphertextAuthFailed, status)
	requireZero(t, "the result", result)
}

func TestLinuxNative_APayloadUnderAnotherProvisionedService_IsAFingerprintMismatch(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)
	if os.Getenv(testOtherServiceVariable) == "" {
		t.Skipf("set %s to a second provisioned service", testOtherServiceVariable)
	}
	payload := linuxGenerate(t, library, service)

	status, _ := library.encryptWrapped(otherServiceName(), payload, int32(hkdfguard.AES256GCM), nil, []byte("x"), make([]byte, 64))

	requireLinuxStatus(t, library, errKEKFingerprintMismatch, status)
}

func TestLinuxNative_AServiceTheAllowlistDoesNotName_HasNoKEK(t *testing.T) {
	library, _ := linuxProvisionedLibrary(t)
	if !linuxPolicyRequiresPinnedNames() {
		t.Skipf("%s does not set tpm.require_pinned_names = true (scripts/provision-linux-test-key.sh does)", linuxPolicyPath)
	}

	status, _ := library.generateAndWrapDEK(unprovisionedServiceName, make([]byte, WrappedMaxLength))
	requireLinuxStatus(t, library, errKEKNotFound, status)
	if !strings.Contains(library.describeStatus(errKEKNotFound), "provision") {
		t.Errorf("KEK not found = %q", library.describeStatus(errKEKNotFound))
	}
}

func linuxPolicyRequiresPinnedNames() bool {
	policy, err := os.ReadFile(linuxPolicyPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(policy), "\n") {
		if strings.ReplaceAll(line, " ", "") == "require_pinned_names=true" {
			return true
		}
	}
	return false
}

func TestLinuxNative_ChangingAnyByteOfThePayload_IsRefused_AndRevealsNothing(t *testing.T) {
	// Every byte of a wrapped DEK is either ciphertext or bound into the AEAD's associated data, so
	// no single-byte change may open. Each refusal can cost a TPM ECDH, so this changes the first
	// and last eight bytes and every fifth byte between.
	library, service := linuxProvisionedLibrary(t)
	payload := linuxGenerate(t, library, service)
	value := linuxSeal(t, library, service, payload, []byte("plaintext"))

	for i := range payload {
		if !(i < 8 || i >= len(payload)-8 || i%5 == 0) {
			continue
		}
		tampered := bytes.Clone(payload)
		tampered[i] ^= 0x01
		result := repeat(0xAA, 16)

		status, _ := library.decryptWrapped(service, tampered, int32(hkdfguard.AES256GCM), nil, value, result)

		switch status {
		case errPayloadAuthFailed, errPayloadMalformed, errPayloadUnsupported, errKEKFingerprintMismatch:
		default:
			t.Errorf("byte %d of %d: status %d (%s)", i, len(payload), status, library.describeStatus(status))
		}
		requireZero(t, fmt.Sprintf("the result after changing byte %d", i), result)
	}
}

func TestLinuxNative_ATruncatedExtendedOrEmptyPayload_IsRefused(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)
	payload := linuxGenerate(t, library, service)

	for _, bad := range [][]byte{payload[:len(payload)-1], append(bytes.Clone(payload), 0), payload[:8], nil} {
		status, _ := library.encryptWrapped(service, bad, int32(hkdfguard.AES256GCM), nil, []byte("x"), make([]byte, 64))
		if status != errPayloadMalformed && !(len(bad) == 0 && status == errInvalidArgument) {
			t.Errorf("%d-byte payload: status %d (%s)", len(bad), status, library.describeStatus(status))
		}
	}
}

func TestLinuxNative_AnUnknownAlgorithm_OrAMalformedValue_IsRefused(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)
	payload := linuxGenerate(t, library, service)

	status, _ := library.encryptWrapped(service, payload, 99, nil, []byte("x"), make([]byte, 64))
	requireLinuxStatus(t, library, errAlgorithmUnsupported, status)

	for _, value := range []string{strings.Repeat("A", 39), strings.Repeat("!", 40), strings.Repeat("A", 38) + "=A"} {
		status, _ := library.decryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, []byte(value), make([]byte, 64))
		requireLinuxStatus(t, library, errCiphertextMalformed, status)
	}
}

func TestLinuxNative_TheLibrary_ChecksServiceNamesItself(t *testing.T) {
	// Factory's validation normally stops these before the boundary; the library must refuse them
	// on its own too.
	library, service := linuxProvisionedLibrary(t)
	payload := linuxGenerate(t, library, service)

	for _, bad := range []string{"", ".leading.dot", "double..dot", "has space", "slash/inside", "dash-inside", "café", strings.Repeat("a", 129)} {
		if hkdfguard.IsValidServiceName(bad) {
			t.Errorf("%q is a valid service name", bad)
		}
		status, _ := library.generateAndWrapDEK(bad, make([]byte, WrappedMaxLength))
		requireLinuxStatus(t, library, errInvalidServiceName, status)
		status, _ = library.encryptWrapped(bad, payload, int32(hkdfguard.AES256GCM), nil, []byte("x"), make([]byte, 64))
		requireLinuxStatus(t, library, errInvalidServiceName, status)
		status, _ = library.encrypt(bad, "/etc/hkdfguard/keys/x/dek.bin", int32(hkdfguard.AES256GCM), nil, []byte("x"), make([]byte, 64))
		requireLinuxStatus(t, library, errInvalidServiceName, status)
	}
}

func TestLinuxNative_AServiceNameOfTheMaximumLength_IsAccepted(t *testing.T) {
	library, _ := linuxProvisionedLibrary(t)

	status, _ := library.generateAndWrapDEK(strings.Repeat("a", hkdfguard.MaxServiceNameLength), make([]byte, WrappedMaxLength))

	if status == errInvalidServiceName {
		t.Error("a 128-character name was refused as invalid")
	}
}

func TestLinuxNative_ATooSmallBuffer_ReportsACapacityThatSuffices(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)

	status, required := library.generateAndWrapDEK(service, make([]byte, 1))
	requireLinuxStatus(t, library, errBufferTooSmall, status)
	if required <= 32 || int(required) > WrappedMaxLength {
		t.Errorf("generate requires %d", required)
	}

	payload := linuxGenerate(t, library, service)
	plaintext := []byte("plaintext")
	status, required = library.encryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, bytes.Clone(plaintext), make([]byte, AeadValueLength(len(plaintext))))
	requireLinuxStatus(t, library, errBufferTooSmall, status)
	if int(required) != AeadValueLength(len(plaintext))+1 {
		t.Errorf("encrypt requires %d, want %d", required, AeadValueLength(len(plaintext))+1)
	}

	// The library refuses before decrypting, so it writes nothing into a result too small: the
	// caller's bytes are left as they were (or cleared), and no plaintext reaches it. Provider.Decrypt
	// checks the result's size before any native call and wipes result on every failure, so nothing
	// above the binding depends on the library clearing it
	// (TestProvider_Decrypt_ZeroesTheResult_OnFailuresBeforeTheNativeCall).
	value := linuxSeal(t, library, service, payload, plaintext)
	short := repeat(0xAA, len(plaintext)-1)
	status, _ = library.decryptWrapped(service, payload, int32(hkdfguard.AES256GCM), nil, value, short)
	requireLinuxStatus(t, library, errBufferTooSmall, status)
	if !bytes.Equal(short, repeat(0xAA, len(short))) && !hkdfguard.IsZero(short) {
		t.Errorf("the short result was written into: %v", short)
	}
}

func TestLinuxNative_ConcurrentCallers_EachGetTheirOwnPlaintextBack(t *testing.T) {
	library, service := linuxProvisionedLibrary(t)
	payload := linuxGenerate(t, library, service)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		plaintext := randomBytes(t, 32+i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			value := make([]byte, AeadValueLength(len(plaintext))+1)
			status, written := library.encryptWrapped(service, payload, int32(hkdfguard.ChaCha20Poly1305), nil, bytes.Clone(plaintext), value)
			if status != statusOK {
				t.Errorf("encryptWrapped = %d", status)
				return
			}
			recovered := make([]byte, len(plaintext))
			if status, n := library.decryptWrapped(service, payload, int32(hkdfguard.ChaCha20Poly1305), nil, value[:written], recovered); status != statusOK || !bytes.Equal(recovered[:n], plaintext) {
				t.Errorf("decryptWrapped = %d", status)
			}
		}()
	}
	wg.Wait()
}

func TestLinuxNative_AMissingProtectedSecretFile_IsNotFound(t *testing.T) {
	library, _ := linuxProvisionedLibrary(t)
	path := filepath.Join(keyFileDirectory(t), "missing.secret")

	status, _ := library.openSecretFile(path, make([]byte, SecretWrappedMaxLength))

	if status != errFileNotFound && status != errFileOutsideRoots {
		t.Errorf("status %d (%s)", status, library.describeStatus(status))
	}
}

func linuxRunCLI(t *testing.T, arguments ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, linuxCLI, arguments...)
	cmd.Stdin = nil
	output, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok {
		return exit.ExitCode(), string(output)
	}
	if err != nil {
		t.Fatalf("%s: %v", linuxCLI, err)
	}
	return 0, string(output)
}

func requireCLI(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(linuxCLI); err != nil {
		t.Skipf("%s is not installed (the hkdfguard package)", linuxCLI)
	}
}

func TestLinuxNative_AKeyFileWrappedByTheProvisioningTool_EncryptsUnderItsDEK(t *testing.T) {
	// The deployment path: hkdfguard wraps a delivered DEK on the host, in its own process, and
	// the application opens the key file through the native library, which encrypts under the DEK
	// - for AES-256-GCM, the DEK itself, so the value opens here with the DEK.
	_, service := linuxProvisionedLibrary(t)
	requireCLI(t)

	// Not t.TempDir(): the native library refuses a key file under a group- or other-writable
	// directory such as /tmp. It must also be beneath one of the policy's [key_files] roots, which
	// keyFileDirectory picks when this host has a provisioned test folder.
	directory := keyFileDirectory(t)
	dek := randomBytes(t, 32)
	dekFile := filepath.Join(directory, "dek")
	keyFile := filepath.Join(directory, fmt.Sprintf("key-%d.bin", time.Now().UnixNano()))
	if err := os.WriteFile(dekFile, []byte(base64.StdEncoding.EncodeToString(dek)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dekFile); _ = os.Remove(keyFile) })

	exitCode, output := linuxRunCLI(t, "wrap", "--key-file-path", keyFile, "--service-name", service, "--dek-file", dekFile)
	if exitCode != 0 && strings.Contains(output, "HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS") {
		// The tool checks the roots itself, before writing anything.
		t.Skipf("%s is not beneath a key file root of %s: run native/scripts/provision-linux-test-key.sh, or set HKDFGUARD_TEST_KEY_DIRECTORY to a private folder beneath one", directory, linuxPolicyPath)
	}
	if exitCode != 0 {
		t.Fatalf("hkdfguard wrap exited %d: %s", exitCode, output)
	}
	if info, err := os.Stat(keyFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file = %v, %v; want mode 0600", info, err)
	}

	provider, err := NewFactory().OpenKeyFile(context.Background(), service, keyFile, hkdfguard.AES256GCM)
	var nativeErr *Error
	if errors.As(err, &nativeErr) && nativeErr.Status == errFileOutsideRoots {
		t.Skipf("%s is not beneath a key file root of %s: set HKDFGUARD_TEST_KEY_DIRECTORY to a private folder beneath one", directory, linuxPolicyPath)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()

	plaintext := []byte("delivered")
	value := make([]byte, provider.ValueBufferLength(len(plaintext)))
	n, err := provider.Encrypt(context.Background(), bytes.Clone(plaintext), []byte("aad"), value)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(string(value[:n]))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(dek)
	gcm, _ := cipher.NewGCM(block)
	opened, err := gcm.Open(nil, sealed[:hkdfguard.AeadNonceSize], sealed[hkdfguard.AeadNonceSize:], []byte("aad"))
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Errorf("opening the native value with the DEK = %q, %v", opened, err)
	}
}

func TestLinuxNative_TheProvisioningTool_ReportsTheTestServiceAsProvisioned(t *testing.T) {
	_, service := linuxProvisionedLibrary(t)
	requireCLI(t)

	if exitCode, output := linuxRunCLI(t, "provision", "--service-name", service); exitCode != 0 {
		t.Errorf("hkdfguard provision exited %d: %s", exitCode, output)
	}
}

// --- Process hardening -------------------------------------------------------------------------

// Hardens this very test process, so it only runs when asked for: HKDFGUARD_TEST_PROCESS_HARDENING=1
// with the package installed. Afterwards no debugger can attach to the test binary and it writes
// no core dump.
func TestLinuxNative_HardenProcess_DisablesCoreDumpsAndClearsTheDumpableFlag(t *testing.T) {
	if os.Getenv(processHardeningVariable) != "1" {
		t.Skipf("hardens the test process itself; set %s=1 to run it", processHardeningVariable)
	}
	installedLinuxLibraryPath(t)

	if err := HardenProcess(); err != nil {
		t.Fatal(err)
	}

	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || dumpable != 0 {
		t.Errorf("PR_GET_DUMPABLE = %d, %v; want 0", dumpable, err)
	}
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil || limit.Cur != 0 || limit.Max != 0 {
		t.Errorf("RLIMIT_CORE = %+v, %v; want 0/0", limit, err)
	}
}

// The version a file states decides, before any package record is asked for: nothing owns these files.
func TestLinuxVerifyVersion_TheVersionTheFileStates_Decides(t *testing.T) {
	verify := func(notes ...[]byte) error {
		path := filepath.Join(t.TempDir(), "libhkdfguard.so.1")
		if err := os.WriteFile(path, noteELF(4, notes...), 0o600); err != nil {
			t.Fatal(err)
		}
		return linuxVerifyVersion(path, path)
	}
	if err := verify(versionNote("0.9.5")); err != nil {
		t.Errorf("0.9.5: %v", err)
	}
	requireUntrusted(t, verify(versionNote("0.9.3")), "older than the minimum")
	requireUntrusted(t, verify(versionNote("0.9.5"), versionNote("0.9.5")), "Could not read the version")
}
