package native

import (
	"math"
	"strings"
)

// Sizes from the native header, the same on every platform.
const (
	// AeadOverhead is how much longer a sealed value (nonce, ciphertext, tag) is than its
	// plaintext, before base64.
	AeadOverhead = 28

	// AeadMaxPlaintextLength is the largest plaintext hkdfguard_encrypt takes.
	AeadMaxPlaintextLength = 1_610_612_705

	// WrappedMaxLength is the most a wrapped DEK's payload takes (hkdfguard_generate_and_wrap_dek).
	WrappedMaxLength = 284

	// SecretMaxLength is the longest secret hkdfguard protect protects.
	SecretMaxLength = 256

	// SecretNameMaxLength is the longest secret name.
	SecretNameMaxLength = 64

	// SecretWrappedMaxLength is the most a protected-secret file's payload takes.
	SecretWrappedMaxLength = 510
)

// statusOK is the status every platform's native library returns on success.
const statusOK = 0

// statusNotSupported is this package's own status for a call into a function group the loaded
// library lacks (see Capabilities). It is returned without calling native code.
const statusNotSupported int32 = math.MinInt32

// Capabilities is which function groups the loaded native library exports. Every 0.9.4 library has
// CapabilityAead, CapabilityHardening and CapabilityWrapped; only the Linux library has
// CapabilitySecrets. A group missing from a library that passed the version check means a broken
// install.
type Capabilities uint32

const (
	// CapabilityAead is hkdfguard_encrypt and hkdfguard_decrypt: key files' sessions.
	CapabilityAead Capabilities = 1 << iota

	// CapabilitySecrets is hkdfguard_open_secret_file and hkdfguard_unwrap_secret: protected
	// secrets (Linux only).
	CapabilitySecrets

	// CapabilityHardening is hkdfguard_harden_process_with_flags.
	CapabilityHardening

	// CapabilityWrapped is hkdfguard_generate_and_wrap_dek, hkdfguard_encrypt_wrapped,
	// hkdfguard_decrypt_wrapped and hkdfguard_wrapped_key_release: native ephemeral keys.
	CapabilityWrapped
)

// Has reports whether c includes every group in other.
func (c Capabilities) Has(other Capabilities) bool { return c&other == other }

func (c Capabilities) String() string {
	var names []string
	for _, group := range []struct {
		capability Capabilities
		name       string
	}{{CapabilityAead, "Aead"}, {CapabilitySecrets, "Secrets"}, {CapabilityHardening, "Hardening"}, {CapabilityWrapped, "Wrapped"}} {
		if c.Has(group.capability) {
			names = append(names, group.name)
		}
	}
	if len(names) == 0 {
		return "None"
	}
	return strings.Join(names, "|")
}

// exportGroups is every export each group needs: a library has a group only when it exports all
// of them.
var exportGroups = []struct {
	capability Capabilities
	exports    []string
}{
	{CapabilityAead, []string{"hkdfguard_encrypt", "hkdfguard_decrypt"}},
	{CapabilitySecrets, []string{"hkdfguard_open_secret_file", "hkdfguard_unwrap_secret"}},
	{CapabilityHardening, []string{"hkdfguard_harden_process_with_flags"}},
	{CapabilityWrapped, []string{"hkdfguard_generate_and_wrap_dek", "hkdfguard_encrypt_wrapped", "hkdfguard_decrypt_wrapped", "hkdfguard_wrapped_key_release"}},
}

// capabilitiesOf is the groups all of whose exports has reports present.
func capabilitiesOf(has func(export string) bool) Capabilities {
	var capabilities Capabilities
	for _, group := range exportGroups {
		all := true
		for _, export := range group.exports {
			all = all && has(export)
		}
		if all {
			capabilities |= group.capability
		}
	}
	return capabilities
}

// kmsLibrary is one platform's loaded native HkdfGuard library: identical in shape across
// platforms, as are its status codes (status.go). Each platform binds only the exports present;
// guarded makes sure a call into a group the library lacks never reaches a platform's binding.
//
// Every call takes its output buffer's length as the capacity, and returns the native status and
// written count (on a buffer-too-small failure, the capacity needed).
type kmsLibrary interface {
	// capabilities is which function groups the library exports.
	capabilities() Capabilities

	// encrypt is hkdfguard_encrypt: plaintext under the DEK in the key file, into value as base64
	// followed by a NUL.
	encrypt(service, keyFilePath string, algorithm int32, aad, plaintext, value []byte) (status, written int32)

	// decrypt is hkdfguard_decrypt: value (base64, no NUL) into plaintext.
	decrypt(service, keyFilePath string, algorithm int32, aad, value, plaintext []byte) (status, written int32)

	// generateAndWrapDEK is hkdfguard_generate_and_wrap_dek: a fresh DEK, wrapped under the
	// service's KEK, into payload. The DEK never crosses the ABI.
	generateAndWrapDEK(service string, payload []byte) (status, written int32)

	// encryptWrapped is hkdfguard_encrypt_wrapped: encrypt with the DEK in payload.
	encryptWrapped(service string, payload []byte, algorithm int32, aad, plaintext, value []byte) (status, written int32)

	// decryptWrapped is hkdfguard_decrypt_wrapped: decrypt with the DEK in payload.
	decryptWrapped(service string, payload []byte, algorithm int32, aad, value, plaintext []byte) (status, written int32)

	// releaseWrappedKey is hkdfguard_wrapped_key_release: ends this identity's session for payload.
	releaseWrappedKey(service string, payload []byte) (status int32)

	// openSecretFile is hkdfguard_open_secret_file: a protected-secret file's payload into wrapped.
	openSecretFile(path string, wrapped []byte) (status, written int32)

	// unwrapSecret is hkdfguard_unwrap_secret: the secret in wrapped, bound to secretName, into
	// secret.
	unwrapSecret(service, secretName string, wrapped, secret []byte) (status, written int32)

	// describeStatus is what a non-zero status means on this platform, or "" if unknown.
	describeStatus(status int32) string

	// hardenProcess is hkdfguard_harden_process_with_flags(flags).
	hardenProcess(flags uint32) int32
}

// guarded is a kmsLibrary that refuses, without a native call, a call into a group the library
// lacks (statusNotSupported) and arguments the header calls invalid: a string holding a NUL, or a
// buffer whose length a C int can't carry (errInvalidArgument).
type guarded struct{ kmsLibrary }

func validStrings(values ...string) bool {
	for _, value := range values {
		if strings.IndexByte(value, 0) >= 0 {
			return false
		}
	}
	return true
}

func validLengths(buffers ...[]byte) bool {
	for _, buffer := range buffers {
		if len(buffer) > math.MaxInt32 {
			return false
		}
	}
	return true
}

func (g guarded) check(capability Capabilities, strings []string, buffers ...[]byte) int32 {
	switch {
	case !g.capabilities().Has(capability):
		return statusNotSupported
	case !validStrings(strings...) || !validLengths(buffers...):
		return errInvalidArgument
	default:
		return statusOK
	}
}

func (g guarded) encrypt(service, keyFilePath string, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	if status := g.check(CapabilityAead, []string{service, keyFilePath}, aad, plaintext, value); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.encrypt(service, keyFilePath, algorithm, aad, plaintext, value)
}

func (g guarded) decrypt(service, keyFilePath string, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	if status := g.check(CapabilityAead, []string{service, keyFilePath}, aad, value, plaintext); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.decrypt(service, keyFilePath, algorithm, aad, value, plaintext)
}

func (g guarded) generateAndWrapDEK(service string, payload []byte) (int32, int32) {
	if status := g.check(CapabilityWrapped, []string{service}, payload); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.generateAndWrapDEK(service, payload)
}

func (g guarded) encryptWrapped(service string, payload []byte, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	if status := g.check(CapabilityWrapped, []string{service}, payload, aad, plaintext, value); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.encryptWrapped(service, payload, algorithm, aad, plaintext, value)
}

func (g guarded) decryptWrapped(service string, payload []byte, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	if status := g.check(CapabilityWrapped, []string{service}, payload, aad, value, plaintext); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.decryptWrapped(service, payload, algorithm, aad, value, plaintext)
}

func (g guarded) releaseWrappedKey(service string, payload []byte) int32 {
	if status := g.check(CapabilityWrapped, []string{service}, payload); status != statusOK {
		return status
	}
	return g.kmsLibrary.releaseWrappedKey(service, payload)
}

func (g guarded) openSecretFile(path string, wrapped []byte) (int32, int32) {
	if status := g.check(CapabilitySecrets, []string{path}, wrapped); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.openSecretFile(path, wrapped)
}

func (g guarded) unwrapSecret(service, secretName string, wrapped, secret []byte) (int32, int32) {
	if status := g.check(CapabilitySecrets, []string{service, secretName}, wrapped, secret); status != statusOK {
		return status, 0
	}
	return g.kmsLibrary.unwrapSecret(service, secretName, wrapped, secret)
}

func (g guarded) hardenProcess(flags uint32) int32 {
	if !g.capabilities().Has(CapabilityHardening) {
		return statusNotSupported
	}
	return g.kmsLibrary.hardenProcess(flags)
}

// AeadValueLength is how many characters hkdfguard_encrypt writes for an n-byte plaintext, not
// counting its NUL: HKDFGUARD_AEAD_VALUE_LEN(n).
func AeadValueLength(n int) int { return 4 * ((n + AeadOverhead + 2) / 3) }
