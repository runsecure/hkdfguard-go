package native

import (
	"fmt"
	"io/fs"
	"runtime"

	"github.com/runsecure/hkdfguard-go"
)

// Error is a native call's refusal of a key or a protected secret: the status, and a message that
// names the service and the key file, native ephemeral key or protected-secret file, followed by
// what the status means on this platform. No message carries plaintext, AAD, a value, a payload or
// a secret.
//
// It unwraps to the sentinel a caller can act on, so errors.Is works without knowing the codes:
//
//   - fs.ErrNotExist: the file, or a folder in its path, does not exist (-32).
//   - fs.ErrPermission: this account may not read the file (-33), the native library doesn't trust
//     its location (-39), or it is not beneath a key file root of the native policy (-40).
//   - hkdfguard.ErrInvalidKeyFile: the file is too short or too long, holds what looks like an
//     unwrapped key, or is not a valid wrapped key (-35..-38).
//   - hkdfguard.ErrKeyAccessSuspended: the key's refreshes failed and its policy fails closed (-112).
//   - hkdfguard.ErrEncryptionLimitReached: the key reached its encryption budget (-114) or the
//     policy's encrypt_max_age_seconds (-119); values under it still decrypt.
//   - hkdfguard.ErrKeyExpired: the key passed the policy's max_age_seconds, or its DEK is dated in
//     the future (-120).
//   - hkdfguard.ErrAuthenticationFailed: the value was altered, its AAD differs, or it was encrypted
//     under another algorithm or DEK (-117).
//   - hkdfguard.ErrUnsupported: the library lacks the call's function group, or can't use the key's
//     algorithm when the key is opened (-115).
//
// Any other status unwraps to nothing. A file status met by Encrypt or Decrypt comes from the
// native library reopening the key's session; it unwraps the same way.
type Error struct {
	// Status is the native library's status code (statusNotSupported, math.MinInt32, for a call
	// into a group the library lacks).
	Status int32

	// Message describes the refusal.
	Message string

	err error
}

func (e *Error) Error() string { return e.Message }

// Unwrap returns the sentinel Status maps to, or nil.
func (e *Error) Unwrap() error { return e.err }

// phase is where a status was met: opening a key (the probe of a key file or a native ephemeral
// key, or reading a protected secret), or an Encrypt or Decrypt.
type phase int

const (
	phaseOpen phase = iota
	phaseEncrypt
	phaseDecrypt
)

// keyIdentity is what every message names: the service, and the key file, the native ephemeral
// key, or the protected-secret file and its secret's name.
type keyIdentity struct {
	service     string
	keyFilePath string // "" for a native ephemeral key
	algorithm   hkdfguard.AeadAlgorithm
	secretName  string // a protected secret's; it has no algorithm
}

func (k keyIdentity) String() string {
	switch {
	case k.secretName != "":
		return fmt.Sprintf("Protected-secret file '%s' (secret '%s') of service '%s'", k.keyFilePath, k.secretName, k.service)
	case k.keyFilePath == "":
		return fmt.Sprintf("The native ephemeral key of service '%s'", k.service)
	default:
		return fmt.Sprintf("Key file '%s' of service '%s'", k.keyFilePath, k.service)
	}
}

// outsideRootsAdvice says what to do about errFileOutsideRoots; the platform's description, which
// follows, names its setting and default folders.
const outsideRootsAdvice = "The file is not beneath a folder the native policy allows key files in; move it beneath one, or add its folder to the policy."

// windowsWorkingSetAdvice is what fixes errMemoryProtectionFailed on Windows without a VBS enclave:
// the library locks 28 KiB per session (4 KiB more once per process) with VirtualLock, which the
// process's minimum working set limits, and leaves raising it to the host.
const windowsWorkingSetAdvice = " On Windows this usually means the process's minimum working set is too small for the sessions it holds: before the first session, call native.ReserveSessionMemory, which raises the process's maximum and then minimum working set (SetProcessWorkingSetSizeEx) by 4 KiB plus 28 KiB per session (SessionMaxSessions plus the wrapped-key sessions held at once)."

// policySetting is a native policy setting as this platform's policy spells it: Linux's
// policy.toml, the macOS policy, or the Windows HKLM\Software\Policies\HkdfGuard values (windows,
// where they differ from macOS').
func policySetting(goos, linux, macOS, windows string) string {
	switch goos {
	case "linux":
		return linux
	case "windows":
		if windows != "" {
			return windows
		}
	}
	return macOS
}

// mapStatus turns a native status into the error spec §11 gives it.
func mapStatus(status int32, during phase, key keyIdentity, describe func(int32) string) error {
	return mapStatusOn(runtime.GOOS, status, during, key, describe)
}

func mapStatusOn(goos string, status int32, during phase, key keyIdentity, describe func(int32) string) error {
	detail := statusDetail(status, describe)
	file := "key file"
	if key.secretName != "" {
		file = "protected-secret file"
	}
	failed := func(sentinel error, format string, args ...any) error {
		return &Error{Status: status, Message: fmt.Sprintf(format, args...), err: sentinel}
	}
	// A file status during an operation comes from a reopen.
	fileFailed := func(sentinel error, format string, args ...any) error {
		message := fmt.Sprintf(format, args...)
		if during != phaseOpen {
			message = fmt.Sprintf("%s could not be reopened. %s", key, message)
		}
		return &Error{Status: status, Message: message, err: sentinel}
	}

	switch status {
	case errFileNotFound:
		return fileFailed(fs.ErrNotExist, "%s: the %s was not found. %s", key, file, detail)
	case errFileAccessDenied, errFileUntrusted:
		return fileFailed(fs.ErrPermission, "%s: the %s was refused. %s", key, file, detail)
	case errFileOutsideRoots:
		return fileFailed(fs.ErrPermission, "%s: %s %s", key, outsideRootsAdvice, detail)
	case errFileTooShort, errFileTooLong, errFilePlaintextKey, errFileMalformed:
		return fileFailed(hkdfguard.ErrInvalidKeyFile, "%s: the %s is not a valid %s. %s", key, file, file, detail)
	case errFileIO:
		return fileFailed(nil, "%s: the %s could not be read. %s", key, file, detail)

	case errSessionSuspended:
		return failed(hkdfguard.ErrKeyAccessSuspended,
			"Key access is suspended: the native library could not refresh %s and its policy fails closed; see the native audit log. %s", key, detail)
	case errSessionLimitReached:
		limit := policySetting(goos, "[session] max_sessions", "SessionMaxSessions", "")
		if key.keyFilePath == "" {
			limit = policySetting(goos, "[session] max_wrapped_sessions", "SessionMaxWrappedSessions", "")
		}
		return failed(nil, "%s: the native policy's %s is reached, so no session could be opened for it. %s", key, limit, detail)
	case errEncryptionLimitReached:
		return failed(hkdfguard.ErrEncryptionLimitReached, "%s has reached its encryption limit; values under it still decrypt. %s", key, detail)
	case errKeyRotationRequired:
		return failed(hkdfguard.ErrEncryptionLimitReached,
			"%s has passed the native policy's %s and no longer encrypts; values under it still decrypt. %s",
			key, policySetting(goos, "[payloads] encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds", ""), detail)
	case errPayloadExpired:
		return failed(hkdfguard.ErrKeyExpired, "%s has passed the native policy's %s, or its DEK is dated in the future. %s",
			key, policySetting(goos, "[payloads] max_age_seconds", "PayloadMaxAgeSeconds", ""), detail)

	case errAlgorithmUnsupported:
		var sentinel error
		if during == phaseOpen {
			sentinel = hkdfguard.ErrUnsupported
		}
		return failed(sentinel, "%s: the native library can't use %s. %s", key, key.algorithm, detail)
	case errCiphertextMalformed:
		return failed(nil, "%s: the native library refused a value as malformed; this is a bug. %s", key, detail)
	case errCiphertextAuthFailed:
		return failed(hkdfguard.ErrAuthenticationFailed,
			"%s: the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK than this key's (%s).", key, key.algorithm)

	case errPayloadAuthFailed:
		if key.secretName != "" {
			return failed(nil, "%s: the secret could not be unwrapped - wrong service or secret name, or the file was altered. %s", key, detail)
		}
		return failed(nil, "%s: the wrapped DEK failed authentication under the service's KEK. %s", key, detail)
	case errPayloadMalformed, errPayloadUnsupported, errKEKFingerprintMismatch:
		return failed(nil, "%s: the native library refused the wrapped DEK. %s", key, detail)
	case errKEKNotFound:
		return failed(nil, "%s: no KEK is provisioned for service '%s' (hkdfguard provision). %s", key, key.service, detail)
	case errKEKAccessDenied:
		return failed(nil, "%s: this identity may not use the KEK of service '%s'. %s", key, key.service, detail)
	case errMemoryProtectionFailed:
		advice := ""
		if goos == "windows" {
			advice = windowsWorkingSetAdvice
		}
		return failed(nil, "%s: the native library could not protect the key's memory, as the policy's %s demand.%s %s", key,
			policySetting(goos, "require_locked_memory / use_secretmem", "SessionRequireLockedMemory", "SessionRequireLockedMemory / SessionUseVbsEnclave"),
			advice, detail)

	case statusNotSupported:
		return failed(hkdfguard.ErrUnsupported, "%s: the installed native library lacks the functions this needs. %s", key, detail)
	case errInvalidArgument, errBufferTooSmall:
		return failed(nil, "%s: the native library refused the call's arguments; this is a bug in the binding. %s", key, detail)
	default:
		return failed(nil, "%s: the native library failed. %s", key, detail)
	}
}

// statusDetail is the status's description on this platform and its code. A panicking describe
// leaves just the code.
func statusDetail(status int32, describe func(int32) string) string {
	description := ""
	func() {
		defer func() { _ = recover() }()
		if describe != nil {
			description = describe(status)
		}
	}()
	code := fmt.Sprintf("(native status %d)", status)
	if status == statusNotSupported {
		code = "(not supported by the installed native library)"
	}
	if description == "" {
		return code
	}
	return description + " " + code
}
