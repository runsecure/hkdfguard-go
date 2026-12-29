package native

// The native status codes and what they mean. Every platform's library - Windows, Linux and macOS -
// shares the header's HKDFGUARD_ERR_* table number for number, so it is defined here once. Each
// platform's binding adds what to do about a code there (which group grants access to a KEK, where
// the policy lives) and falls back to the shared meaning for the rest. They are plain data, compiled
// on every platform, so they can be tested anywhere. A code missing from the table (reserved or
// unknown) has no description.

// Status codes, exactly as every platform's hkdfguard.h defines them (HKDFGUARD_OK is statusOK).
// Each platform band refines one of the common codes above it.
const (
	// General (-1..-7; -7 reserved)
	errInvalidArgument     = -1
	errBufferTooSmall      = -2
	errProviderUnavailable = -3
	errProviderError       = -4
	errCryptoError         = -5
	errInternalError       = -6

	// Service name and policy (-8..-9)
	errInvalidServiceName = -8
	errPolicyInvalid      = -9

	// Wrapped payload (-10..-15; -14..-15 reserved)
	errPayloadMalformed      = -10
	errPayloadAuthFailed     = -11
	errPayloadUnsupported    = -12
	errPayloadVersionRefused = -13

	// KEK and process (-16..-31; -21..-31 reserved)
	errKEKFingerprintMismatch = -16
	errKEKNotFound            = -17
	errKEKAccessDenied        = -18
	errKEKInvalid             = -19
	errProcessHardeningFailed = -20

	// Key file and protected-secret file (-32..-40; -41..-63 reserved for future common codes)
	errFileNotFound     = -32
	errFileAccessDenied = -33
	errFileIO           = -34
	errFileTooShort     = -35
	errFileTooLong      = -36
	errFilePlaintextKey = -37
	errFileMalformed    = -38
	errFileUntrusted    = -39
	errFileOutsideRoots = -40 // not beneath a key file root of the native policy

	// Windows-specific (-64..-79), refining errPolicyInvalid
	errWinGroupInvalid = -64

	// Linux-specific (-80..-95), refining errPolicyInvalid
	errLinuxGroupInvalid = -80

	// macOS-specific (-96..-111), each refining errProviderError
	errMacAccessControlCreationFailed = -96
	errMacKeyGenerationFailed         = -97
	errMacKeychainWriteFailed         = -98
	errMacKEKVerificationFailed       = -99
	errMacKeychainReadFailed          = -100

	// Encrypt and decrypt sessions (-112..-127)
	errSessionSuspended       = -112
	errSessionLimitReached    = -113
	errEncryptionLimitReached = -114
	errAlgorithmUnsupported   = -115
	errCiphertextMalformed    = -116
	errCiphertextAuthFailed   = -117
	errMemoryProtectionFailed = -118
	errKeyRotationRequired    = -119
	errPayloadExpired         = -120
)

// statusDescriptions is what each status means on every platform.
var statusDescriptions = map[int32]string{
	errInvalidArgument:                "invalid argument: a null pointer, a bad length, a negative buffer capacity, an overlapping output, or a bad path",
	errBufferTooSmall:                 "the output buffer is too small for the result",
	errProviderUnavailable:            "no key storage provider could be used at all",
	errProviderError:                  "the KEK provider or key could not be opened or created",
	errCryptoError:                    "a cryptographic operation failed for a reason other than authentication",
	errInternalError:                  "an unexpected internal failure in the native library",
	errInvalidServiceName:             "the service name is null, empty, too long, or has a character other than an ASCII letter, digit or '.'",
	errPolicyInvalid:                  "the machine's HkdfGuard policy is invalid",
	errPayloadMalformed:               "the wrapped payload is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again",
	errPayloadAuthFailed:              "authentication failed: the wrapped payload was altered, or wrapped for another service or secret name",
	errPayloadUnsupported:             "the wrapped payload's version or suite is not one this native library understands",
	errPayloadVersionRefused:          "the wrapped payload's version is one this native library understands, but this host's policy does not use",
	errKEKFingerprintMismatch:         "the payload was wrapped under a different KEK than this service's current one",
	errKEKNotFound:                    "no KEK is provisioned for this service; run hkdfguard provision",
	errKEKAccessDenied:                "the KEK exists, but this account is not authorized to use it",
	errKEKInvalid:                     "the existing KEK is unusable as found",
	errProcessHardeningFailed:         "process hardening failed",
	errFileNotFound:                   "the file, or a folder in its path, does not exist",
	errFileAccessDenied:               "this account may not read the file",
	errFileIO:                         "the file is not a regular file, is in use by a writer, or could not be read",
	errFileTooShort:                   "the file is shorter than a wrapped key; one written by an hkdfguard build before 0.9.4's payload change (8 bytes shorter) must be wrapped again",
	errFileTooLong:                    "the file is longer than a wrapped key",
	errFilePlaintextKey:               "the key file holds what looks like an UNWRAPPED key (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64): treat it as a key exposure",
	errFileMalformed:                  "the file is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again",
	errFileUntrusted:                  "the file's path is not trusted: a file or folder another account could replace",
	errFileOutsideRoots:               "the file is not beneath a folder the native policy allows key files in, so it was not opened; move it beneath one, or add its folder to the policy",
	errWinGroupInvalid:                `an HKLM\Software\Policies\HkdfGuard\KeyUseGroups or DeployerGroups entry is unresolvable, not a group, not host-local, or over-broad`,
	errLinuxGroupInvalid:              "a deployer group (deployer_groups in the policy, or hkdfguard-deployers) doesn't exist, is over-broad, or can't be looked up; every key-file read fails until it is fixed",
	errMacAccessControlCreationFailed: "the access policy for a new KEK could not be created",
	errMacKeyGenerationFailed:         "the Secure Enclave refused to generate a key",
	errMacKeychainWriteFailed:         "the new KEK could not be stored in the keychain",
	errMacKEKVerificationFailed:       "the new KEK could not be reloaded after it was stored",
	errMacKeychainReadFailed:          "the keychain could not be read",
	errSessionSuspended:               "key access is suspended: the key's refreshes have failed and its cached keys were wiped; retry later, and see the native audit log",
	errSessionLimitReached:            "this process already holds the policy's maximum number of sessions (max_sessions for key files, max_wrapped_sessions for wrapped keys)",
	errEncryptionLimitReached:         "this key has reached its encryption limit in this process and must be rotated; decryption still works",
	errAlgorithmUnsupported:           "the algorithm is not one this native library build supports",
	errCiphertextMalformed:            "the value is not strict, padded, standard base64, or is too short to hold a nonce and tag",
	errCiphertextAuthFailed:           "authentication failed: the value was altered or truncated, its AAD differs, or it was encrypted under another algorithm or key",
	errMemoryProtectionFailed:         "key memory could not be locked or isolated, and the policy requires it (require_locked_memory, use_secretmem)",
	errKeyRotationRequired:            "the key is older than the policy's encrypt_max_age_seconds: encrypt with a new key; decryption still works",
	errPayloadExpired:                 "the key is older than the policy's max_age_seconds, or is dated in the future while an age limit is set, and can't be used",
	statusNotSupported:                "the installed native library lacks the functions this call needs: it is older than 0.9.4, or broken; install 0.9.4 or later (protected-secret files are Linux only)",
}

// describeStatus is what a non-zero status means on every platform, or "" when it is unknown.
func describeStatus(status int32) string { return statusDescriptions[status] }

// windowsStatusHints says what a status means on Windows where that is more specific than the
// shared meaning.
var windowsStatusHints = map[int32]string{
	errProviderUnavailable:    `payload version 2 is unavailable on this host: the TPM can't be used for it and KeyStoragePolicy, or an existing TPM KEK, rules out the software key store (event 2008 names the reason); set HKLM\Software\Policies\HkdfGuard\ClassicalMode to 1 to keep using version 1`,
	errProviderError:          "the KEK's key storage provider (Platform Crypto Provider or Software KSP) could not open or create the key",
	errPolicyInvalid:          `a machine policy value under HKLM\Software\Policies\HkdfGuard is invalid`,
	errPayloadVersionRefused:  `the wrapped payload is the other payload version from the one HKLM\Software\Policies\HkdfGuard\ClassicalMode selects (absent or 0: version 2; 1: version 1); a host unwraps only its own version`,
	errKEKNotFound:            "no KEK is provisioned for this service; run hkdfguard provision from an elevated prompt",
	errKEKAccessDenied:        "the KEK exists, but this account is not authorized to use it (or, for a new KEK, the process is not elevated); add it to the HkdfGuardUsers group or a KeyUseGroups group",
	errKEKInvalid:             "the existing KEK's ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal",
	errProcessHardeningFailed: "process hardening failed: the crash-report heap exclusion or the process and thread access lists could not be set, or (with RequireProtectedSignature) the process could not be closed to its own user",
	errFileUntrusted:          "the file's path is not trusted: it passes through a link, junction or other reparse point, spells a folder with its 8.3 short name, or is not on a local fixed drive; or the file or a folder above it is owned by, or lets another account change, replace or (below the drive root) create entries in it - only SYSTEM, Administrators, TrustedInstaller and, by SecurityModel, a direct member of a deployer group (production) or this account (developer) may; or, under the production model, the file inherits its ACL instead of carrying its own protected one, as wrap writes it",
	errFileOutsideRoots:       `the file is not beneath a folder the native policy allows key files in (KeyRootPaths under HKLM\Software\Policies\HkdfGuard; by default %SystemDrive%\HkdfGuardKeys), so it was not opened; move it there, or list its folder in the policy`,
	errSessionLimitReached:    "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)",
	errAlgorithmUnsupported:   "the algorithm is not one this native library can use here: ChaCha20-Poly1305 needs CNG's ChaCha20-Poly1305 provider, which Windows 10 lacks",
	errMemoryProtectionFailed: "key memory could not be locked or put in a VBS enclave, and the policy requires it (SessionRequireLockedMemory, SessionUseVbsEnclave)",
	errKeyRotationRequired:    "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works",
	errPayloadExpired:         "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used",
}

// linuxStatusHints says what a status means on Linux where that is more specific than the shared
// meaning.
var linuxStatusHints = map[int32]string{
	errProviderUnavailable:    "no KEK provider could be reached: no usable TPM, PKCS#11 token or external secret under /etc/hkdfguard/policy.toml",
	errProviderError:          "a KEK provider was reached but failed (policy file, secret file permissions, TPM or token error); the native library's log names the reason",
	errPolicyInvalid:          "/etc/hkdfguard/policy.toml can't be used: missing (one is required), unparsable, an invalid or contradictory setting, insecure ownership or permissions, or a provider this build lacks",
	errKEKNotFound:            "no KEK is provisioned for this service; run hkdfguard provision",
	errKEKFingerprintMismatch: "the payload was wrapped under a different KEK than this service's current one: another service, or the KEK or TPM derivation secret has changed",
	errProcessHardeningFailed: "process hardening failed: core dumps or ptrace access could not be disabled",
	errFileOutsideRoots:       "the file is not beneath a folder the native policy allows key files in ([key_files] roots; by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys), so it was not opened; move it there, or list its folder in the policy",
}

// macStatusHints says what a status means on macOS where that is more specific than the shared
// meaning.
var macStatusHints = map[int32]string{
	errProviderUnavailable:    "this Mac has no Secure Enclave",
	errPayloadAuthFailed:      "authentication failed: the payload was altered, or wrapped for another service or secret name under this KEK",
	errPayloadUnsupported:     "the wrapped payload's suite is one this native library doesn't implement, or one this Mac's policy refuses (RequirePostQuantum refuses a P-256 payload); check the KEK suite settings in the HkdfGuard policy",
	errKEKNotFound:            "no KEK is provisioned for this service in this keychain mode; run hkdfguard provision",
	errKEKAccessDenied:        "the keychain denied access: it is locked, there is no session to prompt in, or this process isn't allowed",
	errKEKInvalid:             "the keychain item for this service can't be reconstructed into a key",
	errProcessHardeningFailed: "process hardening failed: core dumps or debugger attachment could not be denied, or (with RequireProtectedSignature) the host executable's code signature still allows it - it needs the Hardened Runtime, without get-task-allow or DYLD_* entitlements",
	errFileOutsideRoots:       "the file is not beneath a folder the native policy allows key files in (KeyFileRoots; by default /Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard when no policy is installed), so it was not opened; move it there, or list its folder in the policy",
	errSessionLimitReached:    "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)",
	errMemoryProtectionFailed: "key memory could not be locked, and the policy requires it (SessionRequireLockedMemory)",
	errKeyRotationRequired:    "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works",
	errPayloadExpired:         "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used",
}

// describeWindowsStatus is what a status means on Windows, or "" when it is unknown.
func describeWindowsStatus(status int32) string { return describeWith(windowsStatusHints, status) }

// describeLinuxStatus is what a status means on Linux, or "" when it is unknown.
func describeLinuxStatus(status int32) string { return describeWith(linuxStatusHints, status) }

// describeMacStatus is what a status means on macOS, or "" when it is unknown.
func describeMacStatus(status int32) string { return describeWith(macStatusHints, status) }

func describeWith(hints map[int32]string, status int32) string {
	if hint, ok := hints[status]; ok {
		return hint
	}
	return describeStatus(status)
}
