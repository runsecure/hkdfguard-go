// Package native is the hkdfguard.CryptoProviderFactory for a host with the native HkdfGuard library
// installed - the Go port of the .NET HkdfGuard.Native library. The library does every encryption
// and decryption under a key file's DEK or a native ephemeral key's: the DEK is unwrapped by a TPM2,
// Secure Enclave or Platform Crypto Provider KEK, identified only by a service name, into the
// library's own protected memory, and never enters this process. Only the native library reads key
// files.
//
// Pass a Factory as dek.Config's CryptoProviderFactory:
//
//	ring, err := dek.Build(ctx, dek.Config{
//	    CryptoProviderFactory: native.NewFactory(native.WithLogger(logger)),
//	    ServiceName:           "com.company.orders",
//	    KeyFiles:              []dek.KeyFile{{Version: 1, Path: "/etc/hkdfguard/keys/com.company.orders/dek-1.bin"}},
//	})
//
// Factory opens three kinds of key:
//
//   - A key file (OpenKeyFile): a DEK wrapped under the service's KEK by hkdfguard wrap (or
//     delivered by hkdfguard deliver). The library opens it with its ownership, permission and key
//     file root checks: by default /etc/hkdfguard/keys/<service>/ on Linux.
//   - A native ephemeral key (CreateNativeEphemeral): a DEK the library generates and wraps, its
//     payload held in this process's memory only.
//   - A managed ephemeral key (CreateEphemeral): cryptoprovider/managed's in-memory key.
//
// Each key has one algorithm, AES-256-GCM or ChaCha20-Poly1305, for its whole life, and encrypts
// into the value form (hkdfguard.EncodeValue). Each is opened with a probe that runs every check a
// first call would, so a bad key fails dek.Build rather than its first Encrypt. A native refusal is
// an *Error, matchable with errors.Is against fs.ErrNotExist, fs.ErrPermission,
// hkdfguard.ErrInvalidKeyFile, hkdfguard.ErrKeyAccessSuspended, hkdfguard.ErrEncryptionLimitReached,
// hkdfguard.ErrKeyExpired, hkdfguard.ErrAuthenticationFailed and hkdfguard.ErrUnsupported.
//
// SecretSource (Linux only) reads protected-secret files written by hkdfguard protect - a
// certificate's password, say - through the native library.
//
// The native library performs every operation under every key, so loading an impostor would hand
// over every plaintext. It is therefore never found by a search: each platform's library is
// installed separately, to a fixed location, and loaded only from there after verification:
//
//	Windows: %ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll
//	macOS:   /Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib
//	Linux:   /usr/lib/<multiarch>/libhkdfguard.so.1, or /usr/lib64/libhkdfguard.so.1
//
// Verification checks the ownership and permissions of every path component (on macOS its extended
// ACL entries too, which the mode bits don't show), the platform code
// signature (Authenticode on Windows, Developer ID on macOS) and whether its certificate or
// notarization has been revoked, the dynamic linker's environment, and - after loading - which file
// the dynamic linker actually mapped. The library must also be release 0.9.4 or later on every
// platform: its signed version on Windows and macOS, and on Linux the version the
// library states itself, or for 0.9.4, which states none, its installed package's version, as dpkg
// (or, on an RPM distribution, rpm) records it. LibraryCapabilities reports which function groups it
// exports; a group missing from a library that passed the version check means a broken install, and
// a call that needs it fails with hkdfguard.ErrUnsupported.
//
// The macOS per-user install, ~/.hkdfguard/v1/libhkdfguard.dylib, is not loaded: anything running
// as that user can replace the file, and can do so between its verification and its loading,
// which macOS gives no way to prevent. A developer without a system install can build with
// -tags hkdfguard_macos_user_install to load it (only when there is no system install); such a
// binary trusts everything the account runs and must never be deployed.
//
// The Linux library is not content-pinned: a release's authenticity is verified with
// Sigstore/cosign when the package is installed, so path integrity is what the loader enforces
// there, and a library neither dpkg nor rpm records as installed is refused. Any failed check returns an
// error wrapping ErrUntrusted; there is deliberately no fallback and no run-time override.
//
// On macOS and Linux the library is loaded through cgo (dlopen), so those builds need
// CGO_ENABLED=1 and a C toolchain. Windows needs neither.
//
// HardenProcess and HardenProcessWithOptions are opt-in hardening of the whole process through the
// native library - no crash dumps of its memory, and no debugger attach or memory reads by other
// processes of the same user - on Windows, Linux and macOS. Neither the native library nor any
// machine policy does it on its own; call it early in main. On Windows use the
// RequireProtectedSignature option in a service: the Go runtime starts OS threads before main and
// keeps starting more, and only the strict form closes threads started after the call.
//
// No call here creates a KEK: a service must be provisioned first with
// hkdfguard provision --service-name <name> (the tool is %ProgramFiles%\HkdfGuard\v1\hkdfguard.exe
// on Windows, /usr/bin/hkdfguard on Linux, and hkdfguard beside libhkdfguard.dylib on macOS).
package native
