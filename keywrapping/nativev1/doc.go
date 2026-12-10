// Package nativev1 implements hkdfguard.KeyWrapper over the current OS's native HkdfGuard KMS
// library - the Go port of the .NET HkdfGuard.KeyWrapping.V1 library. The KEK is a TPM2, Secure
// Enclave, or Platform Crypto Provider key held entirely outside this process, identified only by
// a service name; the native library owns the KEK, the wrapped payload's format, and its own key
// derivation.
//
// The native library receives every plaintext DEK on unwrap and chooses every "random" DEK on
// generate-and-wrap, so loading an impostor would hand over every key. It is therefore never found
// by a search: each platform's library is installed separately, to a fixed location, and loaded
// only from there after verification:
//
//	Windows: %ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll
//	macOS:   /Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib
//	Linux:   /usr/lib/<multiarch>/libhkdfguard.so.1, or /usr/lib64/libhkdfguard.so.1
//
// Verification checks the ownership and permissions of every path component, the platform code
// signature (Authenticode on Windows, Developer ID on macOS) and whether its certificate has been
// revoked, the dynamic linker's environment, and - after loading - which file the dynamic linker
// actually mapped. The library must also be release 0.9.2 or later on every platform: its signed
// version on Windows and macOS, and the installed libhkdfguard1 package's version, as dpkg records
// it, on Linux.
//
// The macOS per-user install, ~/.hkdfguard/v1/libhkdfguard.dylib, is not loaded: anything running
// as that user can replace the file, and can do so between its verification and its loading,
// which macOS gives no way to prevent. A developer without a system install can build with
// -tags hkdfguard_macos_user_install to load it (only when there is no system install); such a
// binary trusts everything the account runs and must never be deployed.
//
// The Linux library is not content-pinned: a release's authenticity is verified with
// Sigstore/cosign when the package is installed, so path integrity is what the loader enforces
// there, and a library dpkg has no installed record of is refused. Any failed check returns an
// error wrapping ErrUntrusted; there is deliberately no fallback and no run-time override.
//
// On macOS and Linux the library is loaded through cgo (dlopen), so those builds need
// CGO_ENABLED=1 and a C toolchain. Windows needs neither.
//
// Key files are read through the native library too: KeyWrapper.ReadKeyFile, which dek.Build
// calls for each key file, reads with hkdfguard_open_file instead of Go file I/O. Besides checking the file's size and format, the native library refuses a file another
// account could have written or replaced (a link or reparse point in its path, an 8.3 short name or
// network path on Windows, or a file or folder writable by anyone else) and one holding what looks
// like an unwrapped key. A refusal is a *KeyFileError, matchable with errors.Is against
// fs.ErrNotExist, fs.ErrPermission or hkdfguard.ErrInvalidKeyFile.
//
// Every platform's library returns the same status codes (the native header's HKDFGUARD_ERR_*
// table); a *StatusError or *KeyFileError carries the code and what it means on this platform.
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
package nativev1
