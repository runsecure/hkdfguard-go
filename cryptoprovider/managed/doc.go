// Package managed holds the AEADs that run in this process - the Go port of the .NET
// HkdfGuard.CryptoProvider.Managed library: AES-256-GCM and ChaCha20-Poly1305 sessions, the
// in-memory provider behind managed ephemeral keys (InMemoryProvider, minted by Factory), and the
// pipeline's PipelineDataProtector. None of it touches native code: a key file's key is used only
// inside the native library, through the native module.
//
// Both algorithms write the value form: the canonical base64 of nonce(12) ‖ ciphertext ‖ tag(16),
// byte-compatible with the native library and every port. AES-256-GCM is keyed by the DEK;
// ChaCha20-Poly1305 by K_chacha, derived from the DEK by SP 800-108 HMAC-SHA256 in counter mode
// (label "hkdfguard-aead-v1", context 0x02), exactly as the native library derives it, so a value
// from a pipeline decrypts on the host. With random nonces a key is limited to
// MaxEncryptionsPerKey encryptions.
//
// Failures a caller may need to act on are reported with the cipher-neutral sentinel errors in
// package hkdfguard (ErrAuthenticationFailed, ErrEncryptionLimitReached, ErrClosed).
//
// Memory: a key is held in a []byte zeroed when its session is closed, but Go's AES and
// ChaCha20-Poly1305 implementations keep their own key schedule or key copy inside the cipher they
// build, which can't be zeroed and stays in the heap until the garbage collector reclaims it.
// Process hardening, which blocks core dumps and debugger attachment, keeps it out of reach. A
// managed ephemeral key is protected only by this process's memory; where that matters, use native
// ephemeral keys.
package managed
