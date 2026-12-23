package certificate

import (
	"crypto"
	"crypto/subtle"
	"fmt"
)

// sessionKey is the session key a PKCS #1 v1.5 decryption with a SessionKeyLen gives, chosen
// without a branch or a memory access that depends on whether the decryption succeeded, as
// rsa.DecryptPKCS1v15SessionKey chooses it: the decrypted key (buffer[:len(random)]) when
// succeeded is 1 and written is exactly len(random), and otherwise random, which the caller has
// already filled - before decrypting, so the work done is the same either way. crypto/tls's RSA key
// exchange must not reveal which happened (a Bleichenbacher oracle). It returns random, holding the
// choice; buffer is the caller's to wipe. len(random) must not exceed len(buffer).
func sessionKey(random, buffer []byte, written, succeeded int) []byte {
	good := succeeded & subtle.ConstantTimeEq(int32(written), int32(len(random)))
	subtle.ConstantTimeCopy(good, random, buffer[:len(random)])
	return random
}

// refuseWeakSigningHash refuses a signature over an MD5 or SHA-1 digest, or their TLS 1.0 and 1.1
// concatenation (decision D4 of the security review): collisions in both are practical, so a
// signature over one can be made to vouch for a second message. Every key a Certificate holds
// refuses them - a file's, a Windows store key and a keychain key alike - so TLS negotiates a
// SHA-2 signature algorithm or fails.
func refuseWeakSigningHash(hash crypto.Hash) error {
	switch hash {
	case crypto.MD4, crypto.MD5, crypto.SHA1, crypto.MD5SHA1:
		return fmt.Errorf("%w: signing a %v digest: MD5 and SHA-1 aren't safe for signatures", ErrUnsupported, hash)
	}
	return nil
}
