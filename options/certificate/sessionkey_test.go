package certificate

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestSessionKey_IsTheDecryptedKey_OnlyWhenItSucceededAtTheRightLength(t *testing.T) {
	decrypted := bytes.Repeat([]byte{0xd}, 48)
	buffer := append(append([]byte(nil), decrypted...), bytes.Repeat([]byte{0xe}, 208)...)
	for _, c := range []struct {
		name               string
		written, succeeded int
		wantDecrypted      bool
	}{
		{"succeeded", 48, 1, true},
		{"failed", 48, 0, false},
		{"too short", 47, 1, false},
		{"too long", 49, 1, false},
		{"nothing written", 0, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			random := bytes.Repeat([]byte{0x5}, 48)
			got := sessionKey(random, buffer, c.written, c.succeeded)
			if &got[0] != &random[0] {
				t.Error("the key isn't returned in random")
			}
			want := bytes.Repeat([]byte{0x5}, 48)
			if c.wantDecrypted {
				want = decrypted
			}
			if !bytes.Equal(got, want) {
				t.Errorf("got %x; want %x", got, want)
			}
		})
	}
}

func TestRefuseWeakSigningHash(t *testing.T) {
	for _, hash := range []crypto.Hash{crypto.MD4, crypto.MD5, crypto.SHA1, crypto.MD5SHA1} {
		if err := refuseWeakSigningHash(hash); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%v: %v; want ErrUnsupported", hash, err)
		}
	}
	for _, hash := range []crypto.Hash{0, crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256} {
		if err := refuseWeakSigningHash(hash); err != nil {
			t.Errorf("%v: %v; want it allowed", hash, err)
		}
	}
}

func TestAFileKey_RefusesMD5AndSHA1Signatures_AndSignsSHA2(t *testing.T) {
	key := freshKey(t)
	path := writeFile(t, "tls.pfx", encodePFX(t, key, ptr(testPassword), selfSigned(t, key, testSubject, -1, 100)))
	c, err := loaderFor(newFakePasswords(), platformWindows, nil).Load(pfxOptions(path, "tls-password", false, true), "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	signer := c.PrivateKey()

	for _, opts := range []crypto.SignerOpts{
		crypto.SHA1, crypto.MD5, crypto.MD5SHA1,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA1},
	} {
		digest := make([]byte, max(opts.HashFunc().Size(), 1))
		if _, err := signer.Sign(rand.Reader, digest, opts); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%v: %v; want ErrUnsupported", opts.HashFunc(), err)
		}
	}
	if _, err := signer.Sign(rand.Reader, make([]byte, 32), nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("nil options: %v; want ErrUnsupported", err)
	}

	digest := sha256.Sum256([]byte("to sign"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatal(err)
	}
}
