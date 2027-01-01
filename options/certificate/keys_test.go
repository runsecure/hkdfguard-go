package certificate

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

// Parsing validates an RSA key with arithmetic quadratic in its size: a key past maxPrivateKeyDER is
// refused before it is parsed, whatever its encoding.
func TestAPrivateKeyTooLongToBeOne_IsRefusedBeforeParsing(t *testing.T) {
	oversized := make([]byte, maxPrivateKeyDER+1)
	oversized[0] = 0x30 // a SEQUENCE, as every key encoding starts

	if _, err := parsePKCS8(oversized); !errors.Is(err, ErrInvalidFile) || !strings.Contains(err.Error(), "the longest opened") {
		t.Errorf("PKCS#8: %v", err)
	}
	for _, blockType := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		_, isKey, err := parsePEMBlock(&pem.Block{Type: blockType, Bytes: oversized}, nil, false)
		if !isKey || !errors.Is(err, ErrInvalidFile) || !strings.Contains(err.Error(), "the longest opened") {
			t.Errorf("%s: %v, %v", blockType, isKey, err)
		}
	}
}

func TestAnRSA4096Key_IsWellWithinTheLimit(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) > maxPrivateKeyDER/3 {
		t.Errorf("an RSA-4096 key is %d bytes", len(der))
	}
	if _, err := parsePKCS8(der); err != nil {
		t.Error(err)
	}
}

// A PEM file's bytes are wiped once its certificates are read; the certificates are parsed from
// copies of their own, so they survive it. A DER file is parsed in place, so its bytes are kept.
func TestReadCertificates_WipesAPEMFile_AndKeepsEveryCertificateWhole(t *testing.T) {
	key := testKey()
	original := selfSigned(t, key, testSubject, -1, 100)
	loader := NewLoader(nil, testOptions())
	for name, contents := range map[string][]byte{
		"cert.pem": certificatePEM(original),
		"cert.der": append([]byte(nil), original.Raw...),
	} {
		certificates, err := loader.readCertificates(t.Context(), writeFile(t, name, contents), "File.Path")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(certificates) != 1 || !bytes.Equal(certificates[0].Raw, original.Raw) || !certificates[0].Equal(original) {
			t.Errorf("%s: the certificate read isn't the one written", name)
		}
	}
}

// A certificate file that holds a private key, wherever in it and however labelled, is refused.
func TestReadCertificates_RefusesAFileThatHoldsAPrivateKey(t *testing.T) {
	key := testKey()
	certificate := certificatePEM(selfSigned(t, key, testSubject, -1, 100))
	plain := plainKeyPEM(t, key)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	loader := NewLoader(nil, testOptions())
	for name, contents := range map[string][]byte{
		"key last":      join(certificate, plain),
		"key first":     join(plain, certificate),
		"encrypted":     join(certificate, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")),
		"EC":            join(certificate, []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")),
		"unterminated":  join(certificate, []byte("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n")),
		"between certs": join(certificate, plain, certificate),
	} {
		_, err := loader.readCertificates(t.Context(), writeFile(t, "tls.crt", contents), "Linux.CertificateFile")
		if !errors.Is(err, ErrInvalidFile) || !strings.Contains(err.Error(), "Linux.CertificateFile holds a private key") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// encoding/asn1 decodes an OCTET STRING into a slice of its own; copying it again would leave that
// copy - an unprotected file's contents, perhaps - unwiped. cloneBytes leaves a []byte alone.
func TestCloneBytes_LeavesAnOctetStringsOwnCopy(t *testing.T) {
	ber := []byte{0x24, 0x80, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c', 0x00, 0x00} // constructed, indefinite length
	var decoded []byte
	if err := unmarshalBER(ber, &decoded); err != nil || string(decoded) != "abc" {
		t.Fatalf("%q, %v", decoded, err)
	}
	before := &decoded[0]
	cloneBytes(&decoded)
	if &decoded[0] != before {
		t.Error("cloneBytes copied a []byte, dropping the copy asn1 made")
	}
}
