//go:build linux || darwin

package certificate

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go/internal/keyfiledir"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// trustedFolder is a fresh folder the loader reads from with fileTrust: a private directory whose
// whole chain is root's or this user's (see keyfiledir.New) - never under /tmp, which is writable by
// everyone and so never trusted. It skips the test, saying why, when there is none on this host, or
// on an Intel Mac, where securefile reads nothing.
func trustedFolder(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" && runtime.GOARCH != "arm64" {
		t.Skip("Trusted files are read on Apple silicon Macs only.")
	}
	return keyfiledir.New(t, "certificate-")
}

// testTrust trusts the user and group running the tests.
var testTrust = securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{
	UnixUserIDs: []uint32{uint32(os.Geteuid())}, UnixGroupIDs: []uint32{uint32(os.Getegid())}})

// runningAsRoot reports whether the tests run as root, whose files administrators-only trust accepts.
func runningAsRoot() bool { return os.Geteuid() == 0 }

// A private key others may read is refused; AllowSharedSecrets takes one a password protects, and never
// one nothing does.
func TestAKeyFileOthersMayRead_IsTakenOnlyWhenAllowed_AndProtected(t *testing.T) {
	original := selfSigned(t, testKey(), testSubject, -10, 300)
	shared := func(name string, contents []byte) string {
		path := writeFile(t, name, contents)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certificate := shared("tls.crt", certificatePEM(original))
	unprotected := func(format FileFormat, path, keyPath string) *Options {
		return &Options{File: &FileOptions{Format: format, Path: path, KeyPath: keyPath, AllowUnprotectedPrivateKey: true}}
	}
	certificateOnly := func(path string, allowUnprotected bool) *Options {
		return pfxOptions(path, "", allowUnprotected, false)
	}
	protected := func(format FileFormat, path, keyPath string) *Options {
		return &Options{File: &FileOptions{Format: format, Path: path, KeyPath: keyPath, PasswordSecretName: "tls-password"}}
	}
	allowed := securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{
		UnixUserIDs: testTrust.UnixUserIDs(), UnixGroupIDs: testTrust.UnixGroupIDs(), AllowSharedSecrets: true,
	})
	for name, tc := range map[string]struct {
		options *Options
		taken   bool // when allowed
	}{
		"plain PEM key":    {unprotected(FormatPEM, certificate, shared("plain.key", plainKeyPEM(t, testKey()))), false},
		"PFX, no password": {unprotected(FormatPKCS12, shared("plain.pfx", encodePFX(t, testKey(), nil, original)), ""), false},
		// The key comes with the certificate though it isn't required, so it is as private.
		"PFX, no password, key not required": {certificateOnly(shared("optional.pfx", encodePFX(t, testKey(), nil, original)), true), false},
		// Without AllowUnprotectedPrivateKey the key is left behind, and the certificate isn't secret.
		"PFX, no password, certificate alone": {certificateOnly(shared("alone.pfx", encodePFX(t, testKey(), ptr(""), original)), false), true},
		"encrypted PEM key":                   {protected(FormatPEM, certificate, shared("tls.key", encryptedPKCS8PEM(t, testKey(), testPassword, minIterations))), true},
		"PFX":                                 {protected(FormatPKCS12, shared("tls.pfx", encodePFX(t, testKey(), ptr(testPassword), original)), ""), true},
	} {
		load := func(trust securefile.KeyFileTrust) error {
			options := testOptions()
			options.FileTrust = trust
			_, err := NewLoader(newFakePasswords(), options).Load(tc.options, "")
			return err
		}
		if err := load(testTrust); !errors.Is(err, securefile.ErrUntrusted) || !strings.Contains(err.Error(), "not private") {
			t.Errorf("%s: %v; want it refused", name, err)
		}
		if err := load(allowed); (err == nil) != tc.taken || err != nil && !errors.Is(err, securefile.ErrUntrusted) {
			t.Errorf("%s, allowed: %v", name, err)
		}
	}
}
