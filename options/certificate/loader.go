package certificate

import (
	"context"
	"crypto"
	"crypto/sha1" // #nosec G505 -- a thumbprint Windows shows, compared to one the operator configured
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/printable"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// LoaderOptions are a Loader's settings; the zero value judges validity by the system clock and
// trusts only administrators to have written a certificate or key file.
type LoaderOptions struct {
	// Now is the clock a certificate's validity is judged by; nil for time.Now.
	Now func() time.Time

	// FileTrust is who, besides the operating system's administrators, may have written a
	// certificate or key file the loader reads: every file - a PKCS#12 file, a PEM certificate or
	// key, a Linux certificate file - is refused unless only they could have written or replaced it
	// (securefile.ReadTrustedFile). The zero value is securefile.AdministratorsOnly(). Add the
	// account or group your deployment writes these files as. A PKCS#12 file
	// or PEM private key is also refused if anyone but those, the service's account and the secret
	// reader groups may read it; a certificate isn't, as it holds nothing secret. AllowSharedSecrets
	// turns that off for a file read with a password, never for an unprotected private key.
	FileTrust securefile.KeyFileTrust
}

// maxFileBytes is far more than any certificate chain or key file holds; a wrong path can't make a
// read run on.
const maxFileBytes = 1 << 20

// Loader opens the certificate a validated Options describes. The caller owns what it returns,
// and closes it.
//
//   - A store (Options.Windows, Options.MacOS) is opened read-only, and of the certificates whose
//     subject is the one named, the one valid now - with its private key, when one is required -
//     that expires last is returned; every other is released. The key stays where the store keeps
//     it, and every use of it is a call into the store: CNG's NCryptSignHash on Windows, the
//     Security framework's SecKeyCreateSignature on macOS.
//   - A Linux OpenSSL provider certificate (Options.Linux) is read from its file, without its key:
//     the Go port can't open a provider key, and the Validator refuses one.
//   - A file (Options.File) is read with its password, which is decrypted from the password source
//     into a buffer only while the key is read, and wiped at once; it is never a string.
//
// Every file is read through securefile.ReadTrustedFile, at most 1 MiB, and refused unless only
// administrators, or the principals LoaderOptions.FileTrust adds, could have written or replaced it.
//
// Whatever the source, a certificate that isn't valid now, or that has no private key when one is
// required, is refused. Safe for concurrent use.
type Loader struct {
	passwords hkdfguard.ProtectedReadOnlyCache
	trust     securefile.KeyFileTrust
	now       func() time.Time
	validator interface {
		Validate(name string, options *Options) error
	}
	readStore storeReader
}

// NewLoader returns a Loader that reads a file's password from passwords, by
// FileOptions.PasswordSecretName - a native.SecretSource (protected-secret files written by
// hkdfguard protect, on Linux), a filepersecret.Cache, a remote secret cache. passwords may be nil
// when no file has a password.
func NewLoader(passwords hkdfguard.ProtectedReadOnlyCache, options LoaderOptions) *Loader {
	return newLoader(passwords, options, NewValidator(), readStore)
}

// newLoader is a Loader with its validator and store reader given, for tests.
func newLoader(passwords hkdfguard.ProtectedReadOnlyCache, options LoaderOptions, validator interface {
	Validate(string, *Options) error
}, read storeReader) *Loader {
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Loader{passwords: passwords, trust: options.FileTrust, now: now, validator: validator, readStore: read}
}

// Load opens the certificate options describes, as LoadContext with context.Background().
func (l *Loader) Load(options *Options, name string) (*Certificate, error) {
	return l.LoadContext(context.Background(), options, name)
}

// LoadContext opens the certificate options describes; name is the options' name, for named
// options, and is only reported in a validation failure. ctx cancels reading a file's password.
//
// It fails with a *ValidationError (ErrInvalidOptions) for options that aren't valid on this
// operating system; ErrNotFound when a store holds no certificate to give; ErrNotValidNow or
// ErrNoPrivateKey for a file's certificate that isn't valid now or lacks its required key;
// ErrNoPasswordSource or ErrPasswordNotFound when the password can't be read; ErrInvalidFile or
// ErrWrongPassword for a file that isn't a certificate or key, or that the password doesn't open;
// and ErrUnsupported for what the Go port can't open.
func (l *Loader) LoadContext(ctx context.Context, options *Options, name string) (*Certificate, error) {
	if err := l.validator.Validate(name, options); err != nil {
		return nil, err
	}
	file := options.File
	passwordName := ""
	if file != nil {
		passwordName = passwordNameOf(file, options)
	}
	if passwordName == "" {
		return l.open(ctx, options, nil, false)
	}

	if l.passwords == nil {
		return nil, fmt.Errorf("%w: the certificate's key file has a password, but the loader was given no password source to read it from",
			ErrNoPasswordSource)
	}
	maxLength, ok, err := l.passwords.MaxDecryptedLength(ctx, passwordName)
	if err != nil {
		return nil, err
	}
	if !ok || maxLength == 0 {
		return nil, fmt.Errorf("%w: the password source holds no secret named '%s'", ErrPasswordNotFound, printable.Text(passwordName))
	}
	password := make([]byte, maxLength)
	defer hkdfguard.Wipe(password)
	n, err := l.passwords.Decrypt(ctx, passwordName, password)
	if err != nil {
		return nil, err
	}
	// 0 is "nothing stored" (hkdfguard.ProtectedReadOnlyCache): MaxDecryptedLength is only a bound,
	// and the secret may be empty or gone by now. Never the empty password: that would let a file
	// with no password stand where one was required.
	if n == 0 {
		return nil, fmt.Errorf("%w: the password source holds no secret named '%s', or it is empty", ErrPasswordNotFound, printable.Text(passwordName))
	}
	return l.open(ctx, options, password[:n], true)
}

// passwordNameOf is the secret a file's password is in; empty when it has none to read. A PKCS#12
// file needs its password even for the certificate alone; a PEM certificate without its key needs
// none.
func passwordNameOf(file *FileOptions, options *Options) string {
	format, _ := file.format()
	if format == FormatPKCS12 || options.RequiresPrivateKey() {
		return file.PasswordSecretName
	}
	return ""
}

// open opens the one source options sets, which validation has made sure of, and checks the
// result.
func (l *Loader) open(ctx context.Context, options *Options, password []byte, hasPassword bool) (*Certificate, error) {
	requirePrivateKey := options.RequiresPrivateKey()
	var (
		certificate *Certificate
		err         error
	)
	switch {
	case options.Windows != nil:
		certificate, err = l.fromStore(options.Windows, requirePrivateKey)
	case options.MacOS != nil:
		certificate, err = l.fromStore(options.MacOS, requirePrivateKey)
	case options.Linux != nil:
		certificate, err = l.fromProvider(ctx, options.Linux, requirePrivateKey)
	default:
		certificate, err = l.fromFile(ctx, options.File, requirePrivateKey, password, hasPassword)
	}
	if err != nil {
		return nil, err
	}

	leaf := certificate.leaf
	switch {
	case requirePrivateKey && certificate.key == nil:
		err = fmt.Errorf("%w: the certificate '%s' has no private key", ErrNoPrivateKey, describeSubject(leaf))
	case !l.isValidNow(leaf):
		err = fmt.Errorf("%w: the certificate '%s' is valid from %s to %s, not now", ErrNotValidNow, describeSubject(leaf),
			leaf.NotBefore.UTC().Format(universalTime), leaf.NotAfter.UTC().Format(universalTime))
	}
	if err != nil {
		_ = certificate.Close()
		return nil, err
	}
	return certificate, nil
}

// universalTime is .NET's "u" format, as its messages give a validity period.
const universalTime = "2006-01-02 15:04:05Z"

func (l *Loader) isValidNow(certificate *x509.Certificate) bool {
	now := l.now()
	return !now.Before(certificate.NotBefore) && !now.After(certificate.NotAfter)
}

func (l *Loader) fromStore(store *StoreOptions, requirePrivateKey bool) (*Certificate, error) {
	location, _ := store.location()
	storeName, _ := store.name()
	subject, err := parseDistinguishedName(store.Subject)
	if err != nil {
		return nil, fmt.Errorf("%w: %s isn't a distinguished name", ErrInvalidOptions, printable.Text(store.Subject))
	}
	var issuer distinguishedName
	if strings.TrimSpace(store.Issuer) != "" {
		if issuer, err = parseDistinguishedName(store.Issuer); err != nil {
			return nil, fmt.Errorf("%w: %s isn't a distinguished name", ErrInvalidOptions, printable.Text(store.Issuer))
		}
	}
	thumbprint, ok := store.thumbprint()
	if !ok {
		return nil, fmt.Errorf("%w: %s isn't a SHA-256 or SHA-1 thumbprint", ErrInvalidOptions, printable.Text(store.Thumbprint))
	}
	// What the certificate must be, for the messages below.
	wanted := fmt.Sprintf("whose subject is '%s'", printable.Text(store.Subject))
	if issuer != nil {
		wanted += fmt.Sprintf(" and issuer is '%s'", printable.Text(store.Issuer))
	}
	if thumbprint != "" {
		wanted += fmt.Sprintf(" and thumbprint is %s", thumbprint)
	}

	found, err := l.readStore(location, storeName)
	if err != nil {
		return nil, err
	}
	var chosen storeCertificate
	defer func() {
		for _, c := range found {
			if c != chosen {
				_ = c.Close()
			}
		}
	}()

	// Compared decoded, as each certificate states its subject, so how either side spells its
	// string types doesn't matter; ignoring case, as distinguished names compare.
	named := 0
	var usable []storeCertificate
	for _, c := range found {
		name, err := subjectOf(c.Certificate())
		if err != nil || !name.equalFold(subject) {
			continue
		}
		if issuer != nil {
			if issuedBy, err := issuerOf(c.Certificate()); err != nil || !issuedBy.equalFold(issuer) {
				continue
			}
		}
		if thumbprint != "" && !hasThumbprint(c.Certificate(), thumbprint) {
			continue
		}
		named++
		if !l.isValidNow(c.Certificate()) || requirePrivateKey && !c.HasPrivateKey() {
			continue
		}
		usable = append(usable, c)
	}
	if len(usable) == 0 {
		if named == 0 {
			return nil, fmt.Errorf("%w: the %s %s store holds no certificate %s", ErrNotFound, location, storeName, wanted)
		}
		unusable := "expired or not yet valid"
		if requirePrivateKey {
			unusable = "expired, not yet valid, or without a private key"
		}
		return nil, fmt.Errorf("%w: the %s %s store's %d certificate(s) %s are all %s", ErrNotFound,
			location, storeName, named, wanted, unusable)
	}

	// The one that expires last; then, when its key won't open, the next. Stable, so certificates
	// expiring together keep the store's order.
	slices.SortStableFunc(usable, func(a, b storeCertificate) int {
		return b.Certificate().NotAfter.Compare(a.Certificate().NotAfter)
	})
	if !requirePrivateKey {
		chosen = usable[0]
		return storeResult(chosen, nil), nil
	}
	var firstFailure error
	for _, candidate := range usable {
		key, err := candidate.PrivateKey()
		if err == nil {
			chosen = candidate
			return storeResult(chosen, key), nil
		}
		if firstFailure == nil {
			firstFailure = fmt.Errorf("the certificate '%s' in the %s %s store: %w", describeSubject(candidate.Certificate()), location, storeName, err)
		}
	}
	return nil, firstFailure
}

// storeResult is the Certificate for a store's certificate and its opened key, if one was
// required; closing it releases both.
func storeResult(chosen storeCertificate, key privateKey) *Certificate {
	certificate := &Certificate{leaf: chosen.Certificate(), chain: [][]byte{chosen.Certificate().Raw}, key: key}
	certificate.release = append(certificate.release, func() { _ = chosen.Close() })
	return certificate
}

// hasThumbprint reports whether thumbprint - lower-case hex, 64 digits for SHA-256 or 40 for
// SHA-1 - is the hash of the certificate's DER encoding.
func hasThumbprint(certificate *x509.Certificate, thumbprint string) bool {
	var actual string
	if len(thumbprint) == 2*sha256.Size {
		sum := sha256.Sum256(certificate.Raw)
		actual = hex.EncodeToString(sum[:])
	} else {
		sum := sha1.Sum(certificate.Raw) // #nosec G401 -- this is solely for legacy thumbprint support // NOSONAR
		actual = hex.EncodeToString(sum[:])
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(thumbprint)) == 1
}

// readCertificates reads the PEM or DER certificates in a trusted file, which setting names. A file
// that holds a private key too is refused: a combined certificate-and-key file given as the
// certificate would put the key where nothing says one is. The key belongs in its own file
// (File.KeyPath), or in the provider.
func (l *Loader) readCertificates(ctx context.Context, path, setting string) ([]*x509.Certificate, error) {
	data, err := securefile.ReadTrustedFile(ctx, path, l.trust, maxFileBytes)
	if err != nil {
		return nil, err
	}
	if holdsPrivateKey(data) {
		hkdfguard.Wipe(data)
		return nil, fmt.Errorf("%w: %s holds a private key. Give the certificate alone there, and the key in its own file or provider", ErrInvalidFile, setting)
	}
	certificates, err := parseCertificates(data)
	// A PEM file's certificates are parsed from decoded copies of
	// their own, so the file's bytes can go; a DER certificate is parsed in place (its Raw is data).
	if isPEM(data) {
		hkdfguard.Wipe(data)
	}
	return certificates, err
}

func (l *Loader) fromFile(ctx context.Context, file *FileOptions, requirePrivateKey bool, password []byte, hasPassword bool) (*Certificate, error) {
	format, _ := file.format()
	if format == FormatPKCS12 {
		return l.fromPKCS12(ctx, file.Path, password, hasPassword, requirePrivateKey, file.AllowUnprotectedPrivateKey)
	}

	certificates, err := l.readCertificates(ctx, file.Path, "File.Path")
	if err != nil {
		return nil, err
	}
	if !requirePrivateKey {
		return newCertificate(certificates, nil), nil
	}

	// The key file's buffer is zeroed once parsed.
	key, err := securefile.ParseTrustedFile(ctx, file.KeyPath, l.keyTrust(hasPassword), maxFileBytes, func(keyData []byte) (crypto.Signer, error) {
		return parsePEMKey(keyData, password, hasPassword)
	})
	if err != nil {
		return nil, err
	}
	// The certificate is the first whose public key is the key's, as .NET's CreateFromPemFile
	// chooses it; the rest are its chain.
	for i, c := range certificates {
		if publicKeyMatches(c, key) {
			ordered := append([]*x509.Certificate{c}, append(certificates[:i:i], certificates[i+1:]...)...)
			return newCertificate(ordered, fileKey(key)), nil
		}
	}
	wipeKey(key)
	return nil, fmt.Errorf("%w: no certificate in %s is the key's", ErrInvalidFile, file.Path)
}

// keyTrust is the trust to read a private key's file with. Whoever may read a key no password protects
// has the key, so FileTrust can't allow that one to be shared.
func (l *Loader) keyTrust(protected bool) securefile.KeyFileTrust {
	if protected {
		return l.trust
	}
	return l.trust.WithoutSharedSecrets()
}

func (l *Loader) fromPKCS12(ctx context.Context, path string, password []byte, hasPassword, requirePrivateKey, allowUnprotected bool) (*Certificate, error) {
	// The file holds the key - encrypted in a shrouded key bag, or not at all in a plain one - so its
	// buffer is zeroed once parsed.
	//
	// Shared only when a password protects the key, or parsePKCS12 leaves it behind: with
	// allowUnprotected the key is returned even when it isn't required.
	return securefile.ParseTrustedFile(ctx, path, l.keyTrust(hasPassword || !requirePrivateKey && !allowUnprotected), maxFileBytes, func(data []byte) (*Certificate, error) {
		return parsePKCS12(data, password, hasPassword, allowUnprotected)
	})
}

func parsePKCS12(data, password []byte, hasPassword, allowUnprotected bool) (*Certificate, error) {
	if !hasPassword {
		password = nil
	}
	// hasPassword, not the password's length: a file given a password must be protected by it, even
	// an empty one. One given none - read for its certificate alone, as a key needs one or the other -
	// must be protected all the same unless AllowUnprotectedPrivateKey is set: without a MAC, whoever
	// can write the file can swap the certificate.
	contents, err := decodeProtectedPKCS12(data, password, hasPassword || !allowUnprotected)
	if err != nil {
		return nil, err
	}
	if len(contents.certificates) == 0 {
		contents.wipe()
		return nil, fmt.Errorf("%w: the PKCS#12 file holds no certificate", ErrInvalidFile)
	}

	// The certificate is the first that has its key, as .NET chooses it, or else the first; the
	// rest are its chain. Any other key is wiped.
	for i, c := range contents.certificates {
		for j, key := range contents.keys {
			if !publicKeyMatches(c, key) {
				continue
			}
			for k, other := range contents.keys {
				if k != j {
					wipeKey(other)
				}
			}
			ordered := append([]*x509.Certificate{c}, append(contents.certificates[:i:i], contents.certificates[i+1:]...)...)
			if !hasPassword && !allowUnprotected {
				// Read for its certificate alone (validation requires one or the other when the key is
				// needed), a file that opens with no password protects its key with nothing: left behind.
				wipeKey(key)
				return newCertificate(ordered, nil), nil
			}
			return newCertificate(ordered, fileKey(key)), nil
		}
	}
	contents.wipe()
	return newCertificate(contents.certificates, nil), nil
}

func (l *Loader) fromProvider(ctx context.Context, linux *LinuxOpenSSLProviderOptions, requirePrivateKey bool) (*Certificate, error) {
	if requirePrivateKey {
		return nil, fmt.Errorf("%w: an OpenSSL provider key (%s) can't be opened by the Go port, which has no OpenSSL binding",
			ErrUnsupported, linux.provider())
	}
	certificates, err := l.readCertificates(ctx, linux.CertificateFile, "Linux.CertificateFile")
	if err != nil {
		return nil, err
	}
	return newCertificate(certificates, nil), nil
}

// Certificate is an opened certificate: the leaf, the chain its source gave with it, and - when
// it has one - its private key, as a crypto.Signer (and crypto.Decrypter, for RSA). A key read
// from a file is held in memory and wiped on Close; a store's key stays in the store, and Close
// releases the handle to it. Every use of the key after Close fails with ErrClosed. Safe for
// concurrent use.
type Certificate struct {
	leaf    *x509.Certificate
	chain   [][]byte
	key     privateKey
	release []func()

	closeOnce sync.Once
}

func newCertificate(certificates []*x509.Certificate, key privateKey) *Certificate {
	chain := make([][]byte, len(certificates))
	for i, c := range certificates {
		chain[i] = c.Raw
	}
	return &Certificate{leaf: certificates[0], chain: chain, key: key}
}

// Leaf is the certificate itself.
func (c *Certificate) Leaf() *x509.Certificate { return c.leaf }

// HasPrivateKey reports whether the certificate came with its private key.
func (c *Certificate) HasPrivateKey() bool { return c.key != nil }

// PrivateKey is the certificate's private key, nil when it came without one. It is a
// crypto.Decrypter too for an RSA key.
func (c *Certificate) PrivateKey() crypto.Signer {
	if c.key == nil {
		return nil
	}
	return c.key
}

// TLSCertificate is the certificate as crypto/tls takes it: the leaf and its chain, DER-encoded,
// the private key, and Leaf. It holds the same key: closing the Certificate stops it working.
func (c *Certificate) TLSCertificate() tls.Certificate {
	chain := make([][]byte, len(c.chain))
	copy(chain, c.chain)
	certificate := tls.Certificate{Certificate: chain, Leaf: c.leaf}
	if c.key != nil {
		certificate.PrivateKey = c.key
	}
	return certificate
}

// Close wipes a key read from a file, and releases the native handles to a store's certificate
// and key. Safe to call more than once.
func (c *Certificate) Close() error {
	var errs []error
	c.closeOnce.Do(func() {
		if c.key != nil {
			errs = append(errs, c.key.Close())
		}
		for _, release := range c.release {
			release()
		}
	})
	return errors.Join(errs...)
}
