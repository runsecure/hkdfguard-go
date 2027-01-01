// Package vaulttls loads the TLS files a HashiCorp Vault client uses - the CA certificate file or
// folder, the client certificate and its key - for the HashiCorp Vault secret modules
// (cache/hashicorpvault and pipeline/hashicorpvault), and checks a client's TLS settings came from
// it. Whoever could write a CA certificate the client trusts could intercept its token, and every
// secret or DEK it reads, so each module reads them only through securefile, which it passes in as a
// Reader: this package needs only the standard library, so the root module takes no dependency for
// it.
package vaulttls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// MaxFileBytes is the most read of any one file: far more than a certificate chain or key holds.
const MaxFileBytes = 1 << 20

// MaxCAPathFiles is the most files read from a CA folder.
const MaxCAPathFiles = 1000

// The environment variables api.DefaultConfig reads its TLS files from.
const (
	EnvCACert      = "VAULT_CACERT"
	EnvCACertBytes = "VAULT_CACERT_BYTES"
	EnvCAPath      = "VAULT_CAPATH"
	EnvClientCert  = "VAULT_CLIENT_CERT"
	EnvClientKey   = "VAULT_CLIENT_KEY"
)

// The environment variables crypto/x509 reads the system's roots from, in place of its own.
const (
	EnvSystemCertFile = "SSL_CERT_FILE"
	EnvSystemCertDir  = "SSL_CERT_DIR"
)

// ErrInvalid reports settings or a file that can't make TLS settings: a client certificate without
// its key, or a file holding no certificate.
var ErrInvalid = errors.New("vaulttls: invalid TLS settings")

// Settings are where a client's CAs and client certificate come from. As api.Config.ConfigureTLS
// takes them: CACert takes precedence over CACertPEM, and CACertPEM over CAPath; with none, the
// system's roots verify the server. ClientCert and ClientKey are both set, or neither.
//
// CACertPEM, and VAULT_CACERT_BYTES that fills it, are trusted as given: no file is read, so there
// is nothing securefile could check. EnvironmentCA says when the environment would choose.
type Settings struct {
	CACert     string // a PEM file of one or more CA certificates
	CACertPEM  []byte // PEM CA certificates, in memory: no file is read
	CAPath     string // a folder of PEM CA certificate files, read whole
	ClientCert string // the client certificate's PEM file
	ClientKey  string // its PEM private key file

	// AllowEnvironmentRoots lets SSL_CERT_FILE and SSL_CERT_DIR replace the system's roots, when s names
	// no CA (see CheckEnvironmentRoots).
	AllowEnvironmentRoots bool
}

// WithEnvironment is s with each empty setting taken from the variable api.DefaultConfig reads it
// from (VAULT_CACERT, VAULT_CACERT_BYTES, VAULT_CAPATH, VAULT_CLIENT_CERT, VAULT_CLIENT_KEY), when
// none of the CA settings is given, and when neither client setting is.
func (s Settings) WithEnvironment(getenv func(string) string) Settings {
	if s.CACert == "" && len(s.CACertPEM) == 0 && s.CAPath == "" {
		s.CACert, s.CAPath = getenv(EnvCACert), getenv(EnvCAPath)
		if bytes := getenv(EnvCACertBytes); bytes != "" {
			s.CACertPEM = []byte(bytes)
		}
	}
	if s.ClientCert == "" && s.ClientKey == "" {
		s.ClientCert, s.ClientKey = getenv(EnvClientCert), getenv(EnvClientKey)
	}
	return s
}

// EnvironmentCA is the environment variable that would choose which CAs verify the server: "" when s
// names a CA, or no variable does. Without a VAULT_ one, SSL_CERT_FILE and SSL_CERT_DIR still replace the
// system's roots.
func (s Settings) EnvironmentCA(getenv func(string) string) string {
	if s.CACert != "" || len(s.CACertPEM) != 0 || s.CAPath != "" {
		return ""
	}
	for _, name := range []string{EnvCACert, EnvCACertBytes, EnvCAPath, EnvSystemCertFile, EnvSystemCertDir} {
		if getenv(name) != "" {
			return name
		}
	}
	return ""
}

// Reader reads a file only from where no untrusted account could have written or replaced it, at
// most MaxFileBytes; the caller zeroes what it returns once it is parsed. The reader Install takes
// for the client's private key reads it as a secret (securefile.ParseTrustedFile), so it is held to
// who may read it.
type Reader func(path string) ([]byte, error)

// TrustedReader is the Reader that reads each file through read - securefile.ReadTrustedFile - under
// trust.
func TrustedReader[Trust any](ctx context.Context, trust Trust,
	read func(ctx context.Context, path string, trust Trust, maxBytes int) ([]byte, error)) Reader {
	return func(path string) ([]byte, error) { return read(ctx, path, trust, MaxFileBytes) }
}

// TrustedKeyReader is the Reader for a client's private key, read as a secret through parse -
// securefile.ParseTrustedFile - under trust. No password protects the key, so trust must not allow
// shared secrets.
func TrustedKeyReader[Trust any](ctx context.Context, trust Trust,
	parse func(ctx context.Context, path string, trust Trust, maxBytes int, parse func([]byte) ([]byte, error)) ([]byte, error)) Reader {
	return func(path string) ([]byte, error) {
		// The copy is the caller's, which zeroes it once parsed.
		return parse(ctx, path, trust, MaxFileBytes, func(contents []byte) ([]byte, error) {
			return append([]byte(nil), contents...), nil
		})
	}
}

// Configure is a module's ConfigureTLS: Install of s, with its empty settings taken from the
// environment (see WithEnvironment), into transport. It fails with an error wrapping invalid - the
// module's ErrInvalidArgument - when transport isn't an *http.Transport, when the environment would
// choose the CA without s.AllowEnvironmentRoots, and for Install's ErrInvalid; any other error, a
// Reader's or the CA folder's listing, is returned as it is. A CA the environment is allowed to choose
// is logged to logger.
func Configure(ctx context.Context, invalid error, transport http.RoundTripper, s Settings, logger *slog.Logger, read, readKey Reader) error {
	t, ok := transport.(*http.Transport)
	if !ok {
		return printable.Errorf(invalid, "the Vault client's transport is a %T, not an *http.Transport, so its TLS settings can't be set.", transport)
	}
	if variable := s.EnvironmentCA(os.Getenv); variable != "" {
		if !s.AllowEnvironmentRoots {
			return printable.Errorf(invalid, "%s is set, which would choose the CA that verifies Vault's certificate: whoever set it could intercept the token. Unset it, name the CA in TLSOptions, or set TLSOptions.AllowEnvironmentCA.", variable)
		}
		LogEnvironmentCA(ctx, logger, variable)
	}
	err := Install(t, s.WithEnvironment(os.Getenv), read, readKey)
	if errors.Is(err, ErrInvalid) {
		return fmt.Errorf("%w: %w", invalid, err)
	}
	return err
}

// installed records each TLS configuration Install made, with the CA pool and client certificate
// callback it set, so Check can tell them from settings another call left.
var installed sync.Map // *tls.Config -> installation

type installation struct {
	rootCAs   *x509.CertPool
	hasClient bool

	environmentRoots bool // Settings.AllowEnvironmentRoots
}

// clientCertificateCode is the code of the GetClientCertificate callback Install sets, every
// instance of which shares it; another callback - api.Config.ConfigureTLS's - has other code.
var clientCertificateCode = reflect.ValueOf(clientCertificate(nil)).Pointer()

func clientCertificate(certificate *tls.Certificate) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	// As api.Config.ConfigureTLS does: whatever CAs the server lists, the one certificate is sent.
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
}

// MinVersion is the lowest TLS version Install lets a Vault client negotiate: every request carries
// the token, and a secret or a DEK.
const MinVersion = tls.VersionTLS12

// Install loads s, reading the client's private key through readKey and every other file through
// read, and gives transport a copy of its TLS configuration - its server name, protocols and a
// minimum version of MinVersion or higher kept; a lower one, or none, is raised to MinVersion -
// with the CA pool and client certificate replaced by what it loaded: the system's roots, and no
// client certificate, when s has none. Whatever an earlier configuration loaded is dropped. The
// client's key bytes are zeroed once parsed; the parsed key is a Go value beyond reach.
func Install(transport *http.Transport, s Settings, read, readKey Reader) error {
	roots, err := loadRoots(s, read)
	if err != nil {
		return err
	}
	certificate, err := loadClientCertificate(s, read, readKey)
	if err != nil {
		return err
	}

	config := &tls.Config{MinVersion: MinVersion}
	if transport.TLSClientConfig != nil {
		config = transport.TLSClientConfig.Clone()
	}
	// Explicit even where it is Go's default, which GODEBUG=tls10server=1 lowers to TLS 1.0.
	config.MinVersion = max(config.MinVersion, MinVersion)
	config.RootCAs = roots
	config.Certificates = nil
	config.GetClientCertificate = nil
	if certificate != nil {
		config.GetClientCertificate = clientCertificate(certificate)
	}
	installed.Store(config, installation{rootCAs: roots, hasClient: certificate != nil, environmentRoots: s.AllowEnvironmentRoots})
	transport.TLSClientConfig = config
	return nil
}

// Check returns why a Vault client's HTTP client is refused for TLS settings that weren't loaded by
// Install: a CA pool or client certificate some other call read, from files no one checked could
// be written only by a trusted account. A client with neither - the system's roots, no client
// certificate - is accepted. Only a *http.Transport can be read - nil means http.DefaultTransport;
// a RoundTripper of another type can't be seen into, and is accepted.
func Check(httpClient *http.Client, configureTLS string) string {
	var transport http.RoundTripper = http.DefaultTransport
	if httpClient != nil && httpClient.Transport != nil {
		transport = httpClient.Transport
	}
	t, ok := transport.(*http.Transport)
	if !ok || t.TLSClientConfig == nil {
		return ""
	}
	config := t.TLSClientConfig
	if config.RootCAs == nil && len(config.Certificates) == 0 && config.GetClientCertificate == nil {
		return ""
	}
	value, ok := installed.Load(config)
	if ok {
		made := value.(installation)
		hasClient := config.GetClientCertificate != nil
		if config.RootCAs == made.rootCAs && len(config.Certificates) == 0 && hasClient == made.hasClient &&
			(!hasClient || reflect.ValueOf(config.GetClientCertificate).Pointer() == clientCertificateCode) {
			return ""
		}
	}
	return fmt.Sprintf("the Vault client's TLS settings - a CA or a client certificate - weren't loaded by %s, so the files they came from (VAULT_CACERT, VAULT_CAPATH, VAULT_CLIENT_CERT, VAULT_CLIENT_KEY, or api.Config.ConfigureTLS's) weren't checked: whoever could write a CA certificate there could intercept the token. Call %s on the api.Config before api.NewClient, and after anything else that sets its TLS.", configureTLS, configureTLS)
}

// CheckEnvironmentRoots returns why a Vault client's HTTP client, for an https address, is refused for
// verifying the server against roots SSL_CERT_FILE or SSL_CERT_DIR chooses in place of the system's:
// one is set, the client names no CA of its own, and Install wasn't told to allow it. A RoundTripper
// other than a *http.Transport can't be seen into, and is accepted.
func CheckEnvironmentRoots(httpClient *http.Client, configureTLS string, getenv func(string) string) string {
	variable := Settings{}.EnvironmentCA(func(name string) string {
		if name != EnvSystemCertFile && name != EnvSystemCertDir {
			return "" // Check refuses a CA the others loaded
		}
		return getenv(name)
	})
	var transport http.RoundTripper = http.DefaultTransport
	if httpClient != nil && httpClient.Transport != nil {
		transport = httpClient.Transport
	}
	t, ok := transport.(*http.Transport)
	if variable == "" || !ok {
		return ""
	}
	if t.TLSClientConfig != nil {
		if t.TLSClientConfig.RootCAs != nil {
			return ""
		}
		if value, ok := installed.Load(t.TLSClientConfig); ok && value.(installation).environmentRoots {
			return ""
		}
	}
	return fmt.Sprintf("%s is set, which replaces the system's CAs the Vault client verifies the server against: whoever set it could intercept the token. Unset it, or call %s on the api.Config with the CA, or with TLSOptions.AllowEnvironmentCA.", variable, configureTLS)
}

// loadRoots is the CA pool s names, or nil for the system's roots.
func loadRoots(s Settings, read Reader) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	switch {
	case s.CACert != "":
		if err := addFile(pool, s.CACert, read); err != nil {
			return nil, err
		}
	case len(s.CACertPEM) != 0:
		if !pool.AppendCertsFromPEM(s.CACertPEM) {
			return nil, fmt.Errorf("%w: the in-memory CA certificates hold no PEM certificate", ErrInvalid)
		}
	case s.CAPath != "":
		count := 0
		err := filepath.WalkDir(s.CAPath, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			if count++; count > MaxCAPathFiles {
				return fmt.Errorf("%w: the CA folder '%s' holds more than %d files", ErrInvalid, s.CAPath, MaxCAPathFiles)
			}
			// A link, or anything else that isn't a regular file, is read too: the reader refuses
			// what it can't trust.
			return addFile(pool, path, read)
		})
		if err != nil {
			return nil, err
		}
		if count == 0 {
			return nil, fmt.Errorf("%w: the CA folder '%s' holds no files", ErrInvalid, s.CAPath)
		}
	default:
		return nil, nil
	}
	return pool, nil
}

func addFile(pool *x509.CertPool, path string, read Reader) error {
	data, err := read(path)
	if err != nil {
		return err
	}
	if !pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("%w: '%s' holds no PEM certificate", ErrInvalid, path)
	}
	return nil
}

// loadClientCertificate is the client certificate s names, or nil for none.
func loadClientCertificate(s Settings, read, readKey Reader) (*tls.Certificate, error) {
	if s.ClientCert == "" && s.ClientKey == "" {
		return nil, nil
	}
	if s.ClientCert == "" || s.ClientKey == "" {
		return nil, fmt.Errorf("%w: a client certificate and its key are given together, or neither", ErrInvalid)
	}
	certificatePEM, err := read(s.ClientCert)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readKey(s.ClientKey)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		// Not quoting the parser's message: it can describe the key.
		return nil, fmt.Errorf("%w: '%s' and '%s' aren't a PEM certificate and its matching private key", ErrInvalid, s.ClientCert, s.ClientKey)
	}
	return &certificate, nil
}
