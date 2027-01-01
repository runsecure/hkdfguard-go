package vaulttls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pemPair is a fresh self-signed certificate and its key, as PEM.
func pemPair(t *testing.T, name string) (certificate, key []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// memoryReader reads files from a map, recording each path read and every buffer handed out.
type memoryReader struct {
	files   map[string][]byte
	read    []string
	handed  [][]byte
	refuses map[string]error
}

func (m *memoryReader) Read(path string) ([]byte, error) {
	m.read = append(m.read, path)
	if err := m.refuses[path]; err != nil {
		return nil, err
	}
	data, ok := m.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	copied := append([]byte(nil), data...)
	m.handed = append(m.handed, copied)
	return copied, nil
}

func defaultTransport() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "vault.internal"}}
}

func subjects(pool *x509.CertPool) int {
	//lint:ignore SA1019 counting the pool's certificates is all a test needs
	return len(pool.Subjects()) //nolint:staticcheck
}

func TestInstall_LoadsEachCASource_InTheSDKsPrecedence(t *testing.T) {
	a, _ := pemPair(t, "a")
	b, _ := pemPair(t, "b")
	c, _ := pemPair(t, "c")
	reader := &memoryReader{files: map[string][]byte{"/ca/a.pem": a}}

	transport := defaultTransport()
	if err := Install(transport, Settings{CACert: "/ca/a.pem", CACertPEM: b, CAPath: "/ignored"}, reader.Read, reader.Read); err != nil {
		t.Fatal(err)
	}
	if subjects(transport.TLSClientConfig.RootCAs) != 1 || strings.Join(reader.read, ",") != "/ca/a.pem" {
		t.Errorf("CACert first: read %v", reader.read)
	}

	if err := Install(transport, Settings{CACertPEM: append(b, c...)}, reader.Read, reader.Read); err != nil {
		t.Fatal(err)
	}
	if subjects(transport.TLSClientConfig.RootCAs) != 2 {
		t.Error("CACertPEM: want both certificates")
	}

	folder := t.TempDir()
	for name, data := range map[string][]byte{"a.pem": a, "sub/b.pem": b} {
		path := filepath.Join(folder, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	diskReader := func(path string) ([]byte, error) { reader.read = append(reader.read, path); return os.ReadFile(path) }
	reader.read = nil
	if err := Install(transport, Settings{CAPath: folder}, diskReader, diskReader); err != nil {
		t.Fatal(err)
	}
	if subjects(transport.TLSClientConfig.RootCAs) != 2 || len(reader.read) != 2 {
		t.Errorf("CAPath: read %v", reader.read)
	}

	if err := Install(transport, Settings{}, reader.Read, reader.Read); err != nil || transport.TLSClientConfig.RootCAs != nil {
		t.Errorf("none: %v, %v; want the system's roots", transport.TLSClientConfig.RootCAs, err)
	}
	if transport.TLSClientConfig.ServerName != "vault.internal" || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("the rest of the configuration wasn't kept")
	}
}

func TestInstall_LoadsTheClientCertificate_AndZeroesTheKeyBytes(t *testing.T) {
	certificate, key := pemPair(t, "client")
	reader := &memoryReader{files: map[string][]byte{"/c.pem": certificate, "/k.pem": key}}
	transport := defaultTransport()

	if err := Install(transport, Settings{ClientCert: "/c.pem", ClientKey: "/k.pem"}, reader.Read, reader.Read); err != nil {
		t.Fatal(err)
	}
	got, err := transport.TLSClientConfig.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil || got == nil || got.PrivateKey == nil {
		t.Fatalf("GetClientCertificate = %v, %v", got, err)
	}
	keyBuffer := reader.handed[1]
	if strings.Trim(string(keyBuffer), "\x00") != "" {
		t.Error("the key's bytes weren't zeroed")
	}
}

func TestInstall_RefusesWhatCantMakeTLSSettings_AndChangesNothing(t *testing.T) {
	certificate, key := pemPair(t, "client")
	_, otherKey := pemPair(t, "other")
	refused := errors.New("untrusted")
	reader := &memoryReader{
		files:   map[string][]byte{"/c.pem": certificate, "/k.pem": key, "/other.pem": otherKey, "/junk": []byte("junk")},
		refuses: map[string]error{"/planted.pem": refused},
	}
	for name, c := range map[string]struct {
		settings Settings
		want     error
	}{
		"a certificate without its key": {Settings{ClientCert: "/c.pem"}, ErrInvalid},
		"a key without its certificate": {Settings{ClientKey: "/k.pem"}, ErrInvalid},
		"a key that doesn't match":      {Settings{ClientCert: "/c.pem", ClientKey: "/other.pem"}, ErrInvalid},
		"a CA file with no certificate": {Settings{CACert: "/junk"}, ErrInvalid},
		"in-memory PEM with none":       {Settings{CACertPEM: []byte("junk")}, ErrInvalid},
		"a missing CA file":             {Settings{CACert: "/absent"}, fs.ErrNotExist},
		"a file the reader refuses":     {Settings{CACert: "/planted.pem"}, refused},
		"an empty CA folder":            {Settings{CAPath: t.TempDir()}, ErrInvalid},
	} {
		transport := defaultTransport()
		before := transport.TLSClientConfig
		err := Install(transport, c.settings, reader.Read, reader.Read)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v; want %v", name, err, c.want)
		}
		if transport.TLSClientConfig != before {
			t.Errorf("%s: the transport was changed", name)
		}
	}
}

func TestCheck_AcceptsOnlySettingsInstallLoaded(t *testing.T) {
	ca, _ := pemPair(t, "ca")
	certificate, key := pemPair(t, "client")
	reader := &memoryReader{files: map[string][]byte{"/c.pem": certificate, "/k.pem": key}}
	check := func(transport http.RoundTripper) string {
		return Check(&http.Client{Transport: transport}, "ConfigureTLS")
	}

	if reason := check(defaultTransport()); reason != "" {
		t.Errorf("the system's roots: %s", reason)
	}
	if reason := Check(nil, "ConfigureTLS"); reason != "" {
		t.Errorf("the default transport: %s", reason)
	}

	installed := defaultTransport()
	if err := Install(installed, Settings{CACertPEM: ca, ClientCert: "/c.pem", ClientKey: "/k.pem"}, reader.Read, reader.Read); err != nil {
		t.Fatal(err)
	}
	if reason := check(installed); reason != "" {
		t.Errorf("installed: %s", reason)
	}

	// As api.Config.ConfigureTLS would leave it: a pool or callback of its own, on the same config.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	installed.TLSClientConfig.RootCAs = pool
	if reason := check(installed); !strings.Contains(reason, "weren't loaded by ConfigureTLS") {
		t.Errorf("a pool set after: %q", reason)
	}
	if err := Install(installed, Settings{ClientCert: "/c.pem", ClientKey: "/k.pem"}, reader.Read, reader.Read); err != nil {
		t.Fatal(err)
	}
	pair, _ := tls.X509KeyPair(certificate, key)
	installed.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	if reason := check(installed); reason == "" {
		t.Error("a client certificate callback set after was accepted")
	}

	for name, config := range map[string]*tls.Config{
		"a pool of its own":     {RootCAs: pool},
		"certificates":          {Certificates: []tls.Certificate{pair}},
		"a callback of its own": {GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }},
	} {
		if reason := check(&http.Transport{TLSClientConfig: config}); reason == "" {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestWithEnvironment_FillsOnlyWhatIsntGiven(t *testing.T) {
	env := map[string]string{EnvCACert: "/env/ca.pem", EnvCAPath: "/env/ca", EnvCACertBytes: "pem", EnvClientCert: "/env/c.pem", EnvClientKey: "/env/k.pem"}
	getenv := func(name string) string { return env[name] }

	all := Settings{}.WithEnvironment(getenv)
	if all.CACert != "/env/ca.pem" || all.CAPath != "/env/ca" || string(all.CACertPEM) != "pem" || all.ClientCert != "/env/c.pem" || all.ClientKey != "/env/k.pem" {
		t.Errorf("from the environment: %+v", all)
	}
	given := Settings{CAPath: "/mine", ClientKey: "/mine.key"}.WithEnvironment(getenv)
	if given.CACert != "" || given.CACertPEM != nil || given.CAPath != "/mine" || given.ClientCert != "" || given.ClientKey != "/mine.key" {
		t.Errorf("given: %+v", given)
	}
}

// Install never leaves a client able to negotiate below TLS 1.2: a lower minimum, or none, is
// raised to it - explicitly, since Go's default can be lowered by GODEBUG - and a higher one kept.
func TestInstall_RaisesTheMinimumVersionToTLS12_AndKeepsAHigherOne(t *testing.T) {
	for name, tc := range map[string]struct {
		config *tls.Config
		want   uint16
	}{
		"no configuration": {nil, tls.VersionTLS12},
		"no minimum":       {&tls.Config{}, tls.VersionTLS12},
		"TLS 1.0":          {&tls.Config{MinVersion: tls.VersionTLS10}, tls.VersionTLS12},
		"TLS 1.1":          {&tls.Config{MinVersion: tls.VersionTLS11}, tls.VersionTLS12},
		"TLS 1.2":          {&tls.Config{MinVersion: tls.VersionTLS12}, tls.VersionTLS12},
		"TLS 1.3":          {&tls.Config{MinVersion: tls.VersionTLS13}, tls.VersionTLS13},
	} {
		transport := &http.Transport{TLSClientConfig: tc.config}
		if err := Install(transport, Settings{}, (&memoryReader{}).Read, (&memoryReader{}).Read); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := transport.TLSClientConfig.MinVersion; got != tc.want {
			t.Errorf("%s: MinVersion %s; want %s", name, tls.VersionName(got), tls.VersionName(tc.want))
		}
	}
}

// The client's private key is read through readKey - the secret read, which is held to who may
// read it - and every other file through read.
func TestInstall_ReadsTheClientKeyThroughTheKeyReader_AndNothingElse(t *testing.T) {
	ca, _ := pemPair(t, "ca")
	certificate, key := pemPair(t, "client")
	files := &memoryReader{files: map[string][]byte{"/ca.pem": ca, "/c.pem": certificate}}
	keys := &memoryReader{files: map[string][]byte{"/k.pem": key}}
	settings := Settings{CACert: "/ca.pem", ClientCert: "/c.pem", ClientKey: "/k.pem"}
	if err := Install(defaultTransport(), settings, files.Read, keys.Read); err != nil {
		t.Fatal(err)
	}
	if strings.Join(files.read, " ") != "/ca.pem /c.pem" || strings.Join(keys.read, " ") != "/k.pem" {
		t.Fatalf("read %v, and through the key reader %v", files.read, keys.read)
	}

	refused := errors.New("not private")
	keys = &memoryReader{files: keys.files, refuses: map[string]error{"/k.pem": refused}}
	if err := Install(defaultTransport(), settings, files.Read, keys.Read); !errors.Is(err, refused) {
		t.Fatalf("got %v; want the key reader's refusal", err)
	}
}

func TestEnvironmentCA_NamesTheVariableThatWouldChooseTheCA(t *testing.T) {
	for _, name := range []string{EnvCACert, EnvCACertBytes, EnvCAPath, EnvSystemCertFile, EnvSystemCertDir} {
		getenv := func(asked string) string {
			if asked == name {
				return "/ca"
			}
			return ""
		}
		if got := (Settings{}).EnvironmentCA(getenv); got != name {
			t.Errorf("%s: %q", name, got)
		}
		for _, settings := range []Settings{{CACert: "/mine"}, {CACertPEM: []byte("mine")}, {CAPath: "/mine"}} {
			if got := settings.EnvironmentCA(getenv); got != "" {
				t.Errorf("%s, with a CA named: %q", name, got)
			}
		}
	}
	if got := (Settings{}).EnvironmentCA(func(string) string { return "" }); got != "" {
		t.Errorf("none set: %q", got)
	}
}

func TestCheckEnvironmentRoots_RefusesRootsTheEnvironmentChose_UnlessAllowed(t *testing.T) {
	set := func(name string) string {
		if name == EnvSystemCertFile {
			return "/ca.pem"
		}
		return ""
	}
	client := func(settings Settings) *http.Client {
		t.Helper()
		transport := &http.Transport{}
		if err := Install(transport, settings, nil, nil); err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: transport}
	}
	own := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
	for name, tc := range map[string]struct {
		client  *http.Client
		refused bool
	}{
		"the default transport": {nil, true}, "installed": {client(Settings{}), true},
		"allowed": {client(Settings{AllowEnvironmentRoots: true}), false}, "its own CA": {own, false},
	} {
		if reason := CheckEnvironmentRoots(tc.client, "ConfigureTLS", set); (reason != "") != tc.refused || tc.refused && !strings.Contains(reason, EnvSystemCertFile) {
			t.Errorf("%s: %q", name, reason)
		}
	}
	if reason := CheckEnvironmentRoots(nil, "ConfigureTLS", func(string) string { return "" }); reason != "" {
		t.Errorf("none set: %q", reason)
	}
}
