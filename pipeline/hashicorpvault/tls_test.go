package hashicorpvault

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/vault/api"

	"github.com/runsecure/hkdfguard-go/pipeline/internal/pipelinetest"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// tlsVault is vault served over TLS, and the PEM of the certificate that verifies it.
func tlsVault(t *testing.T, vault *fakeVault) (address string, caPEM []byte) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(vault.serve))
	t.Cleanup(server.Close)
	return server.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

// unsetVaultTLSEnvironment keeps a VAULT_* TLS variable the developer set from reaching the test.
func unsetVaultTLSEnvironment(t *testing.T) {
	for _, name := range []string{"VAULT_CACERT", "VAULT_CACERT_BYTES", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY", "VAULT_SKIP_VERIFY", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		t.Setenv(name, "")
	}
}

// A client whose TLS settings ConfigureTLS loaded reaches Vault, verifying its certificate.
func TestConfigureTLS_GivesTheClientItsCA_AndNewAcceptsIt(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	vault := newFakeVault(t)
	vault.setKV2(t, "secret", "myapp/db", map[string]any{"password": "s3cret"})
	address, caPEM := tlsVault(t, vault)

	client := newClient(t, address, func(config *api.Config) {
		if err := ConfigureTLS(t.Context(), config, TLSOptions{CACertPEM: caPEM}); err != nil {
			t.Fatal(err)
		}
	})
	w, err := New(client, pipelinetest.NewProtector(t), []string{"myapp/db#password"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PullSecrets(t.Context()); err != nil || len(w.ProtectedSecrets()) != 1 {
		t.Fatalf("PullSecrets: %v, kept %d", err, len(w.ProtectedSecrets()))
	}
}

// TLS settings another call loaded - api.Config.ConfigureTLS, as api.DefaultConfig calls it for
// VAULT_CACERT - are refused: no one checked who could write the files they came from.
func TestNew_RefusesAClient_WhoseTLSSettingsConfigureTLSDidntLoad(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	vault := newFakeVault(t)
	address, caPEM := tlsVault(t, vault)

	for name, configure := range map[string]func(*api.Config){
		"the SDK's ConfigureTLS": func(config *api.Config) {
			if err := config.ConfigureTLS(&api.TLSConfig{CACertBytes: caPEM}); err != nil {
				t.Fatal(err)
			}
		},
		"the SDK's ConfigureTLS after ours": func(config *api.Config) {
			if err := ConfigureTLS(t.Context(), config, TLSOptions{CACertPEM: caPEM}); err != nil {
				t.Fatal(err)
			}
			if err := config.ConfigureTLS(&api.TLSConfig{CACertBytes: caPEM}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		client := newClient(t, address, configure)
		_, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{})
		if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "hashicorpvault.ConfigureTLS") {
			t.Errorf("%s: %v; want ErrInvalidArgument naming ConfigureTLS", name, err)
		}
	}
}

// Every file is read through securefile: a CA file this account wrote is refused under the default
// trust, which names administrators alone - whether given in the options or by VAULT_CACERT.
func TestConfigureTLS_RefusesAFileInAnUntrustedLocation(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("Administrators-only trust accepts root's files.")
	}
	vault := newFakeVault(t)
	_, caPEM := tlsVault(t, vault)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	check := func(name string, options TLSOptions) {
		t.Helper()
		config := api.DefaultConfig()
		before := config.HttpClient.Transport.(*http.Transport).TLSClientConfig
		err := ConfigureTLS(t.Context(), config, options)
		if errors.Is(err, securefile.ErrUnsupportedPlatform) {
			t.Skip("securefile reads no files on this platform.")
		}
		var keyFileErr *securefile.KeyFileError
		if !errors.As(err, &keyFileErr) || !errors.Is(err, securefile.ErrUntrusted) || !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: %v; want securefile.ErrUntrusted", name, err)
		}
		if config.HttpClient.Transport.(*http.Transport).TLSClientConfig != before {
			t.Errorf("%s: the transport was changed", name)
		}
	}
	check("in the options", TLSOptions{CACert: path})
	t.Setenv("VAULT_CACERT", path)
	check("in VAULT_CACERT", TLSOptions{AllowEnvironmentCA: true})
}

func TestConfigureTLS_RefusesWhatCantMakeTLSSettings(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	if err := ConfigureTLS(t.Context(), nil, TLSOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("no config: %v", err)
	}
	if err := ConfigureTLS(t.Context(), api.DefaultConfig(), TLSOptions{CACertPEM: []byte("junk")}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("junk PEM: %v", err)
	}
	if err := ConfigureTLS(t.Context(), api.DefaultConfig(), TLSOptions{ClientCert: "/c.pem"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a certificate without its key: %v", err)
	}
	config := api.DefaultConfig()
	config.HttpClient = &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unused") })}
	if err := ConfigureTLS(t.Context(), config, TLSOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("another transport: %v", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A plain-http loopback address with VAULT_PROXY_ADDR (or VAULT_HTTP_PROXY) set is refused: the
// client would send every request, X-Vault-Token included, to the proxy in the clear, and take its
// answer as the secret (review finding M1). The proxy is never contacted.
func TestNew_RefusesAPlainHTTPClient_ThatWouldSendTheTokenThroughAProxy(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	vault := newFakeVault(t)
	var proxied atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		http.Error(w, "proxy", http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)

	for _, variable := range []string{"VAULT_PROXY_ADDR", "VAULT_HTTP_PROXY"} {
		t.Run(variable, func(t *testing.T) {
			t.Setenv("VAULT_PROXY_ADDR", "")
			t.Setenv("VAULT_HTTP_PROXY", "")
			t.Setenv(variable, proxy.URL)
			client := newClient(t, vault.server.URL)

			_, err := New(client, pipelinetest.NewProtector(t), []string{"myapp/db#password"}, Options{})
			if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "proxy") {
				t.Fatalf("got %v; want ErrInvalidArgument naming the proxy", err)
			}
		})
	}
	if n := proxied.Load(); n != 0 {
		t.Errorf("the proxy received %d requests", n)
	}

	// Without the variable, the same loopback address is accepted.
	t.Setenv("VAULT_PROXY_ADDR", "")
	t.Setenv("VAULT_HTTP_PROXY", "")
	client := newClient(t, vault.server.URL)
	if _, err := New(client, pipelinetest.NewProtector(t), []string{"myapp/db#password"}, Options{}); err != nil {
		t.Fatalf("no proxy: %v", err)
	}
}

// The environment chooses the CA only when asked to: each variable that would is refused by name, and a
// warning names it when it is allowed.
func TestConfigureTLS_TakesACAFromTheEnvironment_OnlyWhenAllowed(t *testing.T) {
	vault := newFakeVault(t)
	_, caPEM := tlsVault(t, vault)
	for name, value := range map[string]string{
		"VAULT_CACERT": "/ca.pem", "VAULT_CAPATH": "/ca", "VAULT_CACERT_BYTES": string(caPEM), "SSL_CERT_FILE": "/ca.pem", "SSL_CERT_DIR": "/ca",
	} {
		t.Run(name, func(t *testing.T) {
			unsetVaultTLSEnvironment(t)
			config := api.DefaultConfig()
			t.Setenv(name, value)
			err := ConfigureTLS(t.Context(), config, TLSOptions{})
			if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), name) {
				t.Fatalf("got %v; want ErrInvalidArgument naming the variable", err)
			}
			if err := ConfigureTLS(t.Context(), config, TLSOptions{CACertPEM: caPEM}); err != nil {
				t.Errorf("with a CA named: %v", err)
			}
			var logged bytes.Buffer
			err = ConfigureTLS(t.Context(), config, TLSOptions{AllowEnvironmentCA: true, Logger: slog.New(slog.NewTextHandler(&logged, nil))})
			if errors.Is(err, ErrInvalidArgument) || !strings.Contains(logged.String(), "level=WARN") ||
				!strings.Contains(logged.String(), "event.id=4 event.name=CertificateAuthoritiesFromEnvironment variable="+name) || strings.Contains(logged.String(), value) {
				t.Errorf("allowed: %v, logged %q", err, logged.String())
			}
		})
	}
}

func TestNew_RefusesAnHTTPSClient_WhoseRootsTheEnvironmentChose(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	configured := func(options TLSOptions) *api.Client {
		return newClient(t, "https://vault.example.com:8200", func(config *api.Config) {
			if err := ConfigureTLS(t.Context(), config, options); err != nil {
				t.Fatal(err)
			}
		})
	}
	plain := newClient(t, "https://vault.example.com:8200")
	t.Setenv("SSL_CERT_FILE", "/ca.pem")
	allowed := configured(TLSOptions{AllowEnvironmentCA: true})
	if _, err := New(plain, pipelinetest.NewProtector(t), []string{"item"}, Options{}); !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "SSL_CERT_FILE") {
		t.Errorf("got %v; want ErrInvalidArgument naming the variable", err)
	}
	if _, err := New(allowed, pipelinetest.NewProtector(t), []string{"item"}, Options{}); err != nil {
		t.Errorf("allowed: %v", err)
	}
}

// An error's body isn't read whole: a client ConfigureTLS configured stops at 64 KiB.
func TestConfigureTLS_LimitsAnErrorsBody(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	var sent atomic.Int64
	server := httptest.NewTLSServer(endlessRefusal(&sent))
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	client := newClient(t, server.URL, func(config *api.Config) {
		if err := ConfigureTLS(t.Context(), config, TLSOptions{CACertPEM: caPEM}); err != nil {
			t.Fatal(err)
		}
	})
	var e *Error
	if err := readItem(t, client, Options{}); !errors.As(err, &e) || e.StatusCode != http.StatusForbidden {
		t.Errorf("got %v", err)
	}
	if got := sent.Load(); got > 64<<20 {
		t.Errorf("%d MiB of an error's body were read", got>>20)
	}
}

// endlessRefusal answers 403 with a body of 256 MiB, counting what was sent.
func endlessRefusal(sent *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		for chunk := make([]byte, 64*1024); sent.Load() < 256<<20; sent.Add(int64(len(chunk))) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
}

// So does one ConfigureTLS never saw, such as a local Vault Agent's over plain http; the application's
// own CheckRetry still decides.
func TestNew_LimitsAnErrorsBody_OfAClientConfigureTLSNeverSaw(t *testing.T) {
	var sent, checked atomic.Int64
	server := httptest.NewServer(endlessRefusal(&sent))
	t.Cleanup(server.Close)
	client := newClient(t, server.URL)
	client.SetCheckRetry(func(ctx context.Context, response *http.Response, err error) (bool, error) {
		checked.Add(1)
		return api.DefaultRetryPolicy(ctx, response, err)
	})
	var e *Error
	if err := readItem(t, client, Options{}); !errors.As(err, &e) || e.StatusCode != http.StatusForbidden {
		t.Errorf("got %v", err)
	}
	if got := sent.Load(); got > 64<<20 {
		t.Errorf("%d MiB of an error's body were read", got>>20)
	}
	if checked.Load() != 1 {
		t.Errorf("the application's CheckRetry was called %d times", checked.Load())
	}
}

func TestNew_LeavesAClientItRefusesAsItWas(t *testing.T) {
	client := newClient(t, "http://127.0.0.1:1")
	client.SetCheckRetry(nil)
	if _, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{KVVersion: 3}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("got %v; want ErrInvalidArgument", err)
	}
	if client.CheckRetry() != nil {
		t.Error("a refused client was changed")
	}
}
