package hashicorpvault

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/vaultcheck"
	"github.com/runsecure/hkdfguard-go/pipeline"
	"github.com/runsecure/hkdfguard-go/pipeline/internal/pipelinetest"
)

// contractStore is the writer, through a real client, against a fake Vault: a name without a key
// reads the default key, "value".
type contractStore struct {
	t     *testing.T
	vault *fakeVault
}

func (c *contractStore) NewWriter(protector hkdfguard.PipelineDataProtector, secretNames []string, allowPartial bool) (hkdfguard.SecretPipelineWriter, error) {
	return New(newClient(c.t, c.vault.server.URL), protector, secretNames, Options{AllowPartial: allowPartial})
}

func (c *contractStore) SetText(name, text string) {
	c.vault.setKV2(c.t, "secret", name, map[string]any{"value": text})
}

func (c *contractStore) SetKeys(name, json string) { c.vault.setKV2Raw("secret", name, json) }

func (c *contractStore) FailReads() {
	c.vault.fail(answer{http.StatusForbidden, `{"errors":["permission denied"]}`})
}

func (c *contractStore) IsReadFailure(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.StatusCode == http.StatusForbidden
}

func (c *contractStore) Reads() []string {
	var names []string
	for _, path := range c.vault.paths() {
		names = append(names, strings.TrimPrefix(path, "/v1/secret/data/"))
	}
	return names
}

// The writer's contract, with its real client against a fake Vault.
func TestContract(t *testing.T) {
	pipelinetest.Contract(t, func(t *testing.T) pipelinetest.Store { return &contractStore{t: t, vault: newFakeVault(t)} })
}

func newWriter(t *testing.T, vault *fakeVault, protector hkdfguard.PipelineDataProtector, options Options, names ...string) *pipeline.Writer {
	t.Helper()
	w, err := New(newClient(t, vault.server.URL), protector, names, options)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestEveryRead_SendsTheClientsToken(t *testing.T) {
	vault := newFakeVault(t)
	vault.setKV2(t, "secret", "myapp/db", map[string]any{"username": "app"})
	protector := pipelinetest.NewProtector(t)
	w := newWriter(t, vault, protector, Options{}, "myapp/db#username")

	if err := w.PullSecrets(t.Context()); err != nil {
		t.Fatal(err)
	}

	if got := pipelinetest.Decrypt(t, protector, w.ProtectedSecrets()["myapp__db__username"], "myapp__db__username"); got != "app" {
		t.Fatalf("myapp__db__username is %q", got)
	}
	requests := vault.allRequests()
	if len(requests) != 1 || requests[0].path != "/v1/secret/data/myapp/db" || requests[0].token != testToken || requests[0].namespace != "" {
		t.Fatalf("requests: %+v", requests)
	}
}

func TestTheClientsNamespace_IsSent(t *testing.T) {
	vault := newFakeVault(t)
	vault.setKV2(t, "secret", "item", map[string]any{"value": "s3cret"})
	client := newClient(t, vault.server.URL)
	client.SetNamespace("team-a/prod")
	w, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{})
	if err != nil {
		t.Fatal(err)
	}

	if err := w.PullSecrets(t.Context()); err != nil {
		t.Fatal(err)
	}

	if requests := vault.allRequests(); len(requests) != 1 || requests[0].namespace != "team-a/prod" {
		t.Fatalf("requests: %+v", requests)
	}
}

func TestADeletedLatestVersion_OrABodyWithoutData_IsMissing(t *testing.T) {
	vault := newFakeVault(t)
	vault.setDeletedKV2("secret", "gone")
	w := newWriter(t, vault, pipelinetest.NewProtector(t), Options{}, "gone")
	if err := w.PullSecrets(t.Context()); !errors.Is(err, pipeline.ErrSecretNotFound) {
		t.Fatalf("a deleted version: %v; want pipeline.ErrSecretNotFound", err)
	}

	vault.answer("/v1/secret/data/gone", answer{http.StatusOK, `{"data":{"metadata":{"version":3}}}`})
	err := w.PullSecrets(t.Context())
	if !errors.Is(err, pipeline.ErrSecretNotFound) || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("a body without data: %v; want pipeline.ErrSecretNotFound naming gone", err)
	}
}

func TestTheDefaultKey_IsTheOptionsOne(t *testing.T) {
	vault := newFakeVault(t)
	vault.setKV2(t, "secret", "myapp/db", map[string]any{"password": "s3cret"})
	protector := pipelinetest.NewProtector(t)
	w := newWriter(t, vault, protector, Options{DefaultKey: "password"}, "myapp/db")

	if err := w.PullSecrets(t.Context()); err != nil {
		t.Fatal(err)
	}

	if got := pipelinetest.Decrypt(t, protector, w.ProtectedSecrets()["myapp__db"], "myapp__db"); got != "s3cret" {
		t.Fatalf("myapp__db is %q", got)
	}
}

func TestKVVersion1_IsReadAtTheMountPath(t *testing.T) {
	vault := newFakeVault(t)
	vault.setKV1(t, "kv", "item", map[string]any{"value": "s3cret"})
	protector := pipelinetest.NewProtector(t)
	w := newWriter(t, vault, protector, Options{KVVersion: V1, MountPath: "kv"}, "item")

	if err := w.PullSecrets(t.Context()); err != nil {
		t.Fatal(err)
	}

	if got := pipelinetest.Decrypt(t, protector, w.ProtectedSecrets()["item"], "item"); got != "s3cret" {
		t.Fatalf("item is %q", got)
	}
	if got := vault.paths(); !slices.Equal(got, []string{"/v1/kv/item"}) {
		t.Fatalf("paths: %q", got)
	}
}

func TestAVaultError_FailsThePull_WithItsStatusAndErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		detail string
	}{
		{http.StatusForbidden, `{"errors":["permission denied"]}`, ": permission denied"},
		{http.StatusNotFound, `{"errors":["no handler for route \"secret/data/item\""]}`, `: no handler for route "secret/data/item"`},
		{http.StatusNotFound, "<html>Not Found</html>", ""},
		// JSON 404s that aren't Vault's answer for a missing secret: a gateway's, another service's.
		{http.StatusNotFound, `{}`, ""},
		{http.StatusNotFound, `null`, ""},
		{http.StatusNotFound, `{"message":"no route matched","code":404}`, ""},
		{http.StatusNotFound, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`, ""},
		{http.StatusNotFound, `{"ERRORS":[]}`, ""},
		{http.StatusNotFound, `{"data":{"data":null}}`, ""},
		{http.StatusInternalServerError, "", ""},
		{http.StatusBadGateway, "<html>Bad Gateway</html>", ""},
	} {
		t.Run(tc.body, func(t *testing.T) {
			vault := newFakeVault(t)
			vault.answer("/v1/secret/data/item", answer{tc.status, tc.body})
			w := newWriter(t, vault, pipelinetest.NewProtector(t), Options{}, "item")

			err := w.PullSecrets(t.Context())

			var e *Error
			if !errors.As(err, &e) || !errors.Is(err, ErrVault) || e.StatusCode != tc.status || e.Path != "item" {
				t.Fatalf("PullSecrets: %v", err)
			}
			if want := fmt.Sprintf("Vault refused to read 'item': %d %s%s", tc.status, http.StatusText(tc.status), tc.detail); e.Error() != want {
				t.Fatalf("message %q; want %q", e.Error(), want)
			}
			if strings.Contains(e.Error(), testToken) {
				t.Fatal("the error holds the token")
			}
			if len(w.ProtectedSecrets()) != 0 {
				t.Fatal("something was kept")
			}
		})
	}
}

func TestASuccessThatIsntVaultsJSON_IsRefused(t *testing.T) {
	for _, body := range []string{`[]`, ``, `{"data":`, "not json", `{}`, `{"data":null}`, `{"data":{"data":{"value":"value"}}}`} {
		t.Run(body, func(t *testing.T) {
			vault := newFakeVault(t)
			vault.answer("/v1/secret/data/item", answer{http.StatusOK, body})
			w := newWriter(t, vault, pipelinetest.NewProtector(t), Options{}, "item")

			err := w.PullSecrets(t.Context())

			if !errors.Is(err, pipeline.ErrInvalidSecretData) {
				t.Fatalf("PullSecrets: %v; want pipeline.ErrInvalidSecretData", err)
			}
			if body != "" && strings.Contains(err.Error(), body) {
				t.Fatalf("the error quotes the body: %v", err)
			}
			if len(w.ProtectedSecrets()) != 0 {
				t.Fatal("something was kept")
			}
		})
	}
}

func TestTheClientsRetries_AreUsed(t *testing.T) {
	vault := newFakeVault(t)
	vault.answer("/v1/secret/data/item",
		answer{http.StatusServiceUnavailable, `{"errors":["Vault is sealed"]}`},
		answer{http.StatusOK, `{"data":{"data":{"value":"value"},"metadata":{"version":1}}}`})
	client := newClient(t, vault.server.URL, func(config *api.Config) {
		config.MaxRetries, config.MinRetryWait, config.MaxRetryWait = 2, time.Millisecond, time.Millisecond
	})
	w, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{})
	if err != nil {
		t.Fatal(err)
	}

	if err := w.PullSecrets(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := vault.paths(); len(got) != 2 {
		t.Fatalf("paths: %q", got)
	}
}

func TestNoAnswer_FailsThePull(t *testing.T) {
	vault := newFakeVault(t)
	w := newWriter(t, vault, pipelinetest.NewProtector(t), Options{}, "item")
	vault.server.Close()

	err := w.PullSecrets(t.Context())

	var e *Error
	if !errors.As(err, &e) || e.StatusCode != 0 || e.Path != "item" {
		t.Fatalf("PullSecrets: %v", err)
	}
}

func TestTheCallersContext_EndsThePull(t *testing.T) {
	vault := newFakeVault(t)
	w := newWriter(t, vault, pipelinetest.NewProtector(t), Options{}, "item")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := w.PullSecrets(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("PullSecrets: %v; want context.Canceled", err)
	}
}

func TestARedirect_FailsThePull_AndIsntFollowed(t *testing.T) {
	vault := newFakeVault(t)
	vault.answer("/v1/secret/data/item", answer{http.StatusTemporaryRedirect, vault.server.URL + "/elsewhere"})
	w := newWriter(t, vault, pipelinetest.NewProtector(t), Options{}, "item")

	err := w.PullSecrets(t.Context())

	var e *Error
	if !errors.As(err, &e) || e.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("PullSecrets: %v", err)
	}
	if got := vault.paths(); !slices.Equal(got, []string{"/v1/secret/data/item"}) {
		t.Fatalf("the redirect was followed: %q", got)
	}
}

func TestAClientThatFollowsRedirects_IsRefused_UnlessAllowed(t *testing.T) {
	vault := newFakeVault(t)
	protector := pipelinetest.NewProtector(t)
	for name, configure := range map[string]func(*api.Config){
		"DisableRedirects false": func(config *api.Config) { config.DisableRedirects = false },
		"CheckRedirect nil":      func(config *api.Config) { config.HttpClient.CheckRedirect = nil },
		"CheckRedirect allows": func(config *api.Config) {
			config.HttpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := newClient(t, vault.server.URL, configure)
			if _, err := New(client, protector, []string{"item"}, Options{}); !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "redirect") {
				t.Fatalf("New: %v", err)
			}
			if _, err := New(client, protector, []string{"item"}, Options{AllowRedirects: true}); err != nil {
				t.Fatalf("New with AllowRedirects: %v", err)
			}
		})
	}
}

func TestDisableRedirects_CanBeReadFromThisVersionOfTheClient(t *testing.T) {
	vault := newFakeVault(t)
	for _, want := range []bool{true, false} {
		client := newClient(t, vault.server.URL, func(config *api.Config) { config.DisableRedirects = want })
		if disables, known := vaultcheck.DisablesRedirects(client); !known || disables != want {
			t.Fatalf("want %v: got %v, known %v", want, disables, known)
		}
	}
}

func TestAnAddressThatWouldExposeTheToken_IsRefused(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	for _, address := range []string{"http://vault.example.com:8200", "https://user:pass@vault.example.com", "https://vault.example.com/?x=1"} {
		if _, err := New(newClient(t, address), protector, []string{"item"}, Options{}); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v; want ErrInvalidArgument", address, err)
		}
	}
	for _, address := range []string{"https://vault.example.com:8200", "http://127.0.0.1:8200", "http://localhost:8200", "unix:///run/vault-agent.sock"} {
		if _, err := New(newClient(t, address), protector, []string{"item"}, Options{}); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestANameThatIsntAPath_IsRefused(t *testing.T) {
	vault := newFakeVault(t)
	protector := pipelinetest.NewProtector(t)
	for _, secretName := range []string{"ConnectionStrings:Admin", "../escape", ".hidden", "a//b", "/abs"} {
		_, err := New(newClient(t, vault.server.URL), protector, []string{secretName}, Options{})
		if !errors.Is(err, ErrInvalidArgument) || !errors.Is(err, pipeline.ErrInvalidArgument) {
			t.Errorf("%q: %v; want ErrInvalidArgument and pipeline.ErrInvalidArgument", secretName, err)
		}
	}
}

func TestIsValidSecretName_AcceptsPathsUpToTheLimit(t *testing.T) {
	if !IsValidSecretName(strings.Repeat("a", MaxSecretNameLength)) || IsValidSecretName(strings.Repeat("a", MaxSecretNameLength+1)) {
		t.Fatal("the limit isn't MaxSecretNameLength")
	}
	if IsValidSecretName("") {
		t.Fatal("an empty path is valid")
	}
}

func TestNew_ChecksTheClientAndOptions(t *testing.T) {
	vault := newFakeVault(t)
	client := newClient(t, vault.server.URL)
	protector := pipelinetest.NewProtector(t)
	names := []string{"item"}
	for name, create := range map[string]func() error{
		"no client":       func() error { _, err := New(nil, protector, names, Options{}); return err },
		"mount ../sys":    func() error { _, err := New(client, protector, names, Options{MountPath: "../sys"}); return err },
		"mount /secret":   func() error { _, err := New(client, protector, names, Options{MountPath: "/secret"}); return err },
		"default key a#b": func() error { _, err := New(client, protector, names, Options{DefaultKey: "a#b"}); return err },
		"KV version 3":    func() error { _, err := New(client, protector, names, Options{KVVersion: 3}); return err },
	} {
		if err := create(); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v; want ErrInvalidArgument", name, err)
		}
	}
}

func TestAClientThatDoesntVerifyTLS_IsRefused(t *testing.T) {
	vault := newFakeVault(t)
	client := newClient(t, vault.server.URL, func(c *api.Config) {
		if err := c.ConfigureTLS(&api.TLSConfig{Insecure: true}); err != nil {
			t.Fatal(err)
		}
	})
	_, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{AllowRedirects: true})
	if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "TLS certificate") {
		t.Fatalf("got %v", err)
	}
}

// readItem makes one read of "item" and returns how it failed.
func readItem(t *testing.T, client *api.Client, options Options) error {
	t.Helper()
	w, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, options)
	if err != nil {
		t.Fatal(err)
	}
	return w.PullSecrets(t.Context())
}

func TestAMountPathOrVersion1Path_ThatCouldBeVaultsOwnAPI_IsRefused_UnlessAllowed(t *testing.T) {
	vault := newFakeVault(t)
	vault.setKV1(t, "secret", "admin/sys/raw", map[string]any{"value": "s3cret"})
	client := newClient(t, vault.server.URL)
	for path, allowed := range map[string]bool{"sys": false, "admin/sys": true, "admin/Auth": true} {
		if _, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{MountPath: path}); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v; want ErrInvalidArgument", path, err)
		}
		if _, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{MountPath: path, AllowReservedMountSegments: true}); (err == nil) != allowed {
			t.Errorf("%s, allowed: %v", path, err)
		}
	}
	names := []string{"admin/sys/raw"}
	if _, err := New(client, pipelinetest.NewProtector(t), names, Options{KVVersion: V1}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("KV version 1 path: %v; want ErrInvalidArgument", err)
	}
	w, err := New(client, pipelinetest.NewProtector(t), names, Options{KVVersion: V1, AllowReservedMountSegments: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PullSecrets(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestRequireHTTPS_RefusesPlainHTTPOnLoopback(t *testing.T) {
	client := newClient(t, newFakeVault(t).server.URL)
	if _, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{RequireHTTPS: true}); !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "RequireHTTPS") {
		t.Fatalf("got %v; want ErrInvalidArgument naming the option", err)
	}
}

// remoteConn says it reaches another host.
type remoteConn struct{ net.Conn }

func (remoteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 8200}
}

// localhost resolved to loopback when New checked it, and elsewhere when the client connected: the token
// isn't sent.
func TestAPlainHTTPAddress_ThatConnectsElsewhere_IsSentNothing(t *testing.T) {
	vault := newFakeVault(t)
	client := newClient(t, vault.server.URL, func(config *api.Config) {
		config.HttpClient.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			return remoteConn{conn}, err
		}
	})
	err := readItem(t, client, Options{})
	if !errors.Is(err, ErrVault) || !strings.Contains(err.Error(), "isn't to a loopback address") {
		t.Errorf("got %v", err)
	}
	if got := vault.paths(); len(got) != 0 {
		t.Errorf("Vault was sent %q", got)
	}
}

// redirectingClient is a client for vault, a plain-http loopback listener, that follows redirects, and
// whose connections to any other address say they reach another host.
func redirectingClient(t *testing.T, vault *fakeVault, caPEM []byte) *api.Client {
	t.Helper()
	return newClient(t, vault.server.URL, func(config *api.Config) {
		config.DisableRedirects = false
		if err := ConfigureTLS(t.Context(), config, TLSOptions{CACertPEM: caPEM}); err != nil {
			t.Fatal(err)
		}
		config.HttpClient.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if address != vault.server.Listener.Addr().String() {
				conn = remoteConn{conn}
			}
			return conn, err
		}
	})
}

func TestARedirect_FromPlainHTTPOnLoopback_MayLeadToAnotherHost_OverHTTPSOnly(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	other := newFakeVault(t)
	other.setKV2(t, "secret", "item", map[string]any{"value": "followed"})
	secure, caPEM := tlsVault(t, other)

	vault := newFakeVault(t)
	vault.answer("/v1/secret/data/item", answer{http.StatusTemporaryRedirect, secure + "/v1/secret/data/item"})
	if err := readItem(t, redirectingClient(t, vault, caPEM), Options{AllowRedirects: true}); err != nil {
		t.Errorf("https: %v", err)
	}
	if got := other.allRequests(); len(got) != 1 || got[0].token != testToken {
		t.Errorf("https: requests %+v", got)
	}

	vault = newFakeVault(t)
	vault.answer("/v1/secret/data/item", answer{http.StatusTemporaryRedirect, other.server.URL + "/v1/secret/data/item"})
	err := readItem(t, redirectingClient(t, vault, caPEM), Options{AllowRedirects: true})
	if !errors.Is(err, ErrVault) || !strings.Contains(err.Error(), "isn't to a loopback address") {
		t.Errorf("plain http: %v", err)
	}
	if got := other.allRequests(); len(got) != 1 {
		t.Errorf("plain http: requests %+v", got)
	}
}

// A redirect may lead a plain-http client to an https address, whose certificate it then verifies.
func TestAPlainHTTPClientThatFollowsRedirects_IsHeldToTheEnvironmentRootsRule(t *testing.T) {
	unsetVaultTLSEnvironment(t)
	following := func(config *api.Config) { config.DisableRedirects = false }
	vault := newFakeVault(t)
	vault.setKV2(t, "secret", "item", map[string]any{"value": "v"})
	t.Setenv("SSL_CERT_FILE", "/ca.pem")
	if _, err := New(newClient(t, vault.server.URL, following), pipelinetest.NewProtector(t), []string{"item"}, Options{AllowRedirects: true}); !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "SSL_CERT_FILE") {
		t.Errorf("got %v; want ErrInvalidArgument naming the variable", err)
	}
	if err := readItem(t, newClient(t, vault.server.URL), Options{AllowRedirects: true}); err != nil {
		t.Errorf("a client that follows none: %v", err)
	}
}

func TestVaultsErrorText_IsEscaped_AndCut(t *testing.T) {
	vault := newFakeVault(t)
	vault.answer("/v1/secret/data/item", answer{http.StatusForbidden, `{"errors":["denied\nlevel=ERROR forged \u001b[2J` + strings.Repeat("x", 50_000) + `"]}`})
	err := readItem(t, newClient(t, vault.server.URL), Options{})
	if err == nil || strings.ContainsAny(err.Error(), "\n\x1b") || !strings.Contains(err.Error(), "denied") || len(err.Error()) > 2000 {
		t.Errorf("got %.300q", err)
	}
}

func TestAnUnprintableMountPath_IsEscapedInTheError(t *testing.T) {
	client := newClient(t, newFakeVault(t).server.URL)
	_, err := New(client, pipelinetest.NewProtector(t), []string{"item"}, Options{MountPath: "a\nlevel=ERROR"})
	if !errors.Is(err, ErrInvalidArgument) || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `a\nlevel=ERROR`) {
		t.Fatalf("got %q; want ErrInvalidArgument naming the path escaped", err)
	}
}
