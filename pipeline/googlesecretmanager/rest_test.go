package googlesecretmanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2/apierror"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/runsecure/hkdfguard-go/internal/gsmcheck"
	"github.com/runsecure/hkdfguard-go/pipeline/internal/pipelinetest"
)

// The REST client New makes: the SDK's own, but for the limit on each answer.

// readItem is what reading a secret through New fails with.
func readItem(t *testing.T, options Options) error {
	t.Helper()
	w, err := New(t.Context(), testProjectID, pipelinetest.NewProtector(t), []string{"item"}, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w.PullSecrets(t.Context())
}

// The SDK reads a REST answer whole: New's client stops, and still reports an error's status.
func TestOverREST_AnOversizedAnswer_IsRefused(t *testing.T) {
	for code, check := range map[int]func(error) bool{
		http.StatusOK:        func(err error) bool { return errors.Is(err, gsmcheck.ErrResponseTooLarge) },
		http.StatusForbidden: func(err error) bool { return status.Code(err) == codes.PermissionDenied },
	} {
		var sent atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			for chunk := bytes.Repeat([]byte(" "), 64*1024); sent.Load() < 256<<20; sent.Add(int64(len(chunk))) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}))
		t.Cleanup(server.Close)
		own := &http.Client{}
		for name, options := range map[string][]option.ClientOption{
			"the SDK's HTTP client":         {option.WithoutAuthentication()},
			"the application's HTTP client": {option.WithHTTPClient(own)},
		} {
			sent.Store(0)
			err := readItem(t, Options{ClientOptions: append(options, option.WithEndpoint(server.URL)), REST: true})
			if err == nil || !check(err) || len(err.Error()) > 2*gsmcheck.MaxErrorBytes {
				t.Errorf("%d, %s: got %.300v", code, name, err)
			}
			if got := sent.Load(); got > 64<<20 {
				t.Errorf("%d, %s: %d MiB of the answer were read", code, name, got>>20)
			}
		}
		if own.Transport != nil {
			t.Error("the application's HTTP client was changed")
		}
	}
}

// newRESTClient repeats the SDK's default options, which the SDK doesn't export: this fails if they
// come to differ in what a request shows.
func TestNewRESTClient_SendsWhatTheSDKsOwnDoes(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			// The token is the assertion it was asked for with, so that the request shows its claims.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": r.FormValue("assertion"), "token_type": "Bearer", "expires_in": 3600})
			return
		}
		seen <- r.Header.Clone()
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	account, err := json.Marshal(map[string]string{
		"type": "service_account", "project_id": testProjectID, "private_key_id": "1", "client_email": "test@example.invalid", "client_id": "1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": server.URL + "/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	accountOption := option.WithAuthCredentialsJSON(option.ServiceAccount, account)
	for name, options := range map[string][]option.ClientOption{
		"a service account": {accountOption, option.WithQuotaProject("billed"), option.WithRequestReason("why"), option.WithUserAgent("agent")},
		"scopes":            {accountOption, option.WithScopes("https://www.googleapis.com/auth/other")},
		"an API key":        {option.WithAPIKey("key")},
		"no authentication": {option.WithoutAuthentication()},
	} {
		headers := map[bool]http.Header{}
		for _, ours := range []bool{false, true} {
			client := restClientOf(t, ours, append(options, option.WithEndpoint(server.URL)))
			if err := access(client); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("%s: got %v", name, err)
			}
			headers[ours] = <-seen
		}
		for header := range headers[false] {
			want, got := headers[false].Get(header), headers[true].Get(header)
			if header == "Authorization" {
				want, got = tokenClaims(t, want), tokenClaims(t, got)
			}
			if header != "Traceparent" && want != got {
				t.Errorf("%s: %s is %q; the SDK's own sends %q", name, header, got, want)
			}
		}
		if len(headers[true]) != len(headers[false]) {
			t.Errorf("%s: sent %v; the SDK's own sends %v", name, headers[true], headers[false])
		}
	}
}

// Nothing is sent: http.DefaultTransport, which the SDK copies, is replaced by one that only notes where
// it was asked to connect.
func TestNewRESTClient_ReachesTheSDKsDefaultEndpoint(t *testing.T) {
	dialed := make(chan string, 1)
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = &http.Transport{DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
		dialed <- address
		return nil, errors.New("not connecting")
	}}
	for name, options := range map[string][]option.ClientOption{
		"by default":        {option.WithoutAuthentication()},
		"another universe":  {option.WithoutAuthentication(), option.WithUniverseDomain("example.invalid")},
		"a host of its own": {option.WithoutAuthentication(), option.WithEndpoint("private.example.invalid:8443")},
		"a URL of its own":  {option.WithoutAuthentication(), option.WithEndpoint("https://private.example.invalid")},
	} {
		addresses := map[bool]string{}
		for _, ours := range []bool{false, true} {
			if err := access(restClientOf(t, ours, options)); err == nil {
				t.Fatal("connected")
			}
			addresses[ours] = <-dialed
		}
		if addresses[true] != addresses[false] || strings.Contains(name, "default") && addresses[true] != "secretmanager.googleapis.com:443" {
			t.Errorf("%s: connects to %q; the SDK's own to %q", name, addresses[true], addresses[false])
		}
	}
}

// restClientOf is newClient's REST client, or the SDK's own.
func restClientOf(t *testing.T, ours bool, options []option.ClientOption) *secretmanager.Client {
	t.Helper()
	var client *secretmanager.Client
	var err error
	if ours {
		client, err = newClient(t.Context(), true, options)
	} else {
		client, err = secretmanager.NewRESTClient(t.Context(), options...)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func access(client *secretmanager.Client) error {
	_, err := client.AccessSecretVersion(context.Background(), &secretmanagerpb.AccessSecretVersionRequest{
		Name: "projects/" + testProjectID + "/secrets/item/versions/latest",
	})
	return err
}

// tokenClaims is what a JWT claims, but for when.
func tokenClaims(t *testing.T, authorization string) string {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(authorization, "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", authorization)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err != nil {
		t.Fatal(err)
	}
	delete(claims, "iat")
	delete(claims, "exp")
	kept, _ := json.Marshal(claims)
	return string(kept)
}

// The SDK's error quotes Google's message, and a body that isn't Google's whole.
func TestTheServicesErrorText_IsEscaped_AndCut(t *testing.T) {
	const forged = "denied\nlevel=ERROR forged \x1b[2J"
	fake := newFakeSecretManager().serve(t)
	fake.fail(status.Error(codes.PermissionDenied, forged+strings.Repeat("x", 10_000)))
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(forged + strings.Repeat("x", 10_000)))
	}))
	t.Cleanup(page.Close)
	for name, options := range map[string]Options{
		"gRPC":           {ClientOptions: fake.grpcOptions()},
		"REST":           {ClientOptions: fake.restOptions(), REST: true},
		"REST, not JSON": {ClientOptions: []option.ClientOption{option.WithEndpoint(page.URL), option.WithoutAuthentication()}, REST: true},
	} {
		err := readItem(t, options)
		if err == nil || strings.ContainsAny(err.Error(), "\n\x1b") || !strings.Contains(err.Error(), "denied") || len(err.Error()) > 3000 {
			t.Errorf("%s: got %.300q", name, err)
		}
		if refused := (*apierror.APIError)(nil); !errors.As(err, &refused) || status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: got %T; want it to wrap the client's error", name, err)
		}
	}
}
