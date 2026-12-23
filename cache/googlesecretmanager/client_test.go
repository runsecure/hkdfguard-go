package googlesecretmanager

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/option"

	"github.com/runsecure/hkdfguard-go"
)

// The client New makes: its own, built from Options.ClientOptions, with the SDK's debug log off.

const loggedSecret = "the-payload-that-must-never-be-logged"

// syncBuffer is a bytes.Buffer safe for the SDK's logger, which may write from other goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// holdsSecret reports whether log holds loggedSecret, as text or in base64 (as the SDK logs bytes).
func holdsSecret(log string) bool {
	return strings.Contains(log, loggedSecret) ||
		strings.Contains(log, base64.StdEncoding.EncodeToString([]byte(loggedSecret))) ||
		strings.Contains(log, base64.URLEncoding.EncodeToString([]byte(loggedSecret)))
}

func debugLogger(w *syncBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestNew_MakesItsOwnClient_OverGRPCAndREST_FromTheClientOptions(t *testing.T) {
	fake := newFakeSecretManager().serve(t)
	fake.setString("App-Credentials", keyValueSecret)
	for transport, options := range map[string]Options{
		"gRPC": {ClientOptions: fake.grpcOptions()},
		"REST": {ClientOptions: fake.restOptions(), REST: true},
	} {
		t.Run(transport, func(t *testing.T) {
			c, err := New(t.Context(), testProjectID, newRing(t), options)
			if err != nil {
				t.Fatal(err)
			}
			if got := decryptString(t, c, "App-Credentials#service-credential-3"); got != "This is my third credential" {
				t.Errorf("got %q", got)
			}
			if got := decryptString(t, c, "Missing"); got != "" {
				t.Errorf("missing: got %q", got)
			}
			if err := c.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
			if _, err := c.Decrypt(t.Context(), "App-Credentials", make([]byte, 1024)); !errors.Is(err, hkdfguard.ErrClosed) {
				t.Errorf("after close: got %v; want ErrClosed", err)
			}
		})
	}
}

// The SDK's debug log carries response bodies - the secret's payload. A logger among the client
// options, and GOOGLE_SDK_GO_LOGGING_LEVEL=debug, must both be overridden.
func TestNew_NeverLetsTheSDKLogThePayload_WhateverLoggerOrEnvironmentIsGiven(t *testing.T) {
	t.Setenv("GOOGLE_SDK_GO_LOGGING_LEVEL", "debug")
	fake := newFakeSecretManager().serve(t)
	fake.setString("Logged", loggedSecret)

	for transport, rest := range map[string]bool{"gRPC": false, "REST": true} {
		t.Run(transport, func(t *testing.T) {
			endpoint := fake.grpcOptions()
			if rest {
				endpoint = fake.restOptions()
			}

			// The control: a client made directly with the debug logger logs the payload, so the
			// test can see a leak.
			var direct syncBuffer
			client, err := newClientWithoutOverride(t, rest, append(endpoint, option.WithLogger(debugLogger(&direct))))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.AccessSecretVersion(t.Context(), &secretmanagerpb.AccessSecretVersionRequest{
				Name: "projects/" + testProjectID + "/secrets/Logged/versions/latest",
			}); err != nil {
				t.Fatal(err)
			}
			if !holdsSecret(direct.String()) {
				t.Fatalf("the control client logged no payload, so this test can't detect a leak; log:\n%s", direct.String())
			}

			// Through New, with the same logger among the options: nothing reaches it.
			var throughNew syncBuffer
			c, err := New(t.Context(), testProjectID, newRing(t), Options{
				ClientOptions: append(endpoint, option.WithLogger(debugLogger(&throughNew))), REST: rest,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			if got := decryptString(t, c, "Logged"); got != loggedSecret {
				t.Fatalf("got %q", got)
			}
			if log := throughNew.String(); log != "" {
				t.Errorf("the SDK logged through New's client:\n%s", log)
			}
		})
	}
}

// newClientWithoutOverride is a client made as an application would make one itself, without the
// discarding logger New adds.
func newClientWithoutOverride(t *testing.T, rest bool, options []option.ClientOption) (*secretmanager.Client, error) {
	t.Helper()
	newClient := secretmanager.NewClient
	if rest {
		newClient = secretmanager.NewRESTClient
	}
	client, err := newClient(t.Context(), options...)
	if err == nil {
		t.Cleanup(func() { _ = client.Close() })
	}
	return client, err
}

func TestNew_ChecksItsArguments_BeforeMakingAClient(t *testing.T) {
	// No endpoint or credentials: a client made here would fail or reach Google; the arguments are
	// refused first.
	ring := newRing(t)
	if _, err := New(t.Context(), testProjectID, nil, Options{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("no ring: got %v; want ErrInvalidArgument", err)
	}
	if _, err := New(t.Context(), "p/secrets/other", ring, Options{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a path: got %v; want ErrInvalidArgument", err)
	}
}

func TestNew_FailsWithTheSDKsError_WhenTheClientCantBeMade(t *testing.T) {
	_, err := New(t.Context(), testProjectID, newRing(t), Options{
		ClientOptions: []option.ClientOption{option.WithCredentialsFile(t.TempDir() + "/missing.json")},
	})
	if err == nil {
		t.Fatal("made a cache without a client")
	}
}

// closingClient is a secretClient that is an io.Closer, counting its closes.
type closingClient struct {
	*stubClient
	closes int
}

func (c *closingClient) Close() error { c.closes++; return nil }

func TestClose_ClosesTheClientOnce(t *testing.T) {
	client := &closingClient{stubClient: &stubClient{fake: newFakeSecretManager()}}
	c := newCacheOver(t, client, Options{})
	for range 2 {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if client.closes != 1 {
		t.Errorf("closed %d times; want 1", client.closes)
	}
}
