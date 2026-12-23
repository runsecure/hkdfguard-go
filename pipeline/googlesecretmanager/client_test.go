package googlesecretmanager

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"strings"
	"sync"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/option"

	"github.com/runsecure/hkdfguard-go/pipeline/internal/pipelinetest"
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

// The SDK's debug log carries response bodies - the secret's payload. A logger among the client
// options, and GOOGLE_SDK_GO_LOGGING_LEVEL=debug, must both be overridden.
func TestNew_NeverLetsTheSDKLogThePayload_WhateverLoggerOrEnvironmentIsGiven(t *testing.T) {
	t.Setenv("GOOGLE_SDK_GO_LOGGING_LEVEL", "debug")
	fake := newFakeSecretManager().serve(t)
	fake.setString("Logged", loggedSecret)

	for transport, rest := range map[string]bool{"gRPC": false, "REST": true} {
		t.Run(transport, func(t *testing.T) {
			endpoint := fake.grpcOptions()
			newClient := secretmanager.NewClient
			if rest {
				endpoint = fake.restOptions()
				newClient = secretmanager.NewRESTClient
			}

			// The control: a client the application made with the debug logger logs the payload, so
			// the test can see a leak.
			var direct syncBuffer
			client, err := newClient(t.Context(), append(endpoint, option.WithLogger(debugLogger(&direct)))...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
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
			w, err := New(t.Context(), testProjectID, pipelinetest.NewProtector(t), []string{"Logged"}, Options{
				ClientOptions: append(endpoint, option.WithLogger(debugLogger(&throughNew))), REST: rest,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = w.Close() })
			if err := w.PullSecrets(t.Context()); err != nil {
				t.Fatal(err)
			}
			if log := throughNew.String(); log != "" {
				t.Errorf("the SDK logged through New's client:\n%s", log)
			}
		})
	}
}

func TestNew_FailsWithTheSDKsError_WhenTheClientCantBeMade(t *testing.T) {
	_, err := New(t.Context(), testProjectID, pipelinetest.NewProtector(t), []string{"item"}, Options{
		ClientOptions: []option.ClientOption{option.WithCredentialsFile(t.TempDir() + "/missing.json")},
	})
	if err == nil {
		t.Fatal("made a writer without a client")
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
	w := newWriter(t, client, pipelinetest.NewProtector(t), "item")
	for range 2 {
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if client.closes != 1 {
		t.Errorf("closed %d times; want 1", client.closes)
	}
}
