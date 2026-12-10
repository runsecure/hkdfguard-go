package cache

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type ctx = context.Context

func cacheWith(t *testing.T, values map[string]string) *Cache {
	t.Helper()
	c := newCache(t)
	for name, value := range values {
		mustAdd(t, c, name, value)
	}
	return c
}

func TestCollection_Add_ChainsAndAppends(t *testing.T) {
	collection := NewCollection()
	first, second := newCache(t), newCache(t)

	if collection.Add(first).Add(second) != collection {
		t.Error("Add did not return the collection")
	}
	if len(collection.sources) != 2 || collection.sources[0] != first || collection.sources[1] != second {
		t.Error("sources not appended in order")
	}
}

func TestCollection_WithNoSources_HasNothing(t *testing.T) {
	collection := NewCollection()

	if n, err := collection.Decrypt(bg, "item", make([]byte, 8)); n != 0 || err != nil {
		t.Errorf("Decrypt = %d, %v", n, err)
	}
	if _, ok, err := collection.MaxDecryptedLength(bg, "item"); ok || err != nil {
		t.Errorf("MaxDecryptedLength ok = %v, %v", ok, err)
	}
}

func TestCollection_TheFirstSourceWithTheName_Wins_AndLaterOnesAreFallbacks(t *testing.T) {
	first := cacheWith(t, map[string]string{"shared": "from first", "only-first": "first only"})
	second := cacheWith(t, map[string]string{"shared": "from second", "only-second": "second only"})
	collection := NewCollection(first, second)

	cases := map[string]string{"shared": "from first", "only-first": "first only", "only-second": "second only"}
	for name, want := range cases {
		if got, ok := get(t, collection, name); !ok || got != want {
			t.Errorf("%s = %q, %v", name, got, ok)
		}
	}
	if _, ok := get(t, collection, "nowhere"); ok {
		t.Error("a name no source has was found")
	}
}

func TestCollection_MixesWritableAndPullThroughSources(t *testing.T) {
	local := cacheWith(t, map[string]string{"local": "added here"})
	remote := newReadOnly(t, &fakeSource{values: map[string]string{"remote": "from the store"}})
	collection := NewCollection(local, remote)

	if got, _ := get(t, collection, "local"); got != "added here" {
		t.Errorf("local = %q", got)
	}
	if got, _ := get(t, collection, "remote"); got != "from the store" {
		t.Errorf("remote = %q", got)
	}
}

func TestCollection_ASourceError_StopsTheSearch_AndIsReturned(t *testing.T) {
	unreachable := errors.New("store unreachable")
	collection := NewCollection(newReadOnly(t, &fakeSource{err: unreachable}), cacheWith(t, map[string]string{"item": "value"}))

	if _, err := collection.Decrypt(bg, "item", make([]byte, 64)); !errors.Is(err, unreachable) {
		t.Errorf("Decrypt: %v", err)
	}
	if _, _, err := collection.MaxDecryptedLength(bg, "item"); !errors.Is(err, unreachable) {
		t.Errorf("MaxDecryptedLength: %v", err)
	}
}

func TestCollection_WithSensitiveLoggingEnabled_StillWorks(t *testing.T) {
	withSensitiveLogging(t)
	collection := NewCollection(cacheWith(t, map[string]string{"item": "value"}))

	if got, _ := get(t, collection, "item"); got != "value" {
		t.Errorf("got %q", got)
	}
}

func TestEveryCache_SatisfiesItsInterface(t *testing.T) {
	var _ hkdfguard.ProtectedCache = newCache(t)
	var _ hkdfguard.ProtectedReadOnlyCache = newReadOnly(t, &fakeSource{})
	var _ hkdfguard.ProtectedReadOnlyCache = NewCollection()
}

// spanText is everything the spans recorded so far say in words: each status description, and
// each string attribute of each event (an exception's message among them).
func spanText(recorder *tracetest.SpanRecorder) string {
	var text strings.Builder
	for _, span := range recorder.Ended() {
		text.WriteString(span.Status().Description + "\n")
		for _, event := range span.Events() {
			for _, attr := range event.Attributes {
				text.WriteString(attr.Value.Emit() + "\n")
			}
		}
	}
	return text.String()
}

func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		otel.SetTracerProvider(previous)
		_ = provider.Shutdown(bg)
	})
	return recorder
}

func TestCollection_AFailedLookup_IsRecordedWithoutTheNamesItsSourceDerived_UnlessSensitiveLoggingIsOn(t *testing.T) {
	// As a secret store's own errors do: quote the secret it was asked for - never the
	// "secret#key" name the collection was asked for - and the request URL holding it.
	failing := storeFunc(func(_ context.Context, name string, _ *SecretSink) error {
		return fmt.Errorf("couldn't read '%s': GET https://store/v1/%s-AbCdEf: 503", name, name)
	})
	for _, sensitive := range []bool{false, true} {
		original := diagnostics.Cache.SensitiveLoggingEnabled()
		diagnostics.Cache.SetSensitiveLogging(sensitive)
		recorder := recordSpans(t)
		remote, err := NewRemote(newRingOnly(t), failing, RemoteOptions{Matching: Exact})
		if err != nil {
			t.Fatal(err)
		}
		collection := NewCollection(newCache(t), remote)

		_, err = collection.Decrypt(bg, "prod/Db#Api-Key", make([]byte, 8))
		diagnostics.Cache.SetSensitiveLogging(original)

		if err == nil || !strings.Contains(err.Error(), "prod/Db") {
			t.Fatalf("the caller's error should still name the secret: %v", err)
		}
		recorded := spanText(recorder)
		if !strings.Contains(recorded, "503") {
			t.Fatalf("sensitive=%v: no span recorded the failure: %q", sensitive, recorded)
		}
		if named := strings.Contains(strings.ToLower(recorded), "prod/db"); named != sensitive {
			t.Errorf("sensitive=%v: spans recorded %q", sensitive, recorded)
		}
	}
}

func TestRemoteCache_LoggedNames_AreTheNameItsSecretAndItsKey(t *testing.T) {
	remote, err := NewRemote(newRingOnly(t), &fakeSecrets{}, RemoteOptions{Matching: Exact, DefaultKey: "value"})
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string][]string{
		"prod/Db#Api-Key": {"prod/Db#Api-Key", "prod/Db", "Api-Key"},
		"prod/Db":         {"prod/Db", "value"},
	} {
		got := remote.LoggedNames(name)
		for _, expected := range want {
			if !slices.Contains(got, expected) {
				t.Errorf("%s: %q lacks %q", name, got, expected)
			}
		}
	}

	// A collection passes on what its sources say.
	if got := NewCollection(newCache(t), remote).LoggedNames("prod/Db#Api-Key"); !slices.Contains(got, "prod/Db") || !slices.Contains(got, "Api-Key") {
		t.Errorf("collection: %q", got)
	}
}
