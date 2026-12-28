package configurationresolver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/diagnostics"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func newCollection(t *testing.T, options ResolvingOptions) *ResolvingProtectedCacheCollection {
	t.Helper()
	collection, err := NewResolvingProtectedCacheCollection(newRing(t), options)
	if err != nil {
		t.Fatal(err)
	}
	return collection
}

// newConnCollection returns a collection over one source holding the template "conn" and the two
// values it names.
func newConnCollection(t *testing.T) (*ResolvingProtectedCacheCollection, *plainSource) {
	t.Helper()
	source := newPlainSource(
		"conn", "Host=${host};Password=${password}",
		"host", "db.internal",
		"password", "s3cret")
	return newCollection(t, ResolvingOptions{}).AddTemplateSource(source), source
}

func wantConfigurationKeyError(t *testing.T, err error, code ConfigurationKeyErrorCode) {
	t.Helper()
	var keyErr *ConfigurationKeyError
	if !errors.As(err, &keyErr) || keyErr.Code != code {
		t.Fatalf("err = %v, want a ConfigurationKeyError with %v", err, code)
	}
}

func TestCollection_Template_IsResolvedFromTheSources_AndCached(t *testing.T) {
	collection, source := newConnCollection(t)

	for range 2 {
		if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=s3cret" {
			t.Errorf("conn = %q", got)
		}
	}

	// Read and resolved once; every later lookup decrypts the kept result.
	if source.decryptCount("conn") != 1 || source.decryptCount("password") != 1 {
		t.Errorf("conn read %d times, password %d times", source.decryptCount("conn"), source.decryptCount("password"))
	}
}

func TestCollection_Template_IsResolvedByAFirstDecrypt_WithoutSizingFirst(t *testing.T) {
	collection, _ := newConnCollection(t)

	result := make([]byte, 64)
	n, err := collection.Decrypt(bg, "conn", result)
	if err != nil || string(result[:n]) != "Host=db.internal;Password=s3cret" {
		t.Errorf("Decrypt = %q, %v", result[:n], err)
	}
}

func TestCollection_ResolvedValue_IsKeptEncrypted_NotAsTheSourcesValues(t *testing.T) {
	collection, _ := newConnCollection(t)

	maxLength, ok, err := collection.MaxDecryptedLength(bg, "conn")

	// An AEAD bound: longer than the 32-byte resolved value it encloses.
	if err != nil || !ok || maxLength <= len("Host=db.internal;Password=s3cret") {
		t.Errorf("MaxDecryptedLength = %d, %v, %v", maxLength, ok, err)
	}
}

func TestCollection_ValueWithoutItems_IsAnsweredByItsSource_WhichIsRemembered(t *testing.T) {
	collection, source := newConnCollection(t)

	for range 2 {
		if got := decryptString(t, collection, "password"); got != "s3cret" {
			t.Errorf("password = %q", got)
		}
	}

	// One search through the sources, then only the lookups the remembered source answers.
	if source.lengthLookupCount("password") != 3 || source.decryptCount("password") != 3 {
		t.Errorf("%d length lookups, %d decrypts; want 3 and 3", source.lengthLookupCount("password"), source.decryptCount("password"))
	}
}

func TestCollection_MissingName_IsReportedMissing(t *testing.T) {
	collection, _ := newConnCollection(t)

	if n, err := collection.Decrypt(bg, "absent", make([]byte, 16)); n != 0 || err != nil {
		t.Errorf("Decrypt = %d, %v", n, err)
	}
	if maxLength, ok, err := collection.MaxDecryptedLength(bg, "absent"); maxLength != 0 || ok || err != nil {
		t.Errorf("MaxDecryptedLength = %d, %v, %v", maxLength, ok, err)
	}
}

func TestCollection_Sources_AreCheckedInOrder_ForNamesAndItems(t *testing.T) {
	first := newPlainSource("conn", "${password}", "password", "first")
	second := newPlainSource("conn", "ignored", "password", "second", "only-second", "${password}")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(first).AddTemplateSource(second)

	if got := decryptString(t, collection, "conn"); got != "first" {
		t.Errorf("conn = %q", got)
	}
	if got := decryptString(t, collection, "only-second"); got != "first" {
		t.Errorf("only-second = %q", got)
	}
	if second.decryptCount("conn") != 0 {
		t.Error("the second source was read for a name the first holds")
	}
}

func TestCollection_ValueProviders_SupplyItemsAfterTheSources_GrowingTheBufferWhenNeeded(t *testing.T) {
	large := strings.Repeat("x", 5000)
	source := newPlainSource("conn", "Host=${host};Blob=${blob}", "host", "from-source")
	collection := newCollection(t, ResolvingOptions{}).
		AddTemplateSource(source).
		AddValueProvider(newSettingsProvider("host", "ignored", "blob", large))

	if got := decryptString(t, collection, "conn"); got != "Host=from-source;Blob="+large {
		t.Errorf("conn = %.40q... (%d bytes)", got, len(got))
	}
}

func TestCollection_ValueProviders_AreNotAnsweredByNameOnTheirOwn(t *testing.T) {
	collection := newCollection(t, ResolvingOptions{}).AddValueProvider(newSettingsProvider("host", "db"))

	if _, ok, err := collection.MaxDecryptedLength(bg, "host"); ok || err != nil {
		t.Errorf("MaxDecryptedLength(host) = %v, %v", ok, err)
	}
}

func TestCollection_ResolvedValueLongerThanMaxResolvedLength_Fails(t *testing.T) {
	collection := newCollection(t, ResolvingOptions{MaxResolvedLength: 16}).
		AddTemplateSource(newPlainSource("conn", "${blob}")).
		AddValueProvider(newSettingsProvider("blob", strings.Repeat("x", 17)))

	_, err := collection.Decrypt(bg, "conn", make([]byte, 64))

	if !errors.Is(err, ErrResolvedValueTooLong) {
		t.Errorf("err = %v, want ErrResolvedValueTooLong", err)
	}
	if errors.Is(err, ErrDestinationTooSmall) {
		t.Error("the caller's result is reported too small")
	}
}

func TestCollection_Options_DefaultAndRejectInvalidValues(t *testing.T) {
	ring := newRing(t)
	collection, err := NewResolvingProtectedCacheCollection(ring, ResolvingOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if collection.MaxResolvedLength() != DefaultMaxResolvedLength {
		t.Errorf("MaxResolvedLength = %d", collection.MaxResolvedLength())
	}
	if token := collection.Token(); token.StartSequence() != "${" || token.EndSequence() != "}" || token.EscapeSequence() != "$" {
		t.Errorf("Token = %+v, want the default token", token)
	}
	if _, err := NewResolvingProtectedCacheCollection(ring, ResolvingOptions{MaxResolvedLength: -1}); err == nil {
		t.Error("a negative MaxResolvedLength was accepted")
	}
	if _, err := NewResolvingProtectedCacheCollection(nil, ResolvingOptions{}); err == nil {
		t.Error("a nil ring was accepted")
	}
}

func TestCollection_CustomToken_MarksItems(t *testing.T) {
	token, err := NewConfigurationItemToken("{{", "}}", "")
	if err != nil {
		t.Fatal(err)
	}
	source := newPlainSource("conn", "Host={{host}};Literal=${host}", "host", "db")
	collection := newCollection(t, ResolvingOptions{Token: token}).AddTemplateSource(source)

	if got := decryptString(t, collection, "conn"); got != "Host=db;Literal=${host}" {
		t.Errorf("conn = %q", got)
	}
}

func TestCollection_TemplateNamingAMissingValue_Fails(t *testing.T) {
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(newPlainSource("conn", "${absent}"))

	_, err := collection.Decrypt(bg, "conn", make([]byte, 64))
	wantConfigurationKeyError(t, err, KeyNotFound)

	_, _, err = collection.MaxDecryptedLength(bg, "conn")
	wantConfigurationKeyError(t, err, KeyNotFound)
}

func TestCollection_TemplateResolvingToNothing_IsReportedMissing(t *testing.T) {
	collection := newCollection(t, ResolvingOptions{}).
		AddTemplateSource(newPlainSource("conn", "${empty}")).
		AddValueProvider(newSettingsProvider("empty", ""))

	if _, ok, err := collection.MaxDecryptedLength(bg, "conn"); ok || err != nil {
		t.Errorf("MaxDecryptedLength = %v, %v", ok, err)
	}
	if n, err := collection.Decrypt(bg, "conn", make([]byte, 16)); n != 0 || err != nil {
		t.Errorf("Decrypt = %d, %v", n, err)
	}
}

func TestCollection_ASourceError_FailsTheLookup(t *testing.T) {
	refused := errors.New("access denied")
	collection := newCollection(t, ResolvingOptions{}).
		AddTemplateSource(newPlainSource("conn", "${remote}")).
		AddTemplateSource(failingSource{err: refused})

	if _, err := collection.Decrypt(bg, "conn", make([]byte, 64)); !errors.Is(err, refused) {
		t.Errorf("Decrypt err = %v", err)
	}
	if _, _, err := collection.MaxDecryptedLength(bg, "absent"); !errors.Is(err, refused) {
		t.Errorf("MaxDecryptedLength err = %v", err)
	}
}

func TestCollection_ResolvedValue_IsKeptUntilInvalidated(t *testing.T) {
	collection, source := newConnCollection(t)
	if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=s3cret" {
		t.Fatalf("conn = %q", got)
	}

	source.set("password", "rotated")
	if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=s3cret" {
		t.Errorf("before Invalidate, conn = %q", got)
	}

	if !collection.Invalidate("conn") {
		t.Error("Invalidate(conn) = false")
	}
	if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=rotated" {
		t.Errorf("after Invalidate, conn = %q", got)
	}
	if collection.Invalidate("never-looked-up") {
		t.Error("Invalidate(never-looked-up) = true")
	}
}

func TestCollection_LookupAfterTheTemplateWasInvalidated_ResolvesAgain(t *testing.T) {
	collection, source := newConnCollection(t)
	if _, ok, err := collection.MaxDecryptedLength(bg, "conn"); !ok || err != nil {
		t.Fatalf("MaxDecryptedLength = %v, %v", ok, err)
	}

	source.set("password", "rotated")
	collection.Invalidate("conn")

	result := make([]byte, 64)
	n, err := collection.Decrypt(bg, "conn", result)
	if err != nil || string(result[:n]) != "Host=db.internal;Password=rotated" {
		t.Errorf("Decrypt = %q, %v", result[:n], err)
	}
}

func TestCollection_Invalidate_ForgetsWhichSourceHoldsAPlainValue(t *testing.T) {
	first := newPlainSource()
	second := newPlainSource("password", "second")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(first).AddTemplateSource(second)
	if got := decryptString(t, collection, "password"); got != "second" {
		t.Fatalf("password = %q", got)
	}

	first.set("password", "first")
	if got := decryptString(t, collection, "password"); got != "second" {
		t.Errorf("before Invalidate, password = %q", got)
	}

	if !collection.Invalidate("password") {
		t.Error("Invalidate(password) = false")
	}
	if got := decryptString(t, collection, "password"); got != "first" {
		t.Errorf("after Invalidate, password = %q", got)
	}
}

// spelling is name in its i-th ASCII-case spelling: bit j of i upper-cases letter j.
func spelling(name string, i int) string {
	spelled := []byte(name)
	for j := range spelled {
		if i>>j&1 != 0 {
			spelled[j] -= 'a' - 'A'
		}
	}
	return string(spelled)
}

func TestCollection_Invalidate_ForgetsEverySpellingOfTheName(t *testing.T) {
	source := newPlainSource("conn", "${password}", "Conn", "${password}", "CONN", "${password}", "conns", "${password}",
		"password", "s3cret", "Host", "db")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(source)
	for _, name := range []string{"conn", "Conn", "CONN", "conns", "Host"} {
		decryptString(t, collection, name)
	}

	source.set("password", "rotated")
	if !collection.Invalidate("cOnN") {
		t.Error("Invalidate(cOnN) = false")
	}
	for _, name := range []string{"conn", "Conn", "CONN"} {
		if got := decryptString(t, collection, name); got != "rotated" {
			t.Errorf("after Invalidate, %s = %q", name, got)
		}
	}
	if got := decryptString(t, collection, "conns"); got != "s3cret" {
		t.Errorf("conns = %q, but it wasn't invalidated", got)
	}
	if !collection.Invalidate("HOST") || collection.Invalidate("HOST") {
		t.Error("Invalidate(HOST) didn't forget Host once")
	}
}

// Security review P-10: one value can't be cached once for every way of writing its name.
func TestCollection_SpellingsOfOneName_AreKeptUpToALimit_TheOldestForgottenFirst(t *testing.T) {
	source := newPlainSource("value", "v")
	for i := range MaxCachedSpellings + 1 {
		source.set(spelling("template", i), "${value}")
		source.set(spelling("literal", i), "x")
	}
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(source)
	decrypt := func(name string) {
		t.Helper()
		if n, err := collection.Decrypt(bg, name, make([]byte, 16)); n != 1 || err != nil {
			t.Fatalf("Decrypt(%s) = %d, %v", name, n, err)
		}
	}
	for i := range MaxCachedSpellings + 1 {
		decrypt(spelling("template", i))
		decrypt(spelling("literal", i))
	}

	for i := MaxCachedSpellings; i >= 0; i-- {
		want := 1
		if i == 0 {
			want = 2 // forgotten when the last was remembered
		}
		decrypt(spelling("template", i))
		if got := source.decryptCount(spelling("template", i)); got != want {
			t.Errorf("template spelling %d read %d times, want %d", i, got, want)
		}
		decrypt(spelling("literal", i))
		if got := source.lengthLookupCount(spelling("literal", i)); got != want {
			t.Errorf("literal spelling %d looked for %d times, want %d", i, got, want)
		}
	}
}

func TestCollection_Clear_ForgetsEverything(t *testing.T) {
	collection, source := newConnCollection(t)
	decryptString(t, collection, "conn")
	decryptString(t, collection, "host")

	source.set("host", "db2")
	source.set("password", "rotated")
	collection.Clear()

	if got := decryptString(t, collection, "conn"); got != "Host=db2;Password=rotated" {
		t.Errorf("conn = %q", got)
	}
	if got := decryptString(t, collection, "host"); got != "db2" {
		t.Errorf("host = %q", got)
	}
}

func TestCollection_InvalidateDuringAResolve_KeepsItsResultOutOfTheCache(t *testing.T) {
	collection, source := newConnCollection(t)
	source.onFirstDecrypt("password", func() {
		source.set("password", "rotated")
		collection.Invalidate("conn")
	})

	// The first resolution read the old value's length, so it is dropped and the lookup resolves
	// again.
	result := make([]byte, 64)
	for range 2 {
		n, err := collection.Decrypt(bg, "conn", result)
		if err != nil || string(result[:n]) != "Host=db.internal;Password=rotated" {
			t.Errorf("Decrypt = %q, %v", result[:n], err)
		}
		if source.decryptCount("conn") != 2 {
			t.Errorf("conn read %d times, want 2", source.decryptCount("conn"))
		}
	}
}

func TestCollection_ClearDuringAPlainLookup_DoesNotRememberTheSource(t *testing.T) {
	collection, source := newConnCollection(t)
	source.onFirstDecrypt("host", collection.Clear)

	if got := decryptString(t, collection, "host"); got != "db.internal" {
		t.Fatalf("host = %q", got)
	}
	lookups := source.lengthLookupCount("host")

	if got := decryptString(t, collection, "host"); got != "db.internal" {
		t.Fatalf("host = %q", got)
	}
	// The lookup the Clear interrupted didn't remember the source; the Decrypt after it searched
	// again and did, so now the source is asked directly.
	if got := source.lengthLookupCount("host"); got != lookups+1 {
		t.Errorf("%d length lookups, want %d", got, lookups+1)
	}
}

func TestCollection_Names_MatchExactly_EvenWhereTheResolvedStoreIgnoresCase(t *testing.T) {
	source := newPlainSource(
		"Db", "upper ${value}",
		"db", "lower ${value}",
		"a!b", "bang ${value}",
		"aB", "camel ${value}",
		"a!!b", "double ${value}",
		"app/Db-1", "path ${value}",
		"value", "v")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(source)

	for _, want := range []struct{ name, value string }{
		{"Db", "upper v"}, {"db", "lower v"}, {"a!b", "bang v"}, {"aB", "camel v"},
		{"a!!b", "double v"}, {"app/Db-1", "path v"}, {"Db", "upper v"},
	} {
		if got := decryptString(t, collection, want.name); got != want.value {
			t.Errorf("%s = %q, want %q", want.name, got, want.value)
		}
	}
}

func TestStoreKey_HasNoUpperCaseASCII_AndIsInjective(t *testing.T) {
	names := []string{"", "db", "Db", "DB", "dB", "!", "!!", "!d", "!D", "a!b", "aB", "a!!b", "a!Bb", "app/Db-1", "café", "CAFÉ"}
	seen := map[string]string{}
	for _, name := range names {
		key := storeKey(name)
		if strings.ContainsAny(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			t.Errorf("storeKey(%q) = %q holds upper-case ASCII", name, key)
		}
		aad, err := hkdfguard.CacheAAD(key)
		if err != nil {
			t.Fatal(err)
		}
		if other, ok := seen[string(aad)]; ok {
			t.Errorf("%q and %q share the AAD %q", name, other, aad)
		}
		seen[string(aad)] = name
	}
}

func TestCollection_RemoteSource_ResolvesWithOneFetchPerSecret(t *testing.T) {
	remote, store := newRemote(t,
		"conn", "Host=${app-config#host};Password=${app-config#password}",
		"app-config", `{"host":"db.internal","password":"s3cret"}`,
		"plain", "value")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(remote)

	maxLength, ok, err := collection.MaxDecryptedLength(bg, "conn")
	if err != nil || !ok {
		t.Fatalf("MaxDecryptedLength = %v, %v", ok, err)
	}
	result := make([]byte, maxLength)
	n, err := collection.Decrypt(bg, "conn", result)
	if err != nil || string(result[:n]) != "Host=db.internal;Password=s3cret" {
		t.Errorf("Decrypt = %q, %v", result[:n], err)
	}
	if again, _, _ := collection.MaxDecryptedLength(bg, "conn"); again != maxLength {
		t.Errorf("MaxDecryptedLength changed from %d to %d", maxLength, again)
	}

	// A plain value, found and then remembered.
	if got := decryptString(t, collection, "plain"); got != "value" {
		t.Errorf("plain = %q", got)
	}

	if got := store.fetched(); len(got) != 3 {
		t.Errorf("fetched %v, want conn, app-config and plain once each", got)
	}
}

func TestCollection_ConcurrentLookups_AllSeeTheResolvedValue(t *testing.T) {
	collection, _ := newConnCollection(t)

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := range 32 {
		wg.Go(func() {
			if i%8 == 0 {
				collection.Invalidate("conn")
			}
			result := make([]byte, 64)
			n, err := collection.Decrypt(bg, "conn", result)
			if err == nil && string(result[:n]) != "Host=db.internal;Password=s3cret" {
				err = fmt.Errorf("conn = %q", result[:n])
			}
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestCollection_SensitiveLogging_RecordsTheName(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previousProvider := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	previousLogging := diagnostics.Cache.SensitiveLoggingEnabled()
	diagnostics.Cache.SetSensitiveLogging(true)
	t.Cleanup(func() {
		diagnostics.Cache.SetSensitiveLogging(previousLogging)
		otel.SetTracerProvider(previousProvider)
		_ = provider.Shutdown(bg)
	})

	collection, _ := newConnCollection(t)
	if got := decryptString(t, collection, "password"); got != "s3cret" {
		t.Fatalf("password = %q", got)
	}

	for _, span := range recorder.Ended() {
		if span.Name() != diagnostics.SpanCacheDecrypt {
			continue
		}
		for _, event := range span.Events() {
			for _, attr := range event.Attributes {
				if attr.Key == diagnostics.AttrName && attr.Value.AsString() == "password" {
					return
				}
			}
		}
	}
	t.Error("no decrypt span recorded the name")
}

func TestCollection_Members_RejectNilArguments(t *testing.T) {
	collection := newCollection(t, ResolvingOptions{})

	wantPanic := func(what string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s didn't panic", what)
			}
		}()
		f()
	}
	wantPanic("Add(nil)", func() { collection.Add(nil) })
	wantPanic("AddTemplateSource(nil)", func() { collection.AddTemplateSource(nil) })
	wantPanic("AddValueProvider(nil)", func() { collection.AddValueProvider(nil) })
}

// failingSecretStore is a cache.SecretStore whose every fetch fails the way a secret store's own
// errors do: quoting the secret it was asked for, and the request URL holding it.
type failingSecretStore struct{}

func (failingSecretStore) IsValidName(string) bool { return true }
func (failingSecretStore) Fetch(_ context.Context, name string, _ *cache.SecretSink) error {
	return fmt.Errorf("couldn't read '%s': GET https://store/v1/%s: 503", name, name)
}

func TestCollection_AFailureFetchingATemplatesItem_IsRecordedWithoutThatItemsName_UnlessSensitiveLoggingIsOn(t *testing.T) {
	for _, sensitive := range []bool{false, true} {
		recorder := tracetest.NewSpanRecorder()
		provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
		previousProvider := otel.GetTracerProvider()
		otel.SetTracerProvider(provider)
		previousLogging := diagnostics.Cache.SensitiveLoggingEnabled()
		diagnostics.Cache.SetSensitiveLogging(sensitive)

		remote, err := cache.NewRemote(newRing(t), failingSecretStore{}, cache.RemoteOptions{Matching: cache.Exact})
		if err != nil {
			t.Fatal(err)
		}
		// The name looked up is "conn"; the failure is about the secret its template names.
		collection := newCollection(t, ResolvingOptions{}).
			AddTemplateSource(newPlainSource("conn", "Host=db.internal;Password=${prod/Db#Api-Key}")).
			AddTemplateSource(remote)

		_, err = collection.Decrypt(bg, "conn", make([]byte, 64))
		diagnostics.Cache.SetSensitiveLogging(previousLogging)
		otel.SetTracerProvider(previousProvider)
		_ = provider.Shutdown(bg)

		if err == nil || !strings.Contains(err.Error(), "prod/Db") {
			t.Fatalf("the caller's error should still name the secret: %v", err)
		}
		var recorded strings.Builder
		for _, span := range recorder.Ended() {
			recorded.WriteString(span.Status().Description + "\n")
			for _, event := range span.Events() {
				for _, attr := range event.Attributes {
					recorded.WriteString(attr.Value.Emit() + "\n")
				}
			}
		}
		if !strings.Contains(recorded.String(), "503") {
			t.Fatalf("sensitive=%v: no span recorded the failure: %q", sensitive, recorded.String())
		}
		if named := strings.Contains(strings.ToLower(recorded.String()), "prod/db"); named != sensitive {
			t.Errorf("sensitive=%v: spans recorded %q", sensitive, recorded.String())
		}
	}
}

func TestCollection_APlainSource_AnswersItsValuesExactlyAsStored_AndLooksNothingUp(t *testing.T) {
	trusted := newPlainSource("password", "s3cret")
	// Whoever writes here tries to reveal a secret in another source, and stores a real secret
	// that happens to hold the token's sequences.
	writable := newPlainSource(
		"greeting", "hello ${password}",
		"generated", "a${b}c$${d}")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(trusted).Add(writable)

	for name, want := range map[string]string{"greeting": "hello ${password}", "generated": "a${b}c$${d}"} {
		for range 2 {
			if got := decryptString(t, collection, name); got != want {
				t.Errorf("%s = %q, want it exactly as stored: %q", name, got, want)
			}
		}
	}
	if count := trusted.lengthLookupCount("b") + trusted.decryptCount("b") + trusted.decryptCount("password"); count != 0 {
		t.Errorf("a plain source's value made the collection look %d things up in another source", count)
	}
}

func TestCollection_ATemplate_MayNameAValueInAPlainSource(t *testing.T) {
	templates := newPlainSource("conn", "Host=db.internal;Password=${password}")
	// The secret itself holds "${": it is inserted as it is, never resolved again.
	secrets := newPlainSource("password", "p${x}w")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(templates).Add(secrets)

	if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=p${x}w" {
		t.Errorf("conn = %q", got)
	}
}

func TestCollection_PlainSources_KeepTheirPlaceInTheOrder(t *testing.T) {
	// The first source holding a name answers it, plain or not.
	first := newPlainSource("shared", "literal ${password}")
	second := newPlainSource("shared", "template ${password}", "password", "s3cret")
	collection := newCollection(t, ResolvingOptions{}).Add(first).AddTemplateSource(second)

	if got := decryptString(t, collection, "shared"); got != "literal ${password}" {
		t.Errorf("shared = %q", got)
	}
}

func TestCollection_AValueThatIsOnlyAnEscapedItem_ResolvesToTheLiteralText(t *testing.T) {
	source := newPlainSource(
		"literal", "$${not-an-item}",
		"mixed", "$${literal} and ${host}",
		"host", "db.internal")
	collection := newCollection(t, ResolvingOptions{}).AddTemplateSource(source)

	for name, want := range map[string]string{"literal": "${not-an-item}", "mixed": "${literal} and db.internal"} {
		for range 2 {
			if got := decryptString(t, collection, name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	}
	if count := source.lengthLookupCount("not-an-item"); count != 0 {
		t.Errorf("an escaped item was looked up %d times", count)
	}
}

func TestCollection_AddValuesOnly_IsAdd(t *testing.T) {
	collection := newCollection(t, ResolvingOptions{}).AddValuesOnly(newPlainSource("greeting", "hello ${name}", "name", "you"))

	if got := decryptString(t, collection, "greeting"); got != "hello ${name}" {
		t.Errorf("greeting = %q, want it exactly as stored", got)
	}
}

func TestCollection_AddValuesOnly_RejectsNil(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("AddValuesOnly(nil) did not panic")
		}
	}()
	newCollection(t, ResolvingOptions{}).AddValuesOnly(nil)
}
