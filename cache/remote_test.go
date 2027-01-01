package cache

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/diagnostics"
)

// fakeSecrets is a SecretStore over an in-memory map: each secret's value is handed over with
// SetBytesWithJSONKeys, so a JSON object's members become keys.
type fakeSecrets struct {
	values  map[string]string
	valid   func(string) bool
	err     error
	fetched atomic.Int32
	names   []string
	mu      sync.Mutex

	// block, when set, is waited on (or ctx) before each fetch hands anything over.
	block chan struct{}
	// started is signalled as each fetch begins.
	started chan string
	// lastSink is the sink the latest fetch was given.
	lastSink *SecretSink
	// handed records each plaintext handed over, to check it was zeroed.
	handed [][]byte
}

func (f *fakeSecrets) IsValidName(name string) bool {
	if f.valid != nil {
		return f.valid(name)
	}
	return name != ""
}

func (f *fakeSecrets) Fetch(ctx context.Context, name string, sink *SecretSink) error {
	f.fetched.Add(1)
	f.mu.Lock()
	f.names = append(f.names, name)
	f.lastSink = sink
	f.mu.Unlock()
	if f.started != nil {
		f.started <- name
	}
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if f.err != nil {
		return f.err
	}
	value, ok := f.values[name]
	if !ok {
		return nil
	}
	plaintext := []byte(value)
	f.mu.Lock()
	f.handed = append(f.handed, plaintext)
	f.mu.Unlock()
	return sink.SetBytesWithJSONKeys(plaintext)
}

func newRemote(t *testing.T, secrets SecretStore, options RemoteOptions) *RemoteCache {
	t.Helper()
	ring, _ := newRing(t, 1)
	c, err := NewRemote(ring, secrets, options)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRemoteCache_OneFetchCachesTheWholeValueAndEveryKey(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{
		"app": `{"user":"app","password":"päss\"w","port":5432,"tls":true,"none":null,"nested":{"a":"b"},"list":[1]}`,
	}}
	c := newRemote(t, secrets, RemoteOptions{Matching: Exact})

	for name, want := range map[string]string{
		"app#user": "app", "app#password": "päss\"w", "app#port": "5432", "app#tls": "true",
	} {
		if got, ok := get(t, c, name); !ok || got != want {
			t.Errorf("%s: got %q, %v; want %q", name, got, ok, want)
		}
	}
	if got, ok := get(t, c, "app"); !ok || !strings.HasPrefix(got, `{"user"`) {
		t.Errorf("whole value: got %q, %v", got, ok)
	}
	for _, name := range []string{"app#none", "app#nested", "app#list"} {
		if _, ok := get(t, c, name); ok {
			t.Errorf("%s: a null, object or array member was cached", name)
		}
	}
	// One fetch for every key above, plus one each for the three keys the secret doesn't hold.
	if n := secrets.fetched.Load(); n != 4 {
		t.Errorf("fetched %d times, want 4", n)
	}
	if !hkdfguard.IsZero(secrets.handed[0]) {
		t.Error("the plaintext handed to the sink was not zeroed")
	}
}

func TestRemoteCache_ExactMatching_KeepsCaseDistinctSecretsApart(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"prod/Db": "upper", "prod/db": "lower"}}
	c := newRemote(t, secrets, RemoteOptions{Matching: Exact})

	if got, _ := get(t, c, "prod/Db"); got != "upper" {
		t.Errorf("prod/Db: got %q", got)
	}
	if got, _ := get(t, c, "prod/db"); got != "lower" {
		t.Errorf("prod/db: got %q", got)
	}
	if _, ok := get(t, c, "PROD/DB"); ok {
		t.Error("PROD/DB matched a secret of another case")
	}
	// A '!' marks case in entry names, so a name holding one is never fetched.
	if _, ok := get(t, c, "prod/!db"); ok {
		t.Error("a name holding '!' was found")
	}
	secrets.mu.Lock()
	defer secrets.mu.Unlock()
	for _, name := range secrets.names {
		if strings.Contains(name, "!") {
			t.Errorf("fetched %q", name)
		}
	}
}

func TestRemoteCache_IgnoreASCIICase_SharesOneEntry(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"Db-Password": "secret"}}
	c := newRemote(t, secrets, RemoteOptions{Matching: IgnoreASCIICase})

	if got, _ := get(t, c, "Db-Password"); got != "secret" {
		t.Fatalf("got %q", got)
	}
	if got, _ := get(t, c, "DB-PASSWORD"); got != "secret" {
		t.Errorf("another case: got %q", got)
	}
	if n := secrets.fetched.Load(); n != 1 {
		t.Errorf("fetched %d times", n)
	}
}

func TestRemoteCache_KeysAreMatchedExactly(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"s": `{"Key":"upper","key":"lower"}`}}
	c := newRemote(t, secrets, RemoteOptions{Matching: IgnoreASCIICase})

	if got, _ := get(t, c, "s#Key"); got != "upper" {
		t.Errorf("s#Key: got %q", got)
	}
	if got, _ := get(t, c, "S#key"); got != "lower" {
		t.Errorf("S#key: got %q", got)
	}
}

func TestRemoteCache_InvalidNamesAndKeys_AreMissingWithoutAFetch(t *testing.T) {
	secrets := &fakeSecrets{valid: func(n string) bool { return n == "ok" }, values: map[string]string{"ok": "v"}}
	c := newRemote(t, secrets, RemoteOptions{Matching: Exact})

	for _, name := range []string{"nope", "ConnectionStrings:Admin", "ok#", "ok#a b", "ok#a!b", "ok#a#b", "ok#" + strings.Repeat("k", MaxKeyLength+1), "ok#é"} {
		if n, ok, err := c.MaxDecryptedLength(bg, name); ok || n != 0 || err != nil {
			t.Errorf("%q: %d, %v, %v", name, n, ok, err)
		}
	}
	if n := secrets.fetched.Load(); n != 0 {
		t.Errorf("fetched %d times", n)
	}
}

func TestRemoteCache_DefaultKey_IsReadForANameWithoutOne(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"myapp/db": `{"value":"v","password":"p"}`}}
	c := newRemote(t, secrets, RemoteOptions{Matching: Exact, DefaultKey: "value"})

	if got, _ := get(t, c, "myapp/db"); got != "v" {
		t.Errorf("myapp/db: got %q", got)
	}
	if got, _ := get(t, c, "myapp/db#password"); got != "p" {
		t.Errorf("myapp/db#password: got %q", got)
	}
	if _, err := NewRemote(newRingOnly(t), secrets, RemoteOptions{DefaultKey: "a\nb"}); !errors.Is(err, ErrInvalidKey) || strings.Contains(err.Error(), "\n") {
		t.Errorf("an invalid default key: %q", err)
	}
}

// manualClock times c's misses by a clock that only advance moves.
func manualClock(c *RemoteCache) (advance func(time.Duration)) {
	now := time.Unix(0, 0)
	c.misses.now = func() time.Time { return now }
	return func(d time.Duration) { now = now.Add(d) }
}

func requireAbsent(t *testing.T, c *RemoteCache, name string) {
	t.Helper()
	if n, err := c.Decrypt(bg, name, make([]byte, 64)); n != 0 || err != nil {
		t.Fatalf("Decrypt(%q): %d, %v; want 0, nil", name, n, err)
	}
	if _, ok, err := c.MaxDecryptedLength(bg, name); ok || err != nil {
		t.Fatalf("MaxDecryptedLength(%q): %v, %v; want false, nil", name, ok, err)
	}
}

func requireFetches(t *testing.T, secrets *fakeSecrets, want int32) {
	t.Helper()
	if n := secrets.fetched.Load(); n != want {
		t.Fatalf("fetched %d times; want %d", n, want)
	}
}

func TestRemoteCache_AMissingSecret_IsRememberedForItsLifetime_ThenFetchedAgain(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{}}
	c := newRemote(t, secrets, RemoteOptions{})
	advance := manualClock(c)

	requireAbsent(t, c, "later")
	secrets.values["later"] = "now here"

	// Within the lifetime, a lookup is answered missing without calling the store.
	advance(DefaultMissLifetime - time.Second)
	requireAbsent(t, c, "later")
	requireFetches(t, secrets, 1)

	// Past it, the secret created meanwhile is found, and the miss is forgotten.
	advance(time.Second)
	if got, _ := get(t, c, "later"); got != "now here" {
		t.Errorf("got %q", got)
	}
	requireFetches(t, secrets, 2)
	if n := len(c.misses.at); n != 0 {
		t.Errorf("%d misses remembered", n)
	}
}

func TestRemoteCache_AMissingKey_IsRemembered_AndAFetchThatFindsItForgetsIt(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"s": `{"a":"1"}`}}
	c := newRemote(t, secrets, RemoteOptions{})
	manualClock(c)

	requireAbsent(t, c, "s#b")
	requireAbsent(t, c, "s#b")
	requireFetches(t, secrets, 1)

	// Another missing key fetches the secret again, and finds the remembered one too.
	secrets.values["s"] = `{"a":"1","b":"2"}`
	requireAbsent(t, c, "s#c")
	if got, _ := get(t, c, "s#b"); got != "2" {
		t.Errorf("s#b: got %q", got)
	}
	requireFetches(t, secrets, 2)
}

func TestRemoteCache_ANegativeMissLifetime_RemembersNothing(t *testing.T) {
	secrets := &fakeSecrets{}
	c := newRemote(t, secrets, RemoteOptions{MissLifetime: -1})

	requireAbsent(t, c, "later")
	requireFetches(t, secrets, 2)
	if n := len(c.misses.at); n != 0 {
		t.Errorf("%d misses remembered", n)
	}
}

func TestRemoteCache_MissLifetime_DefaultsToFiveSeconds_AndIsAtMostAnHour(t *testing.T) {
	if got := newRemote(t, &fakeSecrets{}, RemoteOptions{}).misses.lifetime; got != 5*time.Second {
		t.Errorf("the default is %v", got)
	}
	if got := newRemote(t, &fakeSecrets{}, RemoteOptions{MissLifetime: time.Hour}).misses.lifetime; got != time.Hour {
		t.Errorf("an hour became %v", got)
	}
	if _, err := NewRemote(newRingOnly(t), &fakeSecrets{}, RemoteOptions{MissLifetime: time.Hour + 1}); !errors.Is(err, ErrInvalidMissLifetime) {
		t.Errorf("over an hour: %v", err)
	}
}

func TestRemoteCache_RememberedMisses_AreBounded(t *testing.T) {
	secrets := &fakeSecrets{}
	c := newRemote(t, secrets, RemoteOptions{})
	advance := manualClock(c)

	for i := range MaxRememberedMisses + 10 {
		if _, err := c.Decrypt(bg, fmt.Sprintf("absent-%d", i), make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(c.misses.at); n != MaxRememberedMisses {
		t.Fatalf("%d misses remembered", n)
	}

	// Past the bound, a miss isn't remembered: it is fetched again.
	before := secrets.fetched.Load()
	requireAbsent(t, c, fmt.Sprintf("absent-%d", MaxRememberedMisses+5))
	requireFetches(t, secrets, before+2)

	// Once the remembered ones expire, room is made again.
	advance(DefaultMissLifetime)
	requireAbsent(t, c, "absent-new")
	if n := len(c.misses.at); n != 1 {
		t.Errorf("%d misses remembered", n)
	}
}

func TestRemoteCache_AFailedFetch_ReturnsItsErrorAndCachesNothing(t *testing.T) {
	boom := errors.New("access denied")
	secrets := &fakeSecrets{values: map[string]string{"s": "v"}, err: boom}
	c := newRemote(t, secrets, RemoteOptions{})

	if _, err := c.Decrypt(bg, "s", make([]byte, 64)); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	secrets.err = nil
	// A failure isn't remembered as a miss: the next lookup fetches.
	if got, _ := get(t, c, "s"); got != "v" {
		t.Errorf("got %q", got)
	}
}

func TestRemoteCache_TheSinkRefusesValuesOnceTheFetchHasReturned(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"s": "v"}}
	c := newRemote(t, secrets, RemoteOptions{})
	get(t, c, "s")

	late := []byte("late")
	if err := secrets.lastSink.SetBytes(late); !errors.Is(err, ErrSinkRefused) {
		t.Errorf("got %v", err)
	}
	if !hkdfguard.IsZero(late) {
		t.Error("a refused value was not zeroed")
	}
}

func TestRemoteCache_SetTwice_IsRefused(t *testing.T) {
	ring := newRingOnly(t)
	var errs []error
	c, _ := NewRemote(ring, storeFunc(func(_ context.Context, _ string, sink *SecretSink) error {
		errs = append(errs, sink.SetBytes([]byte("a")), sink.SetBytes([]byte("b")),
			sink.SetKeyBytes("k", []byte("c")), sink.SetKeyBytes("k", []byte("d")), sink.SetKeyBytes("a b", []byte("e")))
		return nil
	}), RemoteOptions{})
	get(t, c, "s")

	if errs[0] != nil || !errors.Is(errs[1], ErrSinkRefused) || errs[2] != nil || !errors.Is(errs[3], ErrSinkRefused) || !errors.Is(errs[4], ErrInvalidKey) {
		t.Errorf("got %v", errs)
	}
}

func TestRemoteCache_ConcurrentLookups_ShareOneFetch(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"s": `{"a":"1","b":"2"}`}, block: make(chan struct{}), started: make(chan string, 64)}
	c := newRemote(t, secrets, RemoteOptions{})

	var wg sync.WaitGroup
	results := make([]string, 16)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = get(t, c, []string{"s", "s#a", "s#b"}[i%3])
		}()
	}
	<-secrets.started
	time.Sleep(50 * time.Millisecond) // let the others start waiting
	close(secrets.block)
	wg.Wait()

	if n := secrets.fetched.Load(); n != 1 {
		t.Errorf("fetched %d times", n)
	}
	for i, got := range results {
		if want := []string{`{"a":"1","b":"2"}`, "1", "2"}[i%3]; got != want {
			t.Errorf("lookup %d: got %q, want %q", i, got, want)
		}
	}
}

func TestRemoteCache_AWaiterWhoseStarterWasCancelled_FetchesAgain(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"s": "v"}, block: make(chan struct{}), started: make(chan string, 4)}
	c := newRemote(t, secrets, RemoteOptions{})

	starterCtx, cancel := context.WithCancel(bg)
	starterErr := make(chan error, 1)
	go func() {
		_, err := c.Decrypt(starterCtx, "s", make([]byte, 64))
		starterErr <- err
	}()
	<-secrets.started

	waiter := make(chan string, 1)
	go func() {
		got, _ := get(t, c, "s")
		waiter <- got
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-starterErr; !errors.Is(err, context.Canceled) {
		t.Errorf("starter: got %v", err)
	}
	<-secrets.started // the waiter's own fetch
	close(secrets.block)
	if got := <-waiter; got != "v" {
		t.Errorf("waiter: got %q", got)
	}
}

func TestRemoteCache_AWaiterWhoseOwnContextEnds_StopsWaiting(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"s": "v"}, block: make(chan struct{}), started: make(chan string, 4)}
	c := newRemote(t, secrets, RemoteOptions{})
	go func() { _, _ = c.Decrypt(bg, "s", make([]byte, 64)) }()
	<-secrets.started

	ctx, cancel := context.WithTimeout(bg, 20*time.Millisecond)
	defer cancel()
	if _, err := c.Decrypt(ctx, "s", make([]byte, 64)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
	close(secrets.block)
}

func TestRemoteCache_APanickingStore_FailsTheLookup(t *testing.T) {
	c := newRemote(t, storeFunc(func(context.Context, string, *SecretSink) error { panic("bad store") }), RemoteOptions{})
	if _, err := c.Decrypt(bg, "s", make([]byte, 8)); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Errorf("got %v", err)
	}
}

func TestRemoteCache_EntryNamesRoundTrip(t *testing.T) {
	for _, name := range []string{"prod/Db", "ABC", "abc", "a-B_c.D"} {
		if got := unescapeCase(escapeCase(name)); got != name {
			t.Errorf("%q round-tripped as %q", name, got)
		}
		if strings.ToLower(escapeCase(name)) != escapeCase(name) {
			t.Errorf("%q escaped as %q, holding upper case", name, escapeCase(name))
		}
	}
	if escapeCase("prod/Db") != "prod/!db" {
		t.Errorf("got %q", escapeCase("prod/Db"))
	}
}

type storeFunc func(ctx context.Context, name string, sink *SecretSink) error

func (storeFunc) IsValidName(name string) bool { return name != "" }
func (f storeFunc) Fetch(ctx context.Context, name string, sink *SecretSink) error {
	return f(ctx, name, sink)
}

func newRingOnly(t *testing.T) hkdfguard.KeyRing {
	ring, _ := newRing(t, 1)
	return ring
}

func TestRemoteCache_AFailedFetch_IsLoggedWithoutTheName_UnlessSensitiveLoggingIsOn(t *testing.T) {
	failing := storeFunc(func(_ context.Context, name string, _ *SecretSink) error {
		// As the stores' own errors do: quote the name, and the request URL holding it.
		return fmt.Errorf("couldn't read '%s': GET https://store/v1/%s: 503", name, name)
	})
	for _, sensitive := range []bool{false, true} {
		original := diagnostics.Cache.SensitiveLoggingEnabled()
		diagnostics.Cache.SetSensitiveLogging(sensitive)
		logger, logs := newLogger()
		ring, _ := newRing(t, 1)
		c, err := NewRemote(ring, failing, RemoteOptions{Matching: Exact, Logger: logger})
		if err != nil {
			t.Fatal(err)
		}

		_, err = c.Decrypt(bg, "prod/Db#Api-Key", make([]byte, 8))
		diagnostics.Cache.SetSensitiveLogging(original)
		if err == nil || !strings.Contains(err.Error(), "prod/Db") {
			t.Fatalf("the caller's error should still name the secret: %v", err)
		}
		failures := logs.withEventID(2)
		if len(failures) != 1 {
			t.Fatalf("sensitive=%v: %d failures logged", sensitive, len(failures))
		}
		logged := attrText(failures[0], "error")
		named := strings.Contains(strings.ToLower(logged), "prod/db") || strings.Contains(logged, "prod/!db")
		if named != sensitive {
			t.Errorf("sensitive=%v: logged %q", sensitive, logged)
		}
		if !sensitive && !strings.Contains(logged, "503") {
			t.Errorf("the redacted failure lost its cause: %q", logged)
		}
	}
}

// A store that hands values over from goroutines of its own - one finishing before Fetch returns,
// others racing its return - has each either stored or refused: a value the sink accepted is
// cached, and one it refused is not.
func TestRemoteCache_TheSinkIsSafeForValuesFromOtherGoroutines(t *testing.T) {
	ring := newRingOnly(t)
	type outcome struct {
		i   int
		err error
	}
	stragglers := make(chan outcome, 8)
	var lateSinks sync.WaitGroup
	var fetched atomic.Bool
	c, err := NewRemote(ring, storeFunc(func(_ context.Context, _ string, sink *SecretSink) error {
		done := make(chan error)
		go func() { done <- sink.SetKeyBytes("early", []byte("e")) }()
		if err := <-done; err != nil {
			return err
		}
		if fetched.Swap(true) {
			return nil // a later lookup's fetch: only the first leaves goroutines behind
		}
		for i := range cap(stragglers) {
			lateSinks.Add(1)
			go func() {
				defer lateSinks.Done()
				time.Sleep(time.Duration(i) * time.Millisecond)
				stragglers <- outcome{i, sink.SetKeyBytes(fmt.Sprintf("late%d", i), []byte("l"))}
			}()
		}
		return nil
	}), RemoteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := get(t, c, "s#early"); got != "e" {
		t.Fatalf("the value set before Fetch returned: %q", got)
	}
	lateSinks.Wait()
	close(stragglers)
	for o := range stragglers {
		if o.err != nil && !errors.Is(o.err, ErrSinkRefused) {
			t.Fatalf("late%d: %v", o.i, o.err)
		}
		want := ""
		if o.err == nil {
			want = "l"
		}
		if got, _ := get(t, c, fmt.Sprintf("s#late%d", o.i)); got != want {
			t.Fatalf("late%d: set returned %v, and the cache holds %q", o.i, o.err, got)
		}
	}
}

// An invalid key comes from the secret's own content, so its error names it only with sensitive
// logging on.
func TestSecretSink_AnInvalidKeysError_NamesItOnlyWithSensitiveLogging(t *testing.T) {
	original := diagnostics.Cache.SensitiveLoggingEnabled()
	t.Cleanup(func() { diagnostics.Cache.SetSensitiveLogging(original) })

	for _, sensitive := range []bool{false, true} {
		diagnostics.Cache.SetSensitiveLogging(sensitive)
		var keyErr error
		c, _ := NewRemote(newRingOnly(t), storeFunc(func(_ context.Context, _ string, sink *SecretSink) error {
			keyErr = sink.SetKeyBytes("p@ss\nword", []byte("x"))
			return nil
		}), RemoteOptions{})
		get(t, c, "s")

		if !errors.Is(keyErr, ErrInvalidKey) {
			t.Fatalf("got %v", keyErr)
		}
		if named := strings.Contains(keyErr.Error(), `p@ss\nword`); named != sensitive {
			t.Fatalf("sensitive logging %v: %q names the key: %v", sensitive, keyErr, named)
		}
		if strings.Contains(keyErr.Error(), "\n") {
			t.Fatalf("not escaped: %q", keyErr)
		}
	}
}

// closingStore is a store that owns a client, closed with it.
type closingStore struct {
	storeFunc
	closes int
	err    error
}

func (s *closingStore) Close() error { s.closes++; return s.err }

func TestRemoteCache_Close_ClosesAStoreThatIsACloserOnce_AndRefusesLookups(t *testing.T) {
	failed := errors.New("close failed")
	store := &closingStore{storeFunc: func(_ context.Context, _ string, sink *SecretSink) error {
		return sink.SetBytes([]byte("v"))
	}, err: failed}
	c := newRemote(t, store, RemoteOptions{})
	if n, err := c.Decrypt(t.Context(), "s", make([]byte, 8)); err != nil || n != 1 {
		t.Fatalf("before Close: %d, %v", n, err)
	}

	if err := c.Close(); !errors.Is(err, failed) {
		t.Fatalf("Close = %v; want the store's error", err)
	}
	if err := c.Close(); err != nil || store.closes != 1 {
		t.Fatalf("second Close = %v, store closed %d times; want nil and once", err, store.closes)
	}
	if _, err := c.Decrypt(t.Context(), "s", make([]byte, 8)); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Errorf("Decrypt after Close = %v; want hkdfguard.ErrClosed", err)
	}
	if _, _, err := c.MaxDecryptedLength(t.Context(), "s"); !errors.Is(err, hkdfguard.ErrClosed) {
		t.Errorf("MaxDecryptedLength after Close = %v; want hkdfguard.ErrClosed", err)
	}

	plain := newRemote(t, storeFunc(func(context.Context, string, *SecretSink) error { return nil }), RemoteOptions{})
	if err := plain.Close(); err != nil {
		t.Errorf("a store that isn't a Closer: %v", err)
	}
}

// A panic's value can be anything, a secret included: the error names its type only, unless
// sensitive logging is on.
func TestAPanickingStore_ErrorQuotesThePanicValue_OnlyWithSensitiveLogging(t *testing.T) {
	original := diagnostics.Cache.SensitiveLoggingEnabled()
	t.Cleanup(func() { diagnostics.Cache.SetSensitiveLogging(original) })
	for _, sensitive := range []bool{false, true} {
		diagnostics.Cache.SetSensitiveLogging(sensitive)
		c := newRemote(t, storeFunc(func(context.Context, string, *SecretSink) error { panic("s3cret-in-panic") }), RemoteOptions{})
		_, err := c.Decrypt(bg, "s", make([]byte, 8))
		if err == nil || !strings.Contains(err.Error(), "panicked") || strings.Contains(err.Error(), "s3cret-in-panic") != sensitive {
			t.Errorf("sensitive %v: %v", sensitive, err)
		}
	}
}
