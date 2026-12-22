package cache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/dek"
)

// retiringRing is a ring whose keys a test can retire, as a rotating dek.KeyRing retires a
// superseded ephemeral key once its retention has run out.
type retiringRing struct {
	*dek.KeyRing
	mu      sync.Mutex
	retired map[int]bool
}

func newRetiringRing(t *testing.T, versions ...int) (*retiringRing, map[int]*recordingKey) {
	t.Helper()
	ring, keys := newRing(t, versions...)
	return &retiringRing{KeyRing: ring, retired: map[int]bool{}}, keys
}

// rotate adds a fresh key at version, which becomes current.
func (r *retiringRing) rotate(t *testing.T, version int) {
	t.Helper()
	if err := r.Add(bg, version, newRecordingKey(t)); err != nil {
		t.Fatal(err)
	}
}

func (r *retiringRing) retire(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retired[version] = true
}

func (r *retiringRing) isRetired(version int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retired[version]
}

func (r *retiringRing) Get(ctx context.Context, version int) (hkdfguard.DataEncryptionKey, error) {
	if r.isRetired(version) {
		return nil, fmt.Errorf("%w: version %d", hkdfguard.ErrKeyNotFound, version)
	}
	return r.KeyRing.Get(ctx, version)
}

func (r *retiringRing) TryGet(ctx context.Context, version int) (hkdfguard.DataEncryptionKey, bool) {
	if r.isRetired(version) {
		return nil, false
	}
	return r.KeyRing.TryGet(ctx, version)
}

func entryVersion(t *testing.T, s *store, entry string) int {
	t.Helper()
	e, ok := s.entries.Load(matchKey(entry))
	if !ok {
		t.Fatalf("no entry for %q", entry)
	}
	return e.(*hkdfguard.KeyTrackingValue).KeyVersion
}

func TestCache_AValueReadAfterARotation_MovesToTheCurrentKey_AndOutlivesItsOldOne(t *testing.T) {
	ring, _ := newRetiringRing(t, 1)
	c := New(ring)
	mustAdd(t, c, "item", "value")

	ring.rotate(t, 2)
	if got, _ := get(t, c, "item"); got != "value" {
		t.Fatalf("after the rotation: %q", got)
	}
	if version := entryVersion(t, &c.store, "item"); version != 2 {
		t.Fatalf("the entry is under version %d", version)
	}

	ring.retire(1)
	if got, _ := get(t, c, "item"); got != "value" {
		t.Fatalf("after its first key was retired: %q", got)
	}
}

func TestCache_MovingAValueToTheCurrentKey_LeavesTheCallersResult_AndAValueStoredMeanwhile(t *testing.T) {
	ring, _ := newRetiringRing(t, 1)
	c := New(ring)
	mustAdd(t, c, "item", "value")
	ring.rotate(t, 2)

	result := make([]byte, 64)
	n, err := c.Decrypt(bg, "item", result)
	if err != nil || string(result[:n]) != "value" {
		t.Fatalf("Decrypt = %q, %v", result[:n], err)
	}

	// A re-encryption that lost to a newer value changes nothing.
	stale, _ := c.store.entries.Load(matchKey("item"))
	if err := c.AddOrUpdate(bg, "item", []byte("newer")); err != nil {
		t.Fatal(err)
	}
	c.store.moveToCurrentKey(bg, "item", &hkdfguard.KeyTrackingValue{KeyVersion: 1, Value: stale.(*hkdfguard.KeyTrackingValue).Value}, []byte("value"))
	if got, _ := get(t, c, "item"); got != "newer" {
		t.Fatalf("item = %q", got)
	}
}

func TestCache_WithNoSource_AValueOutlivesTheRetirementOfItsKey(t *testing.T) {
	ring, _ := newRetiringRing(t, 1)
	c := New(ring)
	mustAdd(t, c, "item", "value")
	ring.rotate(t, 2)
	ring.retire(1)

	if got, _ := get(t, c, "item"); got != "value" {
		t.Fatalf("item = %q", got)
	}
}

func TestCache_WithNoSource_AValueWhoseReEncryptionFailed_FailsOnceItsKeyRetires_UntilAddedAgain(t *testing.T) {
	ring, keys := newRetiringRing(t, 1)
	logger, logs := newLogger()
	c := New(ring, WithLogger(logger))
	mustAdd(t, c, "item", "value")
	keys[1].failDecrypt.Store(true)
	ring.rotate(t, 2)

	failed := logs.withEventID(2)
	if len(failed) != 1 {
		t.Fatalf("%d re-encryption failures logged", len(failed))
	}
	ring.retire(1)
	if _, err := c.Decrypt(bg, "item", make([]byte, 64)); !errors.Is(err, hkdfguard.ErrKeyNotFound) {
		t.Fatalf("got %v", err)
	}
	if err := c.AddOrUpdate(bg, "item", []byte("again")); err != nil {
		t.Fatal(err)
	}
	if got, _ := get(t, c, "item"); got != "again" {
		t.Fatalf("item = %q", got)
	}
}

// With a Source, a value the application added is still its own: once its key retires (its
// re-encryption having failed) it fails with ErrKeyNotFound, as without a Source, rather than be
// dropped for whatever the Source holds - another value, or none. A fetched value beside it is
// fetched again.
func TestCache_WithASource_AnAddedValueWhoseKeyRetired_FailsClosed_AndIsNeverReplacedFromTheSource(t *testing.T) {
	source := &fakeSource{values: map[string]string{"override": "the source's", "fetched": "first"}}
	ring, keys := newRetiringRing(t, 1)
	c := New(ring, WithSource(source))
	mustAdd(t, c, "override", "the application's")
	if got, _ := get(t, c, "fetched"); got != "first" {
		t.Fatalf("fetched = %q", got)
	}
	keys[1].failDecrypt.Store(true)
	ring.rotate(t, 2)
	ring.retire(1)
	source.values["fetched"] = "second"

	for range 2 {
		if _, err := c.Decrypt(bg, "override", make([]byte, 64)); !errors.Is(err, hkdfguard.ErrKeyNotFound) {
			t.Fatalf("override: got %v; want ErrKeyNotFound", err)
		}
	}
	if got, _ := get(t, c, "fetched"); got != "second" {
		t.Fatalf("fetched = %q", got)
	}
	if err := c.AddOrUpdate(bg, "override", []byte("again")); err != nil {
		t.Fatal(err)
	}
	if got, _ := get(t, c, "override"); got != "again" {
		t.Fatalf("override = %q", got)
	}
	// "fetched" twice; the added name never.
	if source.fetchCount() != 2 {
		t.Errorf("fetched %d times; want 2", source.fetchCount())
	}
}

func TestReadOnlyCache_AValueWhoseKeyWasRetired_IsFetchedAgain(t *testing.T) {
	source := &fakeSource{values: map[string]string{"api-key": "first"}}
	ring, _ := newRetiringRing(t, 1)
	c := NewReadOnly(ring, source)
	if got, _ := get(t, c, "api-key"); got != "first" {
		t.Fatalf("got %q", got)
	}

	ring.rotate(t, 2)
	ring.retire(1)
	source.values["api-key"] = "second"

	// Sizing and reading both see the refetched value.
	if got, ok := get(t, c, "api-key"); !ok || got != "second" {
		t.Fatalf("got %q, %v", got, ok)
	}
	if source.fetchCount() != 2 {
		t.Errorf("fetched %d times", source.fetchCount())
	}
	if version := entryVersion(t, &c.store, "api-key"); version != 2 {
		t.Errorf("the entry is under version %d", version)
	}
	// And it is cached again.
	get(t, c, "api-key")
	if source.fetchCount() != 2 {
		t.Errorf("fetched %d times after it was cached again", source.fetchCount())
	}
}

func TestRemoteCache_ASecretWhoseKeyWasRetired_IsFetchedAgain_ReplacingEveryValueOfIt(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"app": `{"user":"u1","password":"p1"}`}}
	ring, _ := newRetiringRing(t, 1)
	c, err := NewRemote(ring, secrets, RemoteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := get(t, c, "app#user"); got != "u1" {
		t.Fatalf("got %q", got)
	}

	ring.rotate(t, 2)
	ring.retire(1)
	secrets.values["app"] = `{"user":"u2","password":"p2"}`

	if got, ok := get(t, c, "app#password"); !ok || got != "p2" {
		t.Fatalf("app#password = %q, %v", got, ok)
	}
	// That one fetch replaced the secret's other values too: no value is left under the retired key.
	for name, want := range map[string]string{"app#user": "u2", "app": `{"user":"u2","password":"p2"}`} {
		if got, ok := get(t, c, name); !ok || got != want {
			t.Errorf("%s = %q, %v", name, got, ok)
		}
	}
	if fetched := secrets.fetched.Load(); fetched != 2 {
		t.Errorf("fetched %d times", fetched)
	}
}

func TestRemoteCache_AFetch_KeepsAValueAlreadyCachedUnderAKeyTheRingHolds(t *testing.T) {
	secrets := &fakeSecrets{values: map[string]string{"app": `{"user":"u1"}`}}
	c := newRemote(t, secrets, RemoteOptions{})
	if got, _ := get(t, c, "app#user"); got != "u1" {
		t.Fatalf("got %q", got)
	}

	// A key the secret lacks costs a fetch, which must not replace what is cached.
	secrets.values["app"] = `{"user":"u2"}`
	if _, ok := get(t, c, "app#other"); ok {
		t.Fatal("a key the secret lacks was found")
	}
	if got, _ := get(t, c, "app#user"); got != "u1" {
		t.Errorf("app#user = %q", got)
	}
}

func TestSharedFetches_AFetchThatPanics_FailsItsWaiters_RatherThanReportingAMiss(t *testing.T) {
	var fetches sharedFetches
	started, release := make(chan struct{}), make(chan struct{})
	starterDone := make(chan any, 1)
	go func() {
		defer func() { starterDone <- recover() }()
		_, _ = fetches.do(bg, "name", func(context.Context) (bool, error) {
			close(started)
			<-release
			panic("bad fetch")
		})
	}()
	<-started

	waiterDone := make(chan error, 1)
	go func() {
		_, err := fetches.do(bg, "name", func(context.Context) (bool, error) {
			// Reached only if the waiter arrived after the panicking fetch had gone: not the case
			// under test, so say so rather than pass.
			return false, errors.New("the waiter started a fetch of its own")
		})
		waiterDone <- err
	}()
	time.Sleep(50 * time.Millisecond) // let the waiter start waiting
	close(release)

	if r := <-starterDone; r != "bad fetch" {
		t.Errorf("the starter recovered %v", r)
	}
	if err := <-waiterDone; !errors.Is(err, errFetchPanicked) {
		t.Errorf("the waiter got %v", err)
	}
	// Nothing is left running: the next lookup fetches.
	populated, err := fetches.do(bg, "name", func(context.Context) (bool, error) { return true, nil })
	if !populated || err != nil {
		t.Errorf("the next fetch: %v, %v", populated, err)
	}
}
