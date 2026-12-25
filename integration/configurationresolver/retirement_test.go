package configurationresolver

import (
	"context"
	"fmt"
	"sync"
	"testing"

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

func TestCollection_AResolvedValueWhoseKeyWasRetired_IsResolvedAgain(t *testing.T) {
	ring := &retiringRing{KeyRing: newRing(t), retired: map[int]bool{}}
	source := newPlainSource(
		"conn", "Host=${host};Password=${password}",
		"host", "db.internal",
		"password", "s3cret")
	collection, err := NewResolvingProtectedCacheCollection(ring, ResolvingOptions{})
	if err != nil {
		t.Fatal(err)
	}
	collection.AddTemplateSource(source)
	if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=s3cret" {
		t.Fatalf("conn = %q", got)
	}

	// The ring rotates, and the key the resolved value is under is retired.
	second := newRing(t)
	key, _ := second.TryGet(bg, 1)
	if err := ring.Add(bg, 2, key); err != nil {
		t.Fatal(err)
	}
	ring.retire(1)

	// Sized and read again, resolved afresh under the current key - and kept once more.
	for range 2 {
		if got := decryptString(t, collection, "conn"); got != "Host=db.internal;Password=s3cret" {
			t.Fatalf("after its key was retired: conn = %q", got)
		}
	}
	if source.decryptCount("conn") != 2 {
		t.Errorf("conn read %d times", source.decryptCount("conn"))
	}
}
