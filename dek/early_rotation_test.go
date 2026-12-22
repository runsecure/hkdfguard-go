package dek

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go"
)

// waitRotated waits for one rotation attempt, scheduled or early.
func (r *rotatingRing) waitRotated(t *testing.T) {
	t.Helper()
	select {
	case <-r.rotated:
	case <-time.After(5 * time.Second):
		t.Fatal("no rotation ran")
	}
}

// requireNoRotation asserts no rotation attempt runs within a short wait.
func (r *rotatingRing) requireNoRotation(t *testing.T) {
	t.Helper()
	select {
	case <-r.rotated:
		t.Fatal("a rotation ran")
	case <-time.After(50 * time.Millisecond):
	}
}

// encryptAtLimit refuses encryption under the current key and checks a protector's Encrypt fails
// with ErrEncryptionLimitReached: the failing call never waits for the early rotation.
func encryptAtLimit(t *testing.T, ring *rotatingRing, provider *testProvider) {
	t.Helper()
	provider.refuseToEncrypt()
	protector, _ := ring.CreateProtector("early")
	if _, err := protector.Encrypt(bg, []byte("x")); !errors.Is(err, hkdfguard.ErrEncryptionLimitReached) {
		t.Fatalf("Encrypt at the limit: %v", err)
	}
}

func TestEarlyRotation_TheCurrentEphemeralKeyAtItsLimit_StartsOneRotation(t *testing.T) {
	ring := newRotatingRing(t, nil)

	encryptAtLimit(t, ring, ring.factory.providers()[0])
	ring.waitRotated(t)

	requireCurrent(t, ring.KeyRing, 2)
	if started := ring.logs.withEventID(14); len(started) != 1 {
		t.Errorf("%d early rotations logged", len(started))
	}
	protector, _ := ring.CreateProtector("early")
	if _, err := protector.Encrypt(bg, []byte("x")); err != nil {
		t.Errorf("Encrypt after the early rotation: %v", err)
	}
}

func TestEarlyRotation_ABurstOfFailures_StartsOnlyOne_AndTheMinimumGapHoldsTheNext(t *testing.T) {
	ring := newRotatingRing(t, nil)
	first := ring.factory.providers()[0]
	first.refuseToEncrypt()
	protector, _ := ring.CreateProtector("burst")

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = protector.Encrypt(bg, []byte("x"))
		}()
	}
	wg.Wait()
	ring.waitRotated(t)
	ring.requireNoRotation(t)
	if ring.factory.ephemerals != 2 {
		t.Errorf("CreateEphemeral called %d times", ring.factory.ephemerals)
	}

	// The new key at its limit within the minimum gap starts none.
	encryptAtLimit(t, ring, ring.factory.providers()[1])
	ring.requireNoRotation(t)
	requireCurrent(t, ring.KeyRing, 2)
}

func TestEarlyRotation_AfterTheMinimumGap_StartsAgain(t *testing.T) {
	ring := newRotatingRing(t, nil)
	ring.rotation.minGap = time.Millisecond

	encryptAtLimit(t, ring, ring.factory.providers()[0])
	ring.waitRotated(t)
	time.Sleep(5 * time.Millisecond)
	encryptAtLimit(t, ring, ring.factory.providers()[1])
	ring.waitRotated(t)

	requireCurrent(t, ring.KeyRing, 3)
}

func TestEarlyRotation_ASupersededVersionAtItsLimit_StartsNone(t *testing.T) {
	ring := newRotatingRing(t, nil)
	ring.tick(t)
	requireCurrent(t, ring.KeyRing, 2)

	ring.factory.providers()[0].refuseToEncrypt()
	key, _ := ring.TryGet(bg, 1)
	if _, err := key.Encrypt(bg, []byte("x"), nil); !errors.Is(err, hkdfguard.ErrEncryptionLimitReached) {
		t.Fatalf("Encrypt under v1: %v", err)
	}
	ring.requireNoRotation(t)
}

func TestEarlyRotation_RunsWithTheScheduleDisabled(t *testing.T) {
	ring := newRotatingRing(t, func(c *Config) {
		c.DisableEphemeralKeyRotation = true
		c.rotationTicks = nil
	})
	if _, ok := ring.EphemeralKeyRotationInterval(); ok {
		t.Fatal("the schedule is on")
	}

	encryptAtLimit(t, ring, ring.factory.providers()[0])
	ring.waitRotated(t)
	requireCurrent(t, ring.KeyRing, 2)
}

func TestEarlyRotation_AFailureKeepsTheCurrentKey(t *testing.T) {
	ring := newRotatingRing(t, nil)
	ring.factory.fail(errors.New("KEK unavailable"))

	encryptAtLimit(t, ring, ring.factory.providers()[0])
	ring.waitRotated(t)

	requireCurrent(t, ring.KeyRing, 1)
	if len(ring.logs.withEventID(7)) != 1 {
		t.Error("the failed rotation was not logged")
	}
}

func TestEarlyRotation_NeverForAKeyFileVersion(t *testing.T) {
	ring := newRotatingRing(t, func(c *Config) {
		c.KeyFiles = []KeyFile{{Version: 5, Path: "/etc/hkdfguard/keys/orders/key.v5"}}
		c.DisableEphemeralKeyRotation = true
		c.rotationTicks = nil
	})
	requireCurrent(t, ring.KeyRing, 5)

	encryptAtLimit(t, ring, ring.factory.providers()[0])
	ring.requireNoRotation(t)
	requireCurrent(t, ring.KeyRing, 5)
}

func TestRotation_KeepsTheCurrentKeysAlgorithm(t *testing.T) {
	ring := newRotatingRing(t, func(c *Config) {
		c.Algorithm = hkdfguard.AES256GCM
		c.EphemeralKeys = []EphemeralKey{{Version: 1, Algorithm: hkdfguard.ChaCha20Poly1305}}
	})

	ring.tick(t)

	made := ring.factory.providers()
	if len(made) != 2 || made[1].algorithm != hkdfguard.ChaCha20Poly1305 {
		t.Errorf("the rotated key is %v", made[len(made)-1].algorithm)
	}
}

func TestRotation_WithNativeStorage_CreatesNativeKeysForTheService(t *testing.T) {
	ring := newRotatingRing(t, func(c *Config) { c.EphemeralKeyStorage = hkdfguard.EphemeralKeysNative })

	ring.tick(t)

	if ring.factory.natives != 2 || ring.factory.ephemerals != 0 {
		t.Errorf("natives %d, managed %d", ring.factory.natives, ring.factory.ephemerals)
	}
	for _, p := range ring.factory.providers() {
		if !p.native || p.service != "com.example.orders" {
			t.Errorf("native %v for %q", p.native, p.service)
		}
	}
}

// --- Rotation callbacks -----------------------------------------------------------------------

func TestRotationCallbacks_SeeEachNewCurrentVersion_UntilRemoved(t *testing.T) {
	ring := newRotatingRing(t, nil)
	var mu sync.Mutex
	var seen []int
	remove := ring.AddRotationCallback(func(version int) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, version)
	})
	ring.AddRotationCallback(func(int) { panic("a broken callback") })

	ring.tick(t)
	encryptAtLimit(t, ring, ring.factory.providers()[1])
	ring.waitRotated(t)
	remove()
	ring.tick(t)

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(seen, []int{2, 3}) {
		t.Errorf("callbacks saw %v", seen)
	}
	requireCurrent(t, ring.KeyRing, 4)
}

func TestRotationCallbacks_RunWhileTheSupersededKeyStillDecrypts(t *testing.T) {
	ring := newRotatingRing(t, nil)
	ring.rotation.retention = time.Nanosecond // below what Build allows, so v1 retires at the next rotation
	protector, _ := ring.CreateProtector("callback")
	underV1 := protect(t, protector, "old")
	ring.tick(t) // v2 current; v1 first seen superseded

	var reread string
	var rereadErr error
	ring.AddRotationCallback(func(int) { reread, rereadErr = unprotect(protector, underV1) })
	time.Sleep(time.Millisecond)
	ring.tick(t) // v3 current; v1 past its retention, retired after the callback

	if rereadErr != nil || reread != "old" {
		t.Errorf("in the callback: %q, %v", reread, rereadErr)
	}
	if _, ok := ring.TryGet(bg, 1); ok {
		t.Error("v1 not retired")
	}
}

func TestRotationCallbacks_AreNotCalledForALowerVersion(t *testing.T) {
	ring := newRotatingRing(t, func(c *Config) { c.EphemeralKeys = ephemeral(3) })
	called := false
	ring.AddRotationCallback(func(int) { called = true })

	key, _ := newTestKey(t)
	if err := ring.Add(bg, 2, key); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("a lower version was reported as a rotation")
	}
	if remove := ring.AddRotationCallback(nil); remove == nil {
		t.Error("a nil callback returned no remove func")
	}
}
