package native

import (
	"context"
	"errors"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

// swapLoader replaces the platform loader for one test, starting from nothing loaded.
func swapLoader(t *testing.T, load func() (kmsLibrary, error)) {
	t.Helper()
	hostMu.Lock()
	previousLoaded, previousLoad := hostLoaded, loadLibrary
	hostLoaded, loadLibrary = nil, load
	hostMu.Unlock()

	t.Cleanup(func() {
		hostMu.Lock()
		hostLoaded, loadLibrary = previousLoaded, previousLoad
		hostMu.Unlock()
	})
}

func TestHostLibrary_LoadsOnce_AndReturnsTheSameBindingEveryTime(t *testing.T) {
	loads := 0
	library := &fakeLibrary{}
	swapLoader(t, func() (kmsLibrary, error) { loads++; return library, nil })

	first, err1 := hostLibrary()
	second, err2 := hostLibrary()

	if err1 != nil || err2 != nil || first != (guarded{library}) || second != first || loads != 1 {
		t.Errorf("got %v/%v, %v/%v after %d loads", first, err1, second, err2, loads)
	}
}

func TestHostLibrary_DoesNotCacheAFailure(t *testing.T) {
	attempts := 0
	library := &fakeLibrary{}
	swapLoader(t, func() (kmsLibrary, error) {
		attempts++
		if attempts == 1 {
			return nil, notInstalled("not yet")
		}
		return library, nil
	})

	if _, err := hostLibrary(); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("first attempt error = %v, want ErrNotInstalled", err)
	}
	if got, err := hostLibrary(); err != nil || got != (guarded{library}) {
		t.Errorf("second attempt = %v, %v; want the library", got, err)
	}
}

func TestHostLibrary_ClassifiesAnUnexpectedFailureAsUntrusted(t *testing.T) {
	cause := errors.New("statx('/usr') failed with errno 13")
	swapLoader(t, func() (kmsLibrary, error) { return nil, cause })

	_, err := hostLibrary()

	if !errors.Is(err, ErrUntrusted) || !errors.Is(err, cause) {
		t.Errorf("error = %v, want ErrUntrusted wrapping the cause", err)
	}
}

func TestLibraryCapabilities_ReportsTheLoadedLibrarysGroups(t *testing.T) {
	library := withCaps(CapabilityAead | CapabilitySecrets)
	swapLoader(t, func() (kmsLibrary, error) { return library, nil })

	capabilities, err := LibraryCapabilities()

	if err != nil || capabilities != CapabilityAead|CapabilitySecrets {
		t.Errorf("LibraryCapabilities = %v, %v", capabilities, err)
	}
}

func TestLibraryCapabilities_ReportsALoadFailure(t *testing.T) {
	swapLoader(t, func() (kmsLibrary, error) { return nil, untrusted("bad signature") })

	if _, err := LibraryCapabilities(); !errors.Is(err, ErrUntrusted) {
		t.Errorf("error = %v, want ErrUntrusted", err)
	}
}

func TestNewFactory_UsesTheHostLibrary_AndReportsALoadFailure(t *testing.T) {
	swapLoader(t, func() (kmsLibrary, error) { return nil, untrusted("bad signature") })

	_, err := NewFactory().CreateNativeEphemeral(context.Background(), "test.service", hkdfguard.AES256GCM)

	if !errors.Is(err, ErrUntrusted) {
		t.Errorf("error = %v, want ErrUntrusted", err)
	}
}

func TestHostLibrary_GuardsAGroupTheLibraryLacks(t *testing.T) {
	library := withCaps(CapabilityHardening)
	swapLoader(t, func() (kmsLibrary, error) { return library, nil })
	loaded, _ := hostLibrary()

	status, _ := loaded.encrypt("test.service", "/k", 1, nil, nil, make([]byte, 64))

	if status != statusNotSupported || library.encryptCalls != 0 {
		t.Errorf("status = %d after %d native calls; want statusNotSupported and none", status, library.encryptCalls)
	}
}
