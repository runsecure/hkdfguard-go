package native

import "sync"

var (
	hostMu      sync.Mutex
	hostLoaded  kmsLibrary
	loadLibrary = loadPlatformLibrary // each platform's loader; swapped only by tests
)

// hostLibrary verifies and loads the current OS's native library exactly once per process,
// returning the same binding on every later call - guarded, so a call into a group the library
// lacks never reaches native code. A failure isn't cached, so a fixed installation is picked up by
// the next call.
func hostLibrary() (kmsLibrary, error) {
	hostMu.Lock()
	defer hostMu.Unlock()

	if hostLoaded != nil {
		return hostLoaded, nil
	}

	library, err := loadLibrary()
	if err != nil {
		return nil, classify(err)
	}
	hostLoaded = guarded{library}
	return hostLoaded, nil
}

// LibraryCapabilities verifies and loads the native library, if it isn't already, and reports which
// function groups it exports. The loader's errors (ErrNotInstalled, ErrUntrusted,
// ErrUnsupportedPlatform) are returned as they are.
func LibraryCapabilities() (Capabilities, error) {
	library, err := hostLibrary()
	if err != nil {
		return 0, err
	}
	return library.capabilities(), nil
}
