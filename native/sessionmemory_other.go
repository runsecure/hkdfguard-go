//go:build !windows

package native

// reserveOnPlatform does nothing: on Linux and macOS the library locks with mlock, bounded by
// RLIMIT_MEMLOCK, which the service's configuration sets, not the process.
func reserveOnPlatform(uintptr) error { return nil }
