package native

import (
	"fmt"
	"math"
	"os"
)

// The Windows native library locks each session's keys into RAM with VirtualLock, so they are never
// written to the page file: 28 KiB a session - each key file, once per identity that uses it, and
// each native ephemeral key - and 4 KiB more once per process. Windows bounds what a process may
// lock by its minimum working set, which starts at 200 KiB: about six sessions in a process that
// locks nothing else, fewer than the default SessionMaxSessions of 8. The library never raises it
// itself, and under the default SessionRequireLockedMemory of 1 the session past what fits is
// refused with MEMORY_PROTECTION_FAILED (-118). ReserveSessionMemory raises it. It is the Go port of
// the Python and Ruby ports' NativeSessionMemory.reserve / SessionMemory.reserve.
const (
	// SessionMemoryPerSession is what the Windows library locks for one session.
	SessionMemoryPerSession = 28 * 1024

	// SessionMemoryPerProcess is what the Windows library locks once per process, for its own keys.
	SessionMemoryPerProcess = 4 * 1024

	// MaxSessions is the most sessions a process can hold: the policy ceilings of SessionMaxSessions
	// (64) and SessionMaxWrappedSessions (256).
	MaxSessions = 64 + 256
)

// SessionMemoryBytes is what the Windows library locks for sessions sessions held at once: 4 KiB
// plus 28 KiB each. It fails, with an error matching os.ErrInvalid, for a count below 1 or above
// MaxSessions.
func SessionMemoryBytes(sessions int) (int, error) {
	if sessions < 1 || sessions > MaxSessions {
		return 0, fmt.Errorf("native: sessions must be 1 to %d, not %d: %w", MaxSessions, sessions, os.ErrInvalid)
	}
	return SessionMemoryPerProcess + SessionMemoryPerSession*sessions, nil
}

// ReserveSessionMemory makes room for what the Windows native library locks for sessions sessions
// held at once, so opening a key doesn't fail with MEMORY_PROTECTION_FAILED (-118). Call it once,
// early in startup, before the first key ring is built:
//
//	if err := native.ReserveSessionMemory(8 + 2); err != nil { // SessionMaxSessions, plus the native ephemeral keys held at once
//		log.Fatal(err)
//	}
//
// Count every session the process holds at once: each key file once per identity that uses it (up
// to SessionMaxSessions, 8 by default, at most 64), plus each native ephemeral key it holds (up to
// SessionMaxWrappedSessions, 16 by default, at most 256). Add room for anything else the process
// locks. A process that holds no more than two or three keys at once doesn't need it.
//
// On Windows it raises the process's maximum and then minimum working set by
// SessionMemoryBytes(sessions) (SetProcessWorkingSetSizeEx). Each limit stays the kind it was: soft,
// as by default - Windows doesn't hold the process to it, and only locked pages are guaranteed to
// stay in RAM - or hard, if the process or its job set one, which is raised but never cleared. Each
// call adds to what earlier calls reserved. It needs the "Increase a process working set" right
// (SeIncreaseWorkingSetPrivilege), which Windows grants to Users by default; if Windows refuses, it
// returns the error and changes nothing.
//
// On Linux and macOS it does nothing, so cross-platform code can call it unconditionally: there the
// library locks with mlock, bounded by RLIMIT_MEMLOCK, which the service's configuration sets
// (LimitMEMLOCK= in a systemd unit), not the process. The count is checked everywhere: it fails,
// with an error matching os.ErrInvalid, for one below 1 or above MaxSessions.
func ReserveSessionMemory(sessions int) error {
	more, err := SessionMemoryBytes(sessions)
	if err != nil {
		return err
	}
	return reserveOnPlatform(uintptr(more))
}

// workingSet reads and sets a process's working-set limits: GetProcessWorkingSetSizeEx and
// SetProcessWorkingSetSizeEx, behind an interface so reserveWorkingSet is tested on every platform.
type workingSet interface {
	get() (minimum, maximum uintptr, flags uint32, err error)
	set(minimum, maximum uintptr, flags uint32) error
}

// The QUOTA_LIMITS_HARDWS_* flags (winnt.h): each limit hard (ENABLE) or soft (DISABLE).
const (
	hardMinimumEnable  = 0x1
	hardMinimumDisable = 0x2
	hardMaximumEnable  = 0x4
	hardMaximumDisable = 0x8
)

// reserveWorkingSet raises the maximum working set by more, then the minimum - a minimum above the
// maximum is refused - each limit kept hard or soft as it was. A refused minimum puts the maximum
// back, so a failure changes nothing.
func reserveWorkingSet(more uintptr, process workingSet) error {
	minimum, maximum, flags, err := process.get()
	if err != nil {
		return workingSetError("GetProcessWorkingSetSizeEx", err)
	}
	if maximum > math.MaxUint-more || minimum > math.MaxUint-more {
		return fmt.Errorf("native: the working set (%d to %d bytes) can't be raised by %d more: %w", minimum, maximum, more, os.ErrInvalid)
	}
	limits := sameLimits(flags)
	if err := process.set(minimum, maximum+more, limits); err != nil {
		return workingSetError("SetProcessWorkingSetSizeEx", err)
	}
	if err := process.set(minimum+more, maximum+more, limits); err != nil {
		_ = process.set(minimum, maximum, flags) // put the maximum back
		return workingSetError("SetProcessWorkingSetSizeEx", err)
	}
	return nil
}

// sameLimits is the flags that keep each limit the kind GetProcessWorkingSetSizeEx reported - hard
// or soft - and soft where it reported neither, or both, as Windows' default is.
func sameLimits(flags uint32) uint32 {
	minimum := flags & (hardMinimumEnable | hardMinimumDisable)
	maximum := flags & (hardMaximumEnable | hardMaximumDisable)
	if minimum != hardMinimumEnable && minimum != hardMinimumDisable {
		minimum = hardMinimumDisable
	}
	if maximum != hardMaximumEnable && maximum != hardMaximumDisable {
		maximum = hardMaximumDisable
	}
	return minimum | maximum
}

func workingSetError(function string, err error) error {
	return fmt.Errorf("native: %s could not raise the working set for the native library's locked session memory: %w", function, err)
}
