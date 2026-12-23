//go:build windows

package securefile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The waits for a file another process holds (L10): held without sharing it, or under an
// opportunistic lock that isn't released. Both are made here from this process, through a handle
// of its own, which the read's open treats as it would another process's.

// holdWithoutSharing opens path for reading with no sharing at all, as any account that may read
// it can; the returned function closes it.
func holdWithoutSharing(t *testing.T, path string) func() {
	t.Helper()
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	release := func() {
		if !closed {
			closed = true
			windows.CloseHandle(handle)
		}
	}
	t.Cleanup(release)
	return release
}

// FSCTL_REQUEST_OPLOCK and its buffers (winioctl.h), which golang.org/x/sys/windows doesn't define.
const (
	fsctlRequestOplock       = 0x00090240
	oplockLevelRead          = 0x1
	oplockLevelHandle        = 0x2
	oplockLevelWrite         = 0x4
	requestOplockFlagRequest = 0x1
)

type requestOplockInput struct {
	structureVersion, structureLength uint16
	requestedOplockLevel, flags       uint32
}

type requestOplockOutput struct {
	structureVersion, structureLength   uint16
	originalOplockLevel, newOplockLevel uint32
	flags, accessMode                   uint32
	shareMode                           uint16
	_                                   uint16
}

// holdOplock takes a read-write-handle opportunistic lock on path, as any account that may read it
// can, and never acknowledges its break: so an open that waited on it would wait without end. It
// is released when the test ends.
func holdOplock(t *testing.T, path string) {
	t.Helper()
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		t.Fatal(err)
	}
	// The request stays pending, writing to these, until the lock is broken or the handle closed:
	// they are kept alive (and the handle closed first) until the test ends.
	input := &requestOplockInput{structureVersion: 1, requestedOplockLevel: oplockLevelRead | oplockLevelHandle | oplockLevelWrite, flags: requestOplockFlagRequest}
	input.structureLength = uint16(unsafe.Sizeof(*input))
	output := &requestOplockOutput{structureVersion: 1}
	output.structureLength = uint16(unsafe.Sizeof(*output))
	overlapped := &windows.Overlapped{HEvent: event}
	err = windows.DeviceIoControl(handle, fsctlRequestOplock, (*byte)(unsafe.Pointer(input)), uint32(unsafe.Sizeof(*input)),
		(*byte)(unsafe.Pointer(output)), uint32(unsafe.Sizeof(*output)), nil, overlapped)
	t.Cleanup(func() {
		windows.CloseHandle(handle)
		var transferred uint32
		windows.GetOverlappedResult(handle, overlapped, &transferred, true)
		windows.CloseHandle(event)
		_, _, _ = input, output, overlapped
	})
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		t.Fatalf("FSCTL_REQUEST_OPLOCK: %v; want it granted (ERROR_IO_PENDING)", err)
	}
}

func TestWindowsKeyFile_RefusesAFileAnotherProcessHoldsWithoutSharing_AfterRetrying(t *testing.T) {
	path := filepath.Join(windowsKeyDirectory(t), "v1.key")
	writeKeyFile(t, path, wrapped())
	holdWithoutSharing(t, path)

	start := time.Now()
	_, err := readKeyFile(t, path, trustCurrentUser(t))
	requireKeyFileError(t, err, ErrBusy, "held open by another process", "without sharing it for reading")
	var retried time.Duration
	for _, d := range sharingRetryDelays {
		retried += d
	}
	if elapsed := time.Since(start); elapsed < retried || elapsed > 5*time.Second {
		t.Errorf("refused after %v; want it retried for about %v first", elapsed, retried)
	}
}

func TestWindowsKeyFile_ReadsAFileReleasedWhileRetrying(t *testing.T) {
	path := filepath.Join(windowsKeyDirectory(t), "v1.key")
	contents := wrapped()
	writeKeyFile(t, path, contents)
	release := holdWithoutSharing(t, path)
	timer := time.AfterFunc(40*time.Millisecond, release)
	defer timer.Stop()

	got, err := readKeyFile(t, path, trustCurrentUser(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, contents) {
		t.Error("read the wrong contents")
	}
}

func TestWindowsKeyFile_DoesNotHangOnAnOplock_ButStopsWhenTheContextEnds(t *testing.T) {
	path := filepath.Join(windowsKeyDirectory(t), "v1.key")
	writeKeyFile(t, path, wrapped())
	holdOplock(t, path)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := ReadTrustedFile(ctx, path, trustCurrentUser(t), 4096)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v; want the context's deadline", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("returned after %v; want it soon after the context's deadline", elapsed)
	}
}

func TestWindowsKeyFile_RefusesAFileHeldUnderAnOplock_AfterTheWait(t *testing.T) {
	path := filepath.Join(windowsKeyDirectory(t), "v1.key")
	writeKeyFile(t, path, wrapped())
	holdOplock(t, path)

	start := time.Now()
	_, err := readKeyFile(t, path, trustCurrentUser(t))
	requireKeyFileError(t, err, ErrBusy, "opportunistic lock", fmt.Sprint(oplockWait))
	if elapsed := time.Since(start); elapsed < oplockWait || elapsed > oplockWait+5*time.Second {
		t.Errorf("refused after %v; want it after about %v", elapsed, oplockWait)
	}
}

func TestBusyKindOf_SharingViolationAndOplockOnly(t *testing.T) {
	for _, c := range []struct {
		err  error
		want busyKind
	}{
		{windows.ERROR_SHARING_VIOLATION, sharedBusy},
		{fmt.Errorf("wrapped: %w", windows.ERROR_SHARING_VIOLATION), sharedBusy},
		{windows.ERROR_OPLOCK_BREAK_IN_PROGRESS, oplockedBusy},
		{windows.ERROR_ACCESS_DENIED, notBusy},
		{windows.ERROR_FILE_NOT_FOUND, notBusy},
	} {
		if got := busyKindOf(c.err); got != c.want {
			t.Errorf("busyKindOf(%v) = %d; want %d", c.err, got, c.want)
		}
	}
}

func TestOpenFailure_ReportsAnOplockAsBusy(t *testing.T) {
	err := openFailure(`C:\keys\v1.key`, "key file", windows.ERROR_OPLOCK_BREAK_IN_PROGRESS)
	requireKeyFileError(t, err, ErrBusy, "opportunistic lock")
}
