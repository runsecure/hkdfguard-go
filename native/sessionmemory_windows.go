//go:build windows

package native

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// reserveOnPlatform raises this process's working set by more.
func reserveOnPlatform(more uintptr) error {
	return reserveWorkingSet(more, processWorkingSet{process: currentProcess()})
}

// procGetProcessWorkingSetSizeEx is called directly: golang.org/x/sys/windows declares it with no
// result, so a failure would go unseen and read as limits of zero.
var procGetProcessWorkingSetSizeEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessWorkingSetSizeEx")

// processWorkingSet is a process's working set, through Win32.
type processWorkingSet struct{ process windows.Handle }

func (p processWorkingSet) get() (minimum, maximum uintptr, flags uint32, err error) {
	if err := procGetProcessWorkingSetSizeEx.Find(); err != nil {
		return 0, 0, 0, err
	}
	// Each pointer is converted in the call expression, as SyscallN requires.
	ok, _, callErr := syscall.SyscallN(procGetProcessWorkingSetSizeEx.Addr(), uintptr(p.process),
		uintptr(unsafe.Pointer(&minimum)), uintptr(unsafe.Pointer(&maximum)), uintptr(unsafe.Pointer(&flags)))
	if uint32(ok) == 0 {
		if callErr == 0 {
			return 0, 0, 0, syscall.EINVAL
		}
		return 0, 0, 0, callErr
	}
	return minimum, maximum, flags, nil
}

func (p processWorkingSet) set(minimum, maximum uintptr, flags uint32) error {
	return windows.SetProcessWorkingSetSizeEx(p.process, minimum, maximum, flags)
}

// currentProcess is the pseudo-handle for this process.
func currentProcess() windows.Handle { return windows.CurrentProcess() }
