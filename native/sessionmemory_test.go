package native

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
)

// ReserveSessionMemory: the sizing, and the working-set calls against a fake working set, on every
// platform. sessionmemory_windows_test.go raises this very process's.

const kib = 1024

// fakeWorkingSet is GetProcessWorkingSetSizeEx and SetProcessWorkingSetSizeEx over a scripted
// working set, refusing, as Windows does, a minimum above the maximum.
type fakeWorkingSet struct {
	minimum, maximum uintptr
	flags            uint32
	getFails         bool
	setFailsOn       int // the 1-based set call to refuse; 0 for none
	sets             [][3]uintptr
}

func newFakeWorkingSet() *fakeWorkingSet {
	return &fakeWorkingSet{minimum: 200 * kib, maximum: 1380 * kib}
}

func (f *fakeWorkingSet) get() (uintptr, uintptr, uint32, error) {
	if f.getFails {
		return 0, 0, 0, errors.New("access denied")
	}
	return f.minimum, f.maximum, f.flags, nil
}

func (f *fakeWorkingSet) set(minimum, maximum uintptr, flags uint32) error {
	f.sets = append(f.sets, [3]uintptr{minimum, maximum, uintptr(flags)})
	if len(f.sets) == f.setFailsOn || minimum > maximum {
		return errors.New("the working set can't be set so")
	}
	f.minimum, f.maximum, f.flags = minimum, maximum, flags
	return nil
}

func bytesFor(t *testing.T, sessions int) uintptr {
	t.Helper()
	n, err := SessionMemoryBytes(sessions)
	if err != nil {
		t.Fatal(err)
	}
	return uintptr(n)
}

func TestSessionMemoryBytes_ASessionLocks28KiB_AndTheProcess4KiBOnce(t *testing.T) {
	for sessions, want := range map[int]int{1: 32 * kib, 8: 4*kib + 8*28*kib, 64: 1796 * kib, MaxSessions: 4*kib + 320*28*kib} {
		if got := bytesFor(t, sessions); got != uintptr(want) {
			t.Errorf("%d sessions: %d bytes, want %d", sessions, got, want)
		}
	}
}

func TestReserveSessionMemory_RefusesACountOutsideThePolicyCeilings_OnEveryPlatform(t *testing.T) {
	for _, sessions := range []int{0, -1, MaxSessions + 1} {
		if _, err := SessionMemoryBytes(sessions); !errors.Is(err, os.ErrInvalid) || !strings.Contains(err.Error(), "sessions must be 1 to 320") {
			t.Errorf("SessionMemoryBytes(%d): %v; want os.ErrInvalid", sessions, err)
		}
		if err := ReserveSessionMemory(sessions); !errors.Is(err, os.ErrInvalid) {
			t.Errorf("ReserveSessionMemory(%d) on %s: %v; want os.ErrInvalid", sessions, runtime.GOOS, err)
		}
	}
}

func TestReserveSessionMemory_DoesNothingButCheckTheCount_AwayFromWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("raises the working set here: sessionmemory_windows_test.go")
	}
	if err := ReserveSessionMemory(8); err != nil {
		t.Fatal(err)
	}
}

func TestReserveWorkingSet_RaisesTheMaximumFirst_ThenTheMinimum_BothSoft(t *testing.T) {
	process := &fakeWorkingSet{minimum: 200 * kib, maximum: 210 * kib} // a maximum the raised minimum would pass
	more := bytesFor(t, 8)
	if err := reserveWorkingSet(more, process); err != nil {
		t.Fatal(err)
	}
	soft := uintptr(hardMinimumDisable | hardMaximumDisable)
	want := [][3]uintptr{{200 * kib, 210*kib + more, soft}, {200*kib + more, 210*kib + more, soft}}
	if fmt.Sprint(process.sets) != fmt.Sprint(want) {
		t.Fatalf("sets %v, want %v", process.sets, want)
	}
	if process.minimum != 200*kib+more || process.maximum != 210*kib+more {
		t.Fatalf("working set %d to %d", process.minimum, process.maximum)
	}
}

func TestReserveWorkingSet_KeepsEachLimitHardOrSoftAsItWas(t *testing.T) {
	for reported, kept := range map[uint32]uint32{
		0:                                       hardMinimumDisable | hardMaximumDisable, // neither reported: Windows' soft default
		hardMinimumDisable | hardMaximumDisable: hardMinimumDisable | hardMaximumDisable,
		hardMinimumDisable | hardMaximumEnable:  hardMinimumDisable | hardMaximumEnable, // a hard maximum the process or its job set
		hardMinimumEnable | hardMaximumEnable:   hardMinimumEnable | hardMaximumEnable,
		hardMinimumEnable | hardMinimumDisable | hardMaximumEnable: hardMinimumDisable | hardMaximumEnable, // both bits for one limit: soft
	} {
		process := newFakeWorkingSet()
		process.flags = reported
		if err := reserveWorkingSet(bytesFor(t, 8), process); err != nil {
			t.Fatal(err)
		}
		for _, set := range process.sets {
			if uint32(set[2]) != kept {
				t.Errorf("reported 0x%x: set with 0x%x, want 0x%x", reported, set[2], kept)
			}
		}
	}
}

func TestReserveWorkingSet_EachCallAddsToWhatEarlierCallsReserved(t *testing.T) {
	process := newFakeWorkingSet()
	for _, sessions := range []int{8, 2} {
		if err := reserveWorkingSet(bytesFor(t, sessions), process); err != nil {
			t.Fatal(err)
		}
	}
	if want := 200*kib + bytesFor(t, 8) + bytesFor(t, 2); process.minimum != want {
		t.Fatalf("minimum %d, want %d", process.minimum, want)
	}
}

func TestReserveWorkingSet_AWorkingSetThatCantBeRead_ChangesNothing(t *testing.T) {
	process := newFakeWorkingSet()
	process.getFails = true
	if err := reserveWorkingSet(bytesFor(t, 8), process); err == nil || !strings.Contains(err.Error(), "GetProcessWorkingSetSizeEx could not raise the working set") {
		t.Fatalf("got %v", err)
	}
	if len(process.sets) != 0 {
		t.Fatalf("set %v", process.sets)
	}
}

func TestReserveWorkingSet_ARefusedMaximum_ChangesNothing(t *testing.T) {
	process := newFakeWorkingSet()
	process.setFailsOn = 1
	if err := reserveWorkingSet(bytesFor(t, 8), process); err == nil || !strings.Contains(err.Error(), "SetProcessWorkingSetSizeEx") {
		t.Fatalf("got %v", err)
	}
	if process.minimum != 200*kib || process.maximum != 1380*kib {
		t.Fatalf("working set %d to %d", process.minimum, process.maximum)
	}
}

func TestReserveWorkingSet_ARefusedMinimum_PutsTheMaximumBack(t *testing.T) {
	process := newFakeWorkingSet()
	process.setFailsOn = 2
	if err := reserveWorkingSet(bytesFor(t, 8), process); err == nil || !strings.Contains(err.Error(), "SetProcessWorkingSetSizeEx") {
		t.Fatalf("got %v", err)
	}
	if process.minimum != 200*kib || process.maximum != 1380*kib || process.flags != 0 {
		t.Fatalf("working set %d to %d, flags 0x%x", process.minimum, process.maximum, process.flags)
	}
}

func TestReserveWorkingSet_RefusesALimitThatWouldOverflow(t *testing.T) {
	process := newFakeWorkingSet()
	process.maximum = ^uintptr(0) - 10
	if err := reserveWorkingSet(bytesFor(t, 8), process); !errors.Is(err, os.ErrInvalid) || len(process.sets) != 0 {
		t.Fatalf("got %v, sets %v", err, process.sets)
	}
}
