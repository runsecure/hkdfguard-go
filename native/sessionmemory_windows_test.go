//go:build windows

package native

import "testing"

// On Windows, ReserveSessionMemory raises this very process's maximum and then minimum working set
// by what the sessions lock, keeping each limit's kind.
func TestReserveSessionMemory_RaisesThisProcesssWorkingSet(t *testing.T) {
	process := processWorkingSet{process: currentProcess()}
	beforeMinimum, beforeMaximum, beforeFlags, err := process.get()
	if err != nil {
		t.Fatal(err)
	}
	if err := ReserveSessionMemory(2); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = process.set(beforeMinimum, beforeMaximum, sameLimits(beforeFlags)) })
	minimum, maximum, flags, err := process.get()
	if err != nil {
		t.Fatal(err)
	}
	more := bytesFor(t, 2)
	if minimum != beforeMinimum+more || maximum != beforeMaximum+more {
		t.Fatalf("working set %d to %d; want %d to %d", minimum, maximum, beforeMinimum+more, beforeMaximum+more)
	}
	if sameLimits(flags) != sameLimits(beforeFlags) {
		t.Fatalf("limits 0x%x; were 0x%x", flags, beforeFlags)
	}
}
