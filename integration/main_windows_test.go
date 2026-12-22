//go:build windows

package integration

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// testSessions is how many native sessions this test process may hold locked at once. The native
// library locks 28 KiB per key file or native ephemeral key, plus 4 KiB once per process, against
// the minimum working set, whose default fits only about six; these tests open many more over one
// process, so the working set is raised once, before the first session, as
// docs/getting-started.md tells an application to.
const testSessions = 32

func TestMain(m *testing.M) {
	process := windows.CurrentProcess()
	var minimum, maximum uintptr
	var flags uint32
	windows.GetProcessWorkingSetSizeEx(process, &minimum, &maximum, &flags)
	more := uintptr(4096 + 28*1024*testSessions)
	if err := windows.SetProcessWorkingSetSizeEx(process, minimum+more, maximum+more, flags); err != nil {
		fmt.Fprintf(os.Stderr, "SetProcessWorkingSetSizeEx: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
