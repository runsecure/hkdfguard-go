//go:build windows

package integration

import (
	"fmt"
	"os"
	"testing"

	"github.com/runsecure/hkdfguard-go/native"
)

// testSessions is how many native sessions this test process may hold locked at once. The native
// library locks 28 KiB per key file or native ephemeral key, plus 4 KiB once per process, against
// the minimum working set, whose default fits only about six; these tests open many more over one
// process, so the working set is raised once, before the first session, as
// docs/getting-started.md tells an application to.
const testSessions = 32

func TestMain(m *testing.M) {
	if err := native.ReserveSessionMemory(testSessions); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
