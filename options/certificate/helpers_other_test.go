//go:build !windows && !linux && !darwin

package certificate

import (
	"testing"

	"github.com/runsecure/hkdfguard-go/securefile"
)

// trustedFolder skips the test: securefile reads files on Windows, Linux and macOS only.
func trustedFolder(t *testing.T) string {
	t.Helper()
	t.Skip("Trusted files are read on Windows, Linux and macOS only.")
	return ""
}

var testTrust = securefile.AdministratorsOnly()

func runningAsRoot() bool { return false }
