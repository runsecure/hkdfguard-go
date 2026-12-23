//go:build !windows

package integration

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/runsecure/hkdfguard-go/internal/keyfiledir"
)

// linuxKeyRoot is a default key file root of the Linux library, which its packages create;
// scripts/provision-linux-test-key.sh creates <root>/<user>-tests in it for the test account.
const linuxKeyRoot = "/var/lib/hkdfguard/keys"

// keyFileDirectory is a fresh private (0700) folder the native library reads key files from: one
// beneath a key file root of the native policy, or the test is skipped saying why.
//
//   - Linux: inside /var/lib/hkdfguard/keys/<user>-tests, owned by the test account.
//   - macOS: inside ~/.hkdfguard/go-tests - ~/.hkdfguard is the development key file root when no
//     policy is installed; a Mac with a policy must list it in KeyFileRoots.
func keyFileDirectory(t *testing.T) string {
	t.Helper()
	var parent string
	switch runtime.GOOS {
	case "linux":
		account, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		parent = filepath.Join(linuxKeyRoot, account.Username+"-tests")
		info, err := os.Stat(parent)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			t.Skipf("%s is missing, not this account's, or writable by others: sudo native/scripts/provision-linux-test-key.sh creates it", parent)
		}
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		parent = filepath.Join(home, ".hkdfguard", "go-tests")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o700); err != nil {
			t.Fatal(err)
		}
	default:
		t.Skipf("the native library does not run on %s", runtime.GOOS)
	}
	directory, err := os.MkdirTemp(parent, "keys-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

// outsideKeyRootsDirectory is a private folder beneath no key file root.
func outsideKeyRootsDirectory(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "linux" {
		return keyfiledir.New(t, "outside-")
	}
	return t.TempDir()
}

// writeKeyFile writes contents as hkdfguard wrap writes a key file: mode 0600.
func writeKeyFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(fmt.Errorf("chmod: %w", err))
	}
}
