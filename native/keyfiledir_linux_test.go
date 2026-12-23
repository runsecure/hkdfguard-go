//go:build linux

package native

import (
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/runsecure/hkdfguard-go/internal/keyfiledir"
)

// linuxTestKeyRoot is a default key file root of the Linux library, which its packages create;
// scripts/provision-linux-test-key.sh creates <root>/<user>-tests in it for the test account.
const linuxTestKeyRoot = "/var/lib/hkdfguard/keys"

// keyFileDirectory is a fresh private (0700) directory for the files these tests hand to the native
// library, which refuses a key file under any group- or other-writable directory (so never under
// t.TempDir() on Linux) and, where it enforces key file roots, anywhere outside them. It is made
// inside the first of:
//
//   - HKDFGUARD_TEST_KEY_DIRECTORY, when set;
//   - /var/lib/hkdfguard/keys/<user>-tests, when the provisioning script made it for this account;
//   - a private directory outside the key file roots (keyfiledir.New) - where the host has no
//     provisioned test folder, as on CI.
func keyFileDirectory(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("HKDFGUARD_TEST_KEY_DIRECTORY")
	if parent == "" {
		if account, err := user.Current(); err == nil {
			candidate := filepath.Join(linuxTestKeyRoot, account.Username+"-tests")
			if privateToThisAccount(candidate) {
				parent = candidate
			}
		}
	}
	if parent == "" {
		return keyfiledir.New(t, "keys-")
	}
	if !privateToThisAccount(parent) {
		t.Fatalf("%s must be a directory owned by this account and writable by no one else", parent)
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

// privateToThisAccount reports whether path is a real directory owned by this account and
// writable by neither group nor others.
func privateToThisAccount(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}
