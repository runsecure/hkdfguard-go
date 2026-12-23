//go:build windows

package integration

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// keyFileDirectory is a fresh folder the native library reads key files from: inside
// <first key file root>\<user>-tests, which native/scripts/provision-windows-test-key.ps1 creates
// for the test account, or the test is skipped saying why. The first root is the policy's
// KeyRootPaths (HKLM\Software\Policies\HkdfGuard), or by default <system drive>\HkdfGuardKeys.
func keyFileDirectory(t *testing.T) string {
	t.Helper()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	name := account.Username
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	parent := filepath.Join(firstKeyFileRoot(t), name+"-tests")
	if info, err := os.Stat(parent); err != nil || !info.IsDir() {
		t.Skipf("%s is missing: native/scripts/provision-windows-test-key.ps1 creates it", parent)
	}
	directory, err := os.MkdirTemp(parent, "keys-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

// firstKeyFileRoot is the first of the native policy's key file roots, as the provisioning script
// reads it.
func firstKeyFileRoot(t *testing.T) string {
	t.Helper()
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `Software\Policies\HkdfGuard`, registry.QUERY_VALUE)
	if err == nil {
		defer key.Close()
		if roots, _, err := key.GetStringsValue("KeyRootPaths"); err == nil {
			for _, root := range roots {
				if root = strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(root), "/", `\`), `\`); root != "" {
					return root
				}
			}
			t.Skip(`HKLM\Software\Policies\HkdfGuard\KeyRootPaths lists no folder`)
		}
	}
	windowsDirectory, err := windows.GetWindowsDirectory()
	if err != nil || len(windowsDirectory) < 3 {
		t.Fatalf("GetWindowsDirectory = %q, %v", windowsDirectory, err)
	}
	return strings.ToUpper(windowsDirectory[:3]) + "HkdfGuardKeys"
}

// outsideKeyRootsDirectory is a temporary folder beneath no key file root, by its long path: the
// library refuses an 8.3 short name anywhere in a path.
func outsideKeyRootsDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	short, err := syscall.UTF16PtrFromString(directory)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, 32767)
	n, err := syscall.GetLongPathName(short, &buffer[0], uint32(len(buffer)))
	if err != nil || n == 0 || int(n) >= len(buffer) {
		t.Fatalf("GetLongPathName(%s) = %d, %v", directory, n, err)
	}
	return syscall.UTF16ToString(buffer[:n])
}

// writeKeyFile writes contents; under the production security model the library also wants the
// protected ACL hkdfguard wrap gives a key file, so tests that write one themselves accept -39.
func writeKeyFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}
