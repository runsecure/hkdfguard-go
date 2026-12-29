//go:build linux

package native

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// The Linux loader's path checks against this machine's real filesystem, and the
// installed libhkdfguard1 package where there is one. These need no cgo; the dynamic-linker
// checks and the native round trips are in kms_linux_cgo_test.go.

// installedLinuxLibraryPath is where the package installed the library, skipping the test if it
// isn't installed.
func installedLinuxLibraryPath(t *testing.T) string {
	t.Helper()
	candidates, err := linuxCandidatePaths(runtime.GOARCH)
	if err != nil {
		t.Skipf("no package for this architecture: %v", err)
	}
	for _, candidate := range candidates {
		if linuxProbe(candidate) == 0 {
			return candidate
		}
	}
	t.Skip("the libhkdfguard1 package is not installed")
	return ""
}

func TestLinuxSystem_ThePackageDatabase_WhereThereIsOne_IsTrustedAndRead(t *testing.T) {
	if linuxProbe(linuxPackageStatusPath) != 0 {
		t.Skipf("no dpkg database at %s", linuxPackageStatusPath)
	}

	status, err := linuxReadPackageStatus()
	if err != nil {
		t.Fatal(err)
	}
	// libc6 is installed for the process's architecture on every dpkg host.
	architecture := linuxPackageArchitecture(runtime.GOARCH)
	if architecture == "" {
		t.Skipf("no package for %s", runtime.GOARCH)
	}
	version, found := linuxInstalledPackageVersion(status, "libc6", architecture)
	if !found || version == "" {
		t.Fatalf("libc6 for %s not found among %d bytes of %s", architecture, len(status), linuxPackageStatusPath)
	}
	t.Logf("libc6 %s", version)
}

func TestLinuxSystem_TheInstalledLibrary_IsAtLeastTheMinimumVersion(t *testing.T) {
	path := installedLinuxLibraryPath(t)

	stated, found, err := elfReadVersionNoteFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if found {
		if err := linuxRequireStatedVersion(path, stated); err != nil {
			t.Fatal(err)
		}
		t.Logf("the library states version %s", stated)
		return
	}
	status, err := linuxReadPackageStatus()
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxRequireMinimumVersion(path, linuxPackageArchitecture(runtime.GOARCH), status); err != nil {
		t.Fatal(err)
	}
	version, _ := linuxInstalledPackageVersion(status, linuxPackageName, linuxPackageArchitecture(runtime.GOARCH))
	t.Logf("installed %s %s", linuxPackageName, version)
}

// requireRootOwnedFileSystem skips a test that relies on this host's system library chain being
// root's: in a user-namespace sandbox (a Flatpak, bubblewrap or similar), / is a tmpfs the user
// owns, so the loader - rightly - trusts nothing beneath it.
func requireRootOwnedFileSystem(t *testing.T) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat("/", &st); err != nil {
		t.Skipf("/: %v", err)
	}
	if st.Uid != 0 {
		t.Skipf("/ is owned by uid %d, not root (a user-namespace sandbox?): the loader trusts nothing here", st.Uid)
	}
}

func resolveReal(path string, expected fileType, allowMissing bool) (string, bool, error) {
	return linuxResolveTrusted(path, expected, linuxStatus, linuxReadLink, allowMissing)
}

func TestLinuxSystem_TheRootAndSystemLibraryDirectories_AreTrusted(t *testing.T) {
	requireRootOwnedFileSystem(t)
	for _, directory := range []string{"/", "/usr/lib"} {
		resolved, found, err := resolveReal(directory, fileDirectory, false)
		if err != nil || !found || resolved != directory {
			t.Errorf("%s resolves to %q, %v, %v", directory, resolved, found, err)
		}
	}
}

func TestLinuxSystem_ADirectoryThisUserCreated_IsNotTrusted_ForTheLibraryPath(t *testing.T) {
	// The attack this loader exists to stop: a directory the service's own user (or anyone)
	// can write, put on LD_LIBRARY_PATH so a dependency is found there first.
	directory := t.TempDir()

	err := linuxVerifyEnvironment(map[string][]string{envLibraryPath: {directory}}, func(p string, expected fileType) error {
		_, _, err := resolveReal(p, expected, true)
		return err
	})

	requireUntrusted(t, err, directory)
}

func TestLinuxSystem_TheLinkersVariables_AreReadFromProcEnviron(t *testing.T) {
	// Whatever this process started with, /proc/self/environ must be readable for the loader to
	// see it - and parse to the same three variables.
	block, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		t.Fatal(err)
	}

	values := linuxReadEnvironment(func(string) (string, bool) { return "", false }, block)

	var names []string
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{envAudit, envLibraryPath, envPreload}; !slices.Equal(names, want) {
		t.Errorf("variables = %v, want %v", names, want)
	}
}

func TestLinuxSystem_ProbeDistinguishesMissingFromPresent(t *testing.T) {
	if errno := linuxProbe("/"); errno != 0 {
		t.Errorf("probe('/') = %d", errno)
	}
	if errno := linuxProbe("/definitely/not/here"); errno != errnoENOENT {
		t.Errorf("probe(missing) = %d, want ENOENT", errno)
	}
}

func TestLinuxSystem_StatusAndReadLink_DescribeThisUsersFiles(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "file")
	link := filepath.Join(directory, "link")
	if err := os.WriteFile(file, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", link); err != nil {
		t.Fatal(err)
	}

	status, found, err := linuxStatus(file)
	if err != nil || !found || status.typ != fileRegular || status.uid != uint32(os.Getuid()) || status.perm&0o777 != 0o640 {
		t.Errorf("status(file) = %+v, %v, %v", status, found, err)
	}
	status, found, err = linuxStatus(link)
	if err != nil || !found || status.typ != fileSymlink || status.uid != uint32(os.Getuid()) {
		t.Errorf("status(link) = %+v, %v, %v; want a symbolic link owned by this user", status, found, err)
	}
	if target, ok := linuxReadLink(link); !ok || target != "file" {
		t.Errorf("readLink(link) = %q, %v", target, ok)
	}
	if _, found, err := linuxStatus(filepath.Join(directory, "missing")); found || err != nil {
		t.Errorf("status(missing) = found %v, %v", found, err)
	}

	// Owned by this user, so the loader refuses it - however it is reached.
	if _, _, err := resolveReal(file, fileRegular, false); err == nil {
		t.Error("a file this user owns was trusted")
	}
}

func TestLinuxSystem_TheInstalledLibrary_IsInATrustedLocation(t *testing.T) {
	path := installedLinuxLibraryPath(t)

	if _, err := linuxTrustedFile(path); err != nil {
		t.Fatalf("location: %v", err)
	}
}

func TestLinuxSystem_TheInstalledLibrary_NeedsTPM2TSSAndLibc(t *testing.T) {
	path := installedLinuxLibraryPath(t)

	needed, err := elfReadNeededFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"libtss2-esys.so.0", "libc.so.6"} {
		if !slices.Contains(needed, want) {
			t.Errorf("DT_NEEDED = %v; want %s among them", needed, want)
		}
	}
}

// The version a file states decides, before any package record is asked for: nothing owns these files.
func TestLinuxVerifyVersion_TheVersionTheFileStates_Decides(t *testing.T) {
	verify := func(notes ...[]byte) error {
		path := filepath.Join(t.TempDir(), "libhkdfguard.so.1")
		if err := os.WriteFile(path, noteELF(4, notes...), 0o600); err != nil {
			t.Fatal(err)
		}
		return linuxVerifyVersion(path, path)
	}
	if err := verify(versionNote("0.9.5")); err != nil {
		t.Errorf("0.9.5: %v", err)
	}
	requireUntrusted(t, verify(versionNote("0.9.3")), "older than the minimum")
	requireUntrusted(t, verify(versionNote("0.9.5"), versionNote("0.9.5")), "Could not read the version")
}
