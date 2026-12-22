//go:build darwin && cgo

package native

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The macOS loader's system-call layer against the real filesystem and Security framework.

func TestDarwin_TheInstalledLibrary_PassesEveryCheck(t *testing.T) {
	home, _ := os.UserHomeDir()
	path, isSystem, err := macChoosePath(darwinProbe, home, macUserInstallAllowed)
	if err != nil {
		t.Skipf("the native library is not installed: %v", err)
	}

	owners := []uint32{0}
	if !isSystem {
		owners = append(owners, uint32(os.Geteuid()))
	}
	if err := macVerifyLocation(path, darwinStatus, owners); err != nil {
		t.Errorf("location: %v", err)
	}
	if err := macVerifySignature(path, darwinCheckCodeSignature); err != nil {
		t.Errorf("signature: %v", err)
	}
}

func TestDarwin_TheProvisioningTool_IsSignedByTheTeam_ButRefused(t *testing.T) {
	// Installed beside the library and signed by the same team: only the identifier in the code
	// requirement tells them apart.
	tool := filepath.Join(macSystemDirectory, "hkdfguard")
	if _, err := os.Stat(tool); err != nil {
		t.Skipf("%s is not installed", tool)
	}

	requireUntrusted(t, macVerifySignature(tool, darwinCheckCodeSignature), macTeamID)
}

func TestDarwin_AnUnsignedFile_IsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), macFileName)
	if err := os.WriteFile(path, []byte{0xCF, 0xFA, 0xED, 0xFE}, 0o644); err != nil {
		t.Fatal(err)
	}

	requireUntrusted(t, macVerifySignature(path, darwinCheckCodeSignature))
}

func TestDarwin_AUserWritableTemporaryDirectory_FailsTheLocationCheck(t *testing.T) {
	// The planting scenario: a correctly named file somewhere the system install check would
	// refuse. The temp directory is owned by this user, never root, so a system-owner check fails.
	path := filepath.Join(t.TempDir(), macFileName)
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(path) // /var -> /private/var
	if err != nil {
		t.Fatal(err)
	}

	requireUntrusted(t, macVerifyLocation(resolved, darwinStatus, []uint32{0}), "owned by uid")
}

func TestDarwin_TheKernelNamesTheFileMappedAtAnAddress(t *testing.T) {
	// This test's own code is mapped from the test executable.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(executable, &st); err != nil {
		t.Fatal(err)
	}
	want := darwinIdentity(&st)
	code := unsafe.Pointer(reflect.ValueOf(TestDarwin_TheKernelNamesTheFileMappedAtAnAddress).Pointer())

	device, inode, known := darwinMappedFile(code)

	if !known || device != want.device || inode != want.inode {
		t.Errorf("mapped file = device %d, inode %d, known %v; the executable is device %d, inode %d", device, inode, known, want.device, want.inode)
	}
	if err := macVerifyMappedFile(executable, want, device, inode, known); err != nil {
		t.Errorf("the executable's own code: %v", err)
	}

	if _, _, known := darwinMappedFile(nil); known {
		t.Error("a nil address was reported as mapped from a file")
	}
	heap := make([]byte, 1)
	if _, _, known := darwinMappedFile(unsafe.Pointer(&heap[0])); known {
		t.Error("heap memory was reported as mapped from a file")
	}
}

func TestDarwin_OpeningTheLibrary_DescribesTheFile_AndRefusesALinkOrADirectory(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, macFileName)
	if err := os.WriteFile(path, []byte("not a library"), 0o644); err != nil {
		t.Fatal(err)
	}

	file, identity, err := darwinOpenLibrary(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	if again, err := darwinFileIdentity(file); err != nil || again != identity || identity != darwinIdentity(&st) || identity.size != 13 {
		t.Errorf("identity = %+v, again %+v (%v), lstat %+v", identity, again, err, darwinIdentity(&st))
	}

	// A write shows, even through the handle opened before it.
	if err := os.WriteFile(path, []byte("something else"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, err := darwinFileIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	requireUntrusted(t, macVerifyUnchanged(path, identity, after, after), "modified")

	link := filepath.Join(directory, "link.dylib")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := darwinOpenLibrary(link); err == nil {
		t.Error("a symbolic link was opened")
	}
	_, _, err = darwinOpenLibrary(directory)
	requireUntrusted(t, err, "not a regular file")
}

func TestDarwin_LoadedImages_IncludeThisExecutable_AndSearchDirectoriesAreAbsolute(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	images := darwinLoadedImages()
	if !slices.Contains(images, executable) && !slices.Contains(images, resolved) {
		t.Errorf("%d images, none of them %s", len(images), executable)
	}

	directory := t.TempDir() // under /var, a link to /private/var
	resolvedDirectory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	got := darwinSearchDirectories(":" + directory + "/:")
	if !slices.Contains(got, directory) || !slices.Contains(got, resolvedDirectory) {
		t.Errorf("search directories = %q, want %q and %q", got, directory, resolvedDirectory)
	}
	if got := darwinSearchDirectories(""); len(got) != 0 {
		t.Errorf("no search path gave %q", got)
	}
}

func TestDarwin_ProbeDistinguishesMissingFromPresent(t *testing.T) {
	if errno := darwinProbe("/"); errno != 0 {
		t.Errorf("probe('/') = %d", errno)
	}
	if errno := darwinProbe("/definitely/not/here"); errno != errnoENOENT {
		t.Errorf("probe(missing) = %d, want ENOENT", errno)
	}
}

// --- The test service --------------------------------------------------------------------------

// platformTestEnvironment asks the installed hkdfguard tool, which sits beside the loaded
// library, whether the default test service is provisioned. The tool created the KEK, so it is on
// the keychain item's access list and never prompts; asking the library from this process would.
func platformTestEnvironment() testEnvironment {
	tool, err := darwinProvisioningTool()
	if err != nil {
		return testEnvironment{service: defaultTestService} // run the tests, so the failure is reported
	}
	output, err := exec.Command(tool, "status", "--service-name", defaultTestService).CombinedOutput()
	if err != nil {
		return testEnvironment{service: defaultTestService}
	}

	switch {
	case bytes.Contains(output, []byte("kek: present")):
		return testEnvironment{service: defaultTestService}
	case bytes.Contains(output, []byte("kek: absent")):
		return testEnvironment{skipReason: fmt.Sprintf("The test KEK '%s' is not provisioned. Run scripts/provision-macos-test-key.sh, or set %s to a provisioned service.", defaultTestService, testServiceVariable)}
	default:
		return testEnvironment{service: defaultTestService}
	}
}

// darwinProvisioningTool is the hkdfguard tool installed beside the library the loader
// would choose.
func darwinProvisioningTool() (string, error) {
	home, _ := os.UserHomeDir()
	path, _, err := macChoosePath(darwinProbe, home, macUserInstallAllowed)
	if err != nil {
		return "", err
	}
	tool := filepath.Join(filepath.Dir(path), "hkdfguard")
	if _, err := os.Stat(tool); err != nil {
		return "", err
	}
	return tool, nil
}

func TestDarwin_TheProvisioningTool_ReportsAnUnprovisionedService_AsAbsent(t *testing.T) {
	tool, err := darwinProvisioningTool()
	if err != nil {
		t.Skipf("the provisioning tool is not installed: %v", err)
	}

	output, err := exec.Command(tool, "status", "--service-name", unprovisionedServiceName).CombinedOutput()

	if err != nil || !bytes.Contains(output, []byte("kek: absent")) {
		t.Errorf("status = %v: %s", err, output)
	}
}

func TestDarwin_TheDefaultTestService_IsFoundOnlyWhenProvisioned(t *testing.T) {
	tool, err := darwinProvisioningTool()
	if err != nil {
		t.Skipf("the provisioning tool is not installed: %v", err)
	}
	output, err := exec.Command(tool, "status", "--service-name", defaultTestService).CombinedOutput()
	if err != nil {
		t.Fatalf("status: %v: %s", err, output)
	}

	env := platformTestEnvironment()

	if provisioned := bytes.Contains(output, []byte("kek: present")); (env.service != "") != provisioned {
		t.Errorf("environment = %+v, but the tool reports provisioned = %v", env, provisioned)
	}
}

// darwinStatus reads a real extended ACL: an allow entry granting write is reported, and one that
// only passes to new children, or only denies, is not.
func TestDarwin_AnExtendedACLEntry_IsReadWithTheStatus(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Registered after t.TempDir, so it runs first: the deny entry would stop the folder's removal.
	t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", directory).Run() })
	chmod := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", append(args, directory)...).CombinedOutput(); err != nil {
			t.Skipf("chmod %v: %v %s (extended ACLs unavailable here)", args, err, out)
		}
	}

	status, err := darwinStatus(directory)
	if err != nil || len(status.aclWriteGrants) != 0 {
		t.Fatalf("no ACL: %+v, %v", status.aclWriteGrants, err)
	}

	chmod("+a", "everyone deny delete")
	chmod("+a", "everyone allow add_file,only_inherit,file_inherit")
	if status, err = darwinStatus(directory); err != nil || len(status.aclWriteGrants) != 0 {
		t.Fatalf("a deny and an inherit-only entry: %+v, %v", status.aclWriteGrants, err)
	}

	chmod("+a", "everyone allow write")
	status, err = darwinStatus(directory)
	if err != nil || len(status.aclWriteGrants) != 1 || status.aclWriteGrants[0] != (aclWriteGrant{group: true, id: 12}) {
		t.Fatalf("everyone allow write: %+v, %v", status.aclWriteGrants, err)
	}
	requireUntrusted(t, macVerifyComponent(directory, status, []uint32{uint32(os.Getuid())}), "lets group 12 change it")
}
