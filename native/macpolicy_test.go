package native

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The macOS loader's decisions, checked against simulated filesystems so they run on every
// platform. kms_darwin_test.go runs the real loader on a Mac.

const (
	macRoot      uint32 = 0
	macUser      uint32 = 501
	macOtherUser uint32 = 502
	macWheel     uint32 = 0
	macAdmin     uint32 = 80
	macStaff     uint32 = 20
	macHome             = "/Users/dev"
)

var (
	macSystemOwners = []uint32{macRoot}
	macUserOwners   = []uint32{macRoot, macUser}
)

func dirStatus(owner, group, perm uint32) fileStatus {
	return fileStatus{uid: owner, gid: group, perm: perm, typ: fileDirectory}
}

func regularStatus(owner, group, perm uint32) fileStatus {
	return fileStatus{uid: owner, gid: group, perm: perm, typ: fileRegular}
}

// A standard system install, on folders as macOS ships them.
func macSystemInstall() map[string]fileStatus {
	return map[string]fileStatus{
		"/":                                      dirStatus(macRoot, macWheel, 0o755),
		"/Library":                               dirStatus(macRoot, macWheel, 0o755),
		"/Library/Application Support":           dirStatus(macRoot, macAdmin, 0o755),
		"/Library/Application Support/HkdfGuard": dirStatus(macRoot, macWheel, 0o755),
		macSystemDirectory:                       dirStatus(macRoot, macWheel, 0o755),
		macSystemPath:                            regularStatus(macRoot, macWheel, 0o644),
	}
}

// A standard per-user install under a user-owned home.
func macUserInstall() map[string]fileStatus {
	return map[string]fileStatus{
		"/":                        dirStatus(macRoot, macWheel, 0o755),
		"/Users":                   dirStatus(macRoot, macAdmin, 0o755),
		macHome:                    dirStatus(macUser, macStaff, 0o755),
		macHome + "/.hkdfguard":    dirStatus(macUser, macStaff, 0o700),
		macHome + "/.hkdfguard/v1": dirStatus(macUser, macStaff, 0o700),
		macUserPath(macHome):       regularStatus(macUser, macStaff, 0o644),
	}
}

func macVerify(fs map[string]fileStatus, path string, owners []uint32) error {
	return macVerifyLocation(path, func(p string) (fileStatus, error) {
		status, ok := fs[p]
		if !ok {
			return fileStatus{}, fmt.Errorf("lstat('%s') failed with errno 2", p)
		}
		return status, nil
	}, owners)
}

func requireUntrusted(t *testing.T, err error, contains ...string) {
	t.Helper()
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("error = %v, want ErrUntrusted", err)
	}
	for _, s := range contains {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q does not contain %q", err, s)
		}
	}
}

// --- Platform -------------------------------------------------------------------------------

func TestMacRequireSupportedPlatform_AcceptsArm64OnMacOS13OrLater(t *testing.T) {
	for _, version := range []string{"13.0", "15.4", "26.6.2"} {
		if err := macRequireSupportedPlatform("arm64", version); err != nil {
			t.Errorf("%s: %v", version, err)
		}
	}
}

func TestMacRequireSupportedPlatform_RefusesAmd64_NamingRosetta(t *testing.T) {
	err := macRequireSupportedPlatform("amd64", "15.0")

	if !errors.Is(err, ErrUnsupportedPlatform) || !strings.Contains(err.Error(), "Apple silicon") || !strings.Contains(err.Error(), "Rosetta") {
		t.Errorf("error = %v", err)
	}
}

func TestMacRequireSupportedPlatform_RefusesEveryOtherArchitecture(t *testing.T) {
	for _, goarch := range []string{"386", "arm"} {
		if err := macRequireSupportedPlatform(goarch, "15.0"); !errors.Is(err, ErrUnsupportedPlatform) || !strings.Contains(err.Error(), goarch) {
			t.Errorf("%s: error = %v", goarch, err)
		}
	}
}

func TestMacRequireSupportedPlatform_RefusesMacOSOlderThan13_OrAnUnknownVersion(t *testing.T) {
	err := macRequireSupportedPlatform("arm64", "12.7.6")
	if !errors.Is(err, ErrUnsupportedPlatform) || !strings.Contains(err.Error(), "macOS 13") || !strings.Contains(err.Error(), "12.7.6") {
		t.Errorf("error = %v", err)
	}

	if err := macRequireSupportedPlatform("arm64", ""); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("unknown version: error = %v", err)
	}
}

// --- Locations ------------------------------------------------------------------------------

func TestMacTheTwoLocations_AreTheAgreedPaths(t *testing.T) {
	if macSystemPath != "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib" {
		t.Errorf("macSystemPath = %q", macSystemPath)
	}
	for _, home := range []string{"/Users/dev", "/Users/dev/"} {
		if got := macUserPath(home); got != "/Users/dev/.hkdfguard/v1/libhkdfguard.dylib" {
			t.Errorf("macUserPath(%q) = %q", home, got)
		}
	}
}

const (
	present = 0
	eACCES  = 13
)

func TestMacChoosePath_PrefersTheSystemInstall_EvenWhenAUserInstallExists(t *testing.T) {
	for _, allowUserInstall := range []bool{false, true} {
		path, isSystem, err := macChoosePath(func(string) int { return present }, macHome, allowUserInstall)

		if err != nil || path != macSystemPath || !isSystem {
			t.Errorf("allowUserInstall %v: got %q, %v, %v", allowUserInstall, path, isSystem, err)
		}
	}
}

func TestMacChoosePath_NeverUsesTheUserInstall_UnlessTheBinaryWasBuiltTo(t *testing.T) {
	user := macUserPath(macHome)
	for _, systemErrno := range []int{errnoENOENT, errnoENOTDIR} {
		path, isSystem, err := macChoosePath(func(p string) int {
			if p == user {
				return present
			}
			return systemErrno
		}, macHome, false)

		if path != "" || isSystem {
			t.Errorf("errno %d: chose %q, %v", systemErrno, path, isSystem)
		}
		// Not installed, rather than untrusted: nothing was found where the library is loaded
		// from. The message says the per-user copy was seen, why it isn't used, and what to do.
		if !errors.Is(err, ErrNotInstalled) {
			t.Fatalf("errno %d: error = %v, want ErrNotInstalled", systemErrno, err)
		}
		for _, want := range []string{macSystemPath, user, "not loaded", "system-wide", macUserInstallBuildTag} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("errno %d: error %q does not mention %q", systemErrno, err, want)
			}
		}
	}
}

func TestMacChoosePath_WithoutTheUserInstall_NothingAboutItChangesTheOutcome(t *testing.T) {
	// Absent, unreadable, or under a home that isn't absolute: the answer is the same "not
	// installed", naming only the system location.
	for _, home := range []string{macHome, "", "relative/home"} {
		for _, userErrno := range []int{errnoENOENT, errnoENOTDIR, eACCES, 62 /* ELOOP */, 5 /* EIO */} {
			_, _, err := macChoosePath(func(p string) int {
				if p == macSystemPath {
					return errnoENOENT
				}
				if !strings.HasPrefix(p, "/") {
					return present // a relative home's install must never be noticed, let alone used
				}
				return userErrno
			}, home, false)

			if !errors.Is(err, ErrNotInstalled) || !strings.Contains(err.Error(), macSystemPath) || strings.Contains(err.Error(), macUserDirectoryUnderHome) {
				t.Errorf("home %q, errno %d: error = %v", home, userErrno, err)
			}
		}
	}
}

func TestMacTheUserInstall_IsNotAllowed_InAnOrdinaryBuild(t *testing.T) {
	if macUserInstallBuildTag != "hkdfguard_macos_user_install" {
		t.Errorf("the build tag is %q; the documentation names hkdfguard_macos_user_install", macUserInstallBuildTag)
	}
	if macUserInstallAllowed {
		t.Skipf("built with -tags %s", macUserInstallBuildTag)
	}
	_, _, err := macChoosePath(func(p string) int {
		if p == macSystemPath {
			return errnoENOENT
		}
		return present
	}, macHome, macUserInstallAllowed)
	if !errors.Is(err, ErrNotInstalled) {
		t.Errorf("error = %v, want ErrNotInstalled", err)
	}
}

func TestMacChoosePath_BuiltToAllowIt_UsesTheUserInstall_OnlyWhenThereIsNoSystemInstall(t *testing.T) {
	user := macUserPath(macHome)
	for _, systemErrno := range []int{errnoENOENT, errnoENOTDIR} {
		path, isSystem, err := macChoosePath(func(p string) int {
			if p == user {
				return present
			}
			return systemErrno
		}, macHome, true)

		if err != nil || path != user || isSystem {
			t.Errorf("errno %d: got %q, %v, %v", systemErrno, path, isSystem, err)
		}
	}
}

func TestMacChoosePath_WhenTheSystemInstallCannotBeExamined_RefusesInsteadOfFallingBack(t *testing.T) {
	for _, allowUserInstall := range []bool{false, true} {
		for _, errno := range []int{eACCES, 62 /* ELOOP */, 5 /* EIO */} {
			var probed []string
			_, _, err := macChoosePath(func(p string) int { probed = append(probed, p); return errno }, macHome, allowUserInstall)

			requireUntrusted(t, err, macSystemPath, fmt.Sprintf("errno %d", errno))
			if !slices.Equal(probed, []string{macSystemPath}) {
				t.Errorf("probed %v; the user install must never be considered", probed)
			}
		}
	}
}

func TestMacChoosePath_BuiltToAllowIt_WhenTheUserInstallCannotBeExamined_Refuses(t *testing.T) {
	_, _, err := macChoosePath(func(p string) int {
		if p == macSystemPath {
			return errnoENOENT
		}
		return eACCES
	}, macHome, true)

	requireUntrusted(t, err, macUserPath(macHome))
}

func TestMacChoosePath_BuiltToAllowIt_WithNeitherInstallUsable_ReportsNotInstalledNamingBothLocations(t *testing.T) {
	for _, home := range []string{macHome, "", "relative/home"} {
		_, _, err := macChoosePath(func(p string) int {
			if !strings.HasPrefix(p, "/") && strings.HasSuffix(p, ".dylib") {
				return present // a relative home's install must never be used
			}
			return errnoENOENT
		}, home, true)

		if !errors.Is(err, ErrNotInstalled) || !strings.Contains(err.Error(), macSystemPath) || !strings.Contains(err.Error(), ".hkdfguard/v1/libhkdfguard.dylib") {
			t.Errorf("home %q: error = %v", home, err)
		}
	}
}

func TestMacParentOf_WalksSlashSeparatedPathsUpToRoot(t *testing.T) {
	cases := []struct {
		path, parent string
		ok           bool
	}{
		{"/a/b/c.dylib", "/a/b", true},
		{"/a/b/", "/a", true},
		{"/a", "/", true},
		{"/", "", false},
	}
	for _, c := range cases {
		if parent, ok := macParentOf(c.path); parent != c.parent || ok != c.ok {
			t.Errorf("macParentOf(%q) = %q, %v", c.path, parent, ok)
		}
	}
}

// --- Path integrity -------------------------------------------------------------------------

func TestMacAStandardSystemInstall_Passes(t *testing.T) {
	if err := macVerify(macSystemInstall(), macSystemPath, macSystemOwners); err != nil {
		t.Error(err)
	}
}

func TestMacAStandardUserInstall_Passes(t *testing.T) {
	if err := macVerify(macUserInstall(), macUserPath(macHome), macUserOwners); err != nil {
		t.Error(err)
	}
}

func TestMacASystemInstallOwnedByAUser_IsRefused(t *testing.T) {
	fs := macSystemInstall()
	fs[macSystemDirectory] = dirStatus(macUser, macStaff, 0o755)

	requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners), "owned by uid 501", "owned by root.")
}

func TestMacAUserInstallOwnedByAnotherUser_IsRefused(t *testing.T) {
	fs := macUserInstall()
	fs[macUserPath(macHome)] = regularStatus(macOtherUser, macStaff, 0o644)

	requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners), "owned by uid 502", "root or the current user")
}

func TestMacAnyWorldWritableComponent_IsRefused(t *testing.T) {
	fs := macUserInstall()
	fs[macHome+"/.hkdfguard"] = dirStatus(macUser, macStaff, 0o702)

	requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners), "writable by every user")
}

func TestMacAGroupWritableComponentOwnedByAUser_IsRefused(t *testing.T) {
	fs := macUserInstall()
	fs[macHome] = dirStatus(macUser, macStaff, 0o775)

	requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners), "writable by group 20")
}

func TestMacAGroupWritableRootDirectory_IsRefused_UnlessTheGroupIsWheelOrAdmin(t *testing.T) {
	fs := macSystemInstall()
	fs["/Library/Application Support"] = dirStatus(macRoot, macStaff, 0o1775)
	requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners))

	fs["/Library/Application Support"] = dirStatus(macRoot, macWheel, 0o1775)
	if err := macVerify(fs, macSystemPath, macSystemOwners); err != nil {
		t.Error(err)
	}
}

// Without the sticky bit an administrator could rename the install's folder aside with no password.
func TestMacTheSystemDirectoriesAboveAnInstall_MayBeAdminWritable_OnlyIfSticky(t *testing.T) {
	for _, directory := range []string{"/", "/Library", "/Library/Application Support"} {
		fs := macSystemInstall()
		fs[directory] = dirStatus(macRoot, macAdmin, 0o1775)
		if err := macVerify(fs, macSystemPath, macSystemOwners); err != nil {
			t.Errorf("%s: %v", directory, err)
		}
		for _, group := range []uint32{macWheel, macAdmin} {
			fs[directory] = dirStatus(macRoot, group, 0o775)
			requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners), fmt.Sprintf("'%s' is writable by group %d", directory, group), "only if sticky", "chmod g-w")
		}
	}

	fs := macUserInstall()
	fs["/Users"] = dirStatus(macRoot, macAdmin, 0o1775)
	if err := macVerify(fs, macUserPath(macHome), macUserOwners); err != nil {
		t.Errorf("/Users: %v", err)
	}
	fs["/Users"] = dirStatus(macRoot, macAdmin, 0o775)
	requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners), "'/Users' is writable by group 80")
}

func TestMacTheInstallsOwnDirectories_AreNeverAdminWritable(t *testing.T) {
	for _, directory := range []string{"/Library/Application Support/HkdfGuard", macSystemDirectory} {
		for _, group := range []uint32{macWheel, macAdmin} {
			fs := macSystemInstall()
			fs[directory] = dirStatus(macRoot, group, 0o1775)

			requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners), fmt.Sprintf("'%s' is writable by group %d", directory, group))
		}
	}
}

func TestMacTheLibraryFile_IsNeverAdminWritable(t *testing.T) {
	fs := macSystemInstall()
	fs[macSystemPath] = regularStatus(macRoot, macAdmin, 0o664)

	requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners))
}

func TestMacAnotherRootOwnedDirectory_GetsNoAdminException(t *testing.T) {
	// The exception is by exact path: a root-owned, admin-writable home gets none.
	fs := macUserInstall()
	fs[macHome] = dirStatus(macRoot, macAdmin, 0o1775)

	requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners))
}

func TestMacASymbolicLinkedDirectory_IsRefused(t *testing.T) {
	fs := macUserInstall()
	fs[macHome+"/.hkdfguard"] = fileStatus{uid: macUser, gid: macStaff, perm: 0o755, typ: fileSymlink}

	requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners), "is not a directory (it is a symbolic link)")
}

func TestMacTheLibraryItself_MustBeARegularFile(t *testing.T) {
	for typ, described := range map[fileType]string{fileSymlink: "symbolic link", fileDirectory: "directory", fileOther: "special file"} {
		fs := macSystemInstall()
		fs[macSystemPath] = fileStatus{uid: macRoot, gid: macWheel, perm: 0o644, typ: typ}

		requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners), "(it is a "+described+")")
	}
}

func TestMacADirectoryThatIsARegularFile_IsDescribedAsSuch(t *testing.T) {
	fs := macSystemInstall()
	fs["/Library/Application Support/HkdfGuard"] = regularStatus(macRoot, macWheel, 0o755)

	requireUntrusted(t, macVerify(fs, macSystemPath, macSystemOwners), "(it is a regular file)")
}

// --- Code signature -------------------------------------------------------------------------

func TestMacTheCodeRequirement_PinsTheHkdfGuardTeam(t *testing.T) {
	want := `identifier "libhkdfguard" and anchor apple generic` +
		` and certificate 1[field.1.2.840.113635.100.6.2.6] exists` +
		` and certificate leaf[field.1.2.840.113635.100.6.1.13] exists` +
		` and certificate leaf[subject.OU] = "MFW3T8R8J3"`
	if macTeamID != "MFW3T8R8J3" || macCodeRequirement != want {
		t.Errorf("macCodeRequirement = %q", macCodeRequirement)
	}
}

func TestMacVerifySignature_PassesTheRequirement_AndAcceptsSuccess(t *testing.T) {
	var checked string
	err := macVerifySignature("/x.dylib", func(_, requirement string, _ bool) int32 { checked = requirement; return 0 })

	if err != nil || checked != macCodeRequirement {
		t.Errorf("error = %v, requirement = %q", err, checked)
	}
}

func TestMacVerifySignature_RefusesAnyFailure(t *testing.T) {
	for _, status := range []int32{-67050 /* errSecCSReqFailed */, -67062 /* errSecCSUnsigned */} {
		err := macVerifySignature("/x.dylib", func(string, string, bool) int32 { return status })

		requireUntrusted(t, err, "MFW3T8R8J3", fmt.Sprint(status))
	}
}

// --- What dyld loads ------------------------------------------------------------------------

// dyldLibraryPath is a getenv that sets DYLD_LIBRARY_PATH alone.
func dyldLibraryPath(searchPath string) func(string) string {
	return func(name string) string {
		if name == "DYLD_LIBRARY_PATH" {
			return searchPath
		}
		return ""
	}
}

func TestMacRefuseShadowing_Refuses_WhenADyldVariableThatInjectsOrSubstitutesCodeIsSet(t *testing.T) {
	for _, variable := range []string{"DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH", "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
		"DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH"} {
		err := macRefuseShadowing(func(name string) string {
			if name == variable {
				return "/tmp/inject.dylib"
			}
			return ""
		}, func(string) bool { return false }, nil)

		requireUntrusted(t, err, variable)
	}
}

func TestMacRefuseShadowing_Allows_WhenNothingOnDyldLibraryPathHasTheLibrarysName(t *testing.T) {
	for _, searchPath := range []string{"", "/opt/lib:/usr/local/lib"} {
		if err := macRefuseShadowing(dyldLibraryPath(searchPath), func(string) bool { return false }, macTestDependencies); err != nil {
			t.Errorf("%q: %v", searchPath, err)
		}
	}
}

func TestMacRefuseShadowing_Refuses_WhenADyldLibraryPathDirectoryHoldsTheLibrarysName(t *testing.T) {
	const decoy = "/tmp/decoy/libhkdfguard.dylib"
	for _, searchPath := range []string{"/tmp/decoy", "/opt/lib:/tmp/decoy/:/usr/local/lib"} {
		err := macRefuseShadowing(dyldLibraryPath(searchPath), func(p string) bool { return p == decoy }, nil)

		requireUntrusted(t, err, decoy, "DYLD_LIBRARY_PATH")
	}
}

func TestMacRefuseShadowing_ConsultsOnlyTheDyldVariablesItChecks(t *testing.T) {
	var asked []string
	_ = macRefuseShadowing(func(name string) string { asked = append(asked, name); return "" }, func(string) bool { return true }, nil)

	if !slices.Equal(asked, append(slices.Clone(macRefusedDyldVariables), "DYLD_LIBRARY_PATH")) {
		t.Errorf("asked %v", asked)
	}
}

// What a release build links: a library and a framework, by absolute system path.
var macTestDependencies = []string{"/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Security.framework/Versions/A/Security"}

func TestMacRefuseShadowing_Refuses_WhenADyldLibraryPathDirectoryHoldsTheNameOfALibraryItUses(t *testing.T) {
	for _, decoy := range []string{"/tmp/decoy/libSystem.B.dylib", "/tmp/decoy/Security"} {
		err := macRefuseShadowing(dyldLibraryPath("/opt/lib:/tmp/decoy/"), func(p string) bool { return p == decoy }, macTestDependencies)

		requireUntrusted(t, err, decoy, "DYLD_LIBRARY_PATH")
	}
}

func TestMacVerifyNewImages_RefusesAnythingLoadedFromADyldLibraryPathDirectory(t *testing.T) {
	before := []string{"/usr/lib/libSystem.B.dylib", "/opt/lib/libmine.dylib"}
	directories := []string{"/opt/lib", "/tmp/decoy", "/private/tmp/decoy"}

	// Loaded before the call, the library itself, and a system library: all fine.
	after := append(slices.Clone(before), macSystemPath, "/usr/lib/libobjc.A.dylib")
	if err := macVerifyNewImages(macSystemPath, before, after, directories); err != nil {
		t.Errorf("nothing was replaced: %v", err)
	}

	replaced := append(slices.Clone(after), "/private/tmp/decoy/libobjc.A.dylib")
	requireUntrusted(t, macVerifyNewImages(macSystemPath, before, replaced, directories), "/private/tmp/decoy/libobjc.A.dylib", "DYLD_LIBRARY_PATH")

	// With no DYLD_LIBRARY_PATH nothing can have been replaced that way.
	if err := macVerifyNewImages(macSystemPath, before, replaced, nil); err != nil {
		t.Errorf("no search path: %v", err)
	}
}

func TestMacVerifySignature_ChecksRevocationInASecondPass_AndRefusesOnlyADefiniteRevocation(t *testing.T) {
	revocationPass := func(status int32) error {
		passes := 0
		err := macVerifySignature("/x.dylib", func(_, _ string, enforceRevocation bool) int32 {
			passes++
			if enforceRevocation != (passes == 2) {
				t.Errorf("pass %d: enforceRevocation = %v", passes, enforceRevocation)
			}
			if enforceRevocation {
				return status
			}
			return 0
		})
		if passes != 2 {
			t.Errorf("status %d: %d passes, want 2", status, passes)
		}
		return err
	}

	for _, revoked := range []int32{-2147409652 /* CSSMERR_TP_CERT_REVOKED */, -67820 /* errSecCertificateRevoked */, -66992 /* errSecCSRevokedNotarization */} {
		requireUntrusted(t, revocationPass(revoked), "revoked", "/x.dylib")
	}
	// Success, and every answer that isn't a definite revocation - a host that can't reach
	// Apple's revocation servers must still start.
	for _, status := range []int32{0, -2147408941, -67635, -1} {
		if err := revocationPass(status); err != nil {
			t.Errorf("status %d: %v", status, err)
		}
	}
}

func TestMacVerifySignature_SkipsTheRevocationPass_WhenTheSignatureIsRefused(t *testing.T) {
	passes := 0
	err := macVerifySignature("/x.dylib", func(string, string, bool) int32 { passes++; return -67050 })

	requireUntrusted(t, err)
	if passes != 1 {
		t.Errorf("%d passes, want 1", passes)
	}
}

func TestMacVerifyMappedFile_RequiresTheFileThatWasVerified(t *testing.T) {
	verified := macFileIdentity{device: 16777234, inode: 4242, size: 1 << 20, modified: [2]int64{1700000000, 5}, changed: [2]int64{1700000001, 6}}

	if err := macVerifyMappedFile(macSystemPath, verified, 16777234, 4242, true); err != nil {
		t.Errorf("the verified file: %v", err)
	}
	requireUntrusted(t, macVerifyMappedFile(macSystemPath, verified, 16777234, 4243, true), "inode 4243", "unloaded")
	requireUntrusted(t, macVerifyMappedFile(macSystemPath, verified, 16777235, 4242, true), "device 16777235")
	requireUntrusted(t, macVerifyMappedFile(macSystemPath, verified, 0, 0, false), probeExport)
}

func TestMacVerifyUnchanged_RefusesAFileWrittenOrReplacedAroundTheLoad(t *testing.T) {
	verified := macFileIdentity{device: 16777234, inode: 4242, size: 1 << 20, modified: [2]int64{1700000000, 5}, changed: [2]int64{1700000001, 6}}

	if err := macVerifyUnchanged(macSystemPath, verified, verified, verified); err != nil {
		t.Errorf("untouched: %v", err)
	}

	// Written in place: the change time moves even when the modification time is put back.
	rewritten := verified
	rewritten.changed = [2]int64{1700000002, 0}
	requireUntrusted(t, macVerifyUnchanged(macSystemPath, verified, rewritten, verified), "modified")
	resized := verified
	resized.size++
	requireUntrusted(t, macVerifyUnchanged(macSystemPath, verified, resized, verified), "modified")

	// Renamed aside: the open file is untouched, but the path names another.
	other := verified
	other.inode = 4243
	requireUntrusted(t, macVerifyUnchanged(macSystemPath, verified, verified, other), "replaced")
}

func TestMacVerifyLoadedImage(t *testing.T) {
	if err := macVerifyLoadedImage(macSystemPath, macSystemPath); err != nil {
		t.Errorf("the verified path: %v", err)
	}
	requireUntrusted(t, macVerifyLoadedImage(macSystemPath, "/tmp/decoy/libhkdfguard.dylib"),
		"/tmp/decoy/libhkdfguard.dylib", macSystemPath, "unloaded")
	requireUntrusted(t, macVerifyLoadedImage(macSystemPath, ""), probeExport)
}

func TestTheProbeExport_IsOneTheBindingCalls(t *testing.T) {
	if probeExport != "hkdfguard_wrap_dek" {
		t.Errorf("probeExport = %q", probeExport)
	}
}

// An extended ACL entry grants what the mode bits don't show, so only a trusted owner may hold one:
// never a group, whose entry could grant deleting what is in a sticky folder, nor a principal that
// maps to no user or group.
func TestMacAnACLEntryLettingAnotherPrincipalWrite_IsRefused(t *testing.T) {
	withGrants := func(status fileStatus, grants ...aclWriteGrant) fileStatus {
		status.aclWriteGrants = grants
		return status
	}
	for name, c := range map[string]struct {
		path  string
		grant aclWriteGrant
		want  string
	}{
		"another user on the library": {macUserPath(macHome), aclWriteGrant{id: macOtherUser}, "lets uid 502 change it"},
		"a group on the install":      {macHome + "/.hkdfguard", aclWriteGrant{group: true, id: macStaff}, "lets group 20 change it"},
		"admin on the home folder":    {macHome, aclWriteGrant{group: true, id: macAdmin}, "lets group 80 change it"},
		"admin on a shared folder":    {"/Users", aclWriteGrant{group: true, id: macAdmin}, "lets group 80 change it"},
		"wheel on a shared folder":    {"/", aclWriteGrant{group: true, id: macWheel}, "lets group 0 change it"},
		"everyone":                    {"/", aclWriteGrant{group: true, id: 12}, "lets group 12 change it"},
		"an unresolvable principal":   {macHome, unknownACLGrantee, "lets an unresolvable principal change it"},
	} {
		t.Run(name, func(t *testing.T) {
			fs := macUserInstall()
			fs[c.path] = withGrants(fs[c.path], c.grant)
			requireUntrusted(t, macVerify(fs, macUserPath(macHome), macUserOwners), c.want, "chmod -a")
		})
	}

	fs := macUserInstall()
	fs[macHome] = withGrants(fs[macHome], aclWriteGrant{id: macUser}, aclWriteGrant{id: macRoot})
	if err := macVerify(fs, macUserPath(macHome), macUserOwners); err != nil {
		t.Errorf("the owner and root: %v", err)
	}
	system := macSystemInstall()
	system[macSystemPath] = withGrants(system[macSystemPath], aclWriteGrant{id: macUser})
	requireUntrusted(t, macVerify(system, macSystemPath, macSystemOwners), "lets uid 501 change it")
}
