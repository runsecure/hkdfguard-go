package native

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The macOS loader's decisions, kept free of system calls (they are passed in) so they can be
// checked against simulated filesystems on any platform. The loader (kms_darwin.go) loads the
// library from its system install location and nowhere else:
//
//  1. Location. The system install, macSystemDirectory, which only root can write. The per-user
//     install, ~/.hkdfguard/v1, is not loaded: anything running as the user can replace that
//     file, and - see "What rule 4 can't do" below - can do so between its verification and its
//     loading, which no check here can prevent. A binary built with the
//     hkdfguard_macos_user_install tag (macUserInstallAllowed) does load it, for a developer's
//     own machine, and then only when there is no system install: a per-user file must never
//     override a root-owned system one. Its home folder comes from the account database
//     (getpwuid), never from $HOME, so whoever sets the process's environment can't choose where
//     the library is loaded from. The choice is made when the binary is built, never by anything
//     the running process reads. If the system install exists but fails a check, loading fails -
//     it never falls back. Nor does it fall back when the system install merely can't be
//     examined: only "nothing is there" (ENOENT, ENOTDIR) counts as "not installed".
//  2. Path integrity. No component of the path, from the file up to /, may be a symbolic link, or
//     writable by anyone other than its owner - except that the system directories above an
//     install (/, /Library, /Library/Application Support, /Users) may also be writable by the
//     wheel or admin group when root owns them and they are sticky. Without the sticky bit a
//     member of admin could, with no password, rename the install's folder aside between these
//     checks and dlopen. An extended ACL entry for a group is refused everywhere: it can grant
//     deleting what is in a folder, which the sticky bit doesn't stop. Every component of a system
//     install must be owned by root; of a user install (in a build that allows one), by root or
//     the current user.
//  3. Code signature. The file's signature must be valid and satisfy macCodeRequirement, and a
//     second pass with revocation checking must not report the signing certificate revoked.
//     Its version - LC_ID_DYLIB's current_version, which the signature covers - must be at
//     least macMinimumLibraryVersion, so an older genuine release can't be planted in its place.
//  4. What dyld loaded. dlopen of an absolute path first looks for its leaf name in every
//     DYLD_LIBRARY_PATH directory - and does the same for every library that one loads - so the
//     loader refuses before dlopen if one holds a macFileName or the leaf name of a library the
//     verified file names (its load commands, which the signature covers). The other variables
//     that make dyld inject or substitute code (macRefusedDyldVariables), the DYLD_FALLBACK_*
//     search paths among them, refuse the load if set at all. After dlopen it asks
//     dyld (dladdr) which path it mapped, and the kernel which file: that must be the file that
//     was opened before verification, unmodified since, and still the one at the path. Anything
//     dyld loaded during the call from a DYLD_LIBRARY_PATH directory is refused too. A failure
//     unloads the library.
//
// What rule 4 can't do. The signature is checked by path and dyld opens the path again, and macOS
// has no call that does both at once; a mismatch is found only after the loaded file's
// initializers have run. So the checks in rule 4 catch a file replaced or rewritten around the
// load, but code already running as the file's owner can defeat them. For the system install that
// owner is root, who needs no race to control this process. For the per-user install it is the
// user - every other program the account runs - and that is why rule 1 leaves it out of every
// build that doesn't ask for it by tag: with only root-owned files loaded, nothing short of root
// can get between the verification and the load.

const (
	macFileName               = "libhkdfguard.dylib"
	macSystemDirectory        = "/Library/Application Support/HkdfGuard/v1"
	macUserDirectoryUnderHome = ".hkdfguard/v1"
	macSystemPath             = macSystemDirectory + "/" + macFileName

	// macUserInstallBuildTag is the Go build tag that makes a binary load the per-user install
	// (rule 1).
	macUserInstallBuildTag = "hkdfguard_macos_user_install"

	// macTeamID is the Apple team ID the library must be signed by: the certificate's subject OU
	// (and codesign's TeamIdentifier).
	macTeamID = "MFW3T8R8J3"

	// macCodeRequirement matches the release build's own designated requirement: this library's
	// identifier, signed with a Developer ID Application certificate (not Apple Development)
	// issued to the HkdfGuard team. So a development build, or any other binary the team signs
	// (such as the hkdfguard tool), is refused.
	macCodeRequirement = `identifier "libhkdfguard" and anchor apple generic` +
		` and certificate 1[field.1.2.840.113635.100.6.2.6] exists` + // Developer ID CA
		` and certificate leaf[field.1.2.840.113635.100.6.1.13] exists` + // Developer ID Application leaf
		` and certificate leaf[subject.OU] = "` + macTeamID + `"`

	// macMinimumMajorVersion is the library's own minimum (its LC_BUILD_VERSION minos).
	macMinimumMajorVersion = 13

	// macMinimumLibraryVersion is the oldest native library release this package loads, in
	// Mach-O's packed form (major<<16 | minor<<8 | patch): 0.9.4, the first with native encrypt and
	// decrypt, wrapped-key sessions and the current wrapped-payload format. A release that fixes a
	// security problem in the library raises it, so an older, genuinely signed copy can't be put
	// back in its place.
	macMinimumLibraryVersion uint32 = 0<<16 | 9<<8 | 4

	// macVersionReadLimit bounds how much of the file is read to find its version.
	macVersionReadLimit = 64 * 1024

	// probeExport is an export every genuine build has; its address tells dladdr which file was
	// loaded. Shared with the Linux loader.
	probeExport = "hkdfguard_wrap_dek"
)

// gid 0 (wheel) and 80 (admin), which may write to a root-owned, sticky system directory: in one,
// only root can rename or remove what root owns.
var macAdministrativeGroups = []uint32{0, 80}

// The only directories that exception applies to: the system ones above the two installs, which
// macOS - not the HkdfGuard installer - owns and permissions.
var macSharedSystemDirectories = []string{"/", "/Library", "/Library/Application Support", "/Users"}

// macUserPath is the per-user install's full path under homeDirectory.
func macUserPath(homeDirectory string) string {
	return strings.TrimRight(homeDirectory, "/") + "/" + macUserDirectoryUnderHome + "/" + macFileName
}

// macRequireSupportedPlatform requires what the library itself requires: an arm64 process (the
// library is built for Apple silicon only, and needs its Secure Enclave) on macOS 13 or later.
// Checked first, so an unsupported Mac gets this explanation rather than dyld's.
func macRequireSupportedPlatform(goarch, osVersion string) error {
	if goarch != "arm64" {
		detail := "."
		if goarch == "amd64" {
			detail = " - an Intel Mac, or an amd64 Go binary running under Rosetta; on Apple silicon, build for darwin/arm64."
		}
		return unsupported("The HkdfGuard native KMS library requires Apple silicon: an arm64 process on an arm64 Mac. This process is %s%s", goarch, detail)
	}

	majorText, _, _ := strings.Cut(osVersion, ".")
	major, err := strconv.Atoi(majorText)
	if err != nil {
		return unsupported("Could not determine the macOS version (got %q); the HkdfGuard native KMS library requires macOS %d or later.", osVersion, macMinimumMajorVersion)
	}
	if major < macMinimumMajorVersion {
		return unsupported("The HkdfGuard native KMS library requires macOS %d or later; this is macOS %s.", macMinimumMajorVersion, osVersion)
	}
	return nil
}

// macChoosePath returns the system install if it exists. Otherwise, when allowUserInstall is true
// (macUserInstallAllowed: the binary was built to), it returns the user install if that exists.
// probe is lstat's result for a path: 0 if it exists, else the errno.
func macChoosePath(probe func(string) int, homeDirectory string, allowUserInstall bool) (path string, isSystem bool, err error) {
	present, err := macIsPresent(macSystemPath, probe, "system-wide")
	if err != nil {
		return "", false, err
	}
	if present {
		return macSystemPath, true, nil
	}

	user := macUserPath(homeDirectory)
	// Only an absolute home: a relative one would resolve against the working directory.
	hasHome := strings.HasPrefix(homeDirectory, "/")
	if !allowUserInstall {
		// Looked at only to say why it isn't used; whatever the probe reports, it is never loaded.
		if hasHome && probe(user) == 0 {
			return "", false, notInstalled("The HkdfGuard native KMS library is not installed system-wide, at '%s'. There is a per-user copy at '%s', but it is not loaded: anything running as this user could replace it between its verification and its loading. Install the native package system-wide. (On a developer's own machine only, a binary built with -tags %s loads the per-user copy.)",
				macSystemPath, user, macUserInstallBuildTag)
		}
		return "", false, notInstalled("The HkdfGuard native KMS library is not installed. Install it system-wide, at '%s'; it is never loaded from anywhere else.", macSystemPath)
	}

	if hasHome {
		present, err := macIsPresent(user, probe, "per-user")
		if err != nil {
			return "", false, err
		}
		if present {
			return user, false, nil
		}
	}

	return "", false, notInstalled("The HkdfGuard native KMS library is not installed. Install it at '%s' (system-wide) or '%s' (this user; loaded because this binary was built with -tags %s); it is never loaded from anywhere else.", macSystemPath, user, macUserInstallBuildTag)
}

// macIsPresent: ENOENT and ENOTDIR mean nothing is installed there. Anything else (EACCES, ELOOP,
// EIO, ...) means something may well be there that this process isn't allowed to see; a system
// install hidden that way must not let the per-user one take its place.
func macIsPresent(path string, probe func(string) int, kind string) (bool, error) {
	switch errno := probe(path); errno {
	case 0:
		return true, nil
	case errnoENOENT, errnoENOTDIR:
		return false, nil
	default:
		return false, untrusted("Could not tell whether the %s HkdfGuard native library '%s' exists (lstat failed with errno %d); refusing to guess or to fall back to another location.", kind, path, errno)
	}
}

// macRefusedDyldVariables are the dyld variables whose presence alone refuses the load: each makes
// dyld inject code into this process, or load another file in place of a library it names -
// including the frameworks the HkdfGuard native library calls with every DEK. None is set on a
// production host.
var macRefusedDyldVariables = []string{
	"DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH", "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
	// dyld looks a library up by its leaf name in these when it isn't at its install path, and
	// macVerifyNewImages checks only DYLD_LIBRARY_PATH directories.
	"DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
}

// macRefuseShadowing refuses, before anything is loaded, if one of macRefusedDyldVariables is set,
// or a DYLD_LIBRARY_PATH directory contains a file named macFileName or named as one of
// dependencies (the install names in the verified file's load commands) is: dyld would load that
// in place of the verified path, or of the library the verified file asks for.
//
// A guard against a misconfigured environment, not against whoever controls it: dyld acts on these
// variables when the process starts, so code they injected has already run - and can hide - by the
// time this looks. Running the host with the Hardened Runtime, which makes dyld ignore them, is what
// keeps that code out.
func macRefuseShadowing(getenv func(string) string, exists func(string) bool, dependencies []string) error {
	for _, name := range macRefusedDyldVariables {
		if getenv(name) != "" {
			return untrusted("%s is set, so dyld may inject code into this process or substitute a library the HkdfGuard native library uses; refusing to load it. Unset %s.", name, name)
		}
	}

	searchPath := getenv("DYLD_LIBRARY_PATH")
	for _, directory := range strings.Split(searchPath, ":") {
		if directory == "" {
			continue
		}
		directory = strings.TrimRight(directory, "/")
		if candidate := directory + "/" + macFileName; exists(candidate) {
			return untrusted("'%s' is on DYLD_LIBRARY_PATH and would be loaded in place of the verified HkdfGuard native library; refusing to load. Remove it from DYLD_LIBRARY_PATH.", candidate)
		}
		for _, dependency := range dependencies {
			leaf := dependency[strings.LastIndexByte(dependency, '/')+1:]
			if leaf == "" {
				continue
			}
			if candidate := directory + "/" + leaf; exists(candidate) {
				return untrusted("'%s' is on DYLD_LIBRARY_PATH and would be loaded in place of '%s', which the HkdfGuard native library uses; refusing to load. Remove it from DYLD_LIBRARY_PATH.", candidate, dependency)
			}
		}
	}
	return nil
}

// macVerifyNewImages refuses if dyld loaded anything during the dlopen from a DYLD_LIBRARY_PATH
// directory: a library the verified one needs, directly or not, that the search path replaced.
// before and after are the paths of every image in the process around the call; searchDirectories
// are the DYLD_LIBRARY_PATH directories, as written and with links resolved. With none - the
// production case - there is nothing to check.
func macVerifyNewImages(expectedPath string, before, after, searchDirectories []string) error {
	if len(searchDirectories) == 0 {
		return nil
	}
	for _, image := range after {
		if image == expectedPath || slices.Contains(before, image) {
			continue
		}
		directory, _ := macParentOf(image)
		if slices.Contains(searchDirectories, directory) {
			return untrusted("Loading the HkdfGuard native library also loaded '%s' from a DYLD_LIBRARY_PATH directory, in place of a library it uses; it has been unloaded. Remove '%s' from DYLD_LIBRARY_PATH.", image, directory)
		}
	}
	return nil
}

// macFileIdentity is which file something is (device and inode) and the state it was in: fstat's
// size, modification time and change time. The change time moves on every write, truncation,
// rename or attribute change, and no call sets it back.
type macFileIdentity struct {
	device   uint64
	inode    uint64
	size     int64
	modified [2]int64 // seconds, nanoseconds
	changed  [2]int64
}

// macVerifyMappedFile requires that the file the kernel says is mapped at probeExport (known is
// false when it can't say) is the one that was opened before verification: dladdr reports only the
// path dyld used, and a path can be made to name another file while dyld opens it.
func macVerifyMappedFile(path string, verified macFileIdentity, device, inode uint64, known bool) error {
	if !known {
		return untrusted("Could not tell which file was loaded for '%s' (the kernel reports no file mapped at '%s'); the library has been unloaded.", path, probeExport)
	}
	if device != verified.device || inode != verified.inode {
		return untrusted("The file loaded for '%s' (device %d, inode %d) is not the file that was verified (device %d, inode %d): the path was changed between the two. The library has been unloaded.",
			path, device, inode, verified.device, verified.inode)
	}
	return nil
}

// macVerifyUnchanged requires that the verified file - held open since before verification, and
// described again now that it is loaded - was not written to in between, and that path still names
// it (atPath is lstat of the path now).
func macVerifyUnchanged(path string, verified, afterLoad, atPath macFileIdentity) error {
	if afterLoad != verified {
		return untrusted("'%s' was modified while it was being verified and loaded; the library has been unloaded.", path)
	}
	if atPath.device != verified.device || atPath.inode != verified.inode {
		return untrusted("'%s' was replaced by another file while it was being verified and loaded; the library has been unloaded.", path)
	}
	return nil
}

// macVerifyLoadedImage requires that the file dyld reports having loaded (via dladdr on
// probeExport; "" if there is no such export or dyld can't say) is the one that was verified.
func macVerifyLoadedImage(expectedPath, loadedPath string) error {
	if loadedPath == "" {
		return untrusted("The library loaded for '%s' has no '%s' export, or dyld cannot say where it came from; it is not the HkdfGuard native library and has been unloaded.", expectedPath, probeExport)
	}
	if loadedPath != expectedPath {
		return untrusted("dyld loaded '%s' in place of the verified '%s' (DYLD_LIBRARY_PATH, most likely); it has been unloaded and the HkdfGuard native library was not loaded.", loadedPath, expectedPath)
	}
	return nil
}

// macVerifyLocation checks the file and every parent directory up to /: not a symbolic link,
// owned by one of trustedOwners, and not writable by anyone else.
func macVerifyLocation(path string, getStatus func(string) (fileStatus, error), trustedOwners []uint32) error {
	file, err := getStatus(path)
	if err != nil {
		return err
	}
	if file.typ != fileRegular {
		return untrusted("'%s' is not a regular file (it is a %s).", path, file.typ)
	}
	if err := macVerifyComponent(path, file, trustedOwners); err != nil {
		return err
	}

	for directory, ok := macParentOf(path); ok; directory, ok = macParentOf(directory) {
		status, err := getStatus(directory)
		if err != nil {
			return err
		}
		if status.typ != fileDirectory {
			return untrusted("'%s' is not a directory (it is a %s); the library is only loaded through a real path.", directory, status.typ)
		}
		if err := macVerifyComponent(directory, status, trustedOwners); err != nil {
			return err
		}
	}
	return nil
}

func macVerifyComponent(path string, status fileStatus, trustedOwners []uint32) error {
	// Root owns the system directories above every install (/, /Library, /Users).
	if status.uid != 0 && !slices.Contains(trustedOwners, status.uid) {
		owners := "root or the current user"
		if len(trustedOwners) == 1 {
			owners = "root"
		}
		return untrusted("'%s' is owned by uid %d; the HkdfGuard native library is only loaded from a location owned by %s.", path, status.uid, owners)
	}

	if status.perm&permOtherWrite != 0 {
		return untrusted("'%s' is writable by every user; the HkdfGuard native library is only loaded from a location only its owner can modify.", path)
	}

	if status.perm&permGroupWrite != 0 &&
		!(status.uid == 0 && status.perm&permSticky != 0 && slices.Contains(macAdministrativeGroups, status.gid) && slices.Contains(macSharedSystemDirectories, path)) {
		return untrusted("'%s' is writable by group %d; the HkdfGuard native library is only loaded from a location only its owner can modify (administrators may also write to the system directories above an install, but only if sticky: %s). Remove group write (chmod g-w).",
			path, status.gid, strings.Join(macSharedSystemDirectories, ", "))
	}

	// An extended ACL entry grants what the mode bits don't show; so only a
	// trusted owner may hold one. A group never may, not even an administrative one on a shared
	// system directory: the entry can grant deleting what is in it, whatever the sticky bit says.
	for _, grant := range status.aclWriteGrants {
		allowed := grant != unknownACLGrantee && !grant.group && (grant.id == 0 || slices.Contains(trustedOwners, grant.id))
		if !allowed {
			return untrusted("'%s' has an access control list entry that lets %s change it; the HkdfGuard native library is only loaded from a location only its owner can modify. Remove the entry (chmod -a).", path, grant)
		}
	}
	return nil
}

// macVerifySignature requires a valid code signature that satisfies macCodeRequirement, then
// repeats the check with revocation checking enforced and applies macRevocationDecision to that.
// checkSignature returns 0 (errSecSuccess) when the signature is valid and satisfies the
// requirement, else the OSStatus.
func macVerifySignature(path string, checkSignature func(path, requirement string, enforceRevocation bool) int32) error {
	if status := checkSignature(path, macCodeRequirement, false); status != 0 {
		return untrusted("'%s' is not validly signed by the HkdfGuard team (%s); code signature check failed with OSStatus %d.", path, macTeamID, status)
	}
	return macRevocationDecision(path, checkSignature(path, macCodeRequirement, true))
}

// What the Security framework answers when the code has definitely been revoked: a certificate in
// the signer's chain revoked (CSSMERR_TP_CERT_REVOKED, and the same thing under its newer name), or
// Apple's notarization service reporting the code revoked (errSecCSRevokedNotarization).
const (
	macCSSMCertRevoked             int32 = -2147409652 // 0x8001210C
	macErrSecCertRevoked           int32 = -67820
	macErrSecCSRevokedNotarization int32 = -66992
)

// macRevocationDecision is the rule for the revocation pass, the same as Windows' (see
// winRevocationDecision): refuse only a definite revocation. Every other result - success, no
// answer from Apple's revocation servers, or anything else - lets the load continue: the first
// pass already validated the signature and its pins, and a host that can't reach a revocation
// server must still start.
func macRevocationDecision(path string, status int32) error {
	switch status {
	case macCSSMCertRevoked, macErrSecCertRevoked:
		return untrusted("'%s' is signed with a certificate that has been revoked (OSStatus %d); refusing to load it. Install a current release.", path, status)
	case macErrSecCSRevokedNotarization:
		return untrusted("'%s' has had its notarization revoked by Apple (OSStatus %d); refusing to load it. Install a current release.", path, status)
	}
	return nil
}

// macParentOf returns path's parent ('/'-separated), and false above /.
func macParentOf(path string) (string, bool) {
	if path == "/" {
		return "", false
	}
	slash := strings.LastIndexByte(strings.TrimRight(path, "/"), '/')
	if slash <= 0 {
		return "/", true
	}
	return path[:slash], true
}

// Mach-O constants the version and dependency checks need.
const (
	machoMagic64   uint32 = 0xfeedfacf // MH_MAGIC_64, little-endian on arm64
	machoFatMagic  uint32 = 0xcafebabe // FAT_MAGIC, big-endian
	machoFatMagic6 uint32 = 0xcafebabf // FAT_MAGIC_64, big-endian
	machoCPUARM64  uint32 = 0x0100000c // CPU_TYPE_ARM64
	machoLCIDDylib uint32 = 0xd        // LC_ID_DYLIB
)

// The load commands that make dyld load another library: LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB,
// LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB and LC_LOAD_UPWARD_DYLIB.
var machoLoadDylibCommands = []uint32{0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023}

// macFormatVersion renders a packed Mach-O version as major.minor.patch.
func macFormatVersion(v uint32) string {
	return fmt.Sprintf("%d.%d.%d", v>>16, (v>>8)&0xff, v&0xff)
}

// macDylibCurrentVersion reads LC_ID_DYLIB's current_version from the start of a Mach-O file:
// a thin arm64 image, or the arm64 slice of a fat one. data is at most the first
// macVersionReadLimit bytes; anything malformed, truncated, or not arm64 is an error.
func macDylibCurrentVersion(data []byte) (uint32, error) {
	var version uint32
	found := false
	err := macArm64LoadCommands(data, func(index, cmd uint32, command []byte) error {
		if cmd != machoLCIDDylib || found {
			return nil
		}
		if len(command) < 24 { // cmd, cmdsize, name offset, timestamp, current_version, compatibility_version
			return fmt.Errorf("LC_ID_DYLIB is too short")
		}
		version, found = binary.LittleEndian.Uint32(command[16:]), true
		return nil
	})
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("no LC_ID_DYLIB load command")
	}
	return version, nil
}

// macDylibDependencies reads, from the same bytes, the install name of every library the image
// asks dyld to load. The signature covers them.
func macDylibDependencies(data []byte) ([]string, error) {
	var names []string
	err := macArm64LoadCommands(data, func(index, cmd uint32, command []byte) error {
		if !slices.Contains(machoLoadDylibCommands, cmd) {
			return nil
		}
		if len(command) < 24 { // dylib_command: cmd, cmdsize, name offset, timestamp, two versions
			return fmt.Errorf("load command %d is too short to name a library", index)
		}
		offset := uint64(binary.LittleEndian.Uint32(command[8:]))
		if offset < 24 || offset >= uint64(len(command)) {
			return fmt.Errorf("load command %d has its library name at an invalid offset %d", index, offset)
		}
		name := command[offset:]
		end := slices.Index(name, 0)
		if end <= 0 {
			return fmt.Errorf("load command %d has an empty or unterminated library name", index)
		}
		names = append(names, string(name[:end]))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return names, nil
}

// macArm64LoadCommands calls visit with each load command (its number, type and whole bytes) of a
// thin arm64 image or the arm64 slice of a fat one, stopping at the first error.
func macArm64LoadCommands(data []byte, visit func(index, cmd uint32, command []byte) error) error {
	if len(data) < 4 {
		return fmt.Errorf("too short to be a Mach-O file")
	}
	switch magic := binary.BigEndian.Uint32(data); magic {
	case machoFatMagic, machoFatMagic6:
		slice, err := macFatArm64Slice(data, magic == machoFatMagic6)
		if err != nil {
			return err
		}
		data = slice
	}
	return macThinArm64LoadCommands(data, visit)
}

func macFatArm64Slice(data []byte, wide bool) ([]byte, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("truncated fat header")
	}
	count := binary.BigEndian.Uint32(data[4:])
	entrySize := uint64(20) // fat_arch: cputype, cpusubtype, offset, size, align
	if wide {
		entrySize = 32 // fat_arch_64: cputype, cpusubtype, offset(8), size(8), align, reserved
	}
	if uint64(count)*entrySize+8 > uint64(len(data)) {
		return nil, fmt.Errorf("fat header lists %d architectures, more than were read", count)
	}
	for i := uint64(0); i < uint64(count); i++ {
		entry := data[8+i*entrySize:]
		if binary.BigEndian.Uint32(entry) != machoCPUARM64 {
			continue
		}
		var offset uint64
		if wide {
			offset = binary.BigEndian.Uint64(entry[8:])
		} else {
			offset = uint64(binary.BigEndian.Uint32(entry[8:]))
		}
		if offset >= uint64(len(data)) {
			return nil, fmt.Errorf("the arm64 slice starts at %d, beyond the %d bytes read", offset, len(data))
		}
		return data[offset:], nil
	}
	return nil, fmt.Errorf("no arm64 slice")
}

func macThinArm64LoadCommands(data []byte, visit func(index, cmd uint32, command []byte) error) error {
	const headerSize = 32 // mach_header_64
	if len(data) < headerSize {
		return fmt.Errorf("truncated Mach-O header")
	}
	le := binary.LittleEndian
	if le.Uint32(data) != machoMagic64 {
		return fmt.Errorf("not a 64-bit Mach-O file")
	}
	if le.Uint32(data[4:]) != machoCPUARM64 {
		return fmt.Errorf("not an arm64 image")
	}
	ncmds := le.Uint32(data[16:])
	sizeofcmds := uint64(le.Uint32(data[20:]))
	end := headerSize + sizeofcmds
	if end > uint64(len(data)) {
		return fmt.Errorf("load commands run past the bytes read")
	}
	at := uint64(headerSize)
	for i := uint32(0); i < ncmds; i++ {
		if at+8 > end {
			return fmt.Errorf("load command %d runs past the load commands", i)
		}
		cmd := le.Uint32(data[at:])
		size := uint64(le.Uint32(data[at+4:]))
		if size < 8 || size%8 != 0 || at+size > end {
			return fmt.Errorf("load command %d has an invalid size %d", i, size)
		}
		if err := visit(i, cmd, data[at:at+size]); err != nil {
			return err
		}
		at += size
	}
	return nil
}

// macReadDependencies is macDylibDependencies for the verified file at path; load commands that
// can't be read refuse the load.
func macReadDependencies(path string, data []byte) ([]string, error) {
	dependencies, err := macDylibDependencies(data)
	if err != nil {
		return nil, untrusted("Could not read which libraries the HkdfGuard native library '%s' uses (%v); refusing to load it.", path, err)
	}
	return dependencies, nil
}

// macRequireMinimumVersion refuses a library whose version, read from data (the start of the
// verified file at path), is missing, unreadable or below macMinimumLibraryVersion.
func macRequireMinimumVersion(path string, data []byte) error {
	version, err := macDylibCurrentVersion(data)
	if err != nil {
		return untrusted("Could not read the version of the HkdfGuard native library '%s' (%v); refusing to load it.", path, err)
	}
	if version < macMinimumLibraryVersion {
		return untrusted("'%s' is HkdfGuard native library version %s, older than the minimum this package accepts (%s); install a current release.",
			path, macFormatVersion(version), macFormatVersion(macMinimumLibraryVersion))
	}
	return nil
}

// macHomeFromAccount is the per-user install's base: the home folder the account database gives
// this process's effective user, or "" - no per-user install - if the lookup failed or gave
// anything but an absolute path.
func macHomeFromAccount(home string, ok bool) string {
	if !ok || !strings.HasPrefix(home, "/") {
		return ""
	}
	return home
}
