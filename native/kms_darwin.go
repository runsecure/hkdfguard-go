//go:build darwin && cgo

package native

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#include <pwd.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <mach-o/dyld.h>
#include <sys/acl.h>
#include <membership.h>

// The effective user's home folder from the account database (getpwuid_r), never from $HOME.
// Copies it into out (cap bytes) and returns 0, or returns -1 if there is no entry, it doesn't
// fit, or the lookup failed.
static int hg_account_home(char* out, size_t cap) {
	struct passwd pwd;
	struct passwd* result = NULL;
	size_t size = 16 * 1024;
	for (;;) {
		char* buf = malloc(size);
		if (buf == NULL)
			return -1;
		int rc = getpwuid_r(geteuid(), &pwd, buf, size, &result);
		if (rc == ERANGE && size < 1024 * 1024) {
			free(buf);
			size *= 2;
			continue;
		}
		int ok = rc == 0 && result != NULL && pwd.pw_dir != NULL && strlen(pwd.pw_dir) < cap;
		if (ok)
			strcpy(out, pwd.pw_dir);
		free(buf);
		return ok ? 0 : -1;
	}
}

// SecStaticCodeCheckValidity against requirement, for every architecture in the file, with strict
// validation - and, when enforce_revocation is set, with revocation checking of the signer's
// certificates. 0 (errSecSuccess) if valid and satisfied, otherwise the failing OSStatus.
static int32_t hg_check_code_signature(const char* path, const char* requirement_text, int enforce_revocation) {
	SecCSFlags flags = kSecCSCheckAllArchitectures | kSecCSStrictValidate;
	if (enforce_revocation)
		flags |= kSecCSEnforceRevocationChecks;
	CFURLRef url = NULL;
	SecStaticCodeRef code = NULL;
	CFStringRef requirement_string = NULL;
	SecRequirementRef requirement = NULL;
	OSStatus status = -1;

	url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8*)path, (CFIndex)strlen(path), false);
	if (url == NULL)
		goto done;

	status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
	if (status != errSecSuccess)
		goto done;

	requirement_string = CFStringCreateWithCString(NULL, requirement_text, kCFStringEncodingUTF8);
	if (requirement_string == NULL) {
		status = -1;
		goto done;
	}

	status = SecRequirementCreateWithString(requirement_string, kSecCSDefaultFlags, &requirement);
	if (status != errSecSuccess)
		goto done;

	status = SecStaticCodeCheckValidity(code, flags, requirement);

done:
	if (requirement != NULL) CFRelease(requirement);
	if (requirement_string != NULL) CFRelease(requirement_string);
	if (code != NULL) CFRelease(code);
	if (url != NULL) CFRelease(url);
	return status;
}

// The file the kernel has mapped at addr in this process: its device and inode. Returns 0, or -1
// if the kernel can't say or nothing file-backed is mapped there.
static int hg_mapped_file(void* addr, uint64_t* device, uint64_t* inode) {
	struct proc_regionwithpathinfo info;
	uint64_t address = (uint64_t)(uintptr_t)addr;
	memset(&info, 0, sizeof(info));
	int size = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, address, &info, (int)sizeof(info));
	if (size != (int)sizeof(info))
		return -1;
	// The call answers with the next region when addr is in none.
	if (address < info.prp_prinfo.pri_address || address - info.prp_prinfo.pri_address >= info.prp_prinfo.pri_size)
		return -1;
	if (info.prp_vip.vip_vi.vi_stat.vst_ino == 0)
		return -1;
	*device = (uint64_t)(uint32_t)info.prp_vip.vip_vi.vi_stat.vst_dev;
	*inode = (uint64_t)info.prp_vip.vip_vi.vi_stat.vst_ino;
	return 0;
}

static uint32_t hg_image_count(void) { return _dyld_image_count(); }

// The path of loaded image i, or NULL once i is past the last.
static const char* hg_image_name(uint32_t i) { return _dyld_get_image_name(i); }

// hg_acl_write_grants reads path's own extended ACL (a symbolic link's never followed) and writes,
// for each allow entry that applies to path itself (not inherit-only) and grants a right that
// changes it, the grantee: kinds[i] 0 for a uid, 1 for a gid, 2 for a GUID that maps to neither;
// ids[i] its id. It returns how many it wrote - 0 when there is no ACL - or -1 with errno set when
// the ACL can't be read, or holds more than max such entries (E2BIG).
static int hg_acl_write_grants(const char* path, uint32_t* ids, int32_t* kinds, int max) {
	// Write data or add a file, delete, append or add a subdirectory, delete a child, write
	// attributes or extended attributes, write the ACL and mode, change the owner.
	static const acl_perm_t write_rights[] = {
		ACL_WRITE_DATA, ACL_DELETE, ACL_APPEND_DATA, ACL_DELETE_CHILD,
		ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER,
	};
	errno = 0;
	acl_t acl = acl_get_link_np(path, ACL_TYPE_EXTENDED);
	if (acl == NULL) {
		if (errno == ENOENT || errno == ENOTSUP || errno == EOPNOTSUPP)
			return 0; // no extended ACL; a path that vanished is lstat's to report
		if (errno == 0)
			errno = EINVAL;
		return -1;
	}
	int count = 0;
	acl_entry_t entry;
	for (int which = ACL_FIRST_ENTRY; acl_get_entry(acl, which, &entry) == 0; which = ACL_NEXT_ENTRY) {
		acl_tag_t tag;
		acl_flagset_t flags;
		acl_permset_t permissions;
		if (acl_get_tag_type(entry, &tag) != 0 || acl_get_flagset_np(entry, &flags) != 0 || acl_get_permset(entry, &permissions) != 0) {
			acl_free(acl);
			if (errno == 0)
				errno = EINVAL;
			return -1;
		}
		if (tag != ACL_EXTENDED_ALLOW || acl_get_flag_np(flags, ACL_ENTRY_ONLY_INHERIT) == 1)
			continue;
		int writes = 0;
		for (size_t r = 0; r < sizeof(write_rights) / sizeof(write_rights[0]); r++) {
			if (acl_get_perm_np(permissions, write_rights[r]) == 1) {
				writes = 1;
				break;
			}
		}
		if (!writes)
			continue;
		if (count == max) {
			acl_free(acl);
			errno = E2BIG;
			return -1;
		}
		kinds[count] = 2;
		ids[count] = UINT32_MAX;
		void* guid = acl_get_qualifier(entry);
		if (guid != NULL) {
			id_t id;
			int type;
			if (mbr_uuid_to_id((const unsigned char*)guid, &id, &type) == 0 && (type == ID_TYPE_UID || type == ID_TYPE_GID)) {
				kinds[count] = type == ID_TYPE_UID ? 0 : 1;
				ids[count] = (uint32_t)id;
			}
			acl_free(guid);
		}
		count++;
	}
	acl_free(acl);
	return count;
}
*/
import "C"

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// loadPlatformLibrary verifies and loads the macOS native KMS library (see macpolicy.go).
func loadPlatformLibrary() (kmsLibrary, error) {
	osVersion, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		osVersion = ""
	}
	if err := macRequireSupportedPlatform(runtime.GOARCH, osVersion); err != nil {
		return nil, err
	}

	path, isSystem, err := macChoosePath(darwinProbe, darwinAccountHome(), macUserInstallAllowed)
	if err != nil {
		return nil, err
	}

	// Held open from before verification until the library is loaded, so what was verified and
	// what dyld mapped can be compared as files, not just as paths.
	file, verified, err := darwinOpenLibrary(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	trustedOwners := []uint32{0}
	if !isSystem {
		trustedOwners = append(trustedOwners, uint32(os.Geteuid()))
	}
	if err := macVerifyLocation(path, darwinStatus, trustedOwners); err != nil {
		return nil, err
	}
	if err := macVerifySignature(path, darwinCheckCodeSignature); err != nil {
		return nil, err
	}
	start, err := io.ReadAll(io.NewSectionReader(file, 0, macVersionReadLimit))
	if err != nil {
		return nil, untrustedCause(err, "could not read '%s' to find its version", path)
	}
	if err := macRequireMinimumVersion(path, start); err != nil {
		return nil, err
	}
	dependencies, err := macReadDependencies(path, start)
	if err != nil {
		return nil, err
	}
	if err := macRefuseShadowing(os.Getenv, darwinExists, dependencies); err != nil {
		return nil, err
	}

	// dyld may still map a different file than the path asks for, or than the one verified, and
	// may find the libraries this one uses on DYLD_LIBRARY_PATH (see macpolicy.go); what it loaded
	// is checked and, if it isn't what was verified, unloaded.
	searchDirectories := darwinSearchDirectories(os.Getenv("DYLD_LIBRARY_PATH"))
	var imagesBefore []string
	if len(searchDirectories) > 0 {
		imagesBefore = darwinLoadedImages()
	}
	handle, err := dlOpen(path)
	if err != nil {
		return nil, untrustedCause(err, "'%s' passed verification but could not be loaded", path)
	}
	if err := darwinVerifyLoaded(path, handle, file, verified, imagesBefore, searchDirectories); err != nil {
		dlClose(handle)
		return nil, err
	}

	library, err := bindDL(handle, describeMacStatus)
	if err != nil {
		dlClose(handle)
		return nil, err
	}
	return library, nil
}

// darwinOpenLibrary opens the library file itself - never through a symbolic link, and without
// waiting on anything that isn't a regular file - and describes it.
func darwinOpenLibrary(path string) (*os.File, macFileIdentity, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, macFileIdentity{}, untrustedCause(err, "could not open '%s' to verify it", path)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, macFileIdentity{}, untrustedCause(err, "fstat('%s') failed", path)
	}
	if uint32(st.Mode)&modeTypeMask != modeRegular {
		unix.Close(fd)
		return nil, macFileIdentity{}, untrusted("'%s' is not a regular file (it is a %s).", path, statusFromMode(st.Uid, st.Gid, uint32(st.Mode)).typ)
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return nil, macFileIdentity{}, untrustedCause(err, "could not prepare '%s' for reading", path)
	}
	return os.NewFile(uintptr(fd), path), darwinIdentity(&st), nil
}

func darwinFileIdentity(file *os.File) (macFileIdentity, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return macFileIdentity{}, err
	}
	return darwinIdentity(&st), nil
}

func darwinIdentity(st *unix.Stat_t) macFileIdentity {
	return macFileIdentity{
		device:   uint64(uint32(st.Dev)),
		inode:    st.Ino,
		size:     st.Size,
		modified: [2]int64{int64(st.Mtim.Sec), int64(st.Mtim.Nsec)},
		changed:  [2]int64{int64(st.Ctim.Sec), int64(st.Ctim.Nsec)},
	}
}

// darwinVerifyLoaded runs the checks that follow dlopen (rule 4 in macpolicy.go).
func darwinVerifyLoaded(path string, handle unsafe.Pointer, file *os.File, verified macFileIdentity, imagesBefore, searchDirectories []string) error {
	probe := dlSym(handle, probeExport)
	if err := macVerifyLoadedImage(path, dlImagePath(probe)); err != nil {
		return err
	}

	device, inode, known := darwinMappedFile(probe)
	if err := macVerifyMappedFile(path, verified, device, inode, known); err != nil {
		return err
	}

	afterLoad, err := darwinFileIdentity(file)
	if err != nil {
		return untrustedCause(err, "fstat('%s') failed after loading it", path)
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return untrustedCause(err, "lstat('%s') failed after loading it", path)
	}
	if err := macVerifyUnchanged(path, verified, afterLoad, darwinIdentity(&st)); err != nil {
		return err
	}

	if len(searchDirectories) == 0 {
		return nil
	}
	return macVerifyNewImages(path, imagesBefore, darwinLoadedImages(), searchDirectories)
}

// darwinMappedFile asks the kernel which file is mapped at address in this process; known is false
// if it can't say, or nothing file-backed is mapped there.
func darwinMappedFile(address unsafe.Pointer) (device, inode uint64, known bool) {
	if address == nil {
		return 0, 0, false
	}
	var cdevice, cinode C.uint64_t
	if C.hg_mapped_file(address, &cdevice, &cinode) != 0 {
		return 0, 0, false
	}
	return uint64(cdevice), uint64(cinode), true
}

// darwinSearchDirectories is each DYLD_LIBRARY_PATH directory as dyld would report a file in it:
// absolute and cleaned, and also with symbolic links resolved.
func darwinSearchDirectories(searchPath string) []string {
	var directories []string
	for _, directory := range strings.Split(searchPath, ":") {
		if directory == "" {
			continue
		}
		absolute, err := filepath.Abs(directory)
		if err != nil {
			absolute = filepath.Clean(directory)
		}
		directories = append(directories, absolute)
		if resolved, err := filepath.EvalSymlinks(absolute); err == nil && resolved != absolute {
			directories = append(directories, resolved)
		}
	}
	return directories
}

// darwinLoadedImages is the path of every image dyld has loaded into this process.
func darwinLoadedImages() []string {
	count := uint32(C.hg_image_count())
	images := make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		if name := C.hg_image_name(C.uint32_t(i)); name != nil {
			images = append(images, C.GoString(name))
		}
	}
	return images
}

// darwinProbe is lstat's errno for a path whose existence is only being probed; 0 if it exists.
func darwinProbe(path string) int {
	var st unix.Stat_t
	return errnoOf(unix.Lstat(path, &st))
}

// darwinStatus is lstat: it describes the path itself, never what a symbolic link points to.
func darwinStatus(path string) (fileStatus, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fileStatus{}, untrustedCause(err, "lstat('%s') failed", path)
	}
	status := statusFromMode(st.Uid, st.Gid, uint32(st.Mode))
	grants, err := darwinACLWriteGrants(path)
	if err != nil {
		return fileStatus{}, err
	}
	status.aclWriteGrants = grants
	return status, nil
}

// darwinMaxACLWriteGrants is the most write-granting ACL entries read on one path; more refuses it.
const darwinMaxACLWriteGrants = 64

// darwinACLWriteGrants is who path's own extended ACL lets change it (hg_acl_write_grants); an ACL
// that can't be read refuses the location, since what it grants can't be known.
func darwinACLWriteGrants(path string) ([]aclWriteGrant, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	var ids [darwinMaxACLWriteGrants]C.uint32_t
	var kinds [darwinMaxACLWriteGrants]C.int32_t
	count, err := C.hg_acl_write_grants(cPath, &ids[0], &kinds[0], darwinMaxACLWriteGrants)
	if count < 0 {
		if err == nil {
			err = unix.EINVAL
		}
		return nil, untrustedCause(err, "the access control list of '%s' could not be read", path)
	}
	grants := make([]aclWriteGrant, 0, int(count))
	for i := 0; i < int(count); i++ {
		switch kinds[i] {
		case 0:
			grants = append(grants, aclWriteGrant{id: uint32(ids[i])})
		case 1:
			grants = append(grants, aclWriteGrant{group: true, id: uint32(ids[i])})
		default:
			grants = append(grants, unknownACLGrantee)
		}
	}
	return grants, nil
}

func darwinExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func darwinCheckCodeSignature(path, requirement string, enforceRevocation bool) int32 {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	crequirement := C.CString(requirement)
	defer C.free(unsafe.Pointer(crequirement))

	revocation := C.int(0)
	if enforceRevocation {
		revocation = 1
	}
	return int32(C.hg_check_code_signature(cpath, crequirement, revocation))
}

// darwinAccountHome is the per-user install's base folder: the effective user's home from the
// account database, or "" if there is none usable.
func darwinAccountHome() string {
	buf := make([]byte, 4096)
	ok := C.hg_account_home((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf))) == 0
	home := ""
	if ok {
		home = C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
	}
	return macHomeFromAccount(home, ok)
}
