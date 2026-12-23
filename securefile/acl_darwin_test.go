//go:build darwin

package securefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// ReadTrustedFile against real macOS extended ACLs, set with chmod +a on a key file and its
// directory whose modes show no group or other write.

// chmodACL runs chmod with args (+a "entry", -N, ...) on path, and removes every extended ACL
// entry from it when the test ends.
func chmodACL(t *testing.T, path string, args ...string) {
	t.Helper()
	output, err := exec.Command("/bin/chmod", append(args, path)...).CombinedOutput()
	if err != nil {
		t.Fatalf("chmod %v %s: %v: %s", args, path, err, output)
	}
	t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", path).Run() })
}

// aclKeyFile writes a key file, mode 0600, in a trusted directory, and checks it reads back.
func aclKeyFile(t *testing.T) (directory, path string, key []byte) {
	t.Helper()
	directory = keyFileDirectory(t)
	path = filepath.Join(directory, "v1.key")
	key = wrapped()
	writeUnixKeyFile(t, path, key, 0o600)
	requireReadsBack(t, path, key)
	return directory, path, key
}

func requireReadsBack(t *testing.T, path string, key []byte) {
	t.Helper()
	if got, err := readUnix(t, path, trustThisUser()); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("%x, %v; want the key", got, err)
	}
}

func TestDarwinKeyFile_RefusesAFileAnExtendedACLLetsEveryoneWrite(t *testing.T) {
	_, path, _ := aclKeyFile(t)
	chmodACL(t, path, "+a", "everyone allow write")

	_, err := readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "access ACL", "lets everyone write", path)
}

func TestDarwinKeyFile_RefusesADirectoryAnExtendedACLLetsEveryoneAddFilesTo(t *testing.T) {
	directory, path, _ := aclKeyFile(t)
	chmodACL(t, directory, "+a", "everyone allow add_file")

	_, err := readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "access ACL", "lets everyone write", directory)
}

func TestDarwinKeyFile_RefusesAnEntryLettingEveryoneRewriteTheACL(t *testing.T) {
	_, path, _ := aclKeyFile(t)
	chmodACL(t, path, "+a", "everyone allow writesecurity")

	_, err := readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "access ACL", "lets everyone write")
}

func TestDarwinKeyFile_IgnoresDenyAndReadOnlyEntries(t *testing.T) {
	directory, path, key := aclKeyFile(t)
	chmodACL(t, directory, "+a", "everyone deny delete,add_file,delete_child")
	chmodACL(t, path, "+a", "everyone allow read,readattr,readextattr,readsecurity,writeattr,writeextattr")

	requireReadsBack(t, path, key)
}

func TestDarwinKeyFile_SkipsAnEntryOnlyPassedOnToNewChildren(t *testing.T) {
	directory, path, key := aclKeyFile(t)
	chmodACL(t, directory, "+a", "everyone allow add_file,write,file_inherit,directory_inherit,only_inherit")

	requireReadsBack(t, path, key)
}

func TestDarwinKeyFile_AcceptsAnEntryLettingATrustedUserWrite(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Skipf("can't name this user: %v", err)
	}
	directory, path, key := aclKeyFile(t)
	chmodACL(t, directory, "+a", fmt.Sprintf("user:%s allow add_file,delete_child", current.Username))
	chmodACL(t, path, "+a", fmt.Sprintf("user:%s allow write,delete,chown", current.Username))

	requireReadsBack(t, path, key)
}

func TestDarwinAccessACLWriters_NoACLIsNoWriters(t *testing.T) {
	_, path, _ := aclKeyFile(t)
	writers, err := accessACLWriters(path)
	if err != nil || len(writers) != 0 {
		t.Fatalf("accessACLWriters = %v, %v; want none", writers, err)
	}
}

// staffGID is macOS's "staff" group, which every Mac has.
const staffGID = 20

func TestDarwinAccessACLWriters_ReportsAGroupThatMayWrite(t *testing.T) {
	_, path, _ := aclKeyFile(t)
	chmodACL(t, path, "+a", "group:staff allow append")
	writers, err := accessACLWriters(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []aclWriter{{group: true, id: staffGID}}; fmt.Sprint(writers) != fmt.Sprint(want) {
		t.Fatalf("writers = %v, want %v", writers, want)
	}
}

// An everyone entry is refused outright rather than reported as a writer, as an other-writable
// mode is: everyone is every account, whatever the trust names.
func TestDarwinAccessACLWriters_RefusesTheEveryoneGroup(t *testing.T) {
	_, path, _ := aclKeyFile(t)
	chmodACL(t, path, "+a", "everyone allow append")
	writers, err := accessACLWriters(path)
	requireKeyFileError(t, err, ErrUntrusted, "access ACL", "lets everyone write", path)
	if writers != nil {
		t.Fatalf("writers = %v, want none alongside the refusal", writers)
	}
}

// acl_get_entry failing with EINVAL on the first entry of a non-NULL ACL is an ACL that can't be
// read, not one with no entries - macOS reports no entries as no ACL - so the location is refused
// rather than taken to have no writers. EINVAL after an entry still ends the list.
func TestDarwinAccessACLWriters_RefusesAnACLWhoseFirstEntryCantBeRead(t *testing.T) {
	_, path, _ := aclKeyFile(t)
	chmodACL(t, path, "+a", "everyone deny delete")
	real := darwinACLGetEntry
	t.Cleanup(func() { darwinACLGetEntry = real })
	darwinACLGetEntry = func(uintptr, int) (uintptr, error) { return 0, unix.EINVAL }

	if writers, err := accessACLWriters(path); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("accessACLWriters: %v, %v; want ErrUntrusted", writers, err)
	}

	darwinACLGetEntry = real
	if writers, err := accessACLWriters(path); err != nil || len(writers) != 0 {
		t.Fatalf("accessACLWriters with the real acl_get_entry: %v, %v; want no writers", writers, err)
	}
}

// everyoneGUID is the GUID macOS gives the "everyone" group (gid 12).
var everyoneGUID = [16]byte{0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0, 0, 0, 0x0c}

// setRawACL gives path an extended ACL of one entry letting everyone have rights, written raw
// through setattrlist: chmod +a can't express the generic rights, and acl_add_perm refuses them,
// but the kernel stores - and honours - them.
func setRawACL(t *testing.T, path string, rights uint32) {
	t.Helper()
	filesec := binary.LittleEndian.AppendUint32(nil, darwinFilesecMagic)
	filesec = append(filesec, make([]byte, 32)...) // owner and group: unchanged
	filesec = binary.LittleEndian.AppendUint32(filesec, 1)
	filesec = binary.LittleEndian.AppendUint32(filesec, 0)
	filesec = append(filesec, everyoneGUID[:]...)
	filesec = binary.LittleEndian.AppendUint32(filesec, 1) // KAUTH_ACE_PERMIT
	filesec = binary.LittleEndian.AppendUint32(filesec, rights)
	// An attrreference_t (offset from itself, then length) followed by the data.
	buffer := binary.LittleEndian.AppendUint32(nil, 8)
	buffer = binary.LittleEndian.AppendUint32(buffer, uint32(len(filesec)))
	buffer = append(buffer, filesec...)
	attributes := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	if err := unix.Setattrlist(path, &attributes, buffer, unix.FSOPT_NOFOLLOW); err != nil {
		t.Fatalf("setattrlist: %v", err)
	}
	t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", path).Run() })
}

// An entry carrying only GENERIC_WRITE lets everyone write the file - the kernel expands it - yet
// ls -le shows it granting nothing, and libc's permission set has no name for it.
func TestDarwinKeyFile_RefusesAnEntryGrantingOnlyGenericWrite(t *testing.T) {
	for name, rights := range map[string]uint32{"generic write": darwinACLGenericWrite, "generic all": darwinACLGenericAll} {
		t.Run(name, func(t *testing.T) {
			_, path, _ := aclKeyFile(t)
			setRawACL(t, path, rights)
			if _, err := readUnix(t, path, trustThisUser()); !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), "lets everyone write") {
				t.Fatalf("got %v; want refused as letting everyone write", err)
			}
		})
	}
	// GENERIC_READ grants no write.
	_, path, key := aclKeyFile(t)
	setRawACL(t, path, darwinACLGenericRead)
	requireReadsBack(t, path, key)
}

// Under RequirePrivateSecrets, an extended ACL entry letting everyone read a 0600 file refuses it -
// a plain read_data entry, or one carrying only GENERIC_READ.
func TestDarwinKeyFile_RequirePrivateSecrets_RefusesAnEntryLettingEveryoneRead(t *testing.T) {
	trust := NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{uint32(os.Geteuid())}, RequirePrivateSecrets: true})
	for name, set := range map[string]func(t *testing.T, path string){
		"read":         func(t *testing.T, path string) { chmodACL(t, path, "+a", "everyone allow read") },
		"generic read": func(t *testing.T, path string) { setRawACL(t, path, darwinACLGenericRead) },
	} {
		t.Run(name, func(t *testing.T) {
			_, path, _ := aclKeyFile(t)
			if err := parseSecret(t, path, trust); err != nil {
				t.Fatalf("before: %v", err)
			}
			set(t, path)
			if err := parseSecret(t, path, trust); !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), "lets everyone read") {
				t.Fatalf("got %v; want refused as letting everyone read", err)
			}
		})
	}
}
