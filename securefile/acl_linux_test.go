//go:build linux

package securefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// accessACL builds a system.posix_acl_access value: owner rw-, owning group rw-, a named user with
// rw-, mask rw-, other r--.
func accessACL(namedUser uint32) []byte {
	value := binary.LittleEndian.AppendUint32(nil, posixACLVersion)
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{{0x01, 6, 0xFFFFFFFF}, {0x02, 6, namedUser}, {0x04, 6, 0xFFFFFFFF}, {0x10, 6, 0xFFFFFFFF}, {0x20, 4, 0xFFFFFFFF}} {
		value = binary.LittleEndian.AppendUint16(value, e.tag)
		value = binary.LittleEndian.AppendUint16(value, e.perm)
		value = binary.LittleEndian.AppendUint32(value, e.id)
	}
	return value
}

// uidIsMapped reports whether uid is inside this process's user namespace's uid map (always, in
// the initial namespace, whose map is 0 0 4294967295).
func uidIsMapped(uid uint32) bool {
	data, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var inside, outside, length uint64
		if _, err := fmt.Sscan(line, &inside, &outside, &length); err == nil && uint64(uid) >= inside && uint64(uid) < inside+length {
			return true
		}
	}
	return false
}

func TestUnixKeyFile_RefusesAGroupWritableFileWhoseAccessACLLetsAnUntrustedUserWrite(t *testing.T) {
	key := wrapped()
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, key, 0o660)

	// Trusted as it stands: this user and group.
	if got, err := readUnix(t, path, trustThisUser()); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("%x, %v; want the key", got, err)
	}

	stranger := uint32(os.Geteuid()) + 4242
	if err := unix.Lsetxattr(path, posixACLAccessAttribute, accessACL(stranger), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM) {
			t.Skipf("this filesystem won't take a POSIX ACL here: %v", err)
		}
		if errors.Is(err, unix.EINVAL) && !uidIsMapped(stranger) {
			// In a user namespace, an ACL naming a uid outside its map is invalid.
			t.Skipf("uid %d is not mapped in this user namespace, so no ACL can name it: %v", stranger, err)
		}
		t.Fatal(err)
	}

	_, err := readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "access ACL")
}

// readOnlyACL builds a system.posix_acl_access value: owner rw-, a named user r--, owning group
// ---, mask r--, other ---: mode 0640, with the group bits the mask.
func readOnlyACL(namedUser uint32) []byte {
	value := binary.LittleEndian.AppendUint32(nil, posixACLVersion)
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{{0x01, 6, 0xFFFFFFFF}, {0x02, 4, namedUser}, {0x04, 0, 0xFFFFFFFF}, {0x10, 4, 0xFFFFFFFF}, {0x20, 0, 0xFFFFFFFF}} {
		value = binary.LittleEndian.AppendUint16(value, e.tag)
		value = binary.LittleEndian.AppendUint16(value, e.perm)
		value = binary.LittleEndian.AppendUint32(value, e.id)
	}
	return value
}

// Under RequirePrivateSecrets, a named ACL entry letting another user read a secret file refuses
// it, though its mode shows only the mask; one naming this process's own account is accepted.
func TestParseUnix_RequirePrivateSecrets_RefusesAnACLEntryLettingAnotherUserRead(t *testing.T) {
	path := filepath.Join(keyFileDirectory(t), "key.pem")
	writeUnixKeyFile(t, path, []byte("secret"), 0o600)
	var status unix.Stat_t
	if err := unix.Stat(path, &status); err != nil {
		t.Fatal(err)
	}
	group := status.Gid
	// The file's group may read, so only the named entry decides.
	trust := privateForThisUser(group)

	stranger := uint32(os.Geteuid()) + 4242
	if err := unix.Lsetxattr(path, posixACLAccessAttribute, readOnlyACL(stranger), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM) ||
			(errors.Is(err, unix.EINVAL) && !uidIsMapped(stranger)) {
			t.Skipf("this filesystem or namespace won't take the ACL here: %v", err)
		}
		t.Fatal(err)
	}
	if err := parseSecret(t, path, trust); !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), fmt.Sprintf("lets uid %d read", stranger)) {
		t.Fatalf("got %v; want refused as letting uid %d read", err, stranger)
	}

	if err := unix.Lsetxattr(path, posixACLAccessAttribute, readOnlyACL(uint32(os.Geteuid())), 0); err != nil {
		t.Fatal(err)
	}
	if err := parseSecret(t, path, trust); err != nil {
		t.Fatalf("an entry for this process's own account: %v", err)
	}
}
