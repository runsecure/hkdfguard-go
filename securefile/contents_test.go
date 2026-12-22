package securefile

import (
	"errors"
	"io/fs"
	"testing"
)

// reader is a read function over contents, as the platform reads hand readBounded, recording how
// far it read.
type reader struct {
	contents []byte
	offset   int
}

func (r *reader) read(view []byte) (int, error) {
	count := copy(view, r.contents[r.offset:])
	r.offset += count
	return count, nil
}

// A fixed key, so the standard and URL-safe encodings always differ: FB EF BE encodes as "++++",
// FF FF FF as "////". A random key would sometimes encode with neither, merging two rows.
func fixedKey() []byte {
	pattern := []byte{0xfb, 0xef, 0xbe, 0xff, 0xff, 0xff}
	key := make([]byte, 32)
	for i := range key {
		key[i] = pattern[i%len(pattern)]
	}
	return key
}

func TestPlatformSupport_RefusesEverythingButWindowsLinuxAndAppleSilicon(t *testing.T) {
	for _, platform := range [][2]string{{"windows", "amd64"}, {"windows", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}} {
		if err := platformSupport(platform[0], platform[1]); err != nil {
			t.Errorf("%s/%s: %v", platform[0], platform[1], err)
		}
	}
	requireErrorContaining(t, platformSupport("freebsd", "amd64"), ErrUnsupportedPlatform, "Windows, Linux and macOS only")
	requireErrorContaining(t, platformSupport("darwin", "amd64"), ErrUnsupportedPlatform, "Apple silicon Macs only; this process is amd64")
}

func TestKeyFileTrust_CopiesItsLists(t *testing.T) {
	sids := []string{"S-1-5-21-1-2-3-1005"}
	users := []uint32{1001}
	groups := []uint32{2001}
	trust := NewKeyFileTrust(KeyFileTrustOptions{WindowsPrincipals: sids, UnixUserIDs: users, UnixGroupIDs: groups})
	sids[0], users[0], groups[0] = "S-1-1-0", 0, 0

	if got := trust.WindowsPrincipals(); len(got) != 1 || got[0] != "S-1-5-21-1-2-3-1005" {
		t.Errorf("WindowsPrincipals = %v", got)
	}
	if got := trust.UnixUserIDs(); len(got) != 1 || got[0] != 1001 {
		t.Errorf("UnixUserIDs = %v", got)
	}
	if got := trust.UnixGroupIDs(); len(got) != 1 || got[0] != 2001 {
		t.Errorf("UnixGroupIDs = %v", got)
	}

	// What the accessors return is a copy too.
	trust.UnixUserIDs()[0] = 0
	trust.WindowsPrincipals()[0] = "S-1-1-0"
	if trust.UnixUserIDs()[0] != 1001 || trust.WindowsPrincipals()[0] != "S-1-5-21-1-2-3-1005" {
		t.Error("changing an accessor's result changed the trust")
	}
	if !NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{4294967295}}).isTrustedUser(4294967295) {
		t.Error("the largest uid is not trusted")
	}
}

func TestKeyFileTrust_TrustsNoOneElseByDefault(t *testing.T) {
	for _, trust := range []KeyFileTrust{AdministratorsOnly(), {}, NewKeyFileTrust(KeyFileTrustOptions{})} {
		if len(trust.WindowsPrincipals())+len(trust.UnixUserIDs())+len(trust.UnixGroupIDs()) != 0 {
			t.Errorf("%+v trusts someone", trust)
		}
		if !trust.isTrustedUser(0) || trust.isTrustedUser(1000) || trust.isTrustedGroup(0) {
			t.Errorf("%+v: root must be trusted, and no one else", trust)
		}
	}
}

func TestKeyFileError_UnwrapsAnUntrustedLocationToPermissionToo(t *testing.T) {
	err := error(untrustedUnix("/etc/v1.key", "because"))
	if !errors.Is(err, ErrUntrusted) || !errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%v: want ErrUntrusted and fs.ErrPermission only", err)
	}
	notFound := error(keyFileError(fs.ErrNotExist, "v1.key", "missing"))
	if !errors.Is(notFound, fs.ErrNotExist) || errors.Is(notFound, ErrUntrusted) || errors.Is(notFound, fs.ErrPermission) {
		t.Errorf("%v: want fs.ErrNotExist only", notFound)
	}
	if (&KeyFileError{}).Unwrap() != nil {
		t.Error("a KeyFileError with no Err unwraps to something")
	}
}
