//go:build linux || darwin

package securefile

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/keyfiledir"
)

// ReadTrustedFile against real files on Linux and macOS. A key file this user writes must be in
// a directory whose whole chain is root's or this user's and writable by neither group nor others
// - so never under /tmp, /var/tmp or /dev/shm, where t.TempDir() puts its directories on Linux.
// keyFileDirectory finds one (see keyfiledir.New), or skips the test saying why.
func keyFileDirectory(t *testing.T) string {
	t.Helper()
	return keyfiledir.New(t, "securefile-")
}

// trustThisUser trusts this process's user and group.
func trustThisUser() KeyFileTrust {
	return NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{uint32(os.Geteuid())}, UnixGroupIDs: []uint32{uint32(os.Getegid())}})
}

func isRoot() bool { return os.Geteuid() == 0 }

// requireRootOwnedFileSystem skips a test that relies on this host's / (and so /etc, /tmp) being
// root's: in a user-namespace sandbox (a Flatpak, bubblewrap or similar), / is a tmpfs the user
// owns, so every path beneath it is - rightly - refused before the test's own point is reached.
func requireRootOwnedFileSystem(t *testing.T) {
	t.Helper()
	info, err := os.Stat("/")
	if err != nil {
		t.Skipf("/: %v", err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		t.Skipf("/ is owned by uid %d, not root (a user-namespace sandbox?): nothing here is trusted", st.Uid)
	}
}

func writeUnixKeyFile(t *testing.T, path string, contents []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, contents, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // past the umask
		t.Fatal(err)
	}
}

func readUnix(t *testing.T, path string, trust KeyFileTrust) ([]byte, error) {
	t.Helper()
	return ReadTrustedFile(t.Context(), path, trust, 4096)
}

func TestUnixKeyFile_RefusesAFileUnderTheSharedTempDirectory(t *testing.T) {
	requireRootOwnedFileSystem(t)
	// /tmp is writable by everyone (sticky or not), so nothing beneath it is trusted.
	directory, err := os.MkdirTemp("/tmp", "hkdfguard-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	path := filepath.Join(directory, "v1.key")
	writeUnixKeyFile(t, path, wrapped(), 0o600)

	_, err = readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "not trusted")
	requireKeyFileError(t, err, fs.ErrPermission)
}

func TestUnixKeyFile_RefusesAFileTheUserOwns_ByDefault(t *testing.T) {
	if isRoot() {
		t.Skip("Running as root, whose files are trusted.")
	}
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, wrapped(), 0o600)

	_, err := readUnix(t, path, AdministratorsOnly())
	requireKeyFileError(t, err, ErrUntrusted, "not trusted", fmt.Sprintf("owned by uid %d, not root or a trusted user", os.Geteuid()))
}

func TestUnixKeyFile_RefusesAFileOwnedByAnAccountTheTrustDoesNotName(t *testing.T) {
	if isRoot() {
		t.Skip("Running as root, whose files are trusted.")
	}
	// Trusting some other user, and this user's group: the file and its directory are owned by an
	// account the trust doesn't name - foreign to it - so they are refused.
	other := uint32(os.Geteuid()) + 1
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, wrapped(), 0o600)

	_, err := readUnix(t, path, NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{other}, UnixGroupIDs: []uint32{uint32(os.Getegid())}}))
	requireKeyFileError(t, err, ErrUntrusted, fmt.Sprintf("is owned by uid %d", os.Geteuid()))
}

func TestUnixKeyFile_ReportsAMissingFileAsNotFound(t *testing.T) {
	requireRootOwnedFileSystem(t)
	_, err := readUnix(t, fmt.Sprintf("/hkdfguard-missing-%x.key", random(8)), AdministratorsOnly())
	requireKeyFileError(t, err, fs.ErrNotExist)
}

func TestUnixKeyFile_PassesARootOwnedSystemFilesLocation(t *testing.T) {
	requireRootOwnedFileSystem(t)
	// /etc/hosts: root-owned all the way up, and not a key - so it may be refused for its contents
	// (or size), never for where it lives.
	if _, err := os.Stat("/etc/hosts"); err != nil {
		t.Skipf("/etc/hosts: %v", err)
	}
	if _, err := readUnix(t, "/etc/hosts", AdministratorsOnly()); err != nil {
		requireKeyFileError(t, err, hkdfguard.ErrInvalidKeyFile)
	}
}

func TestUnixKeyFile_RefusesARootOwnedDevice(t *testing.T) {
	// /dev/null: root's, under root's /dev - trusted by owner, but refused: it is writable by
	// everyone (0666), and not a regular file either.
	_, err := readUnix(t, "/dev/null", AdministratorsOnly())
	requireKeyFileError(t, err, ErrUntrusted, "/dev/null")
}

func TestUnixKeyFile_ReadsAFileOnlyItsTrustedOwnerCanReplace_AndFollowsALinkToItOnlyWhenTrusted(t *testing.T) {
	directory := keyFileDirectory(t)
	trust := trustThisUser()
	key := wrapped()
	path := filepath.Join(directory, "v1.key")
	writeUnixKeyFile(t, path, key, 0o600)
	link := filepath.Join(directory, "current.key")
	if err := os.Symlink("v1.key", link); err != nil {
		t.Fatal(err)
	}

	for _, spelling := range []string{path, link, directory + "/../" + filepath.Base(directory) + "/./v1.key"} {
		got, err := readUnix(t, spelling, trust)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: %x, %v; want the key", spelling, got, err)
		}
	}

	t.Run("relative to the working directory", func(t *testing.T) {
		t.Chdir(directory)
		got, err := readUnix(t, "v1.key", trust)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%x, %v; want the key", got, err)
		}
	})

	if !isRoot() {
		// The same file and link, owned by a user only the first trust names.
		_, err := readUnix(t, link, AdministratorsOnly())
		requireKeyFileError(t, err, ErrUntrusted)
	}
}

func TestUnixKeyFile_FollowsATrustedLinkToARootOwnedFile_AndRefusesAnUntrustedOne(t *testing.T) {
	if _, err := os.Stat("/etc/hosts"); err != nil {
		t.Skipf("/etc/hosts: %v", err)
	}
	link := filepath.Join(keyFileDirectory(t), "hosts")
	if err := os.Symlink("/etc/hosts", link); err != nil {
		t.Fatal(err)
	}

	// Trusted, the link leads to root's /etc/hosts, refused only for its contents.
	if _, err := readUnix(t, link, trustThisUser()); err != nil {
		requireKeyFileError(t, err, hkdfguard.ErrInvalidKeyFile)
	}
	if !isRoot() {
		_, err := readUnix(t, link, AdministratorsOnly())
		requireKeyFileError(t, err, ErrUntrusted, "not root or a trusted user")
	}
}

func TestUnixKeyFile_ReadsAGroupWritableFileOnlyWhenItsGroupIsTrusted(t *testing.T) {
	key := wrapped()
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, key, 0o660)

	got, err := readUnix(t, path, trustThisUser())
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("%x, %v; want the key", got, err)
	}
	_, err = readUnix(t, path, NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{uint32(os.Geteuid())}}))
	requireKeyFileError(t, err, ErrUntrusted, "writable by group")
}

func TestUnixKeyFile_RefusesAWorldWritableFile_WhateverIsTrusted(t *testing.T) {
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, wrapped(), 0o666)
	_, err := readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "writable by every user")
}

func TestUnixKeyFile_RefusesADirectoryAsNotARegularFile(t *testing.T) {
	_, err := readUnix(t, keyFileDirectory(t), trustThisUser())
	requireKeyFileError(t, err, ErrUntrusted, "not a regular file")
}

func TestUnixKeyFile_RefusesAFileThisAccountMayNotRead(t *testing.T) {
	if isRoot() {
		t.Skip("Running as root, which may read anything.")
	}
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, wrapped(), 0o200) // write-only
	_, err := readUnix(t, path, trustThisUser())
	requireKeyFileError(t, err, fs.ErrPermission, "Could not open file", "EACCES")
}

// A real key file named with a trailing separator, "/." or "//" is refused as not found, as the
// kernel would refuse to open it (ENOTDIR), never read as the file.
func TestReadUnix_RefusesAKeyFileNamedWithATrailingSeparator(t *testing.T) {
	path := filepath.Join(keyFileDirectory(t), "v1.key")
	writeUnixKeyFile(t, path, wrapped(), 0o600)
	for _, named := range []string{path + "/", path + "/.", path + "//"} {
		if got, err := readUnix(t, named, trustThisUser()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %d bytes, %v; want fs.ErrNotExist", named, len(got), err)
		}
	}
}

// parseSecret reads path as a secret file, through ParseTrustedFile.
func parseSecret(t *testing.T, path string, trust KeyFileTrust) error {
	t.Helper()
	_, err := ParseTrustedFile(t.Context(), path, trust, 4096, func(contents []byte) (int, error) { return len(contents), nil })
	return err
}

// privateForThisUser trusts this process's user to have written the file, holds secret files to
// who may read them, and lets readerGroups read.
func privateForThisUser(readerGroups ...uint32) KeyFileTrust {
	return NewKeyFileTrust(KeyFileTrustOptions{
		UnixUserIDs: []uint32{uint32(os.Geteuid())}, RequirePrivateSecrets: true, SecretReaderUnixGroupIDs: readerGroups,
	})
}

// Under RequirePrivateSecrets a secret file others may read is refused, a group-readable one unless
// its group may read secrets; ReadTrustedFile, for contents that aren't secret, isn't held to it,
// and neither is a trust that doesn't ask.
func TestParseUnix_RequirePrivateSecrets_RefusesASecretFileOthersMayRead(t *testing.T) {
	path := filepath.Join(keyFileDirectory(t), "key.pem")
	writeUnixKeyFile(t, path, []byte("secret"), 0o600)
	if err := parseSecret(t, path, privateForThisUser()); err != nil {
		t.Fatalf("0600: %v", err)
	}

	writeUnixKeyFile(t, path, []byte("secret"), 0o644)
	if err := parseSecret(t, path, privateForThisUser()); !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), "readable by every user") {
		t.Fatalf("0644: %v; want refused as readable by every user", err)
	}
	if _, err := ReadTrustedFile(t.Context(), path, privateForThisUser(), 4096); err != nil {
		t.Fatalf("0644 through ReadTrustedFile: %v", err)
	}
	if err := parseSecret(t, path, NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{uint32(os.Geteuid())}})); err != nil {
		t.Fatalf("0644 without RequirePrivateSecrets: %v", err)
	}

	writeUnixKeyFile(t, path, []byte("secret"), 0o640)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	group := info.Sys().(*syscall.Stat_t).Gid
	if group == 0 {
		t.Skip("the key file's group is root's, which may always read")
	}
	if err := parseSecret(t, path, privateForThisUser()); !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), fmt.Sprintf("readable by group %d", group)) {
		t.Fatalf("0640: %v; want refused as readable by group %d", err, group)
	}
	if err := parseSecret(t, path, privateForThisUser(group)); err != nil {
		t.Fatalf("0640 with group %d a reader: %v", group, err)
	}
}
