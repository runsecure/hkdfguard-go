package securefile

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// The Linux and macOS key-file location rules, checked against simulated filesystems so they run
// on every platform. read_unix_test.go runs them against the real filesystem.

const (
	uidRoot      = 0
	uidDeployer  = 1001
	uidApp       = 1002
	gidDeployers = 2001
	unixKeyFile  = "/etc/hkdfguard/keys/v1.key"
)

var deployerTrust = NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{uidDeployer}, UnixGroupIDs: []uint32{gidDeployers}})

// fakeFileSystem is a simulated filesystem: what lstat sees, and what each symbolic link holds.
type fakeFileSystem struct {
	entries map[string]unixFileStatus
	links   map[string]string
}

type owned struct{ owner, group, mode uint32 }

func newFileSystem() *fakeFileSystem {
	return &fakeFileSystem{entries: map[string]unixFileStatus{}, links: map[string]string{}}
}

// standardFileSystem is /etc/hkdfguard/keys, root's all the way up, mode 0755.
func standardFileSystem() *fakeFileSystem {
	return newFileSystem().dir("/").dir("/etc").dir("/etc/hkdfguard").dir("/etc/hkdfguard/keys")
}

func (fs *fakeFileSystem) dir(path string, o ...owned) *fakeFileSystem {
	fs.entries[path] = status(unixDirectory, 0o755, o)
	return fs
}

func (fs *fakeFileSystem) file(path string, o ...owned) *fakeFileSystem {
	fs.entries[path] = status(unixRegularFile, 0o640, o)
	return fs
}

func (fs *fakeFileSystem) link(path, target string, owner uint32) *fakeFileSystem {
	fs.entries[path] = unixFileStatus{ownerID: owner, groupID: owner, mode: 0o777, fileType: unixSymbolicLink}
	fs.links[path] = target
	return fs
}

func (fs *fakeFileSystem) other(path string) *fakeFileSystem {
	fs.entries[path] = unixFileStatus{mode: 0o640, fileType: unixOther}
	return fs
}

func status(fileType unixFileType, mode uint32, o []owned) unixFileStatus {
	s := unixFileStatus{mode: mode, fileType: fileType}
	if len(o) > 0 {
		s.ownerID, s.groupID = o[0].owner, o[0].group
		if o[0].mode != 0 {
			s.mode = o[0].mode
		}
	}
	return s
}

func (fs *fakeFileSystem) getStatus(path string) (unixFileStatus, bool, error) {
	s, ok := fs.entries[path]
	return s, ok, nil
}

func (fs *fakeFileSystem) readLink(path string) (string, bool, error) {
	target, ok := fs.links[path]
	return target, ok, nil
}

func (fs *fakeFileSystem) resolve(path string, trust ...KeyFileTrust) (string, error) {
	t := AdministratorsOnly()
	if len(trust) > 0 {
		t = trust[0]
	}
	resolved, _, err := resolveTrusted(path, t, fs.getStatus, fs.readLink)
	return resolved, err
}

func requireResolved(t *testing.T, fs *fakeFileSystem, path, want string, trust ...KeyFileTrust) {
	t.Helper()
	got, err := fs.resolve(path, trust...)
	if err != nil || got != want {
		t.Fatalf("resolve(%q) = %q, %v; want %q", path, got, err, want)
	}
}

func requireRefused(t *testing.T, fs *fakeFileSystem, path string, target error, contains ...string) {
	t.Helper()
	_, err := fs.resolve(path)
	requireKeyFileError(t, err, target, contains...)
}

func requireRefusedWith(t *testing.T, fs *fakeFileSystem, path string, trust KeyFileTrust, target error, contains ...string) {
	t.Helper()
	_, err := fs.resolve(path, trust)
	requireKeyFileError(t, err, target, contains...)
}

func TestUnixRules_ResolveARootOwnedPath(t *testing.T) {
	requireResolved(t, standardFileSystem().file(unixKeyFile), unixKeyFile, unixKeyFile)
}

func TestUnixRules_NeverRefuseAFileForBeingReadableByOthers(t *testing.T) {
	requireResolved(t, standardFileSystem().file(unixKeyFile, owned{mode: 0o644}), unixKeyFile, unixKeyFile)
}

func TestUnixRules_RefuseAFileOwnedByTheApplication(t *testing.T) {
	requireRefused(t, standardFileSystem().file(unixKeyFile, owned{owner: uidApp, group: uidApp}), unixKeyFile, ErrUntrusted, "uid 1002", "not trusted")
}

func TestUnixRules_RefuseAForeignOwnedFile_WhateverElseIsTrusted(t *testing.T) {
	// Owned by an account the trust doesn't name: only root and the deployer are trusted.
	requireRefusedWith(t, standardFileSystem().file(unixKeyFile, owned{owner: uidApp, group: gidDeployers}), unixKeyFile, deployerTrust,
		fs.ErrPermission, "is owned by uid 1002, not root or a trusted user")
}

func TestUnixRules_ResolveAFileOwnedByATrustedDeployer(t *testing.T) {
	requireResolved(t, standardFileSystem().file(unixKeyFile, owned{owner: uidDeployer, group: uidDeployer}), unixKeyFile, unixKeyFile, deployerTrust)
}

func TestUnixRules_RefuseADirectoryOwnedByAnUntrustedUser(t *testing.T) {
	requireRefused(t, standardFileSystem().dir("/etc/hkdfguard/keys", owned{owner: uidApp, group: uidApp}).file(unixKeyFile), unixKeyFile,
		ErrUntrusted, "'/etc/hkdfguard/keys'")
}

func TestUnixRules_RefuseAnUntrustedRoot_AndOneThatCannotBeExamined(t *testing.T) {
	requireRefused(t, standardFileSystem().dir("/", owned{mode: 0o777}).file(unixKeyFile), unixKeyFile, ErrUntrusted)
	requireRefused(t, newFileSystem(), unixKeyFile, ErrUntrusted)
}

func TestUnixRules_RefuseAWorldWritableDirectory_EvenWithTheStickyBit(t *testing.T) {
	fs := newFileSystem().dir("/").dir("/tmp", owned{mode: 0o1777}).dir("/tmp/keys").file("/tmp/keys/v1.key")
	requireRefused(t, fs, "/tmp/keys/v1.key", ErrUntrusted, "writable by every user")
}

func TestUnixRules_RefuseAWorldWritableFile_WhateverIsTrusted(t *testing.T) {
	requireRefusedWith(t, standardFileSystem().file(unixKeyFile, owned{mode: 0o777}), unixKeyFile, deployerTrust, ErrUntrusted)
}

func TestUnixRules_RefuseGroupWritable_UnlessTheGroupIsTrusted(t *testing.T) {
	fs := standardFileSystem().dir("/etc/hkdfguard/keys", owned{mode: 0o775, group: gidDeployers}).file(unixKeyFile, owned{mode: 0o660, group: gidDeployers})
	requireRefused(t, fs, unixKeyFile, ErrUntrusted, "group 2001")
	requireResolved(t, fs, unixKeyFile, unixKeyFile, deployerTrust)
}

// withACL gives path's status the named-entry write grants of an access ACL.
func (fs *fakeFileSystem) withACL(path string, writers ...aclWriter) *fakeFileSystem {
	s := fs.entries[path]
	s.aclWriters = writers
	fs.entries[path] = s
	return fs
}

func TestUnixRules_RefuseANamedACLWriterThatIsNotTrusted_EvenWithATrustedGroup(t *testing.T) {
	// A trusted deployer group may write; an ACL entry quietly lets uid 1002 write too.
	fs := standardFileSystem().dir("/etc/hkdfguard/keys", owned{mode: 0o775, group: gidDeployers}).
		file(unixKeyFile, owned{mode: 0o660, group: gidDeployers}).
		withACL("/etc/hkdfguard/keys", aclWriter{id: uidApp})
	requireRefusedWith(t, fs, unixKeyFile, deployerTrust, ErrUntrusted, "access ACL", "uid 1002", "/etc/hkdfguard/keys")

	fs.withACL("/etc/hkdfguard/keys").withACL(unixKeyFile, aclWriter{group: true, id: 3003})
	requireRefusedWith(t, fs, unixKeyFile, deployerTrust, ErrUntrusted, "access ACL", "group 3003")
}

func TestUnixRules_AllowNamedACLWritersThatAreTrusted(t *testing.T) {
	fs := standardFileSystem().dir("/etc/hkdfguard/keys", owned{mode: 0o775, group: gidDeployers}).
		file(unixKeyFile, owned{mode: 0o660, group: gidDeployers}).
		withACL(unixKeyFile, aclWriter{id: uidDeployer}, aclWriter{id: uidRoot}, aclWriter{group: true, id: gidDeployers})
	requireResolved(t, fs, unixKeyFile, unixKeyFile, deployerTrust)
}

func TestParsePOSIXAccessACL_ReturnsTheNamedEntriesThatGrantWrite(t *testing.T) {
	entry := func(tag, perm uint16, id uint32) []byte {
		return []byte{byte(tag), byte(tag >> 8), byte(perm), byte(perm >> 8), byte(id), byte(id >> 8), byte(id >> 16), byte(id >> 24)}
	}
	value := []byte{2, 0, 0, 0}
	value = append(value, entry(0x01, 0x7, 0xFFFFFFFF)...) // ACL_USER_OBJ rwx
	value = append(value, entry(0x02, 0x6, 1002)...)       // ACL_USER 1002 rw-: a writer
	value = append(value, entry(0x02, 0x4, 1003)...)       // ACL_USER 1003 r--: not
	value = append(value, entry(0x04, 0x6, 0xFFFFFFFF)...) // ACL_GROUP_OBJ rw-: st_mode shows it
	value = append(value, entry(0x08, 0x2, 3003)...)       // ACL_GROUP 3003 -w-: a writer
	value = append(value, entry(0x10, 0x6, 0xFFFFFFFF)...) // ACL_MASK
	value = append(value, entry(0x20, 0x4, 0xFFFFFFFF)...) // ACL_OTHER

	writers, err := parsePOSIXAccessACL(value)
	if err != nil {
		t.Fatal(err)
	}
	want := []aclWriter{{id: 1002}, {group: true, id: 3003}}
	if fmt.Sprint(writers) != fmt.Sprint(want) {
		t.Fatalf("writers = %v, want %v", writers, want)
	}
}

func TestParsePOSIXAccessACL_RefusesAValueThatIsNotAVersion2ACL(t *testing.T) {
	for name, value := range map[string][]byte{
		"empty":           {},
		"short header":    {2, 0},
		"partial entry":   {2, 0, 0, 0, 1, 0, 7, 0},
		"another version": {1, 0, 0, 0},
	} {
		if _, err := parsePOSIXAccessACL(value); err == nil {
			t.Errorf("%s: parsed without an error", name)
		}
	}
}

func TestUnixRules_RefuseGroupWritableByAnotherGroup_EvenWithATrustedGroup(t *testing.T) {
	requireRefusedWith(t, standardFileSystem().file(unixKeyFile, owned{mode: 0o660, group: uidApp}), unixKeyFile, deployerTrust, ErrUntrusted)
}

func TestUnixRules_FollowARootOwnedSymbolicLink_AndCheckItsTarget(t *testing.T) {
	// macOS's /etc.
	fs := newFileSystem().dir("/").link("/etc", "private/etc", uidRoot).dir("/private").dir("/private/etc").dir("/private/etc/hkdfguard").
		file("/private/etc/hkdfguard/v1.key")
	requireResolved(t, fs, "/etc/hkdfguard/v1.key", "/private/etc/hkdfguard/v1.key")
}

func TestUnixRules_RestartFromRootForAnAbsoluteSymbolicLink(t *testing.T) {
	fs := standardFileSystem().file(unixKeyFile).dir("/srv").link("/srv/current.key", unixKeyFile, uidRoot)
	requireResolved(t, fs, "/srv/current.key", unixKeyFile)
}

func TestUnixRules_NeverFollowASymbolicLinkOwnedByAnUntrustedUser(t *testing.T) {
	fs := standardFileSystem().file(unixKeyFile).dir("/srv").link("/srv/current.key", unixKeyFile, uidApp)
	requireRefused(t, fs, "/srv/current.key", ErrUntrusted, "symbolic link owned by uid 1002")
}

func TestUnixRules_FollowASymbolicLinkOwnedByATrustedDeployer(t *testing.T) {
	fs := standardFileSystem().file(unixKeyFile).dir("/srv").link("/srv/current.key", unixKeyFile, uidDeployer)
	requireResolved(t, fs, "/srv/current.key", unixKeyFile, deployerTrust)
}

func TestUnixRules_RefuseASymbolicLinkIntoAnUntrustedDirectory(t *testing.T) {
	fs := standardFileSystem().dir("/home").dir("/home/app", owned{owner: uidApp, group: uidApp}).file("/home/app/v1.key", owned{owner: uidApp, group: uidApp}).
		link(unixKeyFile, "/home/app/v1.key", uidRoot)
	requireRefused(t, fs, unixKeyFile, ErrUntrusted)
}

func TestUnixRules_RefuseASymbolicLinkLoop(t *testing.T) {
	fs := newFileSystem().dir("/").link("/a", "/b", uidRoot).link("/b", "/a", uidRoot)
	requireRefused(t, fs, "/a", ErrUntrusted, fmt.Sprintf("more than %d symbolic links", maxSymbolicLinks))
}

func TestUnixRules_RefuseASymbolicLinkThatCannotBeRead(t *testing.T) {
	fs := standardFileSystem().file(unixKeyFile).dir("/srv").link("/srv/current.key", unixKeyFile, uidRoot)
	delete(fs.links, "/srv/current.key")
	requireRefused(t, fs, "/srv/current.key", ErrUntrusted, "could not be read as a symbolic link")
}

func TestUnixRules_ResolveDotAndDotDotAfterLinks_TheWayTheKernelDoes(t *testing.T) {
	fs := standardFileSystem().file(unixKeyFile)
	requireResolved(t, fs, "/etc/./hkdfguard/keys/../keys//v1.key", unixKeyFile)
	requireResolved(t, fs, "/../etc/hkdfguard/keys/v1.key", unixKeyFile)
}

func TestUnixRules_ReportAMissingFile_AndAPathThroughAFile_AsNotFound(t *testing.T) {
	requireRefused(t, standardFileSystem(), unixKeyFile, fs.ErrNotExist, "was not found")
	requireRefused(t, standardFileSystem().file(unixKeyFile), unixKeyFile+"/more", fs.ErrNotExist, "not a directory")
}

// A trailing separator, "/." or "//" after a file makes the path run through it, as the kernel's
// ENOTDIR says - also when a symbolic link leads to the file, or its target ends that way.
func TestUnixRules_RefuseTrailingSeparatorsAfterAFile(t *testing.T) {
	for _, path := range []string{unixKeyFile + "/", unixKeyFile + "/.", unixKeyFile + "//", unixKeyFile + "/./"} {
		requireRefused(t, standardFileSystem().file(unixKeyFile), path, fs.ErrNotExist, "not a directory")
	}
	linked := standardFileSystem().file(unixKeyFile).link("/etc/hkdfguard/keys/current", "v1.key", 0)
	requireResolved(t, linked, "/etc/hkdfguard/keys/current", unixKeyFile)
	requireRefused(t, linked, "/etc/hkdfguard/keys/current/", fs.ErrNotExist, "not a directory")
	slashed := standardFileSystem().file(unixKeyFile).link("/etc/hkdfguard/keys/current", "v1.key/", 0)
	requireRefused(t, slashed, "/etc/hkdfguard/keys/current", fs.ErrNotExist, "not a directory")
}

func TestUnixRules_RefuseADirectoryOrADevice(t *testing.T) {
	requireRefused(t, standardFileSystem(), "/etc/hkdfguard/keys", ErrUntrusted, "not a regular file")
	requireRefused(t, standardFileSystem().other(unixKeyFile), unixKeyFile, ErrUntrusted, "not a regular file")
}

func TestUnixRules_RefuseARelativePathAsAnArgumentError(t *testing.T) {
	_, err := standardFileSystem().resolve("keys/v1.key")
	requireErrorContaining(t, err, fs.ErrInvalid, "not an absolute path")
}

func TestUnixRules_PassOnAnErrorExaminingAComponent(t *testing.T) {
	files := standardFileSystem().file(unixKeyFile)
	failure := keyFileError(fs.ErrPermission, "/etc/hkdfguard", "EACCES from lstat")
	failing := func(path string) (unixFileStatus, bool, error) {
		if path == "/etc/hkdfguard" {
			return unixFileStatus{}, false, failure
		}
		return files.getStatus(path)
	}
	_, _, err := resolveTrusted(unixKeyFile, AdministratorsOnly(), failing, files.readLink)
	if !errors.Is(err, failure) {
		t.Fatalf("got %v; want the lstat failure", err)
	}
}

func TestUnixRules_TakeTheLexicalParentOfAPath(t *testing.T) {
	for path, want := range map[string]string{"/etc/hkdfguard": "/etc", "/etc": "/", "/": "/"} {
		if got := parentOf(path); got != want {
			t.Errorf("parentOf(%q) = %q; want %q", path, got, want)
		}
	}
}

// on puts path's item on filesystem.
func (fs *fakeFileSystem) on(path string, filesystem unixFilesystem) *fakeFileSystem {
	s := fs.entries[path]
	s.filesystem = filesystem
	fs.entries[path] = s
	return fs
}

func TestUnixRules_RefuseANetworkFilesystem_WhoeverOwnsTheFile(t *testing.T) {
	// Root's, mode 0640, all the way up - as an NFS server reports it, and as any client it trusts can rewrite it.
	nfs := linuxFilesystem(0x6969)
	requireRefused(t, standardFileSystem().file(unixKeyFile).on(unixKeyFile, nfs), unixKeyFile, ErrUntrusted,
		"network or host-shared filesystem (nfs)", "'"+unixKeyFile+"'")
	// A directory on the way counts as much as the file.
	requireRefusedWith(t, standardFileSystem().file(unixKeyFile).on("/etc/hkdfguard", nfs), unixKeyFile, deployerTrust, ErrUntrusted,
		"'/etc/hkdfguard' is on a network")
}

func TestUnixRules_RefuseAVolumeMountedWithOwnershipIgnored(t *testing.T) {
	ignored := darwinFilesystem(darwinMountLocal|darwinMountIgnoreOwnership, "apfs", 501)
	requireRefused(t, standardFileSystem().file(unixKeyFile).on("/etc/hkdfguard/keys", ignored), unixKeyFile, ErrUntrusted,
		"ownership ignored (apfs)")
}

func TestUnixRules_AllowAUserSpaceFilesystem_OnlyWhenATrustedUserServesIt(t *testing.T) {
	fuse := func(user uint32, known bool) *fakeFileSystem {
		return standardFileSystem().file(unixKeyFile).on(unixKeyFile, unixFilesystem{kind: filesystemUserSpace, name: "fuse", daemonUser: user, daemonKnown: known})
	}
	requireResolved(t, fuse(0, true), unixKeyFile, unixKeyFile)
	requireResolved(t, fuse(uidDeployer, true), unixKeyFile, unixKeyFile, deployerTrust)
	requireRefused(t, fuse(uidDeployer, true), unixKeyFile, ErrUntrusted, "served by uid 1001, not root or a trusted user")
	requireRefusedWith(t, fuse(uidApp, true), unixKeyFile, deployerTrust, ErrUntrusted, "served by uid 1002")
	// Root as the daemon's user is only believed when it was actually found.
	requireRefused(t, fuse(0, false), unixKeyFile, ErrUntrusted, "could not be found")
}

func TestLinuxFilesystem_KnowsRemoteAndUserSpaceFilesystems_AndTakesTheRestAsLocal(t *testing.T) {
	for magic, name := range map[uint32]string{0x6969: "nfs", 0xff534d42: "cifs", 0xfe534d42: "smb2", 0x01021997: "9p", 0x00c36400: "ceph", 0x786f4256: "vboxsf", 0x6a656a63: "fakeowner",
		0x19830326: "beegfs", 0x7461636f: "ocfs2", 0x01161970: "gfs2", 0x20030528: "orangefs", 0xaad7aaea: "panfs", 0xbeefdead: "snfs", 0x61636673: "acfs", 0x013111a8: "ibrix", 0x7c7c6673: "prl_fs"} {
		if got := linuxFilesystem(magic); got.kind != filesystemNetwork || got.name != name {
			t.Errorf("0x%08x: %+v; want the network filesystem %s", magic, got, name)
		}
	}
	if got := linuxFilesystem(linuxFuseMagic); got.kind != filesystemUserSpace || got.daemonKnown {
		t.Errorf("FUSE: %+v; want a user-space filesystem whose daemon isn't known yet", got)
	}
	// ext4, xfs, btrfs, tmpfs, overlayfs.
	for _, magic := range []uint32{0xef53, 0x58465342, 0x9123683e, 0x01021994, 0x794c7630} {
		if got := linuxFilesystem(magic); got != (unixFilesystem{}) {
			t.Errorf("0x%08x: %+v; want a local filesystem", magic, got)
		}
	}
}

func TestFuseMountUser_ReadsTheMountsUserFromMountInfo(t *testing.T) {
	const mountinfo = `22 28 0:21 / /proc rw,nosuid shared:5 - proc proc rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
95 28 0:48 / /home/app/remote\040share rw,nosuid,nodev shared:60 - fuse.sshfs deploy@host:/keys rw,user_id=1002,group_id=1002,allow_other
97 28 8:17 / /media/usb rw,nosuid shared:61 - fuseblk /dev/sdb1 rw,user_id=0,group_id=0,default_permissions,allow_other,blksize=4096
98 28 0:50 / /mnt/odd rw shared:62 - fuse odd rw,group_id=0
99 28 0:51 / /mnt/bad rw shared:63 - fuse bad rw,user_id=x
`
	for _, test := range []struct {
		major, minor, user uint32
		ok                 bool
	}{
		{0, 48, 1002, true},
		{8, 17, 0, true},
		{0, 50, 0, false},  // a FUSE mount naming no user
		{0, 51, 0, false},  // one whose user isn't a number
		{259, 2, 0, false}, // not a FUSE mount
		{0, 4, 0, false},   // no such mount (and not a prefix of 0:48)
		{0, 480, 0, false}, // nor is 0:48 a prefix of it
	} {
		if user, ok := fuseMountUser(mountinfo, test.major, test.minor); user != test.user || ok != test.ok {
			t.Errorf("%d:%d: uid %d, %v; want uid %d, %v", test.major, test.minor, user, ok, test.user, test.ok)
		}
	}
	if _, ok := fuseMountUser("", 0, 48); ok {
		t.Error("an empty mountinfo names a user")
	}
}

func TestDarwinFilesystem_TrustsOnlyLocalVolumesThatHonourOwnership(t *testing.T) {
	if got := darwinFilesystem(darwinMountLocal, "apfs", 0); got != (unixFilesystem{}) {
		t.Errorf("a local APFS volume: %+v", got)
	}
	if got := darwinFilesystem(0, "smbfs", 501); got.kind != filesystemNetwork || got.name != "smbfs" {
		t.Errorf("an SMB share: %+v", got)
	}
	if got := darwinFilesystem(darwinMountLocal|darwinMountIgnoreOwnership, "exfat", 501); got.kind != filesystemOwnersIgnored {
		t.Errorf("a volume with ownership ignored: %+v", got)
	}
	if got := darwinFilesystem(darwinMountLocal, "macfuse", 501); got.kind != filesystemUserSpace || !got.daemonKnown || got.daemonUser != 501 {
		t.Errorf("a macFUSE volume: %+v", got)
	}
}
