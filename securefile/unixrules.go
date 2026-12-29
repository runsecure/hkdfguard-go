package securefile

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// The Linux and macOS location rules for a key file - or any file ReadTrustedFile reads - kept free
// of system calls: they take lstat and readlink as arguments, so the tests run them against
// simulated filesystems on every platform. read_unix.go wires them to the real calls.

// unixFileType is what kind of file lstat reports.
type unixFileType int

const (
	unixOther unixFileType = iota
	unixRegularFile
	unixDirectory
	unixSymbolicLink
)

func (t unixFileType) String() string {
	switch t {
	case unixRegularFile:
		return "regular file"
	case unixDirectory:
		return "directory"
	case unixSymbolicLink:
		return "symbolic link"
	default:
		return "other"
	}
}

// unixFileStatus is what lstat reports about one path: who owns it, its permissions, and its type.
type unixFileStatus struct {
	ownerID uint32
	groupID uint32
	// mode holds the permission bits of st_mode: the low twelve (set-id, sticky, and read, write
	// and execute for owner, group and others).
	mode uint32
	// fileType is what kind of file it is - a symbolic link is reported as such, never followed.
	fileType unixFileType
	// device and inode identify the file (st_dev, st_ino), so the one opened can be matched to the
	// one checked.
	device, inode uint64
	// aclWriters is every named user and group its ACL lets write it. On Linux that is a POSIX
	// access ACL, read only when the group-write bit is set: with an ACL that bit is the ACL's
	// mask, which caps every named entry, so when it is clear no named entry can write and nothing
	// needs reading. On macOS it is an extended ACL (darwinACLWriters), which is independent of the
	// mode bits and so is read whatever the mode.
	aclWriters []aclWriter
	// filesystem is what the item is stored on. The zero value is a local filesystem, where the
	// owner and mode above are this machine's kernel's to enforce. It isn't read for a symbolic
	// link, which is stored in a directory that was itself checked.
	filesystem unixFilesystem
}

// unixFilesystemKind is how far a filesystem's owners and permissions can be relied on.
type unixFilesystemKind int

const (
	// filesystemLocal: this machine's kernel stores and enforces every owner and mode.
	filesystemLocal unixFilesystemKind = iota
	// filesystemNetwork: another machine (a file server, or a virtual machine's host) holds the
	// files, and decides who may write them whatever lstat reports here.
	filesystemNetwork
	// filesystemOwnersIgnored: a macOS volume mounted with ownership ignored, where whoever asks is
	// treated as each file's owner.
	filesystemOwnersIgnored
	// filesystemUserSpace: a FUSE filesystem, where the process serving it makes up every owner,
	// mode and file.
	filesystemUserSpace
)

// unixFilesystem is the filesystem an item is on: statfs's answer, reduced to what the rules need.
type unixFilesystem struct {
	kind unixFilesystemKind
	// name is its type, for messages ("nfs", "fuse", "exfat").
	name string
	// daemonUser is the user a user-space filesystem is served by, when daemonKnown: the mount's
	// user_id on Linux, its f_owner on macOS.
	daemonUser  uint32
	daemonKnown bool
}

// linuxFuseMagic is FUSE_SUPER_MAGIC, statfs's f_type for every FUSE filesystem.
const linuxFuseMagic = 0x65735546

// linuxRemoteFilesystems are the statfs f_type values (linux/magic.h, and the out-of-tree drivers'
// own) of filesystems whose files another machine holds or can write: network filesystems, disks
// several machines share (OCFS2, GFS2), and the folders a virtual machine shares with its host.
var linuxRemoteFilesystems = map[uint32]string{
	0x6969:     "nfs",
	0x517b:     "smb",
	0xff534d42: "cifs",
	0xfe534d42: "smb2",
	0x01021997: "9p",
	0x00c36400: "ceph",
	0x5346414f: "afs",
	0x6b414653: "afs",
	0x73757245: "coda",
	0x564c:     "ncp",
	0x0bd00bd0: "lustre",
	0x47504653: "gpfs",
	0x786f4256: "vboxsf",
	0xbacbacbc: "vmhgfs",
	0x19830326: "beegfs",
	0x7461636f: "ocfs2",
	0x01161970: "gfs2",
	0x20030528: "orangefs",
	0xaad7aaea: "panfs",
	0xbeefdead: "snfs", // Quantum StorNext
	0x61636673: "acfs",
	0x013111a8: "ibrix",
	0x7c7c6673: "prl_fs",    // Parallels Desktop's shared folders
	0x6a656a63: "fakeowner", // Docker Desktop's share of a host folder (statfs on its bind mounts)
	// virtiofs has no magic of its own: it reports FUSE_SUPER_MAGIC, and is refused as FUSE whose
	// mount names no serving user.
}

// linuxFilesystem classifies a Linux filesystem by statfs's f_type. A FUSE filesystem's daemon is
// still to be found (fuseMountUser); every type not listed is local.
func linuxFilesystem(magic uint32) unixFilesystem {
	if magic == linuxFuseMagic {
		return unixFilesystem{kind: filesystemUserSpace, name: "fuse"}
	}
	if name, ok := linuxRemoteFilesystems[magic]; ok {
		return unixFilesystem{kind: filesystemNetwork, name: name}
	}
	return unixFilesystem{}
}

// fuseMountUser finds, in the text of /proc/self/mountinfo, the user serving the FUSE filesystem
// whose device number is major:minor - its user_id mount option, as this process's user namespace
// sees it (so the root of a rootless container is 0 inside it). ok is false when no FUSE mount has
// that device number, or it names no user.
func fuseMountUser(mountinfo string, major, minor uint32) (user uint32, ok bool) {
	device := fmt.Sprintf("%d:%d", major, minor)
	for line := range strings.SplitSeq(mountinfo, "\n") {
		// "36 35 0:42 / /mnt rw,nosuid shared:1 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000"
		before, after, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		mount, superblock := strings.Fields(before), strings.Fields(after)
		if len(mount) < 3 || mount[2] != device || len(superblock) < 3 || !strings.HasPrefix(superblock[0], "fuse") {
			continue
		}
		for option := range strings.SplitSeq(superblock[2], ",") {
			if value, isUser := strings.CutPrefix(option, "user_id="); isUser {
				id, err := strconv.ParseUint(value, 10, 32)
				return uint32(id), err == nil
			}
		}
		return 0, false
	}
	return 0, false
}

// macOS statfs f_flags (sys/mount.h).
const (
	darwinMountLocal           = 0x0000_1000 // MNT_LOCAL: stored on this machine
	darwinMountIgnoreOwnership = 0x0020_0000 // MNT_IGNORE_OWNERSHIP (MNT_UNKNOWNPERMISSIONS)
)

// darwinFilesystem classifies a macOS filesystem by statfs's f_flags, f_fstypename and f_owner (the
// user who mounted it).
func darwinFilesystem(flags uint32, typeName string, owner uint32) unixFilesystem {
	switch {
	case flags&darwinMountLocal == 0:
		return unixFilesystem{kind: filesystemNetwork, name: typeName}
	case flags&darwinMountIgnoreOwnership != 0:
		return unixFilesystem{kind: filesystemOwnersIgnored, name: typeName}
	case strings.Contains(strings.ToLower(typeName), "fuse"):
		return unixFilesystem{kind: filesystemUserSpace, name: typeName, daemonUser: owner, daemonKnown: true}
	}
	return unixFilesystem{}
}

// aclWriter is a user or group an ACL entry lets write - or, for requirePrivate, read: a named entry of a POSIX access ACL
// (Linux), or an allow entry of an extended ACL (macOS).
type aclWriter struct {
	group bool // a group (ACL_GROUP; a GID qualifier on macOS), not a user (ACL_USER; a UID)
	id    uint32
}

// POSIX ACL extended-attribute layout (system.posix_acl_access): a little-endian 4-byte version,
// then 8-byte entries of tag (2 bytes), permissions (2) and id (4).
const (
	posixACLVersion    = 2
	posixACLHeaderSize = 4
	posixACLEntrySize  = 8
	posixACLUser       = 0x02 // ACL_USER: a named user
	posixACLGroup      = 0x08 // ACL_GROUP: a named group
	posixACLWrite      = 0x02 // ACL_WRITE
	posixACLRead       = 0x04 // ACL_READ
)

// parsePOSIXAccessACL returns the named user and group entries of a system.posix_acl_access value
// that grant write; the owner, owning group, mask and other entries are what st_mode already shows.
// A value that isn't a well-formed version-2 ACL is an error: what it grants can't be known.
func parsePOSIXAccessACL(value []byte) ([]aclWriter, error) {
	return namedPOSIXACLEntries(value, posixACLWrite)
}

// parsePOSIXAccessACLReaders returns the named users and groups (ACL_USER, ACL_GROUP) a Linux POSIX
// access ACL value lets read, failing as parsePOSIXAccessACL does.
func parsePOSIXAccessACLReaders(value []byte) ([]aclWriter, error) {
	return namedPOSIXACLEntries(value, posixACLRead)
}

// namedPOSIXACLEntries returns the named users and groups whose entries carry permission.
func namedPOSIXACLEntries(value []byte, permission uint16) ([]aclWriter, error) {
	if len(value) < posixACLHeaderSize || (len(value)-posixACLHeaderSize)%posixACLEntrySize != 0 {
		return nil, fmt.Errorf("an access ACL of %d bytes is not a whole number of entries", len(value))
	}
	if version := binary.LittleEndian.Uint32(value); version != posixACLVersion {
		return nil, fmt.Errorf("an access ACL of version %d, not %d", version, posixACLVersion)
	}
	var named []aclWriter
	for entry := value[posixACLHeaderSize:]; len(entry) > 0; entry = entry[posixACLEntrySize:] {
		tag := binary.LittleEndian.Uint16(entry)
		perm := binary.LittleEndian.Uint16(entry[2:])
		id := binary.LittleEndian.Uint32(entry[4:])
		if perm&permission != 0 && (tag == posixACLUser || tag == posixACLGroup) {
			named = append(named, aclWriter{group: tag == posixACLGroup, id: id})
		}
	}
	return named, nil
}

const (
	// groupWrite is S_IWGRP: writable by the file's group.
	groupWrite = 0o020
	// otherWrite is S_IWOTH: writable by every other user.
	otherWrite = 0o002
	// stickyBit is S_ISVTX: in a directory, only an entry's owner (or the directory's) may rename or
	// remove it.
	stickyBit = 0o1000
	// groupRead is S_IRGRP: readable by the file's group (with a Linux ACL, its mask).
	groupRead = 0o040
	// otherRead is S_IROTH: readable by every other user.
	otherRead = 0o004
	// maxSymbolicLinks is the kernel's own limit on symbolic links followed in one lookup.
	maxSymbolicLinks = 40
)

// unixStatusFunc is lstat: the status of a path, found false if nothing is there (ENOENT or
// ENOTDIR), or an error (a *KeyFileError) when it can't be examined.
type unixStatusFunc func(path string) (status unixFileStatus, found bool, err error)

// unixReadLinkFunc is readlink: a symbolic link's stored target, ok false if it can't be read as
// one, or an error (a *KeyFileError) when this account may not read it.
type unixReadLinkFunc func(path string) (target string, ok bool, err error)

// resolveTrusted decides whether a key file's path on Linux or macOS can be trusted: it resolves
// the path the way the kernel would, from "/", checking everything it passes through, and returns
// the resolved path, which contains no symbolic links, with the file's status as checked. Every directory and the file itself must be
// owned by root or a KeyFileTrust user, must not be writable by others, and may be writable by its
// group only if that is a KeyFileTrust group. On Linux, a group-writable one may also carry a POSIX
// access ACL only if every named user and group it lets write is trusted too (the group-write bit is
// then the ACL's mask, so a write grant there would otherwise go unseen). On macOS, any of them may
// carry an extended ACL (chmod +a) only if every user and group an allow entry lets write is
// trusted too: "everyone" is gid 12, so "everyone allow write" is refused unless that group is
// listed. Each must also be on a filesystem whose owners and modes mean what they say here: not a
// network filesystem or a folder shared with a virtual machine's host, not a macOS volume mounted
// with ownership ignored, and not a FUSE filesystem unless root or a trusted user serves it. A symbolic link is followed only if a trusted user owns it, and its target is then checked in turn - so macOS's root-owned /etc to private/etc
// works, and a link anyone else made doesn't. Nothing under /tmp, /var/tmp or another
// world-writable directory passes, sticky or not.
//
// The path is checked before it is opened, not through the opened descriptor. That is enough:
// nobody untrusted can write to any directory on the resolved path, or to the file, so nobody
// untrusted can change what it resolves to between the check and the open.
//
// It returns a *KeyFileError unwrapping to fs.ErrNotExist when nothing is at the path or a
// directory on it is missing, and to ErrUntrusted when a component is not trusted or the path isn't
// a regular file; an error wrapping fs.ErrInvalid when path is not absolute.
func resolveTrusted(path string, trust KeyFileTrust, getStatus unixStatusFunc, readLink unixReadLinkFunc) (string, unixFileStatus, error) {
	return resolveTrustedAs(path, unixRegularFile, trust, getStatus, readLink)
}

// verifyPrivateFolder fails, with an error wrapping ErrUntrusted, unless the folder at path - absolute
// and clean - is one only effectiveUser and root can change. It must be owned by one of them,
// writable by neither its group nor others, with no ACL entry letting anyone else write it, and not a
// symbolic link: the files would go wherever it points. Every folder above it is held to the same
// rule, but for a root-owned sticky one (/tmp), where nobody else can rename or remove what the user
// owns; and a symbolic link on the way is followed only if one of them owns it. Nobody else can then
// swap the folder, or one above it, between this check and the writes that follow it.
//
// The filesystem's kind isn't checked, as resolveTrusted checks it: what is written is ciphertext,
// which a reader checks again where it is deployed.
func verifyPrivateFolder(path string, effectiveUser uint32, getStatus unixStatusFunc, readLink unixReadLinkFunc) error {
	status, found, err := getStatus(path)
	if err != nil {
		return err
	}
	if found && status.fileType == unixSymbolicLink {
		return untrustedUnix(path, "it is a symbolic link; write to the folder itself")
	}
	resolved, err := resolvePrivateParent(path, effectiveUser, getStatus, readLink)
	if err != nil {
		return err
	}
	// The folder itself has no sticky allowance: it is where the files go.
	status, found, err = getStatus(resolved)
	if err != nil {
		return err
	}
	if !found {
		return keyFileError(fs.ErrNotExist, path, "'%s' was not found.", path)
	}
	status.filesystem = unixFilesystem{}
	return requireTrusted(resolved, status, NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{effectiveUser}}), path)
}

// resolvePrivateParent resolves the folder at path - absolute and clean - failing as
// verifyPrivateFolder does unless it and every folder above it meet the rule for a folder above the one
// written into: a root-owned sticky one passes, and a link is followed if root or effectiveUser owns it.
func resolvePrivateParent(path string, effectiveUser uint32, getStatus unixStatusFunc, readLink unixReadLinkFunc) (string, error) {
	trust := NewKeyFileTrust(KeyFileTrustOptions{UnixUserIDs: []uint32{effectiveUser}})
	resolved, _, err := resolveTrustedAs(path, unixDirectory, trust, func(p string) (unixFileStatus, bool, error) {
		status, found, err := getStatus(p)
		status.filesystem = unixFilesystem{}
		if status.fileType == unixDirectory && status.ownerID == 0 && status.mode&stickyBit != 0 {
			status.mode &^= groupWrite | otherWrite
			status.aclWriters = nil
		}
		return status, found, err
	}, readLink)
	return resolved, err
}

// resolveTrustedAs is resolveTrusted for a path that must resolve to a wanted: a file or a directory.
func resolveTrustedAs(path string, wanted unixFileType, trust KeyFileTrust, getStatus unixStatusFunc, readLink unixReadLinkFunc) (string, unixFileStatus, error) {
	var none unixFileStatus
	if !strings.HasPrefix(path, "/") {
		return "", none, fmt.Errorf("securefile: '%s' is not an absolute path: %w", path, fs.ErrInvalid)
	}

	root, found, err := getStatus("/")
	if err != nil {
		return "", none, err
	}
	if !found {
		return "", none, keyFileError(ErrUntrusted, path, "'/' could not be examined.")
	}
	if err := requireTrusted("/", root, trust, path); err != nil {
		return "", none, err
	}

	// A stack of the components still to resolve, the next one last.
	var pending []string
	pending = pushComponents(pending, path)
	resolved := "/"
	resolvedType := unixDirectory
	var resolvedStatus unixFileStatus
	linksFollowed := 0

	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		// Checked before an empty or "." component is skipped: as for the kernel, which answers
		// ENOTDIR, '/x/file/', '/x/file/.' and '/x/file//' run through a file, not to it.
		if resolvedType != unixDirectory {
			return "", none, keyFileError(fs.ErrNotExist, path, "'%s' runs through '%s', which is not a directory.", path, resolved)
		}

		if name == "" || name == "." {
			continue
		}

		if name == ".." {
			// resolved never contains a symbolic link, so its parent is its lexical parent.
			resolved = parentOf(resolved)
			continue
		}

		candidate := "/" + name
		if resolved != "/" {
			candidate = resolved + "/" + name
		}
		status, found, err := getStatus(candidate)
		if err != nil {
			return "", none, err
		}
		if !found {
			return "", none, keyFileError(fs.ErrNotExist, path, "'%s' was not found ('%s' does not exist).", path, candidate)
		}

		if status.fileType == unixSymbolicLink {
			if !trust.isTrustedUser(status.ownerID) {
				return "", none, untrustedUnix(path, "'%s' is a symbolic link owned by uid %d, and only links owned by root or a trusted user are followed",
					candidate, status.ownerID)
			}
			linksFollowed++
			if linksFollowed > maxSymbolicLinks {
				return "", none, untrustedUnix(path, "it follows more than %d symbolic links", maxSymbolicLinks)
			}

			target, ok, err := readLink(candidate)
			if err != nil {
				return "", none, err
			}
			if !ok {
				return "", none, untrustedUnix(path, "'%s' could not be read as a symbolic link", candidate)
			}
			if strings.HasPrefix(target, "/") {
				resolved = "/"
			}
			pending = pushComponents(pending, target)
			continue
		}

		if err := requireTrusted(candidate, status, trust, path); err != nil {
			return "", none, err
		}
		resolved = candidate
		resolvedType = status.fileType
		resolvedStatus = status
	}

	if resolvedType != wanted {
		return "", none, untrustedUnix(path, "it resolves to '%s', which is not a %s", resolved, wanted)
	}
	return resolved, resolvedStatus, nil
}

func requireTrusted(candidate string, status unixFileStatus, trust KeyFileTrust, path string) error {
	// First: on these, the owner and mode checked below aren't what decides who can write.
	switch filesystem := status.filesystem; filesystem.kind {
	case filesystemNetwork:
		return untrustedUnix(path, "'%s' is on a network or host-shared filesystem (%s), where another machine decides who may write a file, "+
			"whatever owner and mode it shows here", candidate, filesystem.name)
	case filesystemOwnersIgnored:
		return untrustedUnix(path, "'%s' is on a volume mounted with ownership ignored (%s), where every user is treated as a file's owner",
			candidate, filesystem.name)
	case filesystemUserSpace:
		if !filesystem.daemonKnown {
			return untrustedUnix(path, "'%s' is on a user-space filesystem (%s), and the user serving it - who decides what every file on it holds - "+
				"could not be found", candidate, filesystem.name)
		}
		if !trust.isTrustedUser(filesystem.daemonUser) {
			return untrustedUnix(path, "'%s' is on a user-space filesystem (%s) served by uid %d, not root or a trusted user, "+
				"and whoever serves it decides what every file on it holds", candidate, filesystem.name, filesystem.daemonUser)
		}
	}
	if !trust.isTrustedUser(status.ownerID) {
		return untrustedUnix(path, "'%s' is owned by uid %d, not root or a trusted user", candidate, status.ownerID)
	}
	if status.mode&otherWrite != 0 {
		return untrustedUnix(path, "'%s' is writable by every user", candidate)
	}
	if status.mode&groupWrite != 0 && !trust.isTrustedGroup(status.groupID) {
		return untrustedUnix(path, "'%s' is writable by group %d, which is not a trusted group", candidate, status.groupID)
	}
	// An ACL entry can grant write that the owner and group alone don't show (on Linux, a named
	// entry under a group-write mask; on macOS, an extended ACL's allow entry): each must be
	// trusted too.
	for _, writer := range status.aclWriters {
		if writer.group && !trust.isTrustedGroup(writer.id) {
			return untrustedUnix(path, "its access ACL lets group %d write '%s', and that is not a trusted group", writer.id, candidate)
		}
		if !writer.group && !trust.isTrustedUser(writer.id) {
			return untrustedUnix(path, "its access ACL lets uid %d write '%s', and that is not root or a trusted user", writer.id, candidate)
		}
	}
	return nil
}

// requireSameFile refuses an opened file (opened, from fstat) that isn't the one resolveTrusted
// checked (checked, from lstat): another file, or the same one with another owner, group or mode.
// Nobody untrusted can change either between the check and the open - every folder on the path is
// theirs alone - so this holds only if a rule above has a gap, which it turns from a race into a
// refusal.
func requireSameFile(checked, opened unixFileStatus, resolved, path string) error {
	if opened.fileType != unixRegularFile {
		return untrustedUnix(path, "'%s' is no longer a regular file", resolved)
	}
	if opened.device != checked.device || opened.inode != checked.inode {
		return untrustedUnix(path, "'%s' was replaced by another file after it was checked", resolved)
	}
	if opened.ownerID != checked.ownerID || opened.groupID != checked.groupID || opened.mode != checked.mode {
		return untrustedUnix(path, "the owner, group or mode of '%s' changed after it was checked", resolved)
	}
	return nil
}

// requirePrivate refuses a secret file that anyone but
// root, a trusted user, the account this process runs as (processUID), or a group
// mayReadSecretAsGroup accepts may read: by the mode's other or group read bits, or an ACL entry in
// readers. status is the opened file's (fstat). On Linux the group bits of a file with an ACL are
// its mask, which caps every named entry, so the file's group is held to them whatever its own
// entry grants: that can only refuse more.
func requirePrivate(status unixFileStatus, readers []aclWriter, trust KeyFileTrust, processUID uint32, path string) error {
	if status.mode&otherRead != 0 {
		return unreadableRequired(path, "it is readable by every user (mode %04o)", status.mode)
	}
	if status.mode&groupRead != 0 && !trust.mayReadSecretAsGroup(status.groupID) {
		return unreadableRequired(path, "it is readable by group %d, which is neither root's, a trusted group nor a secret reader group", status.groupID)
	}
	for _, reader := range readers {
		if reader.group && !trust.mayReadSecretAsGroup(reader.id) {
			return unreadableRequired(path, "its access ACL lets group %d read it, which is neither root's, a trusted group nor a secret reader group", reader.id)
		}
		if !reader.group && !trust.isTrustedUser(reader.id) && reader.id != processUID {
			return unreadableRequired(path, "its access ACL lets uid %d read it, which is neither root, a trusted user nor this process's", reader.id)
		}
	}
	return nil
}

// unreadableRequired is the refusal of a secret file others may read.
func unreadableRequired(path, format string, args ...any) *KeyFileError {
	return keyFileError(ErrUntrusted, path,
		"'%s' is not private: %s. Make it readable only by its owner, root, and the group the service reads it through "+
			"(KeyFileTrustOptions.SecretReaderUnixGroupIDs), or, if a strong password protects it, set AllowSharedSecrets.", path, fmt.Sprintf(format, args...))
}

// untrustedUnix is the refusal of a file - a key file, or one ReadTrustedFile reads - whose location
// isn't trusted.
func untrustedUnix(path, format string, args ...any) *KeyFileError {
	return keyFileError(ErrUntrusted, path,
		"'%s' is not trusted: %s. Keep it where only root (or a trusted deployer, see KeyFileTrust) can write, all the way up from /.",
		path, fmt.Sprintf(format, args...))
}

// pushComponents pushes path's components onto the stack, the first one last. Empty components
// (from "//" or a trailing "/") are kept, as .NET's Split keeps them, and skipped like ".".
func pushComponents(pending []string, path string) []string {
	components := strings.Split(path, "/")
	for i := len(components) - 1; i >= 0; i-- {
		pending = append(pending, components[i])
	}
	return pending
}

// parentOf is the lexical parent of an absolute path with no symbolic links; "/" is its own parent.
func parentOf(path string) string {
	slash := strings.LastIndexByte(path, '/')
	if slash <= 0 {
		return "/"
	}
	return path[:slash]
}
