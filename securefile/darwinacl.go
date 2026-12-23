package securefile

import (
	"encoding/binary"
	"fmt"
)

// The macOS extended-ACL rules, kept free of system calls (and of a build constraint) so the tests
// run them on every platform. acl_darwin.go reads each entry's tag, flags and qualifier through
// libc, and its rights word from the ACL's external form (parseDarwinACLRights), and hands them here.
//
// A macOS extended ACL (chmod +a) is independent of the mode bits: an entry can let anyone write a
// file or directory whose mode shows no group or other write. So, unlike a Linux POSIX ACL, it is
// read for every component whatever the mode (see aclReadWhateverTheMode).

// macOS sys/acl.h values (Libc include/sys/acl.h; the same bits as xnu's KAUTH_VNODE_* and
// KAUTH_ACE_* in sys/kauth.h).
const (
	// acl_tag_t
	darwinACLExtendedAllow = 1 // ACL_EXTENDED_ALLOW
	darwinACLExtendedDeny  = 2 // ACL_EXTENDED_DENY

	// acl_perm_t
	darwinACLReadData           = 1 << 1  // ACL_READ_DATA, ACL_LIST_DIRECTORY
	darwinACLWriteData          = 1 << 2  // ACL_WRITE_DATA, ACL_ADD_FILE
	darwinACLExecute            = 1 << 3  // ACL_EXECUTE, ACL_SEARCH
	darwinACLDelete             = 1 << 4  // ACL_DELETE
	darwinACLAppendData         = 1 << 5  // ACL_APPEND_DATA, ACL_ADD_SUBDIRECTORY
	darwinACLDeleteChild        = 1 << 6  // ACL_DELETE_CHILD
	darwinACLReadAttributes     = 1 << 7  // ACL_READ_ATTRIBUTES
	darwinACLWriteAttributes    = 1 << 8  // ACL_WRITE_ATTRIBUTES
	darwinACLReadExtAttributes  = 1 << 9  // ACL_READ_EXTATTRIBUTES
	darwinACLWriteExtAttributes = 1 << 10 // ACL_WRITE_EXTATTRIBUTES
	darwinACLReadSecurity       = 1 << 11 // ACL_READ_SECURITY
	darwinACLWriteSecurity      = 1 << 12 // ACL_WRITE_SECURITY
	darwinACLChangeOwner        = 1 << 13 // ACL_CHANGE_OWNER
	darwinACLSynchronize        = 1 << 20 // ACL_SYNCHRONIZE

	// The generic rights (sys/kauth.h KAUTH_ACE_GENERIC_*), which the kernel expands when it
	// evaluates an entry: GENERIC_WRITE grants write, GENERIC_ALL everything. libc's acl_perm_t has
	// no names for them - acl_get_perm_np refuses to test them, and ls -le shows an entry carrying
	// only them as granting nothing - so the rights word is read raw.
	darwinACLGenericAll     = 1 << 21
	darwinACLGenericExecute = 1 << 22
	darwinACLGenericWrite   = 1 << 23
	darwinACLGenericRead    = 1 << 24

	// acl_flag_t, on an entry
	darwinACLEntryInherited        = 1 << 4 // ACL_ENTRY_INHERITED
	darwinACLEntryFileInherit      = 1 << 5 // ACL_ENTRY_FILE_INHERIT
	darwinACLEntryDirectoryInherit = 1 << 6 // ACL_ENTRY_DIRECTORY_INHERIT
	darwinACLEntryLimitInherit     = 1 << 7 // ACL_ENTRY_LIMIT_INHERIT
	darwinACLEntryOnlyInherit      = 1 << 8 // ACL_ENTRY_ONLY_INHERIT

	// membership.h id types (mbr_uuid_to_id)
	darwinIDTypeUID = 0 // ID_TYPE_UID
	darwinIDTypeGID = 1 // ID_TYPE_GID
	// darwinEveryoneGID is the gid macOS maps the "everyone" group's GUID to: every account, like the
	// mode's other bits.
	darwinEveryoneGID = 12

	// darwinIDTypeUnmapped marks an entry whose qualifier (a GUID) could not be read or mapped to a
	// uid or gid: it is refused if it would let its principal write.
	darwinIDTypeUnmapped = -1
)

// darwinACLWriteRights are the rights that let an entry's principal change what a file or a
// directory holds, or take control of it:
//
//   - WRITE_DATA (ADD_FILE on a directory) and APPEND_DATA (ADD_SUBDIRECTORY): change a file's
//     contents, or add an entry to a directory - a replacement key file, say.
//   - DELETE and DELETE_CHILD: remove the item, or any entry of a directory, so it can be replaced.
//   - WRITE_SECURITY: rewrite the ACL, and so grant itself any of the others.
//   - CHANGE_OWNER: take ownership, and so the right to change everything.
//
// WRITE_ATTRIBUTES and WRITE_EXTATTRIBUTES are not among them: they set the basic attributes
// (timestamps, BSD flags the owner may set) and extended attributes, neither of which changes a
// file's contents, mode, owner or ACL - the mode and owner need the owner or CHANGE_OWNER, the ACL
// WRITE_SECURITY. The read, execute and read-attribute rights grant no write at all.
//
// GENERIC_ALL and GENERIC_WRITE grant write when the kernel expands them, and a bit this check
// doesn't know (darwinACLKnownRights) is taken as one too, since what it grants can't be known.
const darwinACLWriteRights = darwinACLWriteData | darwinACLAppendData | darwinACLDelete | darwinACLDeleteChild |
	darwinACLWriteSecurity | darwinACLChangeOwner | darwinACLGenericAll | darwinACLGenericWrite

// darwinACLReadRights are the rights that let an entry's principal read a file's contents, for
// requirePrivate: READ_DATA, and GENERIC_READ and GENERIC_ALL, which the kernel expands to it. A
// bit this check doesn't know is taken as one too.
const darwinACLReadRights = darwinACLReadData | darwinACLGenericRead | darwinACLGenericAll

// darwinACLKnownRights is every right bit an entry can carry that this check knows the meaning of.
const darwinACLKnownRights = darwinACLReadData | darwinACLWriteData | darwinACLExecute | darwinACLDelete |
	darwinACLAppendData | darwinACLDeleteChild | darwinACLReadAttributes | darwinACLWriteAttributes |
	darwinACLReadExtAttributes | darwinACLWriteExtAttributes | darwinACLReadSecurity | darwinACLWriteSecurity |
	darwinACLChangeOwner | darwinACLSynchronize | darwinACLGenericAll | darwinACLGenericExecute |
	darwinACLGenericWrite | darwinACLGenericRead

// darwinACLEntry is one entry of a macOS extended ACL: its tag (allow or deny), its flags, its
// rights word (every bit, the generic ones included), and the uid or gid its qualifier (a GUID)
// maps to.
type darwinACLEntry struct {
	tag         uint32
	flags       uint32
	permissions uint32
	// idType is darwinIDTypeUID, darwinIDTypeGID, darwinIDTypeUnmapped, or another membership.h
	// ID_TYPE_* mbr_uuid_to_id reported; id is the uid or gid.
	idType int32
	id     uint32
}

// darwinACLWriters returns the users and groups a macOS extended ACL's entries let write the item
// they're on, for requireTrusted to check like a Linux access ACL's named entries. An entry it
// can't evaluate is an error: what it grants can't be known.
//
//   - Deny entries are ignored: a deny can only take access away, so ignoring one can only refuse
//     more - as the Windows rules ignore deny ACEs.
//   - An allow entry carrying ACL_ENTRY_ONLY_INHERIT is skipped: it is only passed on to new
//     children, and grants nothing on the item itself (as Windows skips INHERIT_ONLY). An inherited
//     entry (ACL_ENTRY_INHERITED) applies like any other.
//   - An allow entry granting any of darwinACLWriteRights, or a right this check doesn't know, is a
//     writer: its uid or gid, which must map to a user or group. An entry letting "everyone" (gid
//     12) write is refused outright, whatever the trust names, as an other-writable mode is: it is
//     every account.
func darwinACLWriters(entries []darwinACLEntry) ([]aclWriter, error) {
	return darwinACLGrantees(entries, darwinACLWriteRights, "write")
}

// darwinACLReaders returns the users and groups a macOS extended ACL's entries let read the file
// they're on, for requirePrivate, by the rules darwinACLWriters follows with darwinACLReadRights:
// an entry letting "everyone" read is refused outright.
func darwinACLReaders(entries []darwinACLEntry) ([]aclWriter, error) {
	return darwinACLGrantees(entries, darwinACLReadRights, "read")
}

// darwinACLGrantees returns the principals of the allow entries granting any of rights, or a right
// this check doesn't know; verb names what they grant in an error.
func darwinACLGrantees(entries []darwinACLEntry, rights uint32, verb string) ([]aclWriter, error) {
	var grantees []aclWriter
	for i, entry := range entries {
		switch entry.tag {
		case darwinACLExtendedDeny:
			continue
		case darwinACLExtendedAllow:
		default:
			return nil, fmt.Errorf("its access ACL's entry %d has tag %d, neither allow nor deny", i, entry.tag)
		}
		if entry.flags&darwinACLEntryOnlyInherit != 0 || entry.permissions&(rights|^uint32(darwinACLKnownRights)) == 0 {
			continue
		}
		switch entry.idType {
		case darwinIDTypeUID:
			grantees = append(grantees, aclWriter{id: entry.id})
		case darwinIDTypeGID:
			if entry.id == darwinEveryoneGID {
				return nil, fmt.Errorf("its access ACL's entry %d lets everyone %s, which is never trusted", i, verb)
			}
			grantees = append(grantees, aclWriter{group: true, id: entry.id})
		case darwinIDTypeUnmapped:
			return nil, fmt.Errorf("its access ACL's entry %d lets a principal %s that could not be mapped to a user or group", i, verb)
		default:
			return nil, fmt.Errorf("its access ACL's entry %d lets a principal of id type %d %s, neither a user nor a group", i, entry.idType, verb)
		}
	}
	return grantees, nil
}

// The external form of a macOS ACL in native byte order (acl_copy_ext_native): a struct
// kauth_filesec (sys/kauth.h) - magic, owner and group GUIDs, then the ACL's entry count, flags and
// entries - each entry a struct kauth_ace of GUID, flags and rights. macOS runs only on
// little-endian processors.
const (
	darwinFilesecMagic      = 0x012cc16d // KAUTH_FILESEC_MAGIC
	darwinFilesecHeaderSize = 44         // magic, two GUIDs, entry count, ACL flags
	darwinFilesecCountAt    = 36
	darwinACESize           = 24 // GUID, flags, rights
	darwinACEFlagsAt        = 16
	darwinACERightsAt       = 20
	darwinACEKindMask       = 0xf        // KAUTH_ACE_KINDMASK: KAUTH_ACE_PERMIT (1), KAUTH_ACE_DENY (2), ...
	darwinFilesecNoACL      = ^uint32(0) // KAUTH_FILESEC_NOACL: no ACL at all
)

// darwinACERaw is what the external form says of one entry: its kind and inheritance flags (the
// same bits as the acl_tag_t and acl_flag_t libc reports) and its whole rights word.
type darwinACERaw struct {
	kind   uint32
	flags  uint32
	rights uint32
}

// parseDarwinACLRights reads the entries of an ACL's external form, refusing one whose magic,
// length or entry count isn't a struct kauth_filesec's.
func parseDarwinACLRights(external []byte) ([]darwinACERaw, error) {
	if len(external) < darwinFilesecHeaderSize {
		return nil, fmt.Errorf("its access ACL's external form is %d bytes, too short to hold one", len(external))
	}
	if magic := binary.LittleEndian.Uint32(external); magic != darwinFilesecMagic {
		return nil, fmt.Errorf("its access ACL's external form has magic 0x%08x, not 0x%08x", magic, darwinFilesecMagic)
	}
	count := binary.LittleEndian.Uint32(external[darwinFilesecCountAt:])
	if count == darwinFilesecNoACL {
		count = 0
	}
	if uint64(len(external)) != darwinFilesecHeaderSize+uint64(count)*darwinACESize {
		return nil, fmt.Errorf("its access ACL's external form is %d bytes, not the %d its %d entries take", len(external),
			darwinFilesecHeaderSize+uint64(count)*darwinACESize, count)
	}
	entries := make([]darwinACERaw, count)
	for i := range entries {
		ace := external[darwinFilesecHeaderSize+i*darwinACESize:]
		flags := binary.LittleEndian.Uint32(ace[darwinACEFlagsAt:])
		entries[i] = darwinACERaw{kind: flags & darwinACEKindMask, flags: flags &^ darwinACEKindMask, rights: binary.LittleEndian.Uint32(ace[darwinACERightsAt:])}
	}
	return entries, nil
}
