package securefile

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The Windows location rules for a key file, or any file ReadTrustedFile reads - the native
// library's (hkdfguard_open_file's) - kept free of system calls: a security descriptor, attributes
// and paths are passed in as plain data, so the rules are tested on every platform.
// read_windows.go wires them to the Win32 calls.
//
//   - The path names a file on a local fixed drive. UNC paths, device paths (\\?\, \\.\) and
//     network drives are refused before anything is opened, so no server named in a path is ever
//     contacted.
//   - Nothing on the path - no folder, and not the file - is a symbolic link, junction or other
//     reparse point. From the drive root down, each is opened by its name relative to the handle
//     of the folder above it, as itself (never following a link), and examined before the next is
//     opened, the file is opened or a short name expanded. A link that points at another machine
//     (\\server\share) is refused without that machine being contacted, and a folder already
//     examined can't be swapped for one in between: it is held open, without delete sharing, until
//     the file has been read, and what lies below it is reached through that handle, not its path.
//   - The opened file's final path - with every symbolic link, junction, mount point and
//     substituted drive resolved - is the path that was asked for, once the full path has expanded
//     any 8.3 short name (it expands each one that exists on disk; a path still spelled with a short
//     name doesn't match the final path and is refused). So nothing on the path redirects it, and
//     the folders checked are the ones the file is in. Their permissions, and the file's, are read
//     through the handles the file was reached by.
//   - The file, and every folder above it, is owned by a trusted principal, and grants no one else
//     any right to write, append, delete, rename, change its permissions or take ownership. For a
//     folder that also covers creating files and folders in it. The drive root is held only to what
//     could rename or delete what's beneath it, since a default C:\ lets Authenticated Users create
//     folders. A missing (NULL) DACL, and an entry whose trustee can't be read the plain way (an
//     object ACE), are refused.
//
// Trusted principals are SYSTEM, Administrators, TrustedInstaller and KeyFileTrust's
// WindowsPrincipals.

// What GetDriveTypeW reports for a drive root (DRIVE_*).
const (
	driveUnknown         = 0
	driveNoRootDirectory = 1
	driveRemovable       = 2
	driveFixed           = 3
	driveNetwork         = 4
	driveCDRom           = 5
	driveRAM             = 6
)

// driveTypeNames names the drive types as .NET's DriveType does, as every port does in messages.
var driveTypeNames = []string{"Unknown", "NoRootDirectory", "Removable", "Fixed", "Network", "CDRom", "Ram"}

// driveTypeName is a drive type's name as .NET names it; anything GetDriveTypeW doesn't define is
// "Unknown".
func driveTypeName(driveType uint32) string {
	if int(driveType) < len(driveTypeNames) {
		return driveTypeNames[driveType]
	}
	return "Unknown"
}

const (
	sidSystem           = "S-1-5-18"
	sidAdministrators   = "S-1-5-32-544"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // NT SERVICE\TrustedInstaller's fixed service SID
)

// alwaysTrusted are the principals every Windows key file may be owned and modified by.
var alwaysTrusted = []string{sidSystem, sidAdministrators, sidTrustedInstaller}

// neverTrusted are the well-known groups every account, every signed-in one, or a whole class of
// them is in - and the two built-in accounts that unrelated services share: trusting one trusts
// everybody in it, an attacker among them.
var neverTrusted = []string{
	"S-1-1-0",      // Everyone
	"S-1-3-0",      // CREATOR OWNER: whoever creates an item below, in an inheritable entry
	"S-1-3-4",      // OWNER RIGHTS: whoever owns the item at the time
	"S-1-2-0",      // LOCAL: anyone signed in at the machine
	"S-1-2-1",      // CONSOLE LOGON
	"S-1-5-1",      // DIALUP
	"S-1-5-2",      // NETWORK: anyone signed in over the network
	"S-1-5-3",      // BATCH
	"S-1-5-4",      // INTERACTIVE
	"S-1-5-6",      // SERVICE: every service
	"S-1-5-7",      // ANONYMOUS LOGON
	"S-1-5-11",     // Authenticated Users
	"S-1-5-12",     // RESTRICTED: every process running with a restricted token
	"S-1-5-13",     // TERMINAL SERVER USER
	"S-1-5-14",     // REMOTE INTERACTIVE LOGON
	"S-1-5-10",     // SELF: whichever account the object (a user or computer) represents
	"S-1-5-15",     // This Organization
	"S-1-5-17",     // IUSR: the account every anonymous IIS request runs as
	"S-1-5-19",     // LOCAL SERVICE: one account, shared by every service configured to run as it
	"S-1-5-20",     // NETWORK SERVICE: likewise
	"S-1-5-33",     // WRITE RESTRICTED: every process running with a write-restricted token
	"S-1-5-64-10",  // NTLM Authentication: every account that signed in with NTLM
	"S-1-5-64-14",  // SChannel Authentication
	"S-1-5-64-21",  // Digest Authentication
	"S-1-5-80-0",   // NT SERVICE\ALL SERVICES
	"S-1-5-113",    // Local account: every account of the machine's own
	"S-1-5-1000",   // Other Organization
	"S-1-5-32-545", // BUILTIN\Users
	"S-1-5-32-546", // BUILTIN\Guests
	"S-1-5-32-547", // BUILTIN\Power Users: kept for compatibility, any account may be in it
	"S-1-5-32-554", // BUILTIN\Pre-Windows 2000 Compatible Access
	"S-1-5-32-568", // BUILTIN\IIS_IUSRS: every IIS application pool
	"S-1-15-2-1",   // ALL APPLICATION PACKAGES
	"S-1-15-2-2",   // ALL RESTRICTED APPLICATION PACKAGES
	"S-1-18-1",     // Authentication authority asserted identity: every account a domain controller vouched for
	"S-1-18-2",     // Service asserted identity
}

// Relative IDs of the groups each domain - and each machine's own account database - puts every
// account of a kind in: Domain Users (on a machine, "None"), Domain Guests, Domain Computers.
const (
	ridDomainUsers     = "513"
	ridDomainGuests    = "514"
	ridDomainComputers = "515"
)

// isNeverTrusted reports whether sid, in canonical form, is a group every account, every signed-in
// one, or a whole class of them is in, or an account unrelated services share: one of neverTrusted, or a domain's or machine's
// (S-1-5-21-a-b-c-rid) Domain Users, Domain Guests or Domain Computers.
func isNeverTrusted(sid string) bool {
	if slices.Contains(neverTrusted, sid) {
		return true
	}
	parts := strings.Split(sid, "-")
	if len(parts) != 8 || parts[0] != "S" || parts[1] != "1" || parts[2] != "5" || parts[3] != "21" {
		return false
	}
	switch parts[7] {
	case ridDomainUsers, ridDomainGuests, ridDomainComputers:
		return true
	}
	return false
}

// File access rights (winnt.h).
const (
	rightWriteData                    = 0x0002 // FILE_WRITE_DATA; FILE_ADD_FILE on a folder
	rightAppendData                   = 0x0004 // FILE_APPEND_DATA; FILE_ADD_SUBDIRECTORY on a folder
	rightWriteExtendedAttributes      = 0x0010 // FILE_WRITE_EA
	rightDeleteSubdirectoriesAndFiles = 0x0040 // FILE_DELETE_CHILD
	rightWriteAttributes              = 0x0100 // FILE_WRITE_ATTRIBUTES
	rightDelete                       = 0x0001_0000
	rightChangePermissions            = 0x0004_0000 // WRITE_DAC
	rightTakeOwnership                = 0x0008_0000 // WRITE_OWNER
	rightGenericAll                   = 0x1000_0000
	rightGenericWrite                 = 0x4000_0000
)

// guardedRights is any right that lets a principal change what this path reads: write or append
// data (on a folder, create files or folders), delete or rename (Delete on the item,
// DeleteSubdirectoriesAndFiles on its parent), write extended attributes, or take over the ACL.
// Generic bits are listed too, since an ACE can carry them unmapped.
const guardedRights = rightWriteData | rightAppendData | rightWriteExtendedAttributes | rightDeleteSubdirectoriesAndFiles |
	rightDelete | rightChangePermissions | rightTakeOwnership | rightGenericAll | rightGenericWrite

// guardedRootRights is, on the drive root, only what lets a principal rename or delete an entry
// directly beneath it.
const guardedRootRights = rightDeleteSubdirectoriesAndFiles | rightChangePermissions | rightTakeOwnership | rightGenericAll

// guardedParentRights is, on a folder above one being written into, what lets a principal delete or
// rename that folder, or an entry in it, or take over the ACL to grant it.
const guardedParentRights = guardedRootRights | rightDelete

// guardedFolderRights is guardedRights and, for a folder being written into, writing its attributes:
// enough to turn an empty folder into a junction.
const guardedFolderRights = guardedRights | rightWriteAttributes

// sidOwnerRights is OWNER RIGHTS: whoever owns the item at the time.
const sidOwnerRights = "S-1-3-4"

// sidCreatorOwner is CREATOR OWNER: in an inherit-only entry, replaced by whoever creates the file.
// (CREATOR GROUP becomes that user's primary group, which can be every user of a domain, so it isn't
// trusted.)
const sidCreatorOwner = "S-1-3-0"

// ACE types (winnt.h).
const (
	aceAllowed               = 0x00
	aceDenied                = 0x01
	aceAllowedObject         = 0x05
	aceDeniedObject          = 0x06
	aceAllowedCallback       = 0x09
	aceDeniedCallback        = 0x0a
	aceAllowedCallbackObject = 0x0b
	aceDeniedCallbackObject  = 0x0c
)

// inheritOnlyACE (INHERIT_ONLY_ACE): the entry applies only to what is created inside a folder,
// never the folder itself.
const inheritOnlyACE = 0x08

const (
	// invalidFileAttributes is INVALID_FILE_ATTRIBUTES, which has every bit set - the reparse-point
	// bit included.
	invalidFileAttributes     = 0xffff_ffff
	fileAttributeReparsePoint = 0x400
)

// winACE is one DACL entry: its type, flags (inheritance), the access mask it allows or denies,
// and its trustee's SID - "" for a type with no plain SID.
type winACE struct {
	aceType uint8
	flags   uint8
	mask    uint32
	sid     string
}

// winSecurity is an item's owner ("" if the descriptor has none) and DACL; daclAbsent is a missing
// or NULL DACL, which grants every user full control.
type winSecurity struct {
	owner      string
	daclAbsent bool
	aces       []winACE
}

// accountNameFunc is the account a SID string maps to, or "" - for describing principals in
// messages.
type accountNameFunc func(sid string) string

// secretReaders returns who may read a secret file, as
// canonical SID strings: the trusted principals, the account this process runs as (processUser,
// "" if it can't be read), and SecretReaderWindowsPrincipals, each of which must be a SID and not
// one every account is in (ErrInvalidTrust).
func secretReaders(trust KeyFileTrust, trusted []string, processUser string, canonicalSID func(string) (string, bool), accountName accountNameFunc) ([]string, error) {
	readers := slices.Clone(trusted)
	if processUser != "" {
		readers = append(readers, processUser)
	}
	for _, value := range trust.secretReaderWindowsSIDs {
		sid, ok := "", false
		if value != "" {
			sid, ok = canonicalSID(value)
		}
		if !ok {
			return nil, invalidTrust("KeyFileTrust.SecretReaderWindowsPrincipals holds '%s', which is not a security identifier (S-1-...).", value)
		}
		if isNeverTrusted(sid) {
			return nil, invalidTrust("KeyFileTrust.SecretReaderWindowsPrincipals holds %s, which every account (or every signed-in one, or a whole class of them) is in; "+
				"letting it read a secret file lets anyone read it.", describePrincipal(sid, accountName))
		}
		readers = append(readers, sid)
	}
	return readers, nil
}

// trustedPrincipals returns the principals trust trusts, the always-trusted ones included, as
// canonical SID strings. canonicalSID returns a SID string's canonical form, or false if it isn't
// one. It fails with ErrInvalidTrust if a listed SID isn't valid, or is one that every account is
// in.
func trustedPrincipals(trust KeyFileTrust, canonicalSID func(string) (string, bool), accountName accountNameFunc) ([]string, error) {
	trusted := slices.Clone(alwaysTrusted)
	for _, value := range trust.windowsPrincipals {
		sid, ok := "", false
		if value != "" {
			sid, ok = canonicalSID(value)
		}
		if !ok {
			return nil, invalidTrust("KeyFileTrust.WindowsPrincipals holds '%s', which is not a security identifier (S-1-...).", value)
		}
		if isNeverTrusted(sid) {
			return nil, invalidTrust("KeyFileTrust.WindowsPrincipals holds %s, which every account (or every signed-in one, or a whole class of them) is in; "+
				"trusting it would trust anyone to replace a trusted file.", describePrincipal(sid, accountName))
		}
		trusted = append(trusted, sid)
	}
	return trusted, nil
}

// verifyPathForm refuses a path that isn't on a local fixed drive, before anything is opened.
// driveType is the DRIVE_* type of the drive the path's root names.
func verifyPathForm(fullPath string, driveType uint32) error {
	if strings.HasPrefix(fullPath, `\\`) || strings.HasPrefix(fullPath, "//") {
		return untrustedWindows(fullPath, "it is a UNC or device path; trusted files are only read from a local drive")
	}
	if driveType != driveFixed {
		return untrustedWindows(fullPath, "it is on a %s drive; trusted files are only read from a local fixed drive", driveTypeName(driveType))
	}
	return nil
}

// verifyFinalPath requires the opened file's final path - GetFinalPathNameByHandleW's answer for
// the opened handle (\\?\C:\...) - to be the one that was asked for.
func verifyFinalPath(fullPath, finalPath string) error {
	const localPrefix = `\\?\`
	isLocal := strings.HasPrefix(finalPath, localPrefix) &&
		!(len(finalPath) >= 8 && equalsIgnoreCase(finalPath[:8], `\\?\UNC\`))
	if !isLocal || !equalsIgnoreCase(finalPath[len(localPrefix):], fullPath) {
		return untrustedWindows(fullPath, "it opens '%s' - its path runs through a symbolic link, junction, mount point or substituted drive. "+
			"Configure it as the full, real path", finalPath)
	}
	return nil
}

// verifyNotReparsePoint refuses a folder - or the file itself - that is a symbolic link, junction
// or other reparse point, by its GetFileAttributesW value. invalidFileAttributes has every bit set,
// so one that can't be examined is refused too.
func verifyNotReparsePoint(attributes uint32, fullPath, item string) error {
	if attributes&fileAttributeReparsePoint != 0 {
		return untrustedWindows(fullPath, "'%s' is a symbolic link, junction or other reparse point", item)
	}
	return nil
}

// pathPrefixes is every item on an absolute drive path, from the one directly under the drive root
// down to the path itself - `C:\a\b.key` gives `C:\a`, then `C:\a\b.key` - the order in which
// each can be examined without first passing through one that hasn't been.
func pathPrefixes(fullPath string) []string {
	if len(fullPath) < 3 || fullPath[1] != ':' || fullPath[2] != '\\' {
		return nil
	}
	var prefixes []string
	for i := 3; i <= len(fullPath); i++ {
		if (i == len(fullPath) || fullPath[i] == '\\') && fullPath[i-1] != '\\' {
			prefixes = append(prefixes, fullPath[:i])
		}
	}
	return prefixes
}

// verifyTrustedOnly requires a trusted owner, and no Allow entry granting any of guarded
// (guardedRights for the file and folders, guardedRootRights for the drive root) to anyone else.
// Inherit-only entries don't apply to the item itself, and Deny entries can only remove access,
// so both are ignored. A missing DACL grants everyone everything, and an entry whose trustee can't
// be read the plain way (an object ACE) can't be evaluated: both are refused.
func verifyTrustedOnly(security winSecurity, fullPath, item string, guarded uint32, trusted []string, accountName accountNameFunc) error {
	const owners = "SYSTEM, Administrators, TrustedInstaller or a trusted deployer"
	if why := whyUntrustedWindows(security, item, guarded, trusted, owners, accountName); why != "" {
		return untrustedWindows(fullPath, "%s", why)
	}
	return nil
}

// whyUntrustedWindows is why item fails verifyTrustedOnly's rules, or "" if it passes; owners names
// who may own it.
func whyUntrustedWindows(security winSecurity, item string, guarded uint32, trusted []string, owners string, accountName accountNameFunc) string {
	if security.owner == "" || !slices.Contains(trusted, security.owner) {
		return fmt.Sprintf("'%s' is owned by %s, not %s", item, describePrincipal(security.owner, accountName), owners)
	}
	if security.daclAbsent {
		return fmt.Sprintf("'%s' has no DACL, which grants every user full control", item)
	}

	for _, ace := range security.aces {
		if ace.flags&inheritOnlyACE != 0 {
			continue
		}
		switch ace.aceType {
		case aceDenied, aceDeniedObject, aceDeniedCallback, aceDeniedCallbackObject:
			continue // can only remove access
		case aceAllowed, aceAllowedCallback:
			if ace.mask&guarded != 0 && (ace.sid == "" || !slices.Contains(trusted, ace.sid)) {
				return fmt.Sprintf("'%s' grants %s to %s", item, describeRights(ace.mask), describePrincipal(ace.sid, accountName))
			}
		default:
			return fmt.Sprintf("'%s' has an access control entry of type 0x%02X, which this check can't evaluate", item, ace.aceType)
		}
	}
	return ""
}

// verifyPrivateWindowsFolder fails, with an error wrapping ErrUntrusted, unless the last of folders -
// the drive root, then each folder down to the one to write into - is one only user, the SID of the
// account writing, and the administrators can change:
//
//   - It, and every folder above it, is owned by SYSTEM, Administrators, TrustedInstaller or user.
//   - It grants no one else guardedFolderRights, on itself or, through an inherit-only entry, on what
//     is created in it, since each file written there would take that entry. A folder above it grants no one else
//     guardedParentRights; creating new entries there is allowed, since it can't affect a folder that
//     already exists. On the drive root Delete is ignored too: a root can't be deleted or renamed,
//     and a data drive's grants it to Authenticated Users.
//   - None of them, the drive root aside, is a symbolic link, junction or other reparse point.
//
// They are checked from the root down, so once one has passed, no one else can swap what is below it
// for another, during the check or the writes that follow it.
//
// When asParent, the last of folders is only to have a folder created in it, so it is held to what a
// folder above the one written into is.
func verifyPrivateWindowsFolder(folders []string, asParent bool, user string, getSecurity func(string) (winSecurity, error),
	getAttributes func(string) (uint32, error), accountName accountNameFunc) error {
	trusted := append(slices.Clone(alwaysTrusted), sidOwnerRights) // whoever owns it is one of the trusted
	if user != "" {
		trusted = append(trusted, user)
	}
	refused := func(why string) error {
		return keyFileError(ErrUntrusted, folders[len(folders)-1], "%s. Remove that access, with inherited permissions if it comes from them, "+
			"or write to a folder under this user's profile.", why)
	}

	for i, folder := range folders {
		// Permissions first: they are read through a link, so a link put there afterwards is seen.
		security, err := getSecurity(folder)
		if err != nil {
			return err
		}
		guarded := uint32(guardedParentRights)
		if i == 0 {
			guarded = guardedRootRights
		} else {
			attributes, err := getAttributes(folder)
			if err != nil {
				return err
			}
			if attributes&fileAttributeReparsePoint != 0 {
				return refused(fmt.Sprintf("'%s' is a symbolic link, junction or other reparse point; write to the real folder", folder))
			}
		}
		writtenInto := i == len(folders)-1 && !asParent
		if writtenInto {
			guarded = guardedFolderRights
		}
		const owners = "this user, SYSTEM, Administrators or TrustedInstaller"
		if why := whyUntrustedWindows(security, folder, guarded, trusted, owners, accountName); why != "" {
			return refused(why)
		}
		if writtenInto {
			created := append(slices.Clone(trusted), sidCreatorOwner)
			if why := whyUntrustedWindows(onlyInherited(security), folder, guarded, created, owners, accountName); why != "" {
				return refused(why + ", on what is created in it")
			}
		}
	}
	return nil
}

// onlyInherited is security with its inherit-only entries alone, as they apply to what is created in
// the folder.
func onlyInherited(security winSecurity) winSecurity {
	var aces []winACE
	for _, ace := range security.aces {
		if ace.flags&inheritOnlyACE != 0 {
			ace.flags &^= inheritOnlyACE
			aces = append(aces, ace)
		}
	}
	security.aces = aces
	return security
}

// extendedLength is a long path (absolute and normalized) in its extended-length form, which Win32
// calls need past MAX_PATH; a shorter one, or one already in it, as it is.
func extendedLength(path string) string {
	const longPath = 248
	if len(path) < longPath || strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path
	}
	if strings.HasPrefix(path, `\\`) {
		return `\\?\UNC\` + path[2:]
	}
	return `\\?\` + path
}

// File read rights (winnt.h): what lets a principal read a file's contents. MAXIMUM_ALLOWED in an
// ACE grants what the rest of the DACL would.
const (
	rightReadData       = 0x0001 // FILE_READ_DATA
	rightMaximumAllowed = 0x0200_0000
	rightGenericRead    = 0x8000_0000
)

// readRights is any right that lets a principal read a file's contents.
const readRights = rightReadData | rightMaximumAllowed | rightGenericAll | rightGenericRead

// verifyPrivate refuses a secret file whose DACL lets
// anyone but readers (secretReaders) read it: an Allow entry granting any of readRights to another
// principal. Inherit-only and Deny entries are ignored, and a missing DACL or an entry that can't be
// evaluated refused, as verifyTrustedOnly does.
func verifyPrivate(security winSecurity, fullPath string, readers []string, accountName accountNameFunc) error {
	if security.daclAbsent {
		return notPrivateWindows(fullPath, "it has no DACL, which lets every user read it")
	}
	for _, ace := range security.aces {
		if ace.flags&inheritOnlyACE != 0 {
			continue
		}
		switch ace.aceType {
		case aceDenied, aceDeniedObject, aceDeniedCallback, aceDeniedCallbackObject:
			continue
		case aceAllowed, aceAllowedCallback:
			if ace.mask&readRights != 0 && (ace.sid == "" || !slices.Contains(readers, ace.sid)) {
				return notPrivateWindows(fullPath, "it grants %s to %s", describeRights(ace.mask), describePrincipal(ace.sid, accountName))
			}
		default:
			return notPrivateWindows(fullPath, "it has an access control entry of type 0x%02X, which this check can't evaluate", ace.aceType)
		}
	}
	return nil
}

// notPrivateWindows is the refusal of a secret file others may read.
func notPrivateWindows(path, format string, args ...any) *KeyFileError {
	return keyFileError(ErrUntrusted, path, "'%s' is not private: %s. Let only administrators, the service's account and "+
		"KeyFileTrustOptions.SecretReaderWindowsPrincipals read it, or, if a strong password protects it, set AllowSharedSecrets.", path, fmt.Sprintf(format, args...))
}

// rightNames names an access mask's bits, as describeRights does: .NET's FileSystemRights names,
// then the generic bits.
var rightNames = [32]string{
	"ReadData", "WriteData", "AppendData", "ReadExtendedAttributes", "WriteExtendedAttributes", "ExecuteFile",
	"DeleteSubdirectoriesAndFiles", "ReadAttributes", "WriteAttributes", "", "", "", "", "", "", "",
	"Delete", "ReadPermissions", "ChangePermissions", "TakeOwnership", "Synchronize", "", "", "",
	"AccessSystemSecurity", "MaximumAllowed", "", "", "GenericAll", "GenericExecute", "GenericWrite", "GenericRead",
}

// describeRights is an access mask as hex, then the names of its bits, such as
// "0x00000116 (WriteData, AppendData, ...)".
func describeRights(mask uint32) string {
	var names []string
	for bit := range 32 {
		flag := uint32(1) << bit
		if mask&flag == 0 {
			continue
		}
		if rightNames[bit] != "" {
			names = append(names, rightNames[bit])
		} else {
			names = append(names, fmt.Sprintf("0x%08X", flag))
		}
	}
	if len(names) == 0 {
		return fmt.Sprintf("0x%08X", mask)
	}
	return fmt.Sprintf("0x%08X (%s)", mask, strings.Join(names, ", "))
}

// untrustedWindows is the refusal of a file - a key file, or one ReadTrustedFile reads - whose
// location isn't trusted.
func untrustedWindows(path, format string, args ...any) *KeyFileError {
	return keyFileError(ErrUntrusted, path, "'%s' is not trusted: %s. Keep it in a folder of its own that only administrators "+
		"(or a trusted deployer, see KeyFileTrust) can modify, with inherited permissions removed.", path, fmt.Sprintf(format, args...))
}

func describePrincipal(sid string, accountName accountNameFunc) string {
	if sid == "" {
		return "an unknown principal"
	}
	if name := accountName(sid); name != "" {
		return name + " (" + sid + ")"
	}
	return sid
}

// expandShortNames is what .NET's Path.GetFullPath does after GetFullPathNameW: it expands the
// longest leading part of full that exists, since GetLongPathNameW fails outright for a path whose
// last component is missing. longPath is GetLongPathNameW, false when it fails.
func expandShortNames(full string, longPath func(string) (string, bool)) string {
	prefix, rest := full, ""
	for {
		if expanded, ok := longPath(prefix); ok {
			return expanded + rest
		}
		separator := strings.LastIndexByte(prefix, '\\')
		// Stop at the root ("C:\" or "\\server\share\"): nothing left to expand.
		if separator <= 2 {
			return full
		}
		rest = prefix[separator:] + rest
		prefix = prefix[:separator]
	}
}

// equalsIgnoreCase is ordinal comparison ignoring case, character by character with simple case
// mapping, as .NET's OrdinalIgnoreCase and NTFS compare names: unlike strings.ToUpper on the whole
// string, it never turns one character into several ("ß" is not "SS"), and unlike strings.EqualFold
// it maps case only, never folding other characters together.
func equalsIgnoreCase(first, second string) bool {
	if utf8.RuneCountInString(first) != utf8.RuneCountInString(second) {
		return false
	}
	for len(first) > 0 {
		a, sizeA := utf8.DecodeRuneInString(first)
		b, sizeB := utf8.DecodeRuneInString(second)
		if a != b && unicode.ToUpper(a) != unicode.ToUpper(b) {
			return false
		}
		first, second = first[sizeA:], second[sizeB:]
	}
	return true
}
