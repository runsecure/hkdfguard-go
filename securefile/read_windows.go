//go:build windows

package securefile

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// maxPathChars is the longest path Windows supports, plus its terminator.
const maxPathChars = 32768

// GetFinalPathNameByHandleW flags (fileapi.h), which golang.org/x/sys/windows doesn't define.
const (
	fileNameNormalized = 0x0 // FILE_NAME_NORMALIZED
	volumeNameDOS      = 0x0 // VOLUME_NAME_DOS
)

// openOnPlatform wires the windowsrules.go rules to real files through Win32, then hands consume a
// read function over the open file, the full path to name in its messages, and when the open file
// was last written (from its handle, so it is this file's and no other's); exercised by the
// Windows-only real-file tests. noun is what the messages call the file ("key file"). secret marks
// contents that are themselves secret, which trust's RequirePrivateSecrets holds to who may read
// them. ctx ends the waits for a file another process holds (whileBusy).
func openOnPlatform(ctx context.Context, path string, trust KeyFileTrust, noun string, secret bool, consume func(read readFunc, name string, modified time.Time) error) error {
	trusted, err := trustedPrincipals(trust, canonicalSID, accountName)
	if err != nil {
		return err
	}
	var readers []string
	private := secret && trust.requirePrivateSecrets
	if private {
		if readers, err = secretReaders(trust, trusted, processUserSID(), canonicalSID, accountName); err != nil {
			return err
		}
	}
	full, err := absolutePath(path, noun)
	if err != nil {
		return err
	}
	driveType := uint32(driveNetwork)
	if !strings.HasPrefix(full, `\\`) {
		driveType = getDriveType(filepath.VolumeName(full) + `\`)
	}
	if err := verifyPathForm(full, driveType); err != nil {
		return err
	}
	// Opens the drive root, then each folder and the file by its name relative to the folder above
	// it, never following a link, before a short name is expanded (that follows links).
	pinned, err := openPinned(ctx, full, noun)
	if err != nil {
		return err
	}
	defer pinned.close()
	if strings.Contains(full, "~") {
		// Every folder on the path is now held open, so none can be renamed or replaced: the
		// lookup passes through the folders just examined, and no link.
		full = expandShortNames(full, longPath)
	}
	file := pinned.file

	final, err := finalPath(file)
	if err != nil {
		return readFailure(full, noun, err)
	}
	if err := verifyFinalPath(full, final); err != nil {
		return err
	}

	// The file and every folder through the handles they were opened by, so what is checked is
	// what the file was reached through.
	security, err := describeSecurity(windows.GetSecurityInfo(file, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION))
	if err != nil {
		return securityFailure(full, full, noun, err)
	}
	if err := verifyTrustedOnly(security, full, full, guardedRights, trusted, accountName); err != nil {
		return err
	}
	if private {
		if err := verifyPrivate(security, full, readers, accountName); err != nil {
			return err
		}
	}
	folder := full
	for i := len(pinned.folders) - 1; i >= 0; i-- {
		folder = filepath.Dir(folder)
		descriptor, err := describeSecurity(windows.GetSecurityInfo(pinned.folders[i], windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION))
		if err != nil {
			return securityFailure(full, folder, noun, err)
		}
		guarded := uint32(guardedRights)
		if i == 0 {
			guarded = guardedRootRights
		}
		if err := verifyTrustedOnly(descriptor, full, folder, guarded, trusted, accountName); err != nil {
			return err
		}
	}

	information := pinned.information
	return consume(func(buffer []byte) (int, error) {
		var read uint32
		if err := windows.ReadFile(file, buffer, &read, nil); err != nil {
			return 0, readFailure(full, noun, err)
		}
		return int(read), nil
	}, full, time.Unix(0, information.LastWriteTime.Nanoseconds()))
}

// pinnedPath holds open the drive root, every folder on a path, and the file at its end.
type pinnedPath struct {
	folders     []windows.Handle // the drive root first, then each folder down to the file's own
	file        windows.Handle
	information windows.ByHandleFileInformation // the file's, from its handle
}

func (p *pinnedPath) close() {
	if p.file != windows.InvalidHandle {
		windows.CloseHandle(p.file)
	}
	for _, folder := range p.folders {
		windows.CloseHandle(folder)
	}
}

// Rights and sharing for a folder held open on the path: enough to read its attributes and
// permissions, and no delete sharing, so while it is held no one can rename, delete or replace it.
const (
	folderAccess = windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	folderShare  = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
)

// openPinned opens the drive root of full, then each folder on it and finally the file, every
// item by its own name relative to the handle of the folder above it (NtCreateFile with a
// RootDirectory), and every one with FILE_OPEN_REPARSE_POINT: a symbolic link, junction or other
// reparse point is opened as itself, never followed, and refused. So no name is ever looked up
// through anything that hasn't been opened and examined, nothing that has been can be swapped for
// a link in between - each is reached through the handle already held, not by its path - and a
// link to another machine is refused without Windows contacting it or signing in to it.
//
// The file is opened for reading with read sharing only: refused if another process has it open
// for writing, and no one can open it for writing while it is held. The folders stay open, without
// delete sharing, until the caller closes them.
//
// Any account that may read the file can also open it without sharing it, or take an opportunistic
// lock on it. The file's open is tried again a few times while another process holds it either way
// (whileBusy, until ctx ends), and never waits on such a lock: so such an account can make the read
// fail with ErrBusy, but can't make it hang. Only RequirePrivateSecrets, or permissions that let no
// one else read the file, keep that from happening at all.
//
// This is what keeps the open from reaching elsewhere, not what makes the location trusted: that is
// the checks made, through these handles, once the file is open.
func openPinned(ctx context.Context, full, noun string) (*pinnedPath, error) {
	items := pathPrefixes(full)
	if len(items) == 0 {
		return nil, readFailure(full, noun, windows.ERROR_INVALID_NAME)
	}
	pinned := &pinnedPath{file: windows.InvalidHandle}
	root, err := openDriveRoot(full[:3])
	if err != nil {
		return nil, folderFailure(full, full[:3], noun, err)
	}
	pinned.folders = append(pinned.folders, root)

	for i, item := range items {
		last := i == len(items)-1
		parent, name := pinned.folders[len(pinned.folders)-1], item[strings.LastIndexByte(item, '\\')+1:]
		var handle windows.Handle
		var err error
		if last {
			err = whileBusy(ctx, realClock, func() error {
				handle, err = openRelative(parent, name, true)
				return err
			}, busyKindOf)
		} else {
			handle, err = openRelative(parent, name, false)
		}
		if err != nil {
			pinned.close()
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return nil, err
			}
			if last {
				return nil, openFailure(full, noun, err)
			}
			return nil, folderFailure(full, item, noun, err)
		}
		var information windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
			windows.CloseHandle(handle)
			pinned.close()
			return nil, folderFailure(full, item, noun, err)
		}
		if err := verifyNotReparsePoint(information.FileAttributes, full, item); err != nil {
			windows.CloseHandle(handle)
			pinned.close()
			return nil, err
		}
		if last {
			pinned.file, pinned.information = handle, information
			return pinned, nil
		}
		if information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			// A file where a folder should be: as Win32 would, report the path as not found.
			windows.CloseHandle(handle)
			pinned.close()
			return nil, openFailure(full, noun, windows.ERROR_PATH_NOT_FOUND)
		}
		pinned.folders = append(pinned.folders, handle)
	}
	panic("unreachable: the last item returns")
}

// openDriveRoot opens a drive root such as "C:\", which the walk down the path starts from.
func openDriveRoot(root string) (windows.Handle, error) {
	pointer, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(pointer, folderAccess, folderShare|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// openRelative opens name in the folder parent holds - the item itself, a reparse point never
// followed. A folder is opened with folderAccess and folderShare; the file (file true) for
// sequential reading, with read sharing only, and without waiting on another process's
// opportunistic lock: that fails with ERROR_OPLOCK_BREAK_IN_PROGRESS once the lock's release has
// begun. Neither is asked to be a folder or a file, so a link is always opened, and refused, as a
// link, whatever it points at; only the file is required not to be a folder.
func openRelative(parent windows.Handle, name string, file bool) (windows.Handle, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE}
	attributes.Length = uint32(unsafe.Sizeof(attributes))

	access, share := uint32(folderAccess), uint32(folderShare)
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if file {
		access, share = windows.GENERIC_READ|windows.SYNCHRONIZE, windows.FILE_SHARE_READ
		options |= windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SEQUENTIAL_ONLY | windows.FILE_COMPLETE_IF_OPLOCKED
	}

	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, share, windows.FILE_OPEN, options, 0, 0)
	runtime.KeepAlive(objectName)
	if err != nil {
		var ntStatus windows.NTStatus
		if errors.As(err, &ntStatus) {
			if ntStatus == windows.STATUS_OPLOCK_BREAK_IN_PROGRESS {
				// A success code: the file is open, but another process still holds a lock on it.
				if handle != 0 && handle != windows.InvalidHandle {
					windows.CloseHandle(handle)
				}
				return windows.InvalidHandle, windows.ERROR_OPLOCK_BREAK_IN_PROGRESS
			}
			return windows.InvalidHandle, ntStatus.Errno()
		}
		return windows.InvalidHandle, err
	}
	return handle, nil
}

// busyKindOf is whether the file's open failed only because another process holds it (whileBusy).
func busyKindOf(err error) busyKind {
	switch {
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION):
		return sharedBusy
	case errors.Is(err, windows.ERROR_OPLOCK_BREAK_IN_PROGRESS):
		return oplockedBusy
	default:
		return notBusy
	}
}

// folderFailure reports why the drive root or a folder on the path (item) couldn't be opened or
// examined.
func folderFailure(full, item, noun string, err error) error {
	var errno windows.Errno
	errors.As(err, &errno)
	switch errno {
	case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND, windows.ERROR_INVALID_NAME:
		return keyFileError(fs.ErrNotExist, full, "%s '%s' was not found.", capitalized(noun), full)
	case windows.ERROR_ACCESS_DENIED:
		return keyFileError(fs.ErrPermission, full, "%s '%s': this account may not examine '%s'.", capitalized(noun), full, item)
	case windows.ERROR_SHARING_VIOLATION:
		return keyFileError(ErrBusy, full, "%s '%s': '%s' is held open by another process that may rename or delete it.", capitalized(noun), full, item)
	default:
		return untrustedWindows(full, "'%s' could not be examined (Windows error %d), so it can't be told from a symbolic link, junction or other reparse point",
			item, uint32(errno))
	}
}

// absolutePath is GetFullPathNameW's absolute, normalized form of path (a relative one resolved
// against the working directory): arithmetic on the text, which looks nothing up on disk. With
// every 8.3 short name that exists on disk then expanded to its long name (expandShortNames) it is
// what .NET's Path.GetFullPath returns. A short name for something that doesn't exist stays short,
// and the final-path check then refuses it.
func absolutePath(path, noun string) (string, error) {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", readFailure(path, noun, err)
	}
	buffer := make([]uint16, maxPathChars)
	length, err := windows.GetFullPathName(pointer, uint32(len(buffer)), &buffer[0], nil)
	if err != nil {
		return "", readFailure(path, noun, err)
	}
	if length == 0 || length >= uint32(len(buffer)) {
		return "", readFailure(path, noun, windows.ERROR_FILENAME_EXCED_RANGE)
	}
	return windows.UTF16ToString(buffer[:length]), nil
}

// longPath is GetLongPathNameW - every 8.3 short name expanded - or false when it fails, as it
// does for a path whose last component doesn't exist.
func longPath(path string) (string, bool) {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	buffer := make([]uint16, maxPathChars)
	length, err := windows.GetLongPathName(pointer, &buffer[0], uint32(len(buffer)))
	if err != nil || length == 0 || length >= uint32(len(buffer)) {
		return "", false
	}
	return windows.UTF16ToString(buffer[:length]), true
}

// getDriveType is GetDriveTypeW of a drive root such as "C:\", a DRIVE_* value.
func getDriveType(root string) uint32 {
	pointer, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return driveUnknown
	}
	return windows.GetDriveType(pointer)
}

// openFailure reports why the file itself couldn't be opened.
func openFailure(full, noun string, err error) error {
	var errno windows.Errno
	errors.As(err, &errno)
	switch errno {
	case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND, windows.ERROR_INVALID_NAME:
		return keyFileError(fs.ErrNotExist, full, "%s '%s' was not found.", capitalized(noun), full)
	case windows.ERROR_ACCESS_DENIED:
		return keyFileError(fs.ErrPermission, full, "This account may not read %s '%s' (or it is a folder).", noun, full)
	case windows.ERROR_SHARING_VIOLATION:
		return keyFileError(ErrBusy, full, "%s '%s' is held open by another process, for writing or without sharing it for reading.",
			capitalized(noun), full)
	case windows.ERROR_OPLOCK_BREAK_IN_PROGRESS:
		return keyFileError(ErrBusy, full, "%s '%s' didn't open within %v: another process holds an opportunistic lock on it and hasn't released it.",
			capitalized(noun), full, oplockWait)
	default:
		return keyFileError(err, full, "Could not open %s '%s' (Windows error %d).", noun, full, uint32(errno))
	}
}

// finalPath is GetFinalPathNameByHandleW (FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) - the path of the
// file the handle actually refers to, after every symbolic link, junction, mount point and
// substituted drive is resolved, in long-name form (\\?\C:\...).
func finalPath(file windows.Handle) (string, error) {
	capacity := uint32(512)
	for {
		buffer := make([]uint16, capacity)
		length, err := windows.GetFinalPathNameByHandle(file, &buffer[0], capacity, fileNameNormalized|volumeNameDOS)
		if err != nil {
			return "", err
		}
		if length < capacity {
			return windows.UTF16ToString(buffer[:length]), nil
		}
		if length > maxPathChars {
			return "", windows.ERROR_FILENAME_EXCED_RANGE
		}
		capacity = length // too small: length is the size needed, terminator included
	}
}

// describeSecurity turns a security descriptor's owner and DACL into the rules' winSecurity. owner
// is "" when there is none; daclAbsent is true for a missing or NULL DACL. An ACE's SID is read
// only for the four types whose layout puts it right after the mask - allowed, denied and their
// callback forms - and is "" for every other type (the object ACEs).
func describeSecurity(descriptor *windows.SECURITY_DESCRIPTOR, err error) (winSecurity, error) {
	if err != nil {
		return winSecurity{}, err
	}
	defer runtime.KeepAlive(descriptor) // the owner, DACL and ACEs point into it

	owner, _, err := descriptor.Owner()
	if err != nil {
		return winSecurity{}, err
	}
	security := winSecurity{owner: sidString(owner)}

	dacl, _, err := descriptor.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		security.daclAbsent = true
		return security, nil
	}
	if err != nil {
		return winSecurity{}, err
	}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return winSecurity{}, err
		}
		if ace == nil {
			return winSecurity{}, windows.ERROR_INVALID_ACL
		}
		entry := winACE{aceType: ace.Header.AceType, flags: ace.Header.AceFlags}
		if ace.Header.AceSize >= 8 { // the mask follows the header in every ACE type
			entry.mask = uint32(ace.Mask)
		}
		switch entry.aceType {
		case aceAllowed, aceDenied, aceAllowedCallback, aceDeniedCallback:
			if ace.Header.AceSize > 8 {
				entry.sid = sidString((*windows.SID)(unsafe.Pointer(&ace.SidStart)))
			}
		}
		security.aces = append(security.aces, entry)
	}
	return security, nil
}

// sidString is a SID's string form, or "" if there is none or it isn't valid.
func sidString(sid *windows.SID) string {
	if sid == nil || !sid.IsValid() {
		return ""
	}
	return sid.String()
}

// canonicalSID is a SID string in its canonical form, as ConvertStringSidToSidW reads it (it also
// accepts the SDDL aliases, such as "BA"), or false if it isn't a SID.
func canonicalSID(text string) (string, bool) {
	sid, err := windows.StringToSid(text)
	if err != nil {
		return "", false
	}
	canonical := sidString(sid)
	return canonical, canonical != ""
}

// accountName is the account a SID string names, as DOMAIN\name (or name alone), or "" if it
// names none here. For messages only; for a domain SID it can contact a domain controller.
func accountName(text string) string {
	sid, err := windows.StringToSid(text)
	if err != nil {
		return ""
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return ""
	}
	if domain != "" {
		return domain + `\` + account
	}
	return account
}

func securityFailure(full, item, noun string, err error) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return keyFileError(fs.ErrPermission, full, "%s '%s': this account may not read the permissions of '%s'.", capitalized(noun), full, item)
	}
	var errno windows.Errno
	errors.As(err, &errno)
	return keyFileError(err, full, "%s '%s': could not read the security descriptor of '%s' (Windows error %d).", capitalized(noun), full, item, uint32(errno))
}

// readFailure reports a Win32 call's own failure as the file's.
func readFailure(path, noun string, err error) error {
	return keyFileError(err, path, "Could not read %s '%s': %v.", noun, path, err)
}

// processUserSID is the SID of the account this process runs as, from its token; "" if it can't
// be read, so only the other readers may read a secret file.
func processUserSID() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return user.User.Sid.String()
}
