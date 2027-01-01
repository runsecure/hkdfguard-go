package securefile

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// verifyPrivateFolderOnPlatform wires verifyPrivateWindowsFolder to real folders through Win32;
// exercised by the Windows-only real-folder tests.
func verifyPrivateFolderOnPlatform(folder string, asParent bool) error {
	info, err := os.Lstat(folder)
	if err != nil {
		return err
	}
	// ModeIrregular is how Go reports a junction, or any reparse point it doesn't take for a link.
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return keyFileError(ErrUntrusted, folder, "'%s' is a symbolic link, junction or other reparse point. Write to the folder itself.", folder)
	}
	if !info.IsDir() {
		return keyFileError(ErrUntrusted, folder, "'%s' is not a folder.", folder)
	}

	folders := []string{folder}
	for parent := filepath.Dir(folder); parent != folders[0]; parent = filepath.Dir(parent) {
		folders = append([]string{parent}, folders...)
	}
	return verifyPrivateWindowsFolder(folders, asParent, processUserSID(), folderSecurity, folderAttributes, accountName)
}

func folderSecurity(folder string) (winSecurity, error) {
	security, err := describeSecurity(windows.GetNamedSecurityInfo(extendedLength(folder), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION))
	if err != nil {
		return winSecurity{}, keyFileError(err, folder, "Could not read the permissions of '%s': %v.", folder, err)
	}
	return security, nil
}

func folderAttributes(folder string) (uint32, error) {
	pointer, err := windows.UTF16PtrFromString(extendedLength(folder))
	if err != nil {
		return 0, err
	}
	attributes, err := windows.GetFileAttributes(pointer)
	if err != nil {
		return 0, keyFileError(err, folder, "Could not examine '%s': %v.", folder, err)
	}
	return attributes, nil
}
