//go:build !linux && !darwin && !windows

package securefile

import "os"

func verifyPrivateFolderOnPlatform(folder string) error {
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
	return nil
}
