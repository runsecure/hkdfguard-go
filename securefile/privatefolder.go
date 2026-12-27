package securefile

import (
	"fmt"
	"path/filepath"
)

// VerifyPrivateFolder fails unless folder, which must exist, is a folder only this process's user and
// the administrators can change, so whatever is written into it stays as written. On Linux and macOS
// the folder is owned by the effective user or root, writable by neither its group nor others, with
// no ACL entry letting anyone else change it; every folder above it is held to the same rule, but
// for a root-owned sticky one such as /tmp; and a symbolic link on the way is followed only if root or
// the user owns it. The folder itself must not be a symbolic link. Elsewhere, Windows included, the
// folder must not be a symbolic link, junction or other reparse point; its access control list isn't
// checked there.
//
// The error wraps ErrUntrusted when the folder, or one above it, could be changed by someone else or
// is a link, and fs.ErrNotExist when it doesn't exist.
func VerifyPrivateFolder(folder string) error {
	full, err := filepath.Abs(folder)
	if err != nil {
		return err
	}
	if err := verifyPrivateFolderOnPlatform(full); err != nil {
		return fmt.Errorf("securefile: '%s' isn't a folder only this user can change, so nothing was written: %w", full, err)
	}
	return nil
}
