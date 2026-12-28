package securefile

import (
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// VerifyPrivateFolder fails unless folder, which must exist, is a folder only this process's user and
// the administrators can change, so whatever is written into it stays as written. On Linux and macOS
// the folder is owned by the effective user or root, writable by neither its group nor others, with
// no ACL entry letting anyone else change it; every folder above it is held to the same rule, but
// for a root-owned sticky one such as /tmp; and a symbolic link on the way is followed only if root or
// the user owns it. The folder itself must not be a symbolic link. On Windows the folder and every
// folder above it are owned by the user, SYSTEM, Administrators or TrustedInstaller; the folder grants
// no one else the right to change it or what is in it, or is created in it; no folder above it grants anyone else the right
// to delete or rename what is in it, or to take control of it; and none is a symbolic link, junction
// or other reparse point. On any other system only a link is refused.
//
// folder is absolute or relative to the working directory. Except on Windows it may hold no "..", which
// is an error: after a symbolic link the system takes that as the parent of the link's target, so the
// folder checked need not be the one written to. Pass filepath.Abs's result, and write to that same path.
//
// The error wraps ErrUntrusted when the folder, or one above it, could be changed by someone else or
// is a link, and fs.ErrNotExist when it doesn't exist.
func VerifyPrivateFolder(folder string) error {
	// Abs removes ".." as text; the system resolves it after following links. (Windows removes it as text too.)
	if runtime.GOOS != "windows" && slices.Contains(strings.Split(folder, "/"), "..") {
		return fmt.Errorf("securefile: '%s' holds '..', which the system resolves only after following symbolic links, so the folder checked might not be the one written to; pass the full path, and write to that same path", folder)
	}
	full, err := filepath.Abs(folder)
	if err != nil {
		return err
	}
	if err := verifyPrivateFolderOnPlatform(full); err != nil {
		return fmt.Errorf("securefile: '%s' isn't a folder only this user can change, so nothing was written: %w", full, err)
	}
	return nil
}
