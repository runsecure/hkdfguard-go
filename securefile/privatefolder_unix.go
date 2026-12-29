//go:build linux || darwin

package securefile

import "golang.org/x/sys/unix"

func verifyPrivateFolderOnPlatform(folder string, asParent bool) error {
	if asParent {
		_, err := resolvePrivateParent(folder, uint32(unix.Geteuid()), lstatStatus, readLink)
		return err
	}
	return verifyPrivateFolder(folder, uint32(unix.Geteuid()), lstatStatus, readLink)
}
