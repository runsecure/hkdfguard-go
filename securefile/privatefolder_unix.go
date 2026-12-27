//go:build linux || darwin

package securefile

import "golang.org/x/sys/unix"

func verifyPrivateFolderOnPlatform(folder string) error {
	return verifyPrivateFolder(folder, uint32(unix.Geteuid()), lstatStatus, readLink)
}
