//go:build linux

package securefile

import (
	"os"

	"golang.org/x/sys/unix"
)

// mountInfoPath lists this process's mounts, each with its device number, type and options.
const mountInfoPath = "/proc/self/mountinfo"

// filesystemOf is the filesystem path - whose lstat is status - is on: statfs's f_type, and for a
// FUSE filesystem the user serving it, from the mount's own entry. When that can't be read (no
// /proc) the user stays unknown, which the rules refuse.
func filesystemOf(path string, status *unix.Stat_t) (unixFilesystem, error) {
	statfs, err := statFilesystem(path)
	if err != nil {
		return unixFilesystem{}, err
	}
	// f_type is 32 bits wide in the kernel, whatever width and sign this architecture gives it.
	filesystem := linuxFilesystem(uint32(statfs.Type))
	if filesystem.kind == filesystemUserSpace {
		if mountinfo, err := os.ReadFile(mountInfoPath); err == nil {
			device := uint64(status.Dev)
			filesystem.daemonUser, filesystem.daemonKnown = fuseMountUser(string(mountinfo), unix.Major(device), unix.Minor(device))
		}
	}
	return filesystem, nil
}
