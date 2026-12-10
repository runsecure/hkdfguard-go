//go:build darwin

package securefile

import "golang.org/x/sys/unix"

// filesystemOf is the filesystem path is on: statfs's flags, type name and the user who mounted it.
func filesystemOf(path string, _ *unix.Stat_t) (unixFilesystem, error) {
	statfs, err := statFilesystem(path)
	if err != nil {
		return unixFilesystem{}, err
	}
	return darwinFilesystem(statfs.Flags, unix.ByteSliceToString(statfs.Fstypename[:]), statfs.Owner), nil
}
