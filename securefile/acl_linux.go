//go:build linux

package securefile

import (
	"errors"

	"golang.org/x/sys/unix"
)

// posixACLAccessAttribute is the extended attribute holding a file's POSIX access ACL.
const posixACLAccessAttribute = "system.posix_acl_access"

// aclReadWhateverTheMode is false on Linux: the access ACL is read only when the group-write bit
// is set, because with an ACL that bit is its mask, which caps every named entry.
const aclReadWhateverTheMode = false

// accessACLWriters is the named users and groups path's POSIX access ACL lets write it, read
// without following a symbolic link; none when it has no ACL, or its filesystem has none.
func accessACLWriters(path string) ([]aclWriter, error) {
	return accessACLNamed(path, parsePOSIXAccessACL)
}

// accessACLReaders is the named users and groups path's POSIX access ACL lets read it, for
// requirePrivate; none when it has no ACL. mode is the file's: with an ACL its group-read bit is
// the mask, which caps every named entry, so when it is clear none can read and nothing is read.
func accessACLReaders(path string, mode uint32) ([]aclWriter, error) {
	if mode&groupRead == 0 {
		return nil, nil
	}
	return accessACLNamed(path, parsePOSIXAccessACLReaders)
}

// accessACLNamed reads path's POSIX access ACL, without following a symbolic link, and returns
// what parse finds in it; none when it has no ACL, or its filesystem has none.
func accessACLNamed(path string, parse func([]byte) ([]aclWriter, error)) ([]aclWriter, error) {
	for size := 128; ; size *= 2 {
		buffer := make([]byte, size)
		count, err := unix.Lgetxattr(path, posixACLAccessAttribute, buffer)
		switch {
		case err == nil:
			named, parseErr := parse(buffer[:count])
			if parseErr != nil {
				return nil, keyFileError(ErrUntrusted, path, "The location '%s' is not trusted: %s.", path, parseErr)
			}
			return named, nil
		case errors.Is(err, unix.ERANGE) && size < 1<<20:
			continue
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
			return nil, nil // no ACL: the mode bits are the whole story
		case errors.Is(err, unix.EINTR):
			size /= 2
			continue
		default:
			return nil, keyFileError(err, path, "Could not read the access ACL of '%s' (%s).", path, errnoName(err))
		}
	}
}
