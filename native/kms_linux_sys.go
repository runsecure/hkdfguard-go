//go:build linux

package native

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// The Linux loader's plain system calls - statx and readlink - which need no cgo, so the
// loader's path checks can run against the real filesystem in any Linux build. The
// dynamic-linker calls (dlopen, dladdr, dlinfo) are in kms_linux.go and need cgo.

// linuxTrustedFile resolves path to a regular file, failing unless it passes the path checks.
func linuxTrustedFile(path string) (string, error) {
	resolved, _, err := linuxResolveTrusted(path, fileRegular, linuxStatus, linuxReadLink, false)
	return resolved, err
}

// linuxReadPackageStatus reads dpkg's status file, which says which release the installed library
// is and so must pass the same path checks as the library itself. It returns nothing, and no
// error, on a host with no dpkg database.
func linuxReadPackageStatus() ([]byte, error) {
	resolved, found, err := linuxResolveTrusted(linuxPackageStatusPath, fileRegular, linuxStatus, linuxReadLink, true)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}

	file, err := os.Open(resolved)
	if err != nil {
		return nil, untrustedCause(err, "could not open '%s' to find the installed %s package's version", resolved, linuxPackageName)
	}
	defer file.Close()
	status, err := io.ReadAll(io.LimitReader(file, linuxPackageStatusLimit+1))
	if err != nil {
		return nil, untrustedCause(err, "could not read '%s' to find the installed %s package's version", resolved, linuxPackageName)
	}
	if len(status) > linuxPackageStatusLimit {
		return nil, untrusted("'%s' is larger than %d bytes; refusing to read it to find the installed %s package's version.", resolved, linuxPackageStatusLimit, linuxPackageName)
	}
	return status, nil
}

// linuxRPMQueryTimeout bounds rpm's answer: it reads its own database.
const linuxRPMQueryTimeout = 30 * time.Second

// linuxRPMOutputLimit bounds what rpm may print; a real answer is one short line.
const linuxRPMOutputLimit = 64 << 10

// linuxRPMVersion asks rpm, at its path, which package owns each of paths - the library's
// resolved path, and the path it was found at when that differs - and returns the version of the
// first owned by one of names (linuxRPMOwnerVersion). It returns no version, and no error, on a
// host with no rpm, or when rpm fails, doesn't answer in time, or no such package owns any of
// them; an rpm that fails the path checks refuses the load. rpm runs never through a shell, with
// an environment of its own (no PATH, no HOME, so no ~/.rpmmacros, nothing from this process's),
// and nothing on its standard input.
func linuxRPMVersion(rpm string, paths, names []string) (string, bool, error) {
	resolved, found, err := linuxResolveTrusted(rpm, fileRegular, linuxStatus, linuxReadLink, true)
	if err != nil || !found {
		return "", false, err
	}
	for _, path := range paths {
		ctx, cancel := context.WithTimeout(context.Background(), linuxRPMQueryTimeout)
		command := exec.CommandContext(ctx, resolved, "--query", "--file", "--queryformat", linuxRPMQueryFormat, "--", path)
		command.Env = []string{"LC_ALL=C"}
		var output limitedBuffer
		output.limit = linuxRPMOutputLimit
		command.Stdout = &output
		runErr := command.Run()
		cancel()
		if runErr != nil || output.exceeded {
			continue
		}
		if version, ok := linuxRPMOwnerVersion(output.String(), names); ok {
			return version, true, nil
		}
	}
	return "", false, nil
}

// limitedBuffer keeps at most limit bytes of what is written to it, and records that more came.
type limitedBuffer struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.Len(); len(p) > room {
		b.exceeded = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// The statx fields the checks need.
const linuxStatxRequired = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID

// linuxStatus is statx without following symbolic links. found is false when nothing is there
// (ENOENT or ENOTDIR); any other failure, such as EACCES, is an error.
func linuxStatus(path string) (fileStatus, bool, error) {
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, linuxStatxRequired, &stx); err != nil {
		if errno := errnoOf(err); errno == errnoENOENT || errno == errnoENOTDIR {
			return fileStatus{}, false, nil
		}
		return fileStatus{}, false, untrustedCause(err, "statx('%s') failed", path)
	}
	if stx.Mask&linuxStatxRequired != linuxStatxRequired {
		return fileStatus{}, false, untrusted("statx('%s') did not report the file's type, mode and owner.", path)
	}
	return statusFromMode(stx.Uid, stx.Gid, uint32(stx.Mode)), true, nil
}

// linuxProbe is statx's errno for a path whose existence is only being probed; 0 if it exists.
func linuxProbe(path string) int {
	var stx unix.Statx_t
	return errnoOf(unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, linuxStatxRequired, &stx))
}

// linuxReadLink is a symbolic link's target, exactly as stored (possibly relative).
func linuxReadLink(path string) (string, bool) {
	target, err := os.Readlink(path)
	return target, err == nil
}
