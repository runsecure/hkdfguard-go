package securefile

import (
	"context"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
	"time"
)

// keyFileNoun and trustedFileNoun are what the platform reads call the file in their messages.
const (
	keyFileNoun     = "key file"
	trustedFileNoun = "file"
)

// capitalized is noun with its first letter upper-cased, to begin a message with: "Key file".
func capitalized(noun string) string {
	if noun == "" || noun[0] < 'a' || noun[0] > 'z' {
		return noun
	}
	return string(noun[0]-('a'-'A')) + noun[1:]
}

// readFunc reads into the slice it is given, returning the count; 0 (or io.EOF) at the end. An
// error it returns is passed on as it is.
type readFunc func([]byte) (int, error)

// ReadTrustedKeyFile reads the key file at path, still wrapped, refusing it unless only the
// operating system's administrators and trust could have written or replaced it, and refusing
// contents that aren't a wrapped key: the Go equivalent of the native library's
// hkdfguard_open_file, for a hkdfguard.KeyWrapper's ReadKeyFile with no native library to read
// through - a network KMS's key wrapper, say. It opens the file as ReadTrustedFile does. See the
// package documentation for the rules.
//
// path is absolute or relative to the working directory. trust is who besides administrators is
// trusted; AdministratorsOnly() (the zero KeyFileTrust) for no one. ctx is checked before anything
// is examined; a key file is a few hundred bytes on a local drive, so the checks and the read are
// not otherwise interruptible.
//
// It returns the file's contents, still wrapped, in a slice the caller owns. A refusal is a
// *KeyFileError (see its documentation for what it unwraps to). An empty path, or one holding a
// NUL, fails with an error wrapping fs.ErrInvalid; a trust naming a Windows principal that can't
// be trusted, ErrInvalidTrust; a platform other than Windows, Linux or Apple silicon macOS,
// ErrUnsupportedPlatform.
func ReadTrustedKeyFile(ctx context.Context, path string, trust KeyFileTrust) ([]byte, error) {
	contents, _, err := ReadTrustedKeyFileWithModTime(ctx, path, trust)
	return contents, err
}

// ReadTrustedKeyFileWithModTime is ReadTrustedKeyFile, also returning when the key file was last
// modified - its age, for a limit on how long one key file encrypts. The time is taken from the
// open file the contents were read from, after it passed every check, never by looking the path
// up again: it can only be the time of the file that was read.
//
// Only an account trusted to write the key file can set that time, but any of them can: it is as
// trustworthy as the file, and no more.
func ReadTrustedKeyFileWithModTime(ctx context.Context, path string, trust KeyFileTrust) ([]byte, time.Time, error) {
	if err := checkReadable(ctx, path, keyFileNoun); err != nil {
		return nil, time.Time{}, err
	}
	var contents []byte
	var modified time.Time
	err := openOnPlatform(path, trust, keyFileNoun, func(read readFunc, name string, fileModified time.Time) error {
		var err error
		contents, err = readContents(read, name)
		modified = fileModified
		return err
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	return contents, modified, nil
}

// checkReadable refuses, before anything is examined, a read whose context has ended, an empty
// path or one holding a NUL, and a platform files are not read on.
func checkReadable(ctx context.Context, path, noun string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if path == "" {
		return fmt.Errorf("securefile: a %s path is required: %w", noun, fs.ErrInvalid)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("securefile: a %s path can't contain a NUL character: %w", noun, fs.ErrInvalid)
	}
	return platformSupport(runtime.GOOS, runtime.GOARCH)
}

// platformSupport refuses every platform but Windows, Linux and Apple silicon macOS. The .NET and
// Java ports read struct stat at arm64 offsets on macOS; Go's own Lstat has no such limit, but the
// supported platforms are kept the same in every port.
func platformSupport(goos, goarch string) error {
	switch goos {
	case "windows", "linux":
		return nil
	case "darwin":
		if goarch != "arm64" {
			return unsupported("Trusted files are read on Apple silicon Macs only; this process is %s.", goarch)
		}
		return nil
	default:
		return unsupported("Trusted files are read on Windows, Linux and macOS only.")
	}
}
