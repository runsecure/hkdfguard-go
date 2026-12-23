package securefile

import (
	"context"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
)

// trustedFileNoun is what the platform reads call the file in their messages.
const trustedFileNoun = "file"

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
