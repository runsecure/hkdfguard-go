//go:build windows

package native

import (
	"testing"

	"golang.org/x/sys/windows"
)

// keyFileDirectory is a fresh temporary folder for files the tests hand to the native library, by
// its long path: the library refuses an 8.3 short name anywhere in a path, and Windows can hand out
// %TEMP% in short form (for example C:\Users\RUNNER~1\... on GitHub-hosted runners).
func keyFileDirectory(t *testing.T) string {
	t.Helper()
	return longPath(t, t.TempDir())
}

func longPath(t *testing.T, path string) string {
	t.Helper()
	short, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(short, &buffer[0], uint32(len(buffer)))
	if err != nil || n == 0 || int(n) >= len(buffer) {
		t.Fatalf("GetLongPathName(%s) = %d, %v", path, n, err)
	}
	return windows.UTF16ToString(buffer[:n])
}
