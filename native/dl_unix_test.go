//go:build (darwin || linux) && cgo

package native

import (
	"path/filepath"
	"strings"
	"testing"
)

// The failure names the path and carries the dynamic linker's own message, read in the same C call
// as the failed dlopen.
func TestDLOpen_AFailure_ReportsTheDynamicLinkersMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.so")
	handle, err := dlOpen(path)
	if handle != nil || err == nil {
		t.Fatalf("dlOpen = %v, %v", handle, err)
	}
	if message := err.Error(); !strings.Contains(message, path) || strings.Contains(message, "unknown error") ||
		!strings.Contains(message, "missing.so") || len(message) <= len("dlopen('"+path+"') failed: ") {
		t.Errorf("error = %q", message)
	}
}
