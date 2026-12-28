package securefile

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWindowsVerifyPrivateFolder_OnRealFolders(t *testing.T) {
	parent := t.TempDir()
	folder := filepath.Join(parent, "out")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPrivateFolder(folder); err != nil {
		t.Fatal(err)
	}

	if output, err := exec.Command("icacls.exe", parent, "/grant", "*S-1-1-0:M").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	requireKeyFileError(t, VerifyPrivateFolder(parent), ErrUntrusted, "(S-1-1-0)")
	requireKeyFileError(t, VerifyPrivateFolder(folder), ErrUntrusted, fmt.Sprintf("'%s' grants", parent))
}
