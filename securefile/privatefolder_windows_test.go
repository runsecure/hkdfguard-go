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

	icacls := func(arguments ...string) {
		t.Helper()
		if output, err := exec.Command("icacls.exe", arguments...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
	}
	icacls(folder, "/grant", "*S-1-3-0:(OI)(CI)(IO)F")
	if err := VerifyPrivateFolder(folder); err != nil {
		t.Fatal(err)
	}

	// Nothing on the folder itself, but every file written there would be Everyone's to change.
	icacls(folder, "/grant", "*S-1-1-0:(OI)(IO)M")
	requireKeyFileError(t, VerifyPrivateFolder(folder), ErrUntrusted, "(S-1-1-0), on what is created in it")
	icacls(folder, "/remove", "*S-1-1-0")
	if err := VerifyPrivateFolder(folder); err != nil {
		t.Fatal(err)
	}

	icacls(parent, "/grant", "*S-1-1-0:M")
	requireKeyFileError(t, VerifyPrivateFolder(parent), ErrUntrusted, "(S-1-1-0)")
	requireKeyFileError(t, VerifyPrivateFolder(folder), ErrUntrusted, fmt.Sprintf("'%s' grants", parent))
}
