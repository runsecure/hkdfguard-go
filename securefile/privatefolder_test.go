package securefile

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const uidWriter = 1000

// writerFiles is /home/ci/out, the writer's from /home/ci down, and /tmp, root's and sticky.
func writerFiles() *fakeFileSystem {
	return newFileSystem().dir("/").dir("/home").dir("/home/ci", owned{owner: uidWriter, group: uidWriter}).
		dir("/home/ci/out", owned{owner: uidWriter, group: uidWriter}).
		dir("/tmp", owned{mode: 0o1777}).dir("/tmp/out", owned{owner: uidWriter, group: uidWriter})
}

func TestVerifyPrivateFolder_AcceptsAFolderOnlyTheWriterAndRootCanChange(t *testing.T) {
	files := writerFiles().link("/work", "/home/ci", 0)
	for _, folder := range []string{"/home/ci/out", "/home", "/tmp/out", "/work/out"} {
		if err := verifyPrivateFolder(folder, uidWriter, files.getStatus, files.readLink); err != nil {
			t.Errorf("%s: %v", folder, err)
		}
	}
}

func TestVerifyPrivateFolder_RefusesAFolderSomeoneElseCouldChange(t *testing.T) {
	const other = 1001
	writable := func(path string, mode uint32) *fakeFileSystem {
		return writerFiles().dir(path, owned{owner: uidWriter, group: uidWriter, mode: mode})
	}
	granted := writerFiles()
	status := granted.entries["/home/ci/out"]
	status.aclWriters = []aclWriter{{id: other}}
	granted.entries["/home/ci/out"] = status

	for name, test := range map[string]struct {
		files  *fakeFileSystem
		folder string
		why    string
	}{
		"another's folder":           {writerFiles().dir("/home/ci/out", owned{owner: other}), "/home/ci/out", "owned by uid 1001"},
		"writable by its group":      {writable("/home/ci/out", 0o775), "/home/ci/out", "writable by group"},
		"writable by all":            {writable("/home/ci/out", 0o757), "/home/ci/out", "writable by every user"},
		"sticky, but where files go": {writerFiles(), "/tmp", "writable by every user"},
		"an ACL grant":               {granted, "/home/ci/out", "access ACL lets uid 1001"},
		"under another's folder":     {writerFiles().dir("/home/ci", owned{owner: other}), "/home/ci/out", "'/home/ci' is owned by uid 1001"},
		"under a shared folder":      {writable("/home/ci", 0o775), "/home/ci/out", "'/home/ci' is writable by group"},
		"under a user's sticky one":  {writable("/home/ci", 0o1777), "/home/ci/out", "'/home/ci' is writable by every user"},
		"a link itself":              {writerFiles().link("/home/ci/link", "/home/ci/out", uidWriter), "/home/ci/link", "symbolic link"},
		"through another's link":     {writerFiles().link("/tmp/link", "/home/ci", other), "/tmp/link/out", "symbolic link owned by uid 1001"},
		"a file":                     {writerFiles().file("/home/ci/file", owned{owner: uidWriter}), "/home/ci/file", "not a directory"},
	} {
		t.Run(name, func(t *testing.T) {
			err := verifyPrivateFolder(test.folder, uidWriter, test.files.getStatus, test.files.readLink)
			requireKeyFileError(t, err, ErrUntrusted, test.why)
		})
	}

	files := writerFiles()
	requireKeyFileError(t, verifyPrivateFolder("/home/ci/none", uidWriter, files.getStatus, files.readLink), fs.ErrNotExist)
}

func TestVerifyPrivateFolder_OnRealFolders(t *testing.T) {
	folder := t.TempDir()
	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPrivateFolder(folder); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPrivateFolder(filepath.Join(folder, "none")); err == nil {
		t.Error("a missing folder passed")
	}
	link := filepath.Join(folder, "link")
	if err := os.Symlink(folder, link); err != nil {
		t.Skip(err)
	}
	if err := VerifyPrivateFolder(link); err == nil {
		t.Error("a link passed")
	}
}

// <folder>/link/../out is <folder>/out as text, but the link's target's sibling to the system.
func TestVerifyPrivateFolder_RefusesDotDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows itself removes .. as text")
	}
	folder := t.TempDir()
	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"out", "..out"} {
		if err := os.Mkdir(filepath.Join(folder, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPrivateFolder(filepath.Join(folder, name)); err != nil {
			t.Error(err)
		}
	}
	if err := os.Symlink("/usr/bin", filepath.Join(folder, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{folder + "/link/../out", folder + "/out/..", "..", "../out"} {
		if err := VerifyPrivateFolder(path); err == nil || !strings.Contains(err.Error(), "holds '..'") {
			t.Errorf("%s: %v", path, err)
		}
	}
}
