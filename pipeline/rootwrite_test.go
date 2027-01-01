package pipeline

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache/filepersecret"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// outside is a file and a folder outside the folder a test writes to, which no write may change.
type outside struct {
	file, folder, contents string
}

func newOutside(t *testing.T) outside {
	t.Helper()
	dir := t.TempDir()
	o := outside{file: filepath.Join(dir, "target.txt"), folder: filepath.Join(dir, "folder"), contents: "must not change"}
	if err := os.WriteFile(o.file, []byte(o.contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(o.folder, 0o700); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o outside) requireUnchanged(t *testing.T) {
	t.Helper()
	if got, err := os.ReadFile(o.file); err != nil || string(got) != o.contents {
		t.Errorf("the file outside the folder is now %q, %v", got, err)
	}
	if entries, err := os.ReadDir(o.folder); err != nil || len(entries) != 0 {
		t.Errorf("the folder outside now holds %v, %v", entries, err)
	}
}

// plantFileLink makes name in folder a symbolic link to target, or skips the test where this account
// can't make one (Windows without Developer Mode or the privilege).
func plantFileLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("can't create a symbolic link here: %v", err)
	}
}

// plantFolderLink makes link a link to the folder target: a junction on Windows, which any account
// can make, and a symbolic link elsewhere.
func plantFolderLink(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Skipf("can't create a junction here: %v: %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func requireOnlyFiles(t *testing.T, folder string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("the folder holds %v; want %v (no temporary file left behind)", names, want)
	}
}

func TestAFolderOthersCanWrite_OrALink_IsRefused_AndNothingIsWritten(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "secrets")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	link := folder + "-link"
	if err := os.Symlink(folder, link); err != nil {
		t.Skip(err)
	}
	refused := []string{link}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(folder, 0o777); err != nil {
			t.Fatal(err)
		}
		refused = append(refused, folder)
	}
	w := pulledWriter(map[string]string{"item": "encrypted"})
	for _, path := range refused {
		if err := w.WriteProtectedSecretFiles(path); !errors.Is(err, securefile.ErrUntrusted) {
			t.Errorf("%s: got %v", path, err)
		}
		if err := w.WriteJSONSecrets(filepath.Join(path, "secrets.json")); !errors.Is(err, securefile.ErrUntrusted) {
			t.Errorf("%s: got %v", path, err)
		}
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
		t.Errorf("the folder holds %v, %v", entries, err)
	}
}

// The temporary file's name must fit wherever the final one does: a run that failed on a long name
// would leave the files after it as they were.
func TestTheLongestFileName_IsWritten_AndReplaced(t *testing.T) {
	long := strings.Repeat("n", 255)
	if !filepersecret.IsValidName(long) {
		t.Fatal("the cache can't read a 255-character name")
	}
	folder := t.TempDir()
	for _, value := range []string{"first", "second"} {
		w := pulledWriter(map[string]string{"a": value, long: value, "z": value})
		if err := w.WriteProtectedSecretFiles(folder); err != nil {
			t.Fatal(err)
		}
		requireOnlyFiles(t, folder, "a", long, "z")
		if got, err := os.ReadFile(filepath.Join(folder, long)); err != nil || string(got) != value {
			t.Errorf("got %q, %v; want %q", got, err, value)
		}
	}

	folder = t.TempDir()
	if err := pulledWriter(map[string]string{long: "new"}).WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false)); err != nil {
		t.Fatal(err)
	}
	requireOnlyFiles(t, folder, long)
	if err := pulledWriter(map[string]string{"x": "json"}).WriteJSONSecrets(filepath.Join(folder, long)); err != nil {
		t.Fatal(err)
	}
	requireOnlyFiles(t, folder, long)
}

func TestWriteProtectedSecretFiles_ReplacesALinkToAFileOutside_RatherThanWritingThroughIt(t *testing.T) {
	o := newOutside(t)
	folder := t.TempDir()
	plantFileLink(t, o.file, filepath.Join(folder, "item"))

	if err := pulledWriter(map[string]string{"item": "encrypted"}).WriteProtectedSecretFiles(folder); err != nil {
		t.Fatal(err)
	}

	o.requireUnchanged(t)
	info, err := os.Lstat(filepath.Join(folder, "item"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the link wasn't replaced by a file: %v, %v", info, err)
	}
	if got, _ := os.ReadFile(filepath.Join(folder, "item")); string(got) != "encrypted" {
		t.Errorf("item = %q", got)
	}
}

func TestWriteProtectedSecretFiles_NeverWritesThroughALinkToAFolderOutside(t *testing.T) {
	o := newOutside(t)
	folder := t.TempDir()
	plantFolderLink(t, o.folder, filepath.Join(folder, "item"))

	// Whether the write fails (a folder is in the way) or replaces the link, nothing outside changes.
	_ = pulledWriter(map[string]string{"item": "encrypted"}).WriteProtectedSecretFiles(folder)
	o.requireUnchanged(t)
}

func TestWriteJSONSecrets_ReplacesALinkToAFileOutside_RatherThanWritingThroughIt(t *testing.T) {
	o := newOutside(t)
	folder := t.TempDir()
	path := filepath.Join(folder, "secrets.json")
	plantFileLink(t, o.file, path)

	if err := pulledWriter(map[string]string{"item": "encrypted"}).WriteJSONSecrets(path); err != nil {
		t.Fatal(err)
	}

	o.requireUnchanged(t)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the link wasn't replaced by a file: %v, %v", info, err)
	}
}

func TestWrites_ReplaceAnExistingFile_LeavingNoTemporaryFile(t *testing.T) {
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "item"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := pulledWriter(map[string]string{"item": "new", "other": "value"})
	if err := w.WriteProtectedSecretFiles(folder); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteJSONSecrets(filepath.Join(folder, "secrets.json")); err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(filepath.Join(folder, "item")); string(got) != "new" {
		t.Errorf("item = %q", got)
	}
	requireOnlyFiles(t, folder, "item", "other", "secrets.json")
}

func TestWrites_KeepAReplacedFilesPermissionBits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits beyond read-only.")
	}
	folder := t.TempDir()
	path := filepath.Join(folder, "item")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := pulledWriter(map[string]string{"item": "new"}).WriteProtectedSecretFiles(folder); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, %v; want 0640 kept", info.Mode().Perm(), err)
	}
}

// A replaced file's permission bits are kept, less group and other write: a world-writable file
// would let anyone swap its ciphertext.
func TestWrites_NeverKeepGroupOrOtherWrite_FromAReplacedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits beyond read-only.")
	}
	for kept, want := range map[os.FileMode]os.FileMode{0o666: 0o644, 0o662: 0o640, 0o620: 0o600, 0o644: 0o644} {
		folder := t.TempDir()
		path := filepath.Join(folder, "item")
		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, kept); err != nil {
			t.Fatal(err)
		}
		if err := pulledWriter(map[string]string{"item": "new"}).WriteProtectedSecretFiles(folder); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%v: mode %v, %v; want %v", kept, info.Mode().Perm(), err, want)
		}
	}
}

func TestWrites_AFailedWrite_LeavesThePreviousFileWhole(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "item")
	if err := os.WriteFile(path, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A folder named as the temporary file would be makes no failure; a read-only folder does, on
	// Unix. On Windows a folder in the way of the final rename does.
	if runtime.GOOS == "windows" {
		blocked := filepath.Join(folder, "blocked")
		if err := os.Mkdir(blocked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := pulledWriter(map[string]string{"blocked": "x", "item": "new"}).WriteProtectedSecretFiles(folder); err == nil {
			t.Fatal("writing over a folder succeeded")
		}
		requireOnlyFiles(t, folder, "blocked", "item")
		if got, _ := os.ReadFile(path); string(got) != "previous" {
			t.Errorf("item = %q; the failed write touched it", got)
		}
		return
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })
	if err := pulledWriter(map[string]string{"item": "new"}).WriteProtectedSecretFiles(folder); err == nil {
		t.Fatal("writing into a read-only folder succeeded")
	}
	if got, _ := os.ReadFile(path); string(got) != "previous" {
		t.Errorf("item = %q; the failed write touched it", got)
	}
}

func TestWithoutReplace_AFileThatAppearsAfterTheCheck_IsNotReplaced_AndNoTemporaryFileIsLeft(t *testing.T) {
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := requireAbsent(root, folder, []string{"item"}); err != nil {
		t.Fatal(err)
	}
	// Another run puts its file there between the check and the write.
	if err := os.WriteFile(filepath.Join(folder, "item"), []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}

	err = writeInRoot(root, "item", []byte("ours"), false)

	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error = %v, want fs.ErrExist", err)
	}
	if contents, _ := os.ReadFile(filepath.Join(folder, "item")); string(contents) != "theirs" {
		t.Errorf("item holds %q", contents)
	}
	if entries, _ := os.ReadDir(folder); len(entries) != 1 {
		t.Errorf("the folder holds %v; want item alone", entries)
	}
}

func TestWithoutReplace_APlantedLinkAtTheName_IsNotReplacedNorWrittenThrough(t *testing.T) {
	o := newOutside(t)
	folder := t.TempDir()
	plantFileLink(t, o.file, filepath.Join(folder, "item"))
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := writeInRoot(root, "item", []byte("ours"), false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("error = %v, want fs.ErrExist", err)
	}
	o.requireUnchanged(t)
}

// The folder's path is checked before anything is made on it: a folder others can write, or a link in
// it, gets no new folder, here or wherever the link points.
func TestAFolderUnderOneOthersCanWrite_IsNotMade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX modes")
	}
	shared, outside := filepath.Join(t.TempDir(), "shared"), t.TempDir()
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(shared, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	w := pulledWriter(map[string]string{"item": "encrypted"})
	for _, folder := range []string{filepath.Join(shared, "link", "a", "b"), filepath.Join(shared, "a", "b")} {
		if err := w.WriteProtectedSecretFiles(folder); !errors.Is(err, securefile.ErrUntrusted) {
			t.Errorf("%s: got %v", folder, err)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("the link's target holds %v, %v", entries, err)
	}
	if entries, err := os.ReadDir(shared); err != nil || len(entries) != 1 {
		t.Errorf("the shared folder holds %v, %v", entries, err)
	}
}
