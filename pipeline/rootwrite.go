package pipeline

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/runsecure/hkdfguard-go/securefile"
)

// openFolderRoot creates folder if it doesn't exist and opens it as an os.Root, so every file
// written through it stays inside it. It refuses a folder anyone but this user and root could change,
// or swap for another (securefile.VerifyPrivateFolder): whoever could would replace what is written.
func openFolderRoot(folder string) (*os.Root, error) {
	if err := os.MkdirAll(folder, folderMode); err != nil {
		return nil, err
	}
	if err := securefile.VerifyPrivateFolder(folder); err != nil {
		return nil, err
	}
	return os.OpenRoot(folder)
}

// requireAbsent fails, naming them, when any of fileNames is already an entry of root's folder,
// ignoring ASCII case.
func requireAbsent(root *os.Root, folder string, fileNames []string) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return err
	}
	present := make(map[string]string, len(entries))
	for _, entry := range entries {
		present[asciiLower(entry.Name())] = entry.Name()
	}
	var found []string
	for _, name := range fileNames {
		if existing, ok := present[asciiLower(name)]; ok {
			found = append(found, existing)
		}
	}
	if len(found) > 0 {
		return &fs.PathError{Op: "write", Path: folder,
			Err: fmt.Errorf("%w: nothing was written, since the folder already holds %s", fs.ErrExist, strings.Join(found, ", "))}
	}
	return nil
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// writeInRoot writes data as the file name in root, atomically: to a new temporary file beside it,
// flushed to disk, then renamed over name - or, when replace is false, linked to name, which fails
// if anything is there (see placeNew).
//
// Going through root, neither file can be reached by a path leading outside root's folder, whatever
// symbolic links, junctions or mount points have been planted in it; and the rename replaces the
// entry at name - a planted link included - rather than writing through it to what it points at. A
// process that stops part-way leaves the previous file whole, plus at most a temporary file, whose
// name starts with '.' so no secret file name can be it.
//
// The file is new, so it keeps none of a replaced file's owner or ACL: it is given the replaced
// regular file's permission bits less group and other write, or fileMode less the umask, and inherits the folder's ACL where
// the platform has them.
func writeInRoot(root *os.Root, name string, data []byte, replace bool) (err error) {
	mode := os.FileMode(fileMode)
	if !replace {
		// Nothing to keep the permissions of.
	} else if existing, statErr := root.Lstat(name); statErr == nil && existing.Mode().IsRegular() {
		// Never writable by its group or others, whatever the replaced file allowed: anyone could
		// otherwise put their own ciphertext in its place.
		mode = existing.Mode().Perm() &^ 0o022
	} else if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return statErr
	}

	temporary, err := temporaryName()
	if err != nil {
		return err
	}
	file, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = file.Close()
			_ = root.Remove(temporary)
		}
	}()

	if _, err = file.Write(data); err != nil {
		return err
	}
	// A replaced file's permissions are kept exactly, whatever the umask took from them at creation.
	if mode != fileMode {
		if err = file.Chmod(mode); err != nil {
			return err
		}
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if replace {
		return root.Rename(temporary, name)
	}
	return placeNew(root, temporary, name, data, mode)
}

// placeNew puts the written temporary file at name without replacing anything there: a hard link,
// which fails if name exists, then the temporary name removed. Where the filesystem has no hard
// links, name is created exclusively and written instead. The temporary file is always removed.
func placeNew(root *os.Root, temporary, name string, data []byte, mode os.FileMode) (err error) {
	defer func() {
		if removeErr := root.Remove(temporary); err == nil && removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			err = removeErr
		}
	}()
	linkErr := root.Link(temporary, name)
	switch {
	case linkErr == nil:
		return nil
	case errors.Is(linkErr, fs.ErrExist):
		return fmt.Errorf("%s was not replaced: %w", name, linkErr)
	}
	// No hard links here: an exclusive create refuses an existing name just the same.
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s was not replaced: %w", name, err)
		}
		return fmt.Errorf("%w (and linking it failed: %v)", err, linkErr)
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = root.Remove(name)
	}
	return err
}

// temporaryName is a name that no other writer and no secret's file has: '.' and 32 random hex
// digits. It isn't built from the final file's name: at up to 255 characters, the longest a file name
// may be, that would leave no room for the rest, and the write would fail partway through a run.
func temporaryName() (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return "." + hex.EncodeToString(random) + ".tmp", nil
}
