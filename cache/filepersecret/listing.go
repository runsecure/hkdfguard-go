package filepersecret

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// maxListingAge is how long a listing is used without listing the folder again, should the
	// folder's modification time not show a change.
	maxListingAge = 5 * time.Second

	// settledAfter is how long before a listing began the folder must last have changed for the
	// listing to be kept: a change made within the clock's resolution of the listing (2 seconds on
	// the coarsest filesystems) leaves the same modification time whether or not the listing saw it.
	settledAfter = 2 * time.Second
)

// folderListing is a folder's file names, kept while the folder is unchanged. A lookup of a name the
// folder doesn't hold is never cached, and a folder can hold thousands of files, so listing it for
// each one would let a caller that asks for made-up names keep the disk busy; the folder's own
// status, one call, says whether the names could have changed. The zero value is ready to use.
type folderListing struct {
	mu     sync.Mutex
	folder fs.FileInfo // as it was when listed; nil when no listing is kept
	at     time.Time
	byName map[string]listedName

	listed int // how many times the folder has been listed, for the tests
}

// listedName is the one entry with a name, ignoring ASCII case - or, when ambiguous, more than one.
type listedName struct {
	name      string
	ambiguous bool
}

// names is the entries of the folder at path that can be a secret's file, by name in lower case; none
// when there is no folder. The map isn't changed once returned.
func (l *folderListing) names(path string) (map[string]listedName, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	folder, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		l.folder, l.byName = nil, nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if l.folder != nil && os.SameFile(l.folder, folder) && l.folder.ModTime().Equal(folder.ModTime()) && now.Sub(l.at) < maxListingAge {
		return l.byName, nil
	}

	l.folder, l.byName = nil, nil
	byName, err := listNames(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	l.listed++
	// A modification time in the future, from a clock set back since, never settles: listed each time.
	if now.Sub(folder.ModTime()) >= settledAfter {
		l.folder, l.at, l.byName = folder, now, byName
	}
	return byName, nil
}

func listNames(path string) (map[string]listedName, error) {
	folder, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer folder.Close()
	entries, err := folder.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]listedName, len(entries))
	for _, entry := range entries {
		// Only a valid name is looked up, and a name that is one but for ASCII case is valid too. Valid
		// names are ASCII, so lower-casing one ignores ASCII case alone.
		if !IsValidName(entry) {
			continue
		}
		key := strings.ToLower(entry)
		_, taken := byName[key]
		byName[key] = listedName{name: entry, ambiguous: taken}
	}
	return byName, nil
}
