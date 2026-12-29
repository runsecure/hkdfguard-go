package filepersecret

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// age gives the folder a modification time long enough ago for a listing of it to be kept.
func age(t *testing.T, folder string) {
	t.Helper()
	past := time.Now().Add(-time.Minute)
	if err := os.Chtimes(folder, past, past); err != nil {
		t.Fatal(err)
	}
}

func TestMissesInAnUnchangedFolder_ListItOnce(t *testing.T) {
	f := newFixture(t)
	f.write("db-password", "one")
	c := f.newCache()
	age(t, c.folderPath)

	for i := range 50 {
		requireMissing(t, c, fmt.Sprintf("made-up-%d", i))
	}
	if c.listing.listed != 1 {
		t.Errorf("50 misses listed the folder %d times; want 1", c.listing.listed)
	}
	mustGet(t, c, "DB-PASSWORD", "one")
}

func TestAChangeToTheFolder_IsSeenAtTheNextLookup(t *testing.T) {
	f := newFixture(t)
	f.write("db-password", "one")
	c := f.newCache()
	age(t, c.folderPath)
	requireMissing(t, c, "api-key")

	f.write("api-key", "two")
	mustGet(t, c, "api-key", "two")

	// A folder changed within the clock's resolution of its listing isn't kept as listed.
	listed := c.listing.listed
	requireMissing(t, c, "made-up")
	if c.listing.listed == listed {
		t.Error("a folder only just changed wasn't listed again")
	}
}

func TestAnOldListing_IsReplaced(t *testing.T) {
	f := newFixture(t)
	f.write("db-password", "one")
	c := f.newCache()
	age(t, c.folderPath)
	requireMissing(t, c, "made-up")

	c.listing.at = c.listing.at.Add(-maxListingAge)
	requireMissing(t, c, "made-up")
	if c.listing.listed != 2 {
		t.Errorf("the folder was listed %d times; want 2", c.listing.listed)
	}
}
