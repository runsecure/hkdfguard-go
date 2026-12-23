//go:build linux

package native

import (
	"os"
	"path/filepath"
	"testing"
)

// linuxRPMVersion against the real rpm, on an RPM host: a file glibc owns stands in for the
// library, since the library's package isn't installed here.
func TestLinuxRPMVersion_ReadsTheOwningPackagesVersion(t *testing.T) {
	if _, err := os.Stat(linuxRPMPath); err != nil {
		t.Skipf("no rpm at %s", linuxRPMPath)
	}
	owned := ""
	for _, candidate := range []string{"/usr/lib64/libc.so.6", "/usr/lib/libc.so.6", "/lib64/libc.so.6"} {
		if _, err := os.Stat(candidate); err == nil {
			owned = candidate
			break
		}
	}
	if owned == "" {
		t.Skip("no libc.so.6 to ask rpm about")
	}

	version, found, err := linuxRPMVersion(linuxRPMPath, []string{owned}, []string{"glibc"})
	if err != nil || !found || version == "" {
		t.Fatalf("%s: %q, %v, %v; want glibc's version", owned, version, found, err)
	}
	t.Logf("glibc %s owns %s", version, owned)

	// The library's own packages don't own it.
	if version, found, err := linuxRPMVersion(linuxRPMPath, []string{owned}, linuxRPMPackageNames); err != nil || found {
		t.Fatalf("%s as the library: %q, %v, %v; want no version", owned, version, found, err)
	}
	// A file no package owns, and one that doesn't exist.
	unowned := filepath.Join(t.TempDir(), "libhkdfguard.so.1")
	if err := os.WriteFile(unowned, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{unowned, "/usr/lib64/no-such-library.so.1"} {
		if version, found, err := linuxRPMVersion(linuxRPMPath, []string{path}, []string{"glibc"}); err != nil || found {
			t.Fatalf("%s: %q, %v, %v; want no version", path, version, found, err)
		}
	}
}

func TestLinuxRPMVersion_NoRPM_IsNoVersion(t *testing.T) {
	version, found, err := linuxRPMVersion("/usr/bin/no-such-rpm", []string{"/usr/lib64/libc.so.6"}, []string{"glibc"})
	if err != nil || found {
		t.Fatalf("%q, %v, %v; want no version and no error", version, found, err)
	}
}

func TestLinuxRPMVersion_AnRPMOutsideTheTrustedPaths_RefusesTheLoad(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, a fresh temp folder is root's and so trusted")
	}
	fake := filepath.Join(t.TempDir(), "rpm")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'glibc 9.9.9'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := linuxRPMVersion(fake, []string{"/usr/lib64/libc.so.6"}, []string{"glibc"}); err == nil {
		t.Fatal("an rpm in the user's own folder was run")
	}
}

func TestLimitedBuffer_KeepsAtMostItsLimit(t *testing.T) {
	var b limitedBuffer
	b.limit = 4
	if n, err := b.Write([]byte("abc")); n != 3 || err != nil || b.exceeded {
		t.Fatal(n, err, b.exceeded)
	}
	if n, err := b.Write([]byte("def")); n != 3 || err != nil || !b.exceeded || b.String() != "abcd" {
		t.Fatalf("%d %v %v %q", n, err, b.exceeded, b.String())
	}
}
