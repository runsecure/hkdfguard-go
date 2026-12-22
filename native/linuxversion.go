package native

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
)

// The Linux library's version floor (linuxpolicy.go, rule 6), kept free of system calls like the
// rest of the loader's decisions.
//
// Unlike the Windows and macOS libraries, libhkdfguard.so.1 carries no version of its own that
// this package can read: the file is installed under its SONAME, and no signature covers it. What
// records its version is the package manager, so the loader reads it from there - dpkg's status
// file, which is root's, like the library. A library dpkg has no installed record of (copied into
// place by hand, or installed by a package manager whose database this package can't read) has
// no version that can be established, and is refused.

const (
	// linuxPackageName is the Debian package that installs the library.
	linuxPackageName = "libhkdfguard1"

	// linuxPackageStatusPath is dpkg's record of every package and its installed version.
	linuxPackageStatusPath = "/var/lib/dpkg/status"

	// linuxPackageStatusLimit bounds how much of that file is read. A desktop install's is a few
	// megabytes.
	linuxPackageStatusLimit = 256 << 20
)

// linuxMinimumLibraryVersion is the oldest Linux native library release this package loads
// (major, minor, patch): 0.9.4, the first with native encrypt and decrypt, wrapped-key sessions and
// the current wrapped-payload format. A release that fixes a security issue raises it, so a host
// still carrying an older package is refused rather than used. A development build that reports
// 0.9.4 but lacks wrapped keys is told apart by its exports (Capabilities).
var linuxMinimumLibraryVersion = [3]uint16{0, 9, 4}

// linuxPackageArchitecture is dpkg's name for the architecture of a goarch process, which is the
// architecture of the library it can load.
func linuxPackageArchitecture(goarch string) string {
	switch goarch {
	case "amd64", "arm64":
		return goarch
	default:
		return ""
	}
}

// linuxRequireMinimumVersion refuses the library at path unless status - the contents of dpkg's
// status file - records the libhkdfguard1 package as installed for architecture at
// linuxMinimumLibraryVersion or later.
func linuxRequireMinimumVersion(path, architecture string, status []byte) error {
	minimum := linuxMinimumLibraryVersion
	text, found := linuxInstalledPackageVersion(status, linuxPackageName, architecture)
	if !found {
		return untrusted("'%s' exists, but dpkg records no installed %s package for %s, so its version can't be established; this package accepts only version %d.%d.%d or later. Install the %s package.",
			path, linuxPackageName, architecture, minimum[0], minimum[1], minimum[2], linuxPackageName)
	}
	version, prerelease, ok := linuxParsePackageVersion(text)
	if !ok {
		return untrusted("The installed %s package's version, '%s', is not one this package can read (expected major.minor.patch), so '%s' can't be shown to be version %d.%d.%d or later.",
			linuxPackageName, text, path, minimum[0], minimum[1], minimum[2])
	}
	// A pre-release (1.0.0~rc1) sorts before the release it names.
	if order := slices.Compare(version[:], minimum[:]); order < 0 || (order == 0 && prerelease) {
		return untrusted("'%s' is HkdfGuard native library version %s (the installed %s package), older than the minimum this package accepts (%d.%d.%d); install a current release.",
			path, text, linuxPackageName, minimum[0], minimum[1], minimum[2])
	}
	return nil
}

// linuxInstalledPackageVersion finds, in the contents of dpkg's status file, the Version of the
// named package's stanza for architecture, if that stanza says the package is installed.
// dpkg's Status is "want flag state": only the error flag (ok, not reinstreq) and the state
// (installed: not half-unpacked, not removed with its configuration left behind) say what is on
// disk. The selection (install, hold, deinstall, purge) is only what apt is to do next - a held
// package is as installed as any other - so it is not checked.
func linuxInstalledPackageVersion(status []byte, name, architecture string) (string, bool) {
	if name == "" || architecture == "" {
		return "", false
	}
	// Stanzas are separated by blank lines; a field is "Name: value" at the start of a line, and a
	// line that starts with a space or tab continues the field above it.
	status = bytes.ReplaceAll(status, []byte("\r\n"), []byte("\n"))
	for _, stanza := range bytes.Split(status, []byte("\n\n")) {
		fields := map[string]string{}
		for _, line := range strings.Split(string(stanza), "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			if _, repeated := fields[key]; repeated {
				// dpkg never writes a field twice; a stanza that does can't be trusted to mean
				// what its first, or its last, copy says.
				fields = nil
				break
			}
			fields[key] = strings.TrimSpace(value)
		}
		if fields["Package"] != name || fields["Architecture"] != architecture {
			continue
		}
		state := strings.Fields(fields["Status"])
		if len(state) != 3 || state[1] != "ok" || state[2] != "installed" || fields["Version"] == "" {
			return "", false
		}
		return fields["Version"], true
	}
	return "", false
}

// linuxParsePackageVersion reads major.minor.patch from a Debian package version
// ([epoch:]upstream[-revision]). prerelease is true when the upstream version continues with '~',
// which sorts before the plain version (0.9.2~rc1 is older than 0.9.2). Anything else after the
// patch number (+build, a fourth field) is at or after it and is ignored.
func linuxParsePackageVersion(text string) (version [3]uint16, prerelease, ok bool) {
	if _, afterEpoch, hasEpoch := strings.Cut(text, ":"); hasEpoch {
		text = afterEpoch
	}
	if i := strings.LastIndex(text, "-"); i >= 0 {
		text = text[:i]
	}

	rest := text
	for i := range version {
		digits := 0
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		value, err := strconv.ParseUint(rest[:digits], 10, 16)
		if err != nil {
			return [3]uint16{}, false, false
		}
		version[i] = uint16(value)
		rest = rest[digits:]
		if i < len(version)-1 {
			if !strings.HasPrefix(rest, ".") {
				return [3]uint16{}, false, false
			}
			rest = rest[1:]
		}
	}
	return version, strings.HasPrefix(rest, "~"), true
}
