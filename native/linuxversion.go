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
// From 0.9.5 on, libhkdfguard.so.1 states its version in an ELF note, read from the file itself before
// it is loaded (elfReadVersionNote). So the version is the loaded file's own, however it was installed:
// by a package, from the container overlay image, or from the standalone tarball. It is the file's
// word about itself, not proof - whoever could write the note could write anything. The path checks are
// what stop anyone but root from replacing the file.
//
// An older library has no note, and its version is the package manager's record: dpkg's status file,
// which is root's, like the library; or, where dpkg has no record of it, rpm, asked which installed
// package owns the file (/usr/bin/rpm, run only if it passes the same path checks, with an environment
// of its own). A library with neither a note nor an installed record has no version that can be
// established, and is refused. So is one without a note whose package is recorded at 0.9.5 or later:
// that release's file has one, so this file is not the package's.

const (
	// linuxPackageName is the Debian package that installs the library.
	linuxPackageName = "libhkdfguard1"

	// linuxPackageStatusPath is dpkg's record of every package and its installed version.
	linuxPackageStatusPath = "/var/lib/dpkg/status"

	// linuxPackageStatusLimit bounds how much of that file is read. A desktop install's is a few
	// megabytes.
	linuxPackageStatusLimit = 256 << 20

	// linuxRPMPath is rpm, asked which package owns the library where dpkg has no record of it.
	linuxRPMPath = "/usr/bin/rpm"

	// linuxRPMQueryFormat is what rpm prints for each package that owns a file: its name and
	// version (without the release), one per line.
	linuxRPMQueryFormat = "%{NAME} %{VERSION}\n"
)

// linuxRPMPackageNames are the RPM packages that install the library: Fedora-family
// distributions' hkdfguard-libs, and SUSE's libhkdfguard1 (named after the SONAME).
var linuxRPMPackageNames = []string{"hkdfguard-libs", linuxPackageName}

// linuxRPMOwnerVersion reads what `rpm --query --file --queryformat linuxRPMQueryFormat` printed for
// the library: the version of the one package that owns it, when that is one of names. Several
// owners, another package, or anything that isn't "name version" is no version.
func linuxRPMOwnerVersion(output string, names []string) (string, bool) {
	lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
	if len(lines) != 1 {
		return "", false
	}
	fields := strings.Fields(lines[0])
	if len(fields) != 2 || !slices.Contains(names, fields[0]) {
		return "", false
	}
	return fields[1], true
}

// linuxMinimumLibraryVersion is the oldest Linux native library release this package loads
// (major, minor, patch): 0.9.4, the first with native encrypt and decrypt, wrapped-key sessions and
// the current wrapped-payload format. A release that fixes a security issue raises it, so a host
// still carrying an older package is refused rather than used. A development build that reports
// 0.9.4 but lacks wrapped keys is told apart by its exports (Capabilities).
var linuxMinimumLibraryVersion = [3]uint16{0, 9, 4}

// linuxFirstVersionWithNote is the first release whose library states its own version.
var linuxFirstVersionWithNote = [3]uint16{0, 9, 5}

// linuxRequireStatedVersion refuses the library at path unless text, the version its own note states, is
// linuxMinimumLibraryVersion or later.
func linuxRequireStatedVersion(path, text string) error {
	minimum := linuxMinimumLibraryVersion
	version, prerelease, ok := linuxParseStatedVersion(text)
	if !ok {
		return untrusted("'%s' states a version this package can't read, %q (expected major.minor.patch), so it can't be shown to be version %d.%d.%d or later.",
			path, text, minimum[0], minimum[1], minimum[2])
	}
	if linuxIsOlder(version, prerelease, minimum) {
		return untrusted("'%s' is HkdfGuard native library version %s, older than the minimum this package accepts (%d.%d.%d); install a current release.",
			path, text, minimum[0], minimum[1], minimum[2])
	}
	return nil
}

// linuxIsOlder reports whether version sorts before other: a pre-release sorts before the release it names.
func linuxIsOlder(version [3]uint16, prerelease bool, other [3]uint16) bool {
	order := slices.Compare(version[:], other[:])
	return order < 0 || (order == 0 && prerelease)
}

// linuxParseStatedVersion reads the version in the library's note, as Cargo writes it: major.minor.patch
// and optionally "-" and a pre-release. Unlike a package's version (linuxParsePackageVersion), it has no
// epoch or revision, and "-" starts a pre-release. Anything else is not a version.
func linuxParseStatedVersion(text string) (version [3]uint16, prerelease, ok bool) {
	numbers, suffix, prerelease := strings.Cut(text, "-")
	if prerelease && (suffix == "" || strings.Trim(suffix, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.-") != "") {
		return [3]uint16{}, false, false
	}
	parts := strings.Split(numbers, ".")
	if len(parts) != len(version) {
		return [3]uint16{}, false, false
	}
	for i, part := range parts {
		// ParseUint takes digits alone: no sign, and no underscores in base 10.
		value, err := strconv.ParseUint(part, 10, 16)
		if err != nil {
			return [3]uint16{}, false, false
		}
		version[i] = uint16(value)
	}
	return version, prerelease, true
}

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

// linuxRequireMinimumVersion refuses the library at path, which has no version note, unless status - the contents of dpkg's
// status file - records the libhkdfguard1 package as installed for architecture at
// linuxMinimumLibraryVersion or later.
func linuxRequireMinimumVersion(path, architecture string, status []byte) error {
	text, found := linuxInstalledPackageVersion(status, linuxPackageName, architecture)
	return linuxRequirePackageVersion(path, architecture, text, found)
}

// linuxRequirePackageVersion refuses the library at path, which has no version note, unless found, and
// text - its installed package's version, from dpkg or rpm - is linuxMinimumLibraryVersion or later, and
// before linuxFirstVersionWithNote.
func linuxRequirePackageVersion(path, architecture, text string, found bool) error {
	minimum := linuxMinimumLibraryVersion
	if !found {
		return untrusted("'%s' doesn't state its version, as the library does from %d.%d.%d on, and neither dpkg nor rpm records it as installed by the %s package for %s (hkdfguard-libs on Fedora-family RPM distributions), so its version can't be established; this package accepts only version %d.%d.%d or later. Install a current %s package, or the library from a current release's overlay image or tarball.",
			path, linuxFirstVersionWithNote[0], linuxFirstVersionWithNote[1], linuxFirstVersionWithNote[2], linuxPackageName, architecture, minimum[0], minimum[1], minimum[2], linuxPackageName)
	}
	version, prerelease, ok := linuxParsePackageVersion(text)
	if !ok {
		return untrusted("The installed %s package's version, '%s', is not one this package can read (expected major.minor.patch), so '%s' can't be shown to be version %d.%d.%d or later.",
			linuxPackageName, text, path, minimum[0], minimum[1], minimum[2])
	}
	if linuxIsOlder(version, prerelease, minimum) {
		return untrusted("'%s' is HkdfGuard native library version %s (the installed %s package), older than the minimum this package accepts (%d.%d.%d); install a current release.",
			path, text, linuxPackageName, minimum[0], minimum[1], minimum[2])
	}
	if first := linuxFirstVersionWithNote; !linuxIsOlder(version, prerelease, first) {
		return untrusted("The installed %s package is version %s, but '%s' doesn't state its version, as the library does from %d.%d.%d on: "+
			"the file is not that package's, and may be older. Reinstall the package.",
			linuxPackageName, text, path, first[0], first[1], first[2])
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
