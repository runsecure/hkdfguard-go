package native

import (
	"strings"
	"testing"
)

const linuxTestLibrary = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1"

// A dpkg status file holding other packages around one libhkdfguard1 stanza.
func dpkgStatus(stanza string) []byte {
	return []byte(`Package: libc6
Status: install ok installed
Priority: optional
Architecture: amd64
Multi-Arch: same
Version: 2.39-0ubuntu8.4
Description: GNU C Library: Shared libraries
 Contains the standard libraries that are used by nearly all programs on
 the system.
 Package: libhkdfguard1
 Version: 9.9.9

` + stanza + `

Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.3.dfsg-3.1ubuntu2.1
`)
}

func hkdfguardStanza(status, architecture, version string) string {
	return "Package: libhkdfguard1\nStatus: " + status + "\nPriority: optional\nSection: libs\nArchitecture: " + architecture +
		"\nMulti-Arch: same\nVersion: " + version + "\nDescription: HkdfGuard native KMS library"
}

func TestLinuxTheMinimumVersion_IsZeroNineFour(t *testing.T) {
	if linuxMinimumLibraryVersion != [3]uint16{0, 9, 4} {
		t.Errorf("minimum is %v, want 0.9.4", linuxMinimumLibraryVersion)
	}
}

func TestLinuxRequireMinimumVersion_AcceptsReleasesFromTheMinimum_ThatHaveNoNote(t *testing.T) {
	for _, version := range []string{"0.9.4", "0.9.4-1", "0.9.4-1ubuntu1~24.04", "1:0.9.4-1", "0.9.4+build.7-1", "0.9.4.1", "0.9.5~rc1"} {
		status := dpkgStatus(hkdfguardStanza("install ok installed", "amd64", version))
		if err := linuxRequireMinimumVersion(linuxTestLibrary, "amd64", status); err != nil {
			t.Errorf("%s: %v", version, err)
		}
	}
}

// apt-mark hold changes only the selection, the first word of Status: the package is still installed.
func TestLinuxRequireMinimumVersion_AcceptsAnInstalledPackageWhateverItsSelection(t *testing.T) {
	for _, status := range []string{"install ok installed", "hold ok installed", "deinstall ok installed", "purge ok installed", "unknown ok installed"} {
		if err := linuxRequireMinimumVersion(linuxTestLibrary, "amd64", dpkgStatus(hkdfguardStanza(status, "amd64", "0.9.4-1"))); err != nil {
			t.Errorf("%q: %v", status, err)
		}
	}
	// ...but a held package older than the minimum is refused like any other.
	requireUntrusted(t, linuxRequireMinimumVersion(linuxTestLibrary, "amd64", dpkgStatus(hkdfguardStanza("hold ok installed", "amd64", "0.9.3-1"))),
		"older than the minimum")
}

// From 0.9.5 on, the package's file has a version note: one without isn't the package's.
func TestLinuxRequireMinimumVersion_WithoutANote_RefusesAPackageWhoseFileWouldHaveOne(t *testing.T) {
	for _, version := range []string{"0.9.5", "0.9.5-1", "0.9.5-1~ubuntu24.04.1", "0.9.10", "0.10.0-1", "1.0.0", "1:0.9.5-1"} {
		status := dpkgStatus(hkdfguardStanza("install ok installed", "amd64", version))
		requireUntrusted(t, linuxRequireMinimumVersion(linuxTestLibrary, "amd64", status), "not that package's", version, linuxTestLibrary)
	}
}

func TestLinuxRequireStatedVersion(t *testing.T) {
	for _, version := range []string{"0.9.4", "0.9.5", "0.9.5-rc.1", "0.9.10", "0.10.0", "1.0.0", "1.0.0-alpha-2", "65535.65535.65535"} {
		if err := linuxRequireStatedVersion(linuxTestLibrary, version); err != nil {
			t.Errorf("%s: %v", version, err)
		}
	}
	for _, version := range []string{"0.9.3", "0.9.4-rc.1", "0.8.65535", "0.0.0"} {
		requireUntrusted(t, linuxRequireStatedVersion(linuxTestLibrary, version), "older than the minimum", "0.9.4", version, linuxTestLibrary)
	}
	for _, version := range []string{"", "0.9", "0.9.5.1", "v0.9.5", "0.9.5-", "0.9.5~rc1", "0.9.5 ", "0.9.5\x00", "1:0.9.5", "+1.0.0", "1.0.65536", "1..0", "1.0.0-a\nb"} {
		requireUntrusted(t, linuxRequireStatedVersion(linuxTestLibrary, version), "can't read", linuxTestLibrary)
	}
}

func TestLinuxRequireMinimumVersion_RefusesAnOlderPackage(t *testing.T) {
	for _, version := range []string{"0.9.3", "0.9.3-9", "0.9.2", "0.9.1", "0.9.0", "0.8.65535", "0.0.0", "0.9.4~rc1", "0.9.4~rc1-1", "9:0.9.3-1"} {
		status := dpkgStatus(hkdfguardStanza("install ok installed", "amd64", version))
		requireUntrusted(t, linuxRequireMinimumVersion(linuxTestLibrary, "amd64", status), "older than the minimum", "0.9.4", version, linuxTestLibrary)
	}
}

func TestLinuxRequireMinimumVersion_RefusesAVersionItCannotRead(t *testing.T) {
	for _, version := range []string{"0.9", "0.9.", "v0.9.2", "0.9.x", "2024.65536.1", ".9.2", "-1", "0..2"} {
		status := dpkgStatus(hkdfguardStanza("install ok installed", "amd64", version))
		requireUntrusted(t, linuxRequireMinimumVersion(linuxTestLibrary, "amd64", status), "not one this package can read", linuxTestLibrary)
	}
}

func TestLinuxRequireMinimumVersion_RefusesALibraryDpkgHasNoInstalledRecordOf(t *testing.T) {
	cases := map[string][]byte{
		"no database":              nil,
		"no such package":          dpkgStatus("Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0"),
		"removed, config left":     dpkgStatus(hkdfguardStanza("deinstall ok config-files", "amd64", "1.0.0")),
		"half installed":           dpkgStatus(hkdfguardStanza("install ok half-installed", "amd64", "1.0.0")),
		"unpacked only":            dpkgStatus(hkdfguardStanza("install ok unpacked", "amd64", "1.0.0")),
		"reinstall required":       dpkgStatus(hkdfguardStanza("install reinstreq installed", "amd64", "1.0.0")),
		"held, reinstall required": dpkgStatus(hkdfguardStanza("hold reinstreq installed", "amd64", "1.0.0")),
		"held, half installed":     dpkgStatus(hkdfguardStanza("hold ok half-installed", "amd64", "1.0.0")),
		"held, config files only":  dpkgStatus(hkdfguardStanza("hold ok config-files", "amd64", "1.0.0")),
		"status missing a field":   dpkgStatus(hkdfguardStanza("ok installed", "amd64", "1.0.0")),
		"status with extra fields": dpkgStatus(hkdfguardStanza("hold ok installed extra", "amd64", "1.0.0")),
		"no status":                []byte("Package: libhkdfguard1\nArchitecture: amd64\nVersion: 1.0.0"),
		"another architecture":     dpkgStatus(hkdfguardStanza("install ok installed", "arm64", "1.0.0")),
		"no version":               dpkgStatus("Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64"),
		"a repeated version field": dpkgStatus(hkdfguardStanza("install ok installed", "amd64", "0.9.0") + "\nVersion: 1.0.0"),
		"only inside a description": []byte("Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.39\n" +
			"Description: text\n Package: libhkdfguard1\n Status: install ok installed\n Architecture: amd64\n Version: 1.0.0\n"),
	}
	for name, status := range cases {
		err := linuxRequireMinimumVersion(linuxTestLibrary, "amd64", status)
		requireUntrusted(t, err, "can't be established", linuxPackageName, linuxTestLibrary)
		if t.Failed() {
			t.Logf("case %q", name)
		}
	}
}

func TestLinuxInstalledPackageVersion_ReadsTheStanzaForTheProcessArchitecture(t *testing.T) {
	status := dpkgStatus(hkdfguardStanza("install ok installed", "arm64", "0.9.1") + "\n\n" + hkdfguardStanza("install ok installed", "amd64", "0.9.4-1"))

	if version, found := linuxInstalledPackageVersion(status, "libhkdfguard1", "amd64"); !found || version != "0.9.4-1" {
		t.Errorf("amd64: got %q, %v", version, found)
	}
	if version, found := linuxInstalledPackageVersion(status, "libhkdfguard1", "arm64"); !found || version != "0.9.1" {
		t.Errorf("arm64: got %q, %v", version, found)
	}
	if version, found := linuxInstalledPackageVersion(status, "zlib1g", "amd64"); !found || version != "1:1.3.dfsg-3.1ubuntu2.1" {
		t.Errorf("zlib1g: got %q, %v", version, found)
	}
	crlf := []byte(strings.ReplaceAll(string(status), "\n", "\r\n"))
	if version, found := linuxInstalledPackageVersion(crlf, "libhkdfguard1", "amd64"); !found || version != "0.9.4-1" {
		t.Errorf("CRLF: got %q, %v", version, found)
	}
	for _, c := range [][2]string{{"", "amd64"}, {"libhkdfguard1", ""}, {"libhkdfguard", "amd64"}} {
		if version, found := linuxInstalledPackageVersion(status, c[0], c[1]); found {
			t.Errorf("(%q, %q): found %q", c[0], c[1], version)
		}
	}
}

func TestLinuxPackageArchitecture_CoversTheArchitecturesTheLibraryIsBuiltFor(t *testing.T) {
	for goarch, want := range map[string]string{"amd64": "amd64", "arm64": "arm64", "386": "", "riscv64": ""} {
		if got := linuxPackageArchitecture(goarch); got != want {
			t.Errorf("%s: got %q, want %q", goarch, got, want)
		}
	}
	// Every architecture the loader has a location for has a package architecture.
	for _, goarch := range []string{"amd64", "arm64"} {
		if _, err := linuxCandidatePaths(goarch); err != nil || linuxPackageArchitecture(goarch) == "" {
			t.Errorf("%s: no location or no package architecture", goarch)
		}
	}
}

func TestLinuxRPMOwnerVersion_IsTheOneOwningPackagesVersion_WhenItIsTheLibrarysPackage(t *testing.T) {
	for output, want := range map[string]string{
		"hkdfguard-libs 0.9.4\n": "0.9.4",
		"libhkdfguard1 1.0.0\n":  "1.0.0",
		"hkdfguard-libs 0.9.4":   "0.9.4",
	} {
		if got, ok := linuxRPMOwnerVersion(output, linuxRPMPackageNames); !ok || got != want {
			t.Errorf("%q: %q, %v; want %q", output, got, ok, want)
		}
	}
	for _, output := range []string{
		"",
		"\n",
		"glibc 2.39\n", // another package owns the file
		"hkdfguard-libs 0.9.4\nhkdfguard-evil 9.9.9\n", // owned twice
		"hkdfguard-libs 0.9.4\nhkdfguard-libs 0.9.5\n", // two installed versions
		"hkdfguard-libs\n",                               // no version
		"hkdfguard-libs 0.9.4 extra\n",                   // not "name version"
		"file /usr/lib64/libhkdfguard.so.1 is not owned", // rpm's own message
	} {
		if got, ok := linuxRPMOwnerVersion(output, linuxRPMPackageNames); ok {
			t.Errorf("%q: %q accepted", output, got)
		}
	}
}

func TestLinuxRequirePackageVersion_RefusesAnRPMVersionBelowTheMinimum(t *testing.T) {
	if err := linuxRequirePackageVersion(linuxTestLibrary, "amd64", "0.9.4", true); err != nil {
		t.Fatal(err)
	}
	requireUntrusted(t, linuxRequirePackageVersion(linuxTestLibrary, "amd64", "0.9.3", true), "older than the minimum")
	requireUntrusted(t, linuxRequirePackageVersion(linuxTestLibrary, "amd64", "", false), "can't be established", "rpm", "hkdfguard-libs")
}
