package native

import (
	"slices"
	"testing"
)

// Fuzz targets for the parsers that read files the loader hasn't trusted yet (security review,
// batch K): the ELF dependency walk, the Mach-O version and dependency reader, dpkg's status file,
// and the version texts dpkg and rpm give. Each must refuse what it can't read, never panic, and
// read nothing outside what it was given. `go test` runs each seed; run one with
// `go test -run '^$' -fuzz FuzzELF -fuzztime 1m ./native/` to search further.

func FuzzELF(f *testing.F) {
	f.Add(syntheticELF([]string{"libc.so.6", "libm.so.6"}, elfOptions{}))
	f.Add(syntheticELF(nil, elfOptions{withoutDynamic: true}))
	f.Add(syntheticELF([]string{"libc.so.6"}, elfOptions{withoutStringTableSize: true}))
	f.Add(syntheticELF([]string{"libc.so.6"}, elfOptions{stringTableSizeAdjustment: -3}))
	f.Fuzz(func(t *testing.T, image []byte) {
		reads := 0
		read := func(offset int64, count int) ([]byte, bool) {
			reads++
			if count < 0 || count > 1<<24 {
				t.Fatalf("asked for %d bytes", count)
			}
			if offset < 0 || offset > int64(len(image)) || int64(count) > int64(len(image))-offset {
				return nil, false
			}
			return slices.Clone(image[offset : offset+int64(count)]), true
		}
		names, err := elfReadNeeded("fuzz.so", read)
		if err == nil {
			for _, name := range names {
				if name == "" {
					t.Fatal("an empty DT_NEEDED name was accepted")
				}
			}
		}
		_, _ = elfReadInterpreter("fuzz.so", read)
		if reads > 1<<16 {
			t.Fatalf("%d reads of a %d-byte file", reads, len(image))
		}
	})
}

func FuzzMachO(f *testing.F) {
	thin := thinImage(machoCPUARM64, idDylib(version(0, 9, 4)), loadDylib(0xc, "/usr/lib/libSystem.B.dylib"))
	f.Add(thin)
	f.Add(fatImage(map[uint32][]byte{machoCPUARM64: thin, cpuX8664: thinImage(cpuX8664, idDylib(version(0, 9, 4)))}, cpuX8664, machoCPUARM64))
	f.Add(thinImage(machoCPUARM64, otherCommand()))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = macDylibCurrentVersion(data)
		if names, err := macDylibDependencies(data); err == nil {
			for _, name := range names {
				if name == "" {
					t.Fatal("an empty install name was accepted")
				}
			}
		}
	})
}

func FuzzDpkgStatus(f *testing.F) {
	f.Add(dpkgStatus(hkdfguardStanza("install ok installed", "amd64", "0.9.4-1")))
	f.Add(dpkgStatus(hkdfguardStanza("hold ok installed", "amd64", "1:1.2.3~rc1-2")))
	f.Add([]byte("Package: libhkdfguard1\r\nStatus: install ok installed\r\nArchitecture: amd64\r\nVersion: 0.9.4\r\n"))
	f.Fuzz(func(t *testing.T, status []byte) {
		version, found := linuxInstalledPackageVersion(status, linuxPackageName, "amd64")
		if found && version == "" {
			t.Fatal("found with no version")
		}
		_ = linuxRequireMinimumVersion(linuxTestLibrary, "amd64", status)
	})
}

func FuzzVersionNote(f *testing.F) {
	f.Add(noteELF(4, versionNote("0.9.5")))
	f.Add(noteELF(8, elfNote(8, "GNU\x00", 5, make([]byte, 16))))
	f.Fuzz(func(t *testing.T, image []byte) {
		if version, found, err := parseVersionNote(image); err == nil && found {
			_ = linuxRequireStatedVersion(linuxTestLibrary, version)
		} else if found || version != "" {
			t.Fatalf("a refused or missing note gave %q", version)
		}
	})
}

func FuzzPackageVersionText(f *testing.F) {
	for _, seed := range []string{"0.9.4", "1:0.9.4-1", "0.9.4~rc1", "65535.65535.65535+b1", "0.9", "", "hkdfguard-libs 0.9.4\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		_, _, _ = linuxParsePackageVersion(text)
		if version, ok := linuxRPMOwnerVersion(text, linuxRPMPackageNames); ok {
			if version == "" {
				t.Fatal("an rpm owner with no version was accepted")
			}
			_ = linuxRequirePackageVersion(linuxTestLibrary, "amd64", version, true)
		}
	})
}
