package native

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// elfNote is one note, its name and contents padded to alignment.
func elfNote(alignment int, name string, noteType uint32, contents []byte) []byte {
	pad := func(b []byte) []byte {
		for len(b)%alignment != 0 {
			b = append(b, 0)
		}
		return b
	}
	le := binary.LittleEndian
	note := le.AppendUint32(nil, uint32(len(name)))
	note = le.AppendUint32(note, uint32(len(contents)))
	note = le.AppendUint32(note, noteType)
	note = pad(append(note, name...))
	return pad(append(note, contents...))
}

func versionNote(version string) []byte { return elfNote(4, "HKDFGuard\x00", 1, []byte(version)) }

// noteELF is a minimal ELF image with one PT_NOTE segment, of the alignment given, per element of segments.
func noteELF(alignment uint64, segments ...[]byte) []byte {
	const header, entry = 64, 56
	le := binary.LittleEndian
	image := make([]byte, header+entry*len(segments))
	copy(image, []byte{0x7F, 'E', 'L', 'F', 2, 1, 1})
	le.PutUint64(image[32:], header)
	le.PutUint16(image[54:], entry)
	le.PutUint16(image[56:], uint16(len(segments)))
	for i, segment := range segments {
		at := header + i*entry
		le.PutUint32(image[at:], 4)
		le.PutUint64(image[at+8:], uint64(len(image)))
		le.PutUint64(image[at+32:], uint64(len(segment)))
		le.PutUint64(image[at+48:], alignment)
		image = append(image, segment...)
	}
	return image
}

func parseVersionNote(image []byte) (string, bool, error) {
	return elfReadVersionNote("test.so", func(offset int64, count int) ([]byte, bool) {
		if offset < 0 || offset > int64(len(image)) || int64(count) > int64(len(image))-offset {
			return nil, false
		}
		return slices.Clone(image[offset : offset+int64(count)]), true
	})
}

func TestELFVersionNote_IsFoundAmongOthers(t *testing.T) {
	buildID := elfNote(4, "GNU\x00", 3, make([]byte, 20))
	for name, image := range map[string][]byte{
		"alone":                     noteELF(4, versionNote("0.9.5")),
		"after the build id":        noteELF(4, append(bytes.Clone(buildID), versionNote("0.9.5")...)),
		"in a later segment":        noteELF(4, buildID, versionNote("0.9.5")),
		"in an 8-byte aligned one":  noteELF(8, append(elfNote(8, "GNU\x00", 5, make([]byte, 12)), elfNote(8, "HKDFGuard\x00", 1, []byte("0.9.5"))...)),
		"without trailing padding":  noteELF(4, versionNote("0.9.5")[:24+5]),
		"beside another type of it": noteELF(4, append(elfNote(4, "HKDFGuard\x00", 2, []byte("x")), versionNote("0.9.5")...)),
	} {
		if version, found, err := parseVersionNote(image); err != nil || !found || version != "0.9.5" {
			t.Errorf("%s: %q, %v, %v", name, version, found, err)
		}
	}
}

func TestELFVersionNote_AFileWithout_HasNone(t *testing.T) {
	for name, image := range map[string][]byte{
		"no note segment":  syntheticELF([]string{"libc.so.6"}, elfOptions{}),
		"only a build id":  noteELF(4, elfNote(4, "GNU\x00", 3, make([]byte, 20))),
		"a similar name":   noteELF(4, elfNote(4, "HKDFGuard", 1, []byte("0.9.5"))),
		"an empty segment": noteELF(4, nil),
	} {
		if version, found, err := parseVersionNote(image); err != nil || found || version != "" {
			t.Errorf("%s: %q, %v, %v", name, version, found, err)
		}
	}
}

func TestELFVersionNote_MalformedNotes_AreRefused(t *testing.T) {
	huge := versionNote("0.9.5")
	binary.LittleEndian.PutUint32(huge[4:], 0xFFFF_FFFF)
	hugeName := versionNote("0.9.5")
	binary.LittleEndian.PutUint32(hugeName, 0xFFFF_FFFF)
	pastTheEnd := noteELF(4, versionNote("0.9.5"))
	for name, image := range map[string][]byte{
		"two versions":             noteELF(4, append(versionNote("0.9.5"), versionNote("9.9.9")...)),
		"two, in two segments":     noteELF(4, versionNote("0.9.5"), versionNote("0.9.5")),
		"contents past the end":    noteELF(4, huge),
		"name past the end":        noteELF(4, hugeName),
		"a header cut short":       noteELF(4, append(versionNote("0.9.5"), 1, 0, 0, 0)),
		"segment past end of file": pastTheEnd[:len(pastTheEnd)-8],
	} {
		if version, found, err := parseVersionNote(image); err == nil || found || version != "" {
			t.Errorf("%s: %q, %v, %v; want it refused", name, version, found, err)
		}
	}
}
