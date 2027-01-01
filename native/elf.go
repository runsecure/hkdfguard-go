package native

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
)

// Reads the DT_NEEDED entries - the shared libraries an ELF object asks the dynamic linker to load
// - its DT_RPATH and DT_RUNPATH search paths, and the PT_INTERP path - the dynamic linker an
// executable names - and the native library's own version note, from a 64-bit little-endian ELF file
// (amd64 and arm64 Linux). Only the ELF header, the program headers, the interpreter path, the notes,
// the dynamic segment and its string table are read, each bounded. Anything malformed is
// refused: the caller is deciding whether to trust what the file pulled into the process. (Go's
// debug/elf is not hardened against adversarial input, so it isn't used here.)
//
// What the walk doesn't read, and why that is enough here: only DT_NEEDED is followed, not
// DT_AUXILIARY or DT_FILTER (a filter library's implementation, which glibc loads too), and the
// dynamic segment is found by its p_offset in the file rather than mapped as the dynamic linker
// maps it. A file that used those - or a crafted one whose file layout differs from its loaded
// image - could pull in an object this walk doesn't name. The walk is a cross-check, not the
// control: it parses only root-owned files that have already passed the path checks, and every
// object the linker actually mapped is checked afterwards, by its own path (linuxVerifyLoaded).

const (
	elfHeaderSize        = 64
	elfProgramHeaderSize = 56
	elfDynamicEntrySize  = 16
	elfMaxProgramHeaders = 4096
	elfMaxSegmentBytes   = 1 << 20

	elfPTLoad    = 1
	elfPTDynamic = 2
	elfPTInterp  = 3
	elfPTNote    = 4

	// elfMaxInterpreterBytes bounds PT_INTERP, a path: PATH_MAX.
	elfMaxInterpreterBytes = 4096

	elfNoteHeaderSize = 12
	// elfVersionNoteName and elfVersionNoteType identify the note holding the native library's version.
	elfVersionNoteName = "HKDFGuard\x00"
	elfVersionNoteType = 1

	elfDTNull    = 0
	elfDTNeeded  = 1
	elfDTStrTab  = 5
	elfDTStrSz   = 10
	elfDTRPath   = 15
	elfDTRunPath = 29
)

// elfReadNeededFile returns the DT_NEEDED names of the ELF file at path, in file order.
func elfReadNeededFile(path string) ([]string, error) {
	file, read, err := elfOpenReader(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return elfReadNeeded(path, read)
}

// elfOpenReader opens path for the readers below: read returns exactly count bytes at offset, or
// false if the file is shorter.
func elfOpenReader(path string) (*os.File, func(offset int64, count int) ([]byte, bool), error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return file, func(offset int64, count int) ([]byte, bool) {
		buffer := make([]byte, count)
		// ReadAt may report io.EOF alongside a complete read at the end of the file; only a short
		// read counts as running past the end.
		n, _ := file.ReadAt(buffer, offset)
		return buffer, n == count
	}, nil
}

// elfSearchPaths is an ELF object's DT_RPATH and DT_RUNPATH, each nil if it has none.
type elfSearchPaths struct{ rpath, runpath *string }

// elfReadSearchPathsFile returns the search paths of the ELF file at path.
func elfReadSearchPathsFile(path string) (elfSearchPaths, error) {
	file, read, err := elfOpenReader(path)
	if err != nil {
		return elfSearchPaths{}, err
	}
	defer file.Close()
	_, paths, err := elfReadDynamic(path, read)
	return paths, err
}

// elfReadInterpreterFile returns the PT_INTERP path of the ELF file at path - for an executable,
// the dynamic linker the kernel started it with - or "" if it has none.
func elfReadInterpreterFile(path string) (string, error) {
	file, read, err := elfOpenReader(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return elfReadInterpreter(path, read)
}

// elfReadInterpreter parses the PT_INTERP path through read (see elfOpenReader); "" if there is
// none. path names the file in errors.
func elfReadInterpreter(path string, read func(offset int64, count int) ([]byte, bool)) (string, error) {
	programHeaders, programHeaderSize, programHeaderCount, err := elfReadProgramHeaders(path, read)
	if err != nil {
		return "", err
	}
	le := binary.LittleEndian
	for i := range programHeaderCount {
		entry := programHeaders[i*programHeaderSize : (i+1)*programHeaderSize]
		if le.Uint32(entry) != elfPTInterp {
			continue
		}
		offset, err := elfOffset(path, le.Uint64(entry[8:]))
		if err != nil {
			return "", err
		}
		fileSize := le.Uint64(entry[32:])
		if fileSize == 0 || fileSize > elfMaxInterpreterBytes {
			return "", elfMalformed(path, "its interpreter path is empty or implausibly long")
		}
		raw, err := elfRead(path, read, offset, int(fileSize), "interpreter path")
		if err != nil {
			return "", err
		}
		end := bytes.IndexByte(raw, 0)
		if end <= 0 {
			return "", elfMalformed(path, "its interpreter path is not a NUL-terminated string")
		}
		return string(raw[:end]), nil
	}
	return "", nil
}

// elfReadVersionNoteFile returns the version the native library at path states in its own note
// (elfReadVersionNote).
func elfReadVersionNoteFile(path string) (version string, found bool, err error) {
	file, read, err := elfOpenReader(path)
	if err != nil {
		return "", false, err
	}
	defer file.Close()
	return elfReadVersionNote(path, read)
}

// elfReadVersionNote finds the native library's version note among the PT_NOTE segments, through read
// (see elfOpenReader): owner "HKDFGuard", type 1, the version as text (hkdfguard-native-linux,
// src/version_note.rs). found is false for a file without one, as every release before 0.9.5 is.
// Malformed notes, or two version notes, are refused. path names the file in errors.
func elfReadVersionNote(path string, read func(offset int64, count int) ([]byte, bool)) (version string, found bool, err error) {
	programHeaders, programHeaderSize, programHeaderCount, err := elfReadProgramHeaders(path, read)
	if err != nil {
		return "", false, err
	}
	le := binary.LittleEndian
	for i := range programHeaderCount {
		entry := programHeaders[i*programHeaderSize : (i+1)*programHeaderSize]
		if le.Uint32(entry) != elfPTNote {
			continue
		}
		offset, err := elfOffset(path, le.Uint64(entry[8:]))
		if err != nil {
			return "", false, err
		}
		size, err := elfSize(path, le.Uint64(entry[32:]), "note segment")
		if err != nil {
			return "", false, err
		}
		notes, err := elfRead(path, read, offset, size, "note segment")
		if err != nil {
			return "", false, err
		}
		// A note's name and contents are each padded to the segment's alignment, 4 or 8.
		alignment := uint64(4)
		if le.Uint64(entry[48:]) == 8 {
			alignment = 8
		}
		for at := uint64(0); at < uint64(len(notes)); {
			remaining := notes[at:]
			if len(remaining) < elfNoteHeaderSize {
				return "", false, elfMalformed(path, "a note is cut short")
			}
			// Sums of 32-bit sizes: they can't overflow 64 bits.
			nameSize, contentSize := uint64(le.Uint32(remaining)), uint64(le.Uint32(remaining[4:]))
			contentAt := (elfNoteHeaderSize + nameSize + alignment - 1) &^ (alignment - 1)
			end := contentAt + contentSize
			if end > uint64(len(remaining)) {
				return "", false, elfMalformed(path, "a note runs past its segment")
			}
			if le.Uint32(remaining[8:]) == elfVersionNoteType && string(remaining[elfNoteHeaderSize:elfNoteHeaderSize+nameSize]) == elfVersionNoteName {
				if found {
					return "", false, elfMalformed(path, "it states its version twice")
				}
				version, found = string(remaining[contentAt:end]), true
			}
			at += (end + alignment - 1) &^ (alignment - 1)
		}
	}
	return version, found, nil
}

// elfReadProgramHeaders validates the ELF header and returns the program header table, the size
// of one entry and the number of entries.
func elfReadProgramHeaders(path string, read func(offset int64, count int) ([]byte, bool)) ([]byte, int, int, error) {
	header, err := elfRead(path, read, 0, elfHeaderSize, "ELF header")
	if err != nil {
		return nil, 0, 0, err
	}
	if !bytes.Equal(header[:4], []byte{0x7F, 'E', 'L', 'F'}) {
		return nil, 0, 0, elfMalformed(path, "it is not an ELF file")
	}
	if header[4] != 2 || header[5] != 1 {
		return nil, 0, 0, elfMalformed(path, "it is not a 64-bit little-endian ELF file")
	}

	le := binary.LittleEndian
	programHeaderOffset, err := elfOffset(path, le.Uint64(header[32:]))
	if err != nil {
		return nil, 0, 0, err
	}
	programHeaderSize := int(le.Uint16(header[54:]))
	programHeaderCount := int(le.Uint16(header[56:]))
	if programHeaderSize < elfProgramHeaderSize || programHeaderCount == 0 || programHeaderCount > elfMaxProgramHeaders {
		return nil, 0, 0, elfMalformed(path, "its program header table is malformed")
	}
	// Both fields are 16-bit, so their product can reach 256 MB; bound the table like every other
	// region read, before anything is allocated for it.
	programHeaderBytes, err := elfSize(path, uint64(programHeaderSize)*uint64(programHeaderCount), "program header table")
	if err != nil {
		return nil, 0, 0, err
	}

	programHeaders, err := elfRead(path, read, programHeaderOffset, programHeaderBytes, "program headers")
	if err != nil {
		return nil, 0, 0, err
	}
	return programHeaders, programHeaderSize, programHeaderCount, nil
}

// elfReadNeeded parses DT_NEEDED names through read (see elfOpenReader). path names the file in
// errors.
func elfReadNeeded(path string, read func(offset int64, count int) ([]byte, bool)) ([]string, error) {
	needed, _, err := elfReadDynamic(path, read)
	return needed, err
}

// elfReadDynamic parses the dynamic segment's DT_NEEDED names, in file order, and its DT_RPATH and
// DT_RUNPATH, through read (see elfOpenReader). path names the file in errors.
func elfReadDynamic(path string, read func(offset int64, count int) ([]byte, bool)) ([]string, elfSearchPaths, error) {
	var searchPaths elfSearchPaths
	programHeaders, programHeaderSize, programHeaderCount, err := elfReadProgramHeaders(path, read)
	if err != nil {
		return nil, searchPaths, err
	}

	le := binary.LittleEndian
	type load struct {
		virtualAddress, fileSize uint64
		offset                   int64
	}
	var loads []load
	var dynamicOffset int64
	dynamicSize := -1
	for i := range programHeaderCount {
		entry := programHeaders[i*programHeaderSize : (i+1)*programHeaderSize]
		offset, err := elfOffset(path, le.Uint64(entry[8:]))
		if err != nil {
			return nil, searchPaths, err
		}
		virtualAddress := le.Uint64(entry[16:])
		fileSize := le.Uint64(entry[32:])

		switch le.Uint32(entry) {
		case elfPTLoad:
			loads = append(loads, load{virtualAddress, fileSize, offset})
		case elfPTDynamic:
			size, err := elfSize(path, fileSize, "dynamic segment")
			if err != nil {
				return nil, searchPaths, err
			}
			dynamicOffset, dynamicSize = offset, size
		}
	}

	if dynamicSize < 0 {
		return []string{}, searchPaths, nil
	}

	entries, err := elfRead(path, read, dynamicOffset, dynamicSize-dynamicSize%elfDynamicEntrySize, "dynamic segment")
	if err != nil {
		return nil, searchPaths, err
	}

	var neededOffsets []uint64
	var stringTableAddress, stringTableSize uint64
	var haveAddress, haveSize bool
	var rpathOffset, runpathOffset *uint64
	for at := 0; at+elfDynamicEntrySize <= len(entries); at += elfDynamicEntrySize {
		tag := int64(le.Uint64(entries[at:]))
		value := le.Uint64(entries[at+8:])
		if tag == elfDTNull {
			break
		}
		switch tag {
		case elfDTNeeded:
			neededOffsets = append(neededOffsets, value)
		case elfDTRPath:
			rpathOffset = &value
		case elfDTRunPath:
			runpathOffset = &value
		case elfDTStrTab:
			stringTableAddress, haveAddress = value, true
		case elfDTStrSz:
			stringTableSize, haveSize = value, true
		}
	}

	if len(neededOffsets) == 0 && rpathOffset == nil && runpathOffset == nil {
		return []string{}, searchPaths, nil
	}
	if !haveAddress || !haveSize {
		return nil, searchPaths, elfMalformed(path, "it names dependencies or search paths but has no string table")
	}

	// DT_STRTAB is a virtual address; the PT_LOAD segment containing it maps it to the file.
	containing := -1
	for i, l := range loads {
		if stringTableAddress >= l.virtualAddress && stringTableAddress-l.virtualAddress < l.fileSize {
			containing = i
			break
		}
	}
	if containing < 0 {
		return nil, searchPaths, elfMalformed(path, "its string table lies outside every loaded segment")
	}

	delta := stringTableAddress - loads[containing].virtualAddress
	if delta > math.MaxInt64-uint64(loads[containing].offset) {
		return nil, searchPaths, elfMalformed(path, "a file offset is out of range")
	}
	// Only the strings asked for are read, each bounded on its own: a big executable's string table
	// (every symbol it exports) can run to many megabytes.
	tableOffset := uint64(loads[containing].offset) + delta
	if stringTableSize > math.MaxInt64-tableOffset {
		return nil, searchPaths, elfMalformed(path, "a file offset is out of range")
	}
	text := func(offset uint64, what string) (string, error) {
		if offset >= stringTableSize {
			return "", elfMalformed(path, what+" runs past its string table")
		}
		remaining := stringTableSize - offset
		for count := uint64(256); ; count *= 4 {
			count = min(count, remaining, elfMaxSegmentBytes)
			data, err := elfRead(path, read, int64(tableOffset+offset), int(count), "string table")
			if err != nil {
				return "", err
			}
			if end := bytes.IndexByte(data, 0); end >= 0 {
				return string(data[:end]), nil
			}
			if count == remaining {
				return "", elfMalformed(path, what+" runs past its string table")
			}
			if count == elfMaxSegmentBytes {
				return "", elfMalformed(path, what+" is too long")
			}
		}
	}

	names := make([]string, 0, len(neededOffsets))
	for _, offset := range neededOffsets {
		name, err := text(offset, "a dependency name")
		if err != nil {
			return nil, searchPaths, err
		}
		if name == "" {
			// No linker can load an object by an empty name, and asking which loaded object
			// answers to "" could find the main program.
			return nil, searchPaths, elfMalformed(path, "a dependency has an empty name")
		}
		names = append(names, name)
	}
	if rpathOffset != nil {
		rpath, err := text(*rpathOffset, "its DT_RPATH")
		if err != nil {
			return nil, elfSearchPaths{}, err
		}
		searchPaths.rpath = &rpath
	}
	if runpathOffset != nil {
		runpath, err := text(*runpathOffset, "its DT_RUNPATH")
		if err != nil {
			return nil, elfSearchPaths{}, err
		}
		searchPaths.runpath = &runpath
	}
	return names, searchPaths, nil
}

func elfRead(path string, read func(int64, int) ([]byte, bool), offset int64, count int, what string) ([]byte, error) {
	if b, ok := read(offset, count); ok && len(b) == count {
		return b, nil
	}
	return nil, elfMalformed(path, "its "+what+" runs past the end of the file")
}

func elfOffset(path string, value uint64) (int64, error) {
	if value > math.MaxInt64 {
		return 0, elfMalformed(path, "a file offset is out of range")
	}
	return int64(value), nil
}

func elfSize(path string, value uint64, what string) (int, error) {
	if value > elfMaxSegmentBytes {
		return 0, elfMalformed(path, "its "+what+" is implausibly large")
	}
	return int(value), nil
}

func elfMalformed(path, reason string) error {
	return untrusted("'%s' is not a well-formed ELF shared object: %s.", path, reason)
}
