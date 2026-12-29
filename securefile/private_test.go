package securefile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The rules for who may read a secret file (KeyFileTrustOptions.AllowSharedSecrets), whether an
// opened file is the one checked, the macOS rights word, and the Windows principals never trusted:
// checked on every platform, free of system calls.

const uidService = 1003 // the account the service runs as, which reads its key

func privateTrust(readerGroups ...uint32) KeyFileTrust {
	return NewKeyFileTrust(KeyFileTrustOptions{
		UnixUserIDs: []uint32{uidDeployer}, UnixGroupIDs: []uint32{gidDeployers},
		SecretReaderUnixGroupIDs: readerGroups,
	})
}

func requireNotPrivate(t *testing.T, err error, contains string) {
	t.Helper()
	var keyFileErr *KeyFileError
	if !errors.As(err, &keyFileErr) || !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v; want a *KeyFileError matching ErrUntrusted", err)
	}
	if !strings.Contains(err.Error(), "is not private") || !strings.Contains(err.Error(), contains) {
		t.Fatalf("%q lacks %q", err, contains)
	}
}

func TestRequirePrivate_AcceptsAFileOnlyItsOwnerRootOrAReaderGroupMayRead(t *testing.T) {
	const gidService = 3001
	for name, status := range map[string]unixFileStatus{
		"owner only":                     {ownerID: 0, groupID: gidService, mode: 0o600},
		"read by root's group":           {ownerID: 0, groupID: 0, mode: 0o640},
		"read by a trusted group":        {ownerID: uidDeployer, groupID: gidDeployers, mode: 0o640},
		"read by the service's group":    {ownerID: 0, groupID: gidService, mode: 0o640},
		"group may write but not read":   {ownerID: 0, groupID: 4004, mode: 0o620},
		"others may execute, not read":   {ownerID: 0, groupID: 4004, mode: 0o601},
		"owner may read, group may exec": {ownerID: 0, groupID: 4004, mode: 0o610},
	} {
		if err := requirePrivate(status, nil, privateTrust(gidService), uidService, "/k/key.pem"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRequirePrivate_RefusesAFileOthersOrAnotherGroupMayRead(t *testing.T) {
	requireNotPrivate(t, requirePrivate(unixFileStatus{mode: 0o644}, nil, privateTrust(), uidService, "/k/key.pem"), "readable by every user")
	requireNotPrivate(t, requirePrivate(unixFileStatus{mode: 0o604}, nil, privateTrust(), uidService, "/k/key.pem"), "readable by every user")
	requireNotPrivate(t, requirePrivate(unixFileStatus{groupID: 4004, mode: 0o640}, nil, privateTrust(3001), uidService, "/k/key.pem"),
		"readable by group 4004")
}

func TestRequirePrivate_HoldsACLReadersToTheSameRules_ButLetsThisProcessRead(t *testing.T) {
	status := unixFileStatus{groupID: 0, mode: 0o640}
	for name, readers := range map[string][]aclWriter{
		"this process's account": {{id: uidService}},
		"root":                   {{id: 0}},
		"a trusted user":         {{id: uidDeployer}},
		"a trusted group":        {{group: true, id: gidDeployers}},
		"a reader group":         {{group: true, id: 3001}},
	} {
		if err := requirePrivate(status, readers, privateTrust(3001), uidService, "/k/key.pem"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	requireNotPrivate(t, requirePrivate(status, []aclWriter{{id: 4242}}, privateTrust(3001), uidService, "/k/key.pem"), "lets uid 4242 read")
	requireNotPrivate(t, requirePrivate(status, []aclWriter{{group: true, id: 4004}}, privateTrust(3001), uidService, "/k/key.pem"),
		"lets group 4004 read")
}

func TestRequireSameFile_RefusesAnotherFile_OrOneWhoseOwnerGroupOrModeChanged(t *testing.T) {
	checked := unixFileStatus{ownerID: 0, groupID: 0, mode: 0o600, fileType: unixRegularFile, device: 7, inode: 42}
	if err := requireSameFile(checked, checked, "/k/key.pem", "/k/key.pem"); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*unixFileStatus){
		"not a regular file": func(s *unixFileStatus) { s.fileType = unixOther },
		"another inode":      func(s *unixFileStatus) { s.inode = 43 },
		"another device":     func(s *unixFileStatus) { s.device = 8 },
		"another owner":      func(s *unixFileStatus) { s.ownerID = 1002 },
		"another group":      func(s *unixFileStatus) { s.groupID = 20 },
		"another mode":       func(s *unixFileStatus) { s.mode = 0o666 },
	} {
		opened := checked
		change(&opened)
		if err := requireSameFile(checked, opened, "/k/key.pem", "/k/key.pem"); !errors.Is(err, ErrUntrusted) {
			t.Errorf("%s: %v; want ErrUntrusted", name, err)
		}
	}
}

func TestParsePOSIXAccessACLReaders_ReturnsTheNamedEntriesThatGrantRead(t *testing.T) {
	value := binary.LittleEndian.AppendUint32(nil, posixACLVersion)
	for _, entry := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 0x06, 0},             // ACL_USER_OBJ
		{posixACLUser, 0x04, 1003},  // a named user who may read
		{posixACLUser, 0x02, 1004},  // one who may only write
		{0x04, 0x04, 0},             // ACL_GROUP_OBJ
		{posixACLGroup, 0x05, 3001}, // a named group who may read
		{0x10, 0x04, 0},             // ACL_MASK
		{0x20, 0x00, 0},             // ACL_OTHER
	} {
		value = binary.LittleEndian.AppendUint16(value, entry.tag)
		value = binary.LittleEndian.AppendUint16(value, entry.perm)
		value = binary.LittleEndian.AppendUint32(value, entry.id)
	}
	readers, err := parsePOSIXAccessACLReaders(value)
	if err != nil {
		t.Fatal(err)
	}
	if want := []aclWriter{{id: 1003}, {group: true, id: 3001}}; fmt.Sprint(readers) != fmt.Sprint(want) {
		t.Fatalf("readers = %v, want %v", readers, want)
	}
}

// A generic right is honoured by the kernel - GENERIC_WRITE lets the principal write a file whose
// mode says it can't - but libc has no name for it, so an entry carrying only generic bits looked
// like it granted nothing. A bit this check doesn't know is taken as write too.
func TestDarwinACL_GenericWriteAllAndUnknownRightsMakeAWriter(t *testing.T) {
	for name, right := range map[string]uint32{
		"generic write":   darwinACLGenericWrite,
		"generic all":     darwinACLGenericAll,
		"an unknown bit":  1 << 27,
		"bit 0 (unnamed)": 1,
	} {
		t.Run(name, func(t *testing.T) {
			requireDarwinWriters(t, []darwinACLEntry{allowUser(uidApp, right)}, aclWriter{id: uidApp})
			requireDarwinRefusal(t, []darwinACLEntry{allowGroup(gidEveryone, right)}, "lets everyone write")
		})
	}
	requireDarwinWriters(t, []darwinACLEntry{allowUser(uidApp, darwinACLGenericRead|darwinACLGenericExecute)})
}

func TestDarwinACLReaders_ReadDataGenericReadAllAndUnknownRightsMakeAReader(t *testing.T) {
	for name, right := range map[string]uint32{
		"read_data":      darwinACLReadData,
		"generic read":   darwinACLGenericRead,
		"generic all":    darwinACLGenericAll,
		"an unknown bit": 1 << 27,
	} {
		readers, err := darwinACLReaders([]darwinACLEntry{allowUser(uidApp, right), allowGroup(3001, right)})
		if err != nil || fmt.Sprint(readers) != fmt.Sprint([]aclWriter{{id: uidApp}, {group: true, id: 3001}}) {
			t.Errorf("%s: %v, %v", name, readers, err)
		}
		if _, err := darwinACLReaders([]darwinACLEntry{allowGroup(gidEveryone, right)}); err == nil || !strings.Contains(err.Error(), "lets everyone read") {
			t.Errorf("%s for everyone: %v; want refused", name, err)
		}
	}
	readers, err := darwinACLReaders([]darwinACLEntry{allowUser(uidApp, darwinACLWriteData|darwinACLExecute|darwinACLReadAttributes)})
	if err != nil || len(readers) != 0 {
		t.Fatalf("write, execute and attributes: %v, %v; want no readers", readers, err)
	}
}

// darwinFilesec is an ACL's external form (struct kauth_filesec) holding entries of {flags, rights}.
func darwinFilesec(entries ...[2]uint32) []byte {
	external := binary.LittleEndian.AppendUint32(nil, darwinFilesecMagic)
	external = append(external, make([]byte, 32)...) // owner and group GUIDs
	external = binary.LittleEndian.AppendUint32(external, uint32(len(entries)))
	external = binary.LittleEndian.AppendUint32(external, 0) // ACL flags
	for _, entry := range entries {
		external = append(external, make([]byte, 16)...) // the entry's GUID
		external = binary.LittleEndian.AppendUint32(external, entry[0])
		external = binary.LittleEndian.AppendUint32(external, entry[1])
	}
	return external
}

func TestParseDarwinACLRights_ReadsEachEntrysKindFlagsAndWholeRightsWord(t *testing.T) {
	raw, err := parseDarwinACLRights(darwinFilesec([2]uint32{2, 0x10}, [2]uint32{1 | darwinACLEntryFileInherit, 0x6}, [2]uint32{1, darwinACLGenericWrite}))
	if err != nil {
		t.Fatal(err)
	}
	want := []darwinACERaw{{kind: 2, rights: 0x10}, {kind: 1, flags: darwinACLEntryFileInherit, rights: 0x6}, {kind: 1, rights: darwinACLGenericWrite}}
	if fmt.Sprint(raw) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", raw, want)
	}
	if raw, err := parseDarwinACLRights(darwinFilesec()); err != nil || len(raw) != 0 {
		t.Fatalf("no entries: %v, %v", raw, err)
	}
}

func TestParseDarwinACLRights_RefusesWhatIsntAFilesec(t *testing.T) {
	good := darwinFilesec([2]uint32{1, 0x2})
	badMagic := append([]byte(nil), good...)
	badMagic[0] ^= 0xff
	tooManyEntries := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(tooManyEntries[darwinFilesecCountAt:], 2)
	for name, external := range map[string][]byte{
		"empty":            nil,
		"short":            good[:20],
		"another magic":    badMagic,
		"count over bytes": tooManyEntries,
		"trailing bytes":   append(append([]byte(nil), good...), 0),
	} {
		if _, err := parseDarwinACLRights(external); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWindowsNeverTrusted_IncludesTheOwnerPlaceholdersSelfIISAndPowerUsers(t *testing.T) {
	for _, sid := range []string{"S-1-3-0", "S-1-3-4", "S-1-5-10", "S-1-5-17", "S-1-5-32-547", "S-1-5-32-568"} {
		if !isNeverTrusted(sid) {
			t.Errorf("%s is trusted", sid)
		}
		if _, err := trustedPrincipals(NewKeyFileTrust(KeyFileTrustOptions{WindowsPrincipals: []string{sid}}), testCanonicalSID, testAccountName); !errors.Is(err, ErrInvalidTrust) {
			t.Errorf("trusting %s: %v; want ErrInvalidTrust", sid, err)
		}
	}
}

const (
	sidService       = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555" // NT SERVICE\myapp
	sidServiceReader = "S-1-5-21-1111111111-2222222222-3333333333-1010"
)

func testReaders(t *testing.T, readers ...string) []string {
	t.Helper()
	trust := NewKeyFileTrust(KeyFileTrustOptions{WindowsPrincipals: []string{sidDeployers}, SecretReaderWindowsPrincipals: readers})
	trusted, err := trustedPrincipals(trust, testCanonicalSID, testAccountName)
	if err != nil {
		t.Fatal(err)
	}
	all, err := secretReaders(trust, trusted, sidService, testCanonicalSID, testAccountName)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func privateFile(extra ...winACE) winSecurity {
	return winSecurity{owner: sidAdministrators, aces: append([]winACE{
		allow(sidSystem, rightsFullControl), allow(sidAdministrators, rightsFullControl),
	}, extra...)}
}

func TestWindowsVerifyPrivate_LetsAdministratorsDeployersTheServiceAndReadersRead(t *testing.T) {
	security := privateFile(allow(sidDeployers, rightsFullControl), allow(sidService, rightsReadExecSync), allow(sidServiceReader, rightReadData),
		allow(sidUsers, rightReadData, inheritOnlyACE), winACE{aceType: aceDenied, mask: rightReadData, sid: sidUsers})
	if err := verifyPrivate(security, windowsKeyFile, testReaders(t, sidServiceReader), testAccountName); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsVerifyPrivate_RefusesAnyoneElseAnyReadRight(t *testing.T) {
	for _, rights := range []uint32{rightReadData, rightsReadExecSync, rightGenericRead, rightGenericAll, rightMaximumAllowed} {
		requireNotPrivate(t, verifyPrivate(privateFile(allow(sidUsers, rights)), windowsKeyFile, testReaders(t), testAccountName), `BUILTIN\Users`)
	}
	requireNotPrivate(t, verifyPrivate(privateFile(allow("", rightReadData)), windowsKeyFile, testReaders(t), testAccountName), "an unknown principal")
	requireNotPrivate(t, verifyPrivate(winSecurity{owner: sidAdministrators, daclAbsent: true}, windowsKeyFile, testReaders(t), testAccountName), "no DACL")
	requireNotPrivate(t, verifyPrivate(privateFile(winACE{aceType: aceAllowedObject, mask: rightReadData}), windowsKeyFile, testReaders(t), testAccountName),
		"can't evaluate")
	// Reading attributes or permissions isn't reading the contents.
	if err := verifyPrivate(privateFile(allow(sidUsers, 0x0080|0x0002_0000)), windowsKeyFile, testReaders(t), testAccountName); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSecretReaders_RefuseWhatIsntASid_OrAGroupEveryoneIsIn(t *testing.T) {
	trusted := testTrusted(t)
	for _, reader := range []string{"", "not-a-sid", "S-1-1-0", sidUsers, "S-1-5-11"} {
		trust := NewKeyFileTrust(KeyFileTrustOptions{SecretReaderWindowsPrincipals: []string{reader}})
		if _, err := secretReaders(trust, trusted, sidService, testCanonicalSID, testAccountName); !errors.Is(err, ErrInvalidTrust) {
			t.Errorf("%q: %v; want ErrInvalidTrust", reader, err)
		}
	}
}

func TestKeyFileTrust_KeepsThePrivateOptions_AndCopiesTheirLists(t *testing.T) {
	groups, sids := []uint32{3001}, []string{sidServiceReader}
	trust := NewKeyFileTrust(KeyFileTrustOptions{AllowSharedSecrets: true, SecretReaderUnixGroupIDs: groups, SecretReaderWindowsPrincipals: sids})
	groups[0], sids[0] = 9, "changed"
	if !trust.AllowSharedSecrets() || fmt.Sprint(trust.SecretReaderUnixGroupIDs()) != "[3001]" ||
		fmt.Sprint(trust.SecretReaderWindowsPrincipals()) != "["+sidServiceReader+"]" {
		t.Fatalf("got %v %v %v", trust.AllowSharedSecrets(), trust.SecretReaderUnixGroupIDs(), trust.SecretReaderWindowsPrincipals())
	}
	trust.SecretReaderUnixGroupIDs()[0] = 9
	if trust.SecretReaderUnixGroupIDs()[0] != 3001 {
		t.Fatal("the accessor handed out the list itself")
	}
	if private := trust.WithoutSharedSecrets(); private.AllowSharedSecrets() || fmt.Sprint(private.SecretReaderUnixGroupIDs()) != "[3001]" || !trust.AllowSharedSecrets() {
		t.Fatal("WithoutSharedSecrets didn't turn off that alone, on a copy")
	}
	if AdministratorsOnly().AllowSharedSecrets() {
		t.Fatal("AllowSharedSecrets is on by default")
	}
}
