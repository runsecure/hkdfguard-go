package securefile

import (
	"fmt"
	"strings"
	"testing"
)

// P-11 (27 December 2026 review): the Windows rules for a folder to write into, run on every platform
// against folders described here. privatefolder_windows_test.go runs them on real ones.

const (
	winRoot        = `C:\`
	winParent      = `C:\build`
	winOut         = `C:\build\out`
	sidWriter      = "S-1-5-21-1-2-3-1001"
	sidSomeoneElse = "S-1-5-21-1-2-3-1002"
)

func winFolder(owner string, extra ...winACE) winSecurity {
	security := locked(owner, extra...)
	security.aces = append(security.aces, allow(sidWriter, rightsFullControl), allow(sidOwnerRights, rightsFullControl))
	return security
}

// verifyWinFolder checks path (winOut and the folders above it by default), with changed in place of
// the folders' usual permissions, and link, if any, a link.
func verifyWinFolder(changed map[string]winSecurity, link string, path ...string) error {
	folders := map[string]winSecurity{winRoot: winFolder(sidTrustedInstaller), winParent: winFolder(sidAdministrators), winOut: winFolder(sidWriter)}
	for folder, security := range changed {
		folders[folder] = security
	}
	if len(path) == 0 {
		path = []string{winRoot, winParent, winOut}
	}
	return verifyWinFolderAs(false, folders, link, path)
}

func verifyWinFolderAs(asParent bool, folders map[string]winSecurity, link string, path []string) error {
	return verifyPrivateWindowsFolder(path, asParent, sidWriter,
		func(folder string) (winSecurity, error) { return folders[folder], nil },
		func(folder string) (uint32, error) {
			if folder == link {
				return fileAttributeReparsePoint, nil
			}
			return 0x10, nil
		}, testAccountName)
}

func TestWindowsPrivateFolder_AcceptsAFolderOnlyTheUserAndAdministratorsCanChange(t *testing.T) {
	for name, changed := range map[string]map[string]winSecurity{
		"as made":                            nil,
		"others may create entries above it": {winParent: winFolder(sidAdministrators, allow(sidAuthenticated, rightsWrite))},
		"an entry above that only what is created inherits": {winParent: winFolder(sidAdministrators, allow(sidAuthenticated, rightsModify, inheritOnlyACE))},
		"a data drive's root":                               {winRoot: winFolder(sidSystem, allow(sidAuthenticated, rightsModify))},
		"what is created in it is the trusted's to change, and anyone's to read": {winOut: winFolder(sidWriter,
			allow(sidSystem, rightsFullControl, inheritOnlyACE), allow(sidWriter, rightsFullControl, inheritOnlyACE),
			allow(sidOwnerRights, rightsFullControl, inheritOnlyACE), allow(sidCreatorOwner, rightsFullControl, inheritOnlyACE),
			allow(sidAuthenticated, 0x1200a9, inheritOnlyACE), winACE{aceType: aceDenied, flags: inheritOnlyACE, mask: rightsModify, sid: sidUsers})},
	} {
		if err := verifyWinFolder(changed, ""); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWindowsPrivateFolder_RefusesAFolderSomeoneElseCouldChange(t *testing.T) {
	// The last is modify: what a folder made under a drive's root inherits.
	for _, rights := range []uint32{rightWriteData, rightAppendData, rightWriteExtendedAttributes, rightDeleteSubdirectoriesAndFiles, rightWriteAttributes,
		rightDelete, rightChangePermissions, rightTakeOwnership, rightGenericAll, rightGenericWrite, rightsModify} {
		err := verifyWinFolder(map[string]winSecurity{winOut: winFolder(sidWriter, allow(sidAuthenticated, rights))}, "")
		requireKeyFileError(t, err, ErrUntrusted, fmt.Sprintf("'%s' grants ", winOut))
	}
	for _, rights := range []uint32{rightDeleteSubdirectoriesAndFiles, rightDelete, rightChangePermissions, rightTakeOwnership, rightGenericAll} {
		err := verifyWinFolder(map[string]winSecurity{winParent: winFolder(sidAdministrators, allow(sidSomeoneElse, rights))}, "")
		requireKeyFileError(t, err, ErrUntrusted, fmt.Sprintf("'%s' grants ", winParent))
	}

	dataDrive := map[string]winSecurity{winRoot: winFolder(sidSystem, allow(sidAuthenticated, rightsModify))}
	requireKeyFileError(t, verifyWinFolder(dataDrive, "", winRoot), ErrUntrusted, "grants") // written into, a root is held to the folder's rule
	requireKeyFileError(t, verifyWinFolder(map[string]winSecurity{winRoot: winFolder(sidSystem, allow(sidUsers, rightDeleteSubdirectoriesAndFiles))}, ""), ErrUntrusted,
		fmt.Sprintf("'%s' grants ", winRoot))
	requireKeyFileError(t, verifyWinFolder(map[string]winSecurity{winOut: {owner: sidWriter, daclAbsent: true}}, ""), ErrUntrusted, "no DACL")
}

func TestWindowsPrivateFolder_RefusesAFolderWhoseNewFilesSomeoneElseCouldChange(t *testing.T) {
	const creatorGroup = "S-1-3-1"
	for _, sid := range []string{sidAuthenticated, creatorGroup} {
		for _, rights := range []uint32{rightWriteData, rightWriteAttributes, rightDelete, rightChangePermissions, rightGenericAll, rightGenericWrite, rightsModify} {
			err := verifyWinFolder(map[string]winSecurity{winOut: winFolder(sidWriter, allow(sid, rights, inheritOnlyACE))}, "")
			requireKeyFileError(t, err, ErrUntrusted, fmt.Sprintf("'%s' grants ", winOut))
			requireKeyFileError(t, err, ErrUntrusted, ", on what is created in it. ")
		}
	}
	unevaluable := winACE{aceType: aceAllowedCallbackObject, flags: inheritOnlyACE, mask: rightsModify}
	requireKeyFileError(t, verifyWinFolder(map[string]winSecurity{winOut: winFolder(sidWriter, unevaluable)}, ""), ErrUntrusted, "can't evaluate, on what is created in it")
}

func TestWindowsPrivateFolder_RefusesAnotherOwner_AndALink(t *testing.T) {
	for _, folder := range []string{winRoot, winParent, winOut} {
		requireKeyFileError(t, verifyWinFolder(map[string]winSecurity{folder: winFolder(sidSomeoneElse)}, ""), ErrUntrusted,
			fmt.Sprintf("'%s' is owned by %s, not this user, ", folder, sidSomeoneElse))
		requireKeyFileError(t, verifyWinFolder(map[string]winSecurity{folder: winFolder("")}, ""), ErrUntrusted, "an unknown principal")
	}
	for _, link := range []string{winParent, winOut} {
		requireKeyFileError(t, verifyWinFolder(nil, link), ErrUntrusted, fmt.Sprintf("'%s' is a symbolic link, junction or other reparse point", link))
	}
}

func TestExtendedLength_IsGivenToLongPathsOnly(t *testing.T) {
	name := strings.Repeat("a", 250)
	for path, want := range map[string]string{
		winOut:                   winOut,
		winRoot + name:           `\\?\C:\` + name,
		`\\server\share\` + name: `\\?\UNC\server\share\` + name,
		`\\?\C:\` + name:         `\\?\C:\` + name,
	} {
		if got := extendedLength(path); got != want {
			t.Errorf("%s: got %s", path, got)
		}
	}
}

// A folder that another is only to be made in may let others create entries, as a data drive's root does,
// but not take over what is made there; and it may not be a link.
func TestWindowsPrivateFolder_AsAParent_IsHeldToTheRuleForAFolderAbove(t *testing.T) {
	check := func(parent winSecurity, link string) error {
		folders := map[string]winSecurity{winRoot: winFolder(sidTrustedInstaller), winParent: parent}
		return verifyWinFolderAs(true, folders, link, []string{winRoot, winParent})
	}
	if err := check(winFolder(sidSystem, allow(sidAuthenticated, rightsWrite)), ""); err != nil {
		t.Error(err)
	}
	dataDrive := map[string]winSecurity{winRoot: winFolder(sidSystem, allow(sidAuthenticated, rightsModify))}
	if err := verifyWinFolderAs(true, dataDrive, "", []string{winRoot}); err != nil {
		t.Error(err)
	}
	requireKeyFileError(t, check(winFolder(sidSystem, allow(sidUsers, rightDeleteSubdirectoriesAndFiles)), ""), ErrUntrusted, "grants ")
	requireKeyFileError(t, check(winFolder(sidSomeoneElse), ""), ErrUntrusted)
	requireKeyFileError(t, check(winFolder(sidSystem), winParent), ErrUntrusted, "reparse point")
}
