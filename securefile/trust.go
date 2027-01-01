package securefile

import "slices"

// KeyFileTrustOptions lists who NewKeyFileTrust trusts besides the operating system's
// administrators. Every list is optional.
type KeyFileTrustOptions struct {
	// WindowsPrincipals are Windows security identifiers (SIDs, such as a deployers group's
	// "S-1-5-21-...-1005") that may also own, and hold write rights on, a trusted file and the folders
	// above it. They are checked when a trusted file is read: one that is not a SID, and any group
	// every account, every signed-in one or a whole class of them is in, are refused then
	// (ErrInvalidTrust). Those are Everyone, Authenticated Users, Users, Guests, Pre-Windows 2000
	// Compatible Access, the logon-type groups (Local, Console Logon, Interactive, Network, Batch,
	// Service, Dialup, Remote Interactive Logon, Terminal Server User), This Organization, Other
	// Organization, Anonymous, Local account, All Services, Restricted and Write Restricted, the
	// authentication-method groups (NTLM, SChannel, Digest, and the two asserted identities), All
	// (Restricted) Application Packages, and any domain's Domain Users, Domain Guests and Domain
	// Computers. LOCAL SERVICE and NETWORK SERVICE are refused too: each is one account that
	// unrelated services run as, so trusting it trusts every one of them.
	WindowsPrincipals []string

	// UnixUserIDs are Linux and macOS user ids that may also own a trusted file, the directories above
	// it, and the symbolic links on its path.
	UnixUserIDs []uint32

	// UnixGroupIDs are Linux and macOS group ids whose members may write a trusted file or a directory
	// above it: a group-writable file or directory is refused unless its group is listed. Writable
	// by others is refused whatever is listed.
	UnixGroupIDs []uint32

	// AllowSharedSecrets lets a secret file - one read through ParseTrustedFile, as a PEM private key,
	// a PKCS#12 file and a Vault client key are - be read whoever else may read it. By default one is
	// refused that anyone but these may read: root and the Windows administrators, the trusted
	// principals above, the account this process runs as, and the reader groups below. On Linux and
	// macOS that is a file readable by others, a group-readable one unless its group is root's (gid 0),
	// a trusted group or a reader group, and one with an ACL entry letting any other user or group read
	// it; on Windows, one with an entry granting read to anyone else.
	//
	// Prefer naming the group the service reads its key through. Set this only for a file whose secret
	// is encrypted under a strong password: whoever reads the file can try passwords against it
	// offline. This module's callers ignore it for a private key no password protects
	// (KeyFileTrust.WithoutSharedSecrets). ReadTrustedFile, for contents that aren't secret, never
	// checks who may read.
	AllowSharedSecrets bool

	// SecretReaderUnixGroupIDs are Linux and macOS group ids that may read a secret file
	// without being trusted to write it: the group the service reads its key through, as in root:app
	// 0640.
	SecretReaderUnixGroupIDs []uint32

	// SecretReaderWindowsPrincipals are Windows security identifiers that may read a secret file
	// without being trusted to write it, such as a group the service's
	// account is in. The service's own account needn't be listed. A group every account (or a whole
	// class of them) is in is refused (ErrInvalidTrust), as for WindowsPrincipals.
	SecretReaderWindowsPrincipals []string
}

// KeyFileTrust is who, besides the operating system's administrators, ReadTrustedFile and
// ParseTrustedFile trust to have written a file they read: a secrets file or a certificate, never
// a key file (the native library alone reads those, under its own rules). The file and every
// folder above it must be owned by a trusted principal, and no one else may write, replace, rename
// or re-permission any of them: whoever can replace the file chooses what the application reads.
//
// Always trusted: SYSTEM, Administrators and TrustedInstaller on Windows; root on Linux and macOS.
// The zero value (AdministratorsOnly) trusts no one else, which is the default. Add the account or
// group your deployment writes these files as - never the account the application runs as, unless
// it is a developer machine: an application that can rewrite its own secrets files can be made to roll
// back to an older one.
//
// A KeyFileTrust is immutable: NewKeyFileTrust copies every list, and the accessors return copies,
// so a list changed afterwards doesn't change what is trusted.
type KeyFileTrust struct {
	windowsPrincipals       []string
	unixUserIDs             []uint32
	unixGroupIDs            []uint32
	allowSharedSecrets      bool
	secretReaderUnixGroups  []uint32
	secretReaderWindowsSIDs []string
}

// AdministratorsOnly trusts only the operating system's administrators. It is the zero
// KeyFileTrust, and the default.
func AdministratorsOnly() KeyFileTrust { return KeyFileTrust{} }

// NewKeyFileTrust trusts the administrators and everyone options lists, copying each list:
//
//	trust := securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{
//		WindowsPrincipals: []string{"S-1-5-21-1111111111-2222222222-3333333333-1005"},
//		UnixUserIDs:       []uint32{1001},
//		UnixGroupIDs:      []uint32{2001},
//	})
func NewKeyFileTrust(options KeyFileTrustOptions) KeyFileTrust {
	return KeyFileTrust{
		windowsPrincipals: slices.Clone(options.WindowsPrincipals),
		unixUserIDs:       slices.Clone(options.UnixUserIDs),
		unixGroupIDs:      slices.Clone(options.UnixGroupIDs),

		allowSharedSecrets:      options.AllowSharedSecrets,
		secretReaderUnixGroups:  slices.Clone(options.SecretReaderUnixGroupIDs),
		secretReaderWindowsSIDs: slices.Clone(options.SecretReaderWindowsPrincipals),
	}
}

// WindowsPrincipals returns a copy of the trusted Windows SIDs, as given.
func (t KeyFileTrust) WindowsPrincipals() []string { return slices.Clone(t.windowsPrincipals) }

// UnixUserIDs returns a copy of the trusted Linux and macOS user ids.
func (t KeyFileTrust) UnixUserIDs() []uint32 { return slices.Clone(t.unixUserIDs) }

// UnixGroupIDs returns a copy of the trusted Linux and macOS group ids.
func (t KeyFileTrust) UnixGroupIDs() []uint32 { return slices.Clone(t.unixGroupIDs) }

// AllowSharedSecrets reports whether a secret file is read even if someone other than the trusted
// principals, this process's account and the reader groups may read it (KeyFileTrustOptions).
func (t KeyFileTrust) AllowSharedSecrets() bool { return t.allowSharedSecrets }

// WithoutSharedSecrets is t with AllowSharedSecrets off: the trust to read a secret with that nothing
// else protects, such as an unencrypted private key.
func (t KeyFileTrust) WithoutSharedSecrets() KeyFileTrust {
	t.allowSharedSecrets = false
	return t
}

// SecretReaderUnixGroupIDs returns a copy of the Linux and macOS groups that may read a secret file.
func (t KeyFileTrust) SecretReaderUnixGroupIDs() []uint32 {
	return slices.Clone(t.secretReaderUnixGroups)
}

// SecretReaderWindowsPrincipals returns a copy of the Windows SIDs that may read a secret file, as given.
func (t KeyFileTrust) SecretReaderWindowsPrincipals() []string {
	return slices.Clone(t.secretReaderWindowsSIDs)
}

// mayReadSecretAsGroup reports whether members of gid may read a secret file: root's group, a
// trusted group or a reader group.
func (t KeyFileTrust) mayReadSecretAsGroup(gid uint32) bool {
	return gid == 0 || t.isTrustedGroup(gid) || slices.Contains(t.secretReaderUnixGroups, gid)
}

// isTrustedUser reports whether uid is root or a trusted user.
func (t KeyFileTrust) isTrustedUser(uid uint32) bool {
	return uid == 0 || slices.Contains(t.unixUserIDs, uid)
}

// isTrustedGroup reports whether gid is a trusted group.
func (t KeyFileTrust) isTrustedGroup(gid uint32) bool {
	return slices.Contains(t.unixGroupIDs, gid)
}
