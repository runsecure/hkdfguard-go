// Package securefile reads a wrapped-key file only from where no untrusted account could have
// written or replaced it - the native library's hkdfguard_open_file checks, made in Go - for a key
// wrapper with no native library to read through, such as keywrapping/awskms. It is the Go port of
// the .NET HkdfGuard.SecureFile library, and applies the same rules as it and the Node, Python and
// Java ports - and, beyond them, refuses filesystems whose ownership can't be relied on (below).
//
// ReadTrustedKeyFile reads; KeyFileTrust says who, besides the operating system's administrators,
// may have written the file. ReadTrustedFile and ParseTrustedFile read any other file - a secret
// file, a certificate - from a location held to the same rules, with the same trust, but with none
// of a key file's rules about its contents: only a length limit the caller sets (the Go port of the
// .NET TrustedFile). It runs on Windows, Linux and Apple silicon Macs with no native
// HkdfGuard library installed and without cgo: on Linux and macOS the checks are lstat, readlink,
// open with O_NOFOLLOW, fstat and statfs (golang.org/x/sys/unix), plus the POSIX access ACL (lgetxattr) on
// Linux and the extended ACL (libSystem's acl_get_link_np, called as x/sys/unix calls libc) on
// macOS; on Windows they are Win32 calls - owner
// and DACL, reparse points, final path, drive type - made through golang.org/x/sys/windows.
//
// Whoever can replace a key file - and can also wrap under the KEK, as anyone allowed to encrypt
// with a network KMS key can - chooses the DEK new data is encrypted under. So a key file and every
// folder above it must be owned by a trusted principal, and no one else may write, replace, rename
// or re-permission any of them:
//
//   - Windows: the file must be on a local fixed drive, reached through real folders (no symbolic
//     link, junction, mount point or substituted drive; an 8.3 short name that exists is expanded
//     first). Every folder, and the file, is checked for being a link from the drive root down
//     before anything is opened through it, so a link to another machine is refused without that
//     machine being contacted. It and every folder above it must be owned by, and modifiable only by, SYSTEM,
//     Administrators, TrustedInstaller or a trusted principal. The drive root is held only to what
//     could rename or delete what is beneath it. The file's owner and DACL are read through the
//     handle it is read from, opened with read sharing only.
//   - Linux and Apple silicon macOS: it and every directory above it must be owned by root or a
//     trusted user and writable by nobody else (by its group only if that group is trusted), and
//     only symbolic links a trusted user owns are followed; the resolved path is then opened with
//     O_NOFOLLOW and must still be a regular file. Write granted by an ACL counts too: on Linux,
//     every named user and group a group-writable item's POSIX access ACL lets write must be
//     trusted; on macOS, every user and group an allow entry of any item's extended ACL (chmod +a)
//     lets write, delete, add or remove entries, rewrite the ACL or take ownership must be - so
//     "everyone allow write" is refused. Deny entries, and entries only passed on to new children,
//     are ignored; an entry that can't be read or mapped to a user or group refuses the location.
//     Each must also be on a filesystem where the owner and mode are this machine's to enforce:
//     a network filesystem (NFS, SMB, 9p, Ceph, AFS, Lustre and the like), a folder a virtual
//     machine shares with its host, and a macOS volume mounted with ownership ignored are refused,
//     and so is a FUSE filesystem unless root or a trusted user serves it (on Linux the mount's
//     user_id in /proc/self/mountinfo; on macOS the user who mounted it).
//   - Everywhere: the contents must be 1 to hkdfguard.MaxWrappedKeyBytes bytes - never more than one
//     byte past that is read - and must not look like an unwrapped key (32 raw bytes, optionally
//     followed by one line ending (LF or CRLF), or a 32-byte key as hex or base64).
//
// A refusal is a *KeyFileError, matchable with errors.Is against fs.ErrNotExist, fs.ErrPermission
// (a location that isn't trusted matches both ErrUntrusted and fs.ErrPermission),
// hkdfguard.ErrInvalidKeyFile (a key file's contents), ErrTooLarge (a trusted file over its limit)
// or ErrBusy.
//
// This module does not depend on, or load, the native KMS library or its loader.
package securefile
