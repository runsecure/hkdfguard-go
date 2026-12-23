// Package securefile reads a file only from where no untrusted account could have written or
// replaced it: a secrets file of already encrypted values, a certificate, anything whose location
// must be held to an administrator's. It is the Go port of the .NET HkdfGuard.SecureFile library's
// KeyFileTrust and TrustedFile, and applies the same rules as it and the Node, Python and Java
// ports - and, beyond them, refuses filesystems whose ownership can't be relied on (below).
//
// Key files are not read here: the native library alone reads a key file, under its own key file
// roots and checks, so these rules are never applied to one.
//
// ReadTrustedFile and ParseTrustedFile read; KeyFileTrust says who, besides the operating system's
// administrators, may have written the file. What the contents must look like is the caller's to
// check: the only rule here is a length limit the caller sets. It runs on Windows, Linux and Apple
// silicon Macs with no native HkdfGuard library installed and without cgo: on Linux and macOS the
// checks are lstat, readlink, open with O_NOFOLLOW, fstat and statfs (golang.org/x/sys/unix), plus
// the POSIX access ACL (lgetxattr) on Linux and the extended ACL (libSystem's acl_get_link_np,
// called as x/sys/unix calls libc) on macOS; on Windows they are Win32 calls - owner and DACL,
// reparse points, final path, drive type - made through golang.org/x/sys/windows.
//
// Whoever can replace such a file chooses what the application reads from it. So the file and
// every folder above it must be owned by a trusted principal, and no one else may write, replace,
// rename or re-permission any of them:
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
//     O_NOFOLLOW and O_NONBLOCK, and what is opened must be the file that was checked - the same
//     device and inode, owner, group and mode. Write granted by an ACL counts too: on Linux,
//     every named user and group a group-writable item's POSIX access ACL lets write must be
//     trusted; on macOS, every user and group an allow entry of any item's extended ACL (chmod +a)
//     lets write, delete, add or remove entries, rewrite the ACL or take ownership must be - so
//     "everyone allow write" is refused. A macOS entry's rights are read whole, so one granting
//     only the generic write or all right, which ls -le shows as granting nothing, counts too, as
//     does a right this package doesn't know. Deny entries, and entries only passed on to new children,
//     are ignored; an entry that can't be read or mapped to a user or group refuses the location.
//     Each must also be on a filesystem where the owner and mode are this machine's to enforce:
//     a network filesystem (NFS, SMB, 9p, Ceph, AFS, Lustre and the like), a folder a virtual
//     machine shares with its host, and a macOS volume mounted with ownership ignored are refused,
//     and so is a FUSE filesystem unless root or a trusted user serves it (on Linux the mount's
//     user_id in /proc/self/mountinfo; on macOS the user who mounted it).
//
// The path itself must be chosen by an administrator - in configuration, or a deployment's
// environment - never taken from a user. The checks above say whether the file at a path is
// trusted, not whether the path is the right one, and on Linux the filesystem check is a list of
// remote types: any type it doesn't name counts as local. A disk image a desktop user has
// mounted (udisks, under /run/media/<user>), say, keeps the ownership written in it, so its files
// can show as root's; and a network filesystem missing from the list (BeeGFS, OCFS2) passes as
// local. Neither matters for a path an administrator chose.
//
// Who may read a file is not checked by default: the rules are about who could have written it.
// KeyFileTrustOptions.RequirePrivateSecrets also refuses a secret file - one ParseTrustedFile reads,
// such as a private key - that anyone but the administrators, the trusted principals, this
// process's account and the secret reader groups may read: by the mode, an ACL entry, or on
// Windows a DACL entry granting read.
//
// A refusal is a *KeyFileError, matchable with errors.Is against fs.ErrNotExist, fs.ErrPermission
// (a location that isn't trusted matches both ErrUntrusted and fs.ErrPermission), ErrTooLarge (a
// file over its limit) or ErrBusy.
//
// On Windows any account that may read a file can hold it open without sharing it, or take an
// opportunistic lock on it, and so fail the read with ErrBusy: it is tried again briefly, and never
// waits on such a lock without end, but only permissions that let no untrusted account read the
// file keep it from failing.
//
// This module does not depend on, or load, the native library or its loader.
package securefile
