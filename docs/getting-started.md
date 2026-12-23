# Getting started

This tutorial takes one machine from nothing to encrypting and decrypting with a key protected by
the platform: the TPM on Windows, the Secure Enclave on a Mac. It then replaces that in-memory key
with a durable key file, which is what a real deployment uses.

It takes about 20 minutes. You need one of:

- Windows 10 or 11, or Windows Server 2019 or later, with administrator rights for one step.
- macOS 13 or later on Apple silicon, with the Xcode Command Line Tools (`xcode-select --install`):
  the native library is loaded through cgo, so a C compiler is needed to build against it.

And, on either:

- Go 1.26 or later for the root module, and Go 1.27.1 or later for the others. The modules name
  Go 1.27.5 in their `toolchain` directive, so `go` downloads it on first use.
- The HkdfGuard native package for your platform, 0.9.4 or later.

Linux works the same way with its own paths and a TPM-backed KEK; see the
[CLI reference](reference/cli.md#linux). On Linux, key files must also go in a folder the native
policy allows; step 5 says where.

## How the pieces fit

HkdfGuard never holds your master key. There are two keys:

- The **KEK** (key-encryption key) lives in the TPM, or in the Secure Enclave on a Mac. It never
  leaves it. Each KEK is identified by a **service name**, such as `com.example.myapp`.
- A **DEK** (data encryption key) is what actually encrypts your data, with AES-256-GCM or
  ChaCha20-Poly1305. On disk it exists only *wrapped*, encrypted under the KEK. The native library
  unwraps it into its own protected memory and does the encryption there, so your process never
  holds the DEK.

Two separate things are installed:

| Part | Where it comes from | What it does |
|---|---|---|
| The Go modules | `go get github.com/runsecure/hkdfguard-go` and `.../native` (`.../cryptoprovider/managed` for step 5) | Everything your code calls |
| The native library and its `hkdfguard` tool | The HkdfGuard native package: `%ProgramFiles%\HkdfGuard\v1` on Windows, `/Library/Application Support/HkdfGuard/v1` on macOS | Hold and use the KEK, read key files, and encrypt and decrypt |

The Go library loads the native library only from that location, and only after checking the
folder's ownership and permissions, the library's code signature and its version. It never searches
`PATH`, `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH` or your application folder.

## 1. Install the native package

**Windows:** run the HkdfGuard installer as an administrator.

> **TODO (maintainer):** give the installer's file name and where to download it, and say whether
> it creates the `HkdfGuardUsers` group.

Check that it installed:

```powershell
Get-AuthenticodeSignature "$env:ProgramFiles\HkdfGuard\v1\HkdfGuard.dll" | Select-Object Status, SignerCertificate
```

`Status` must be `Valid`. When it loads the library, the `native` module also checks whether the
signing certificate has been revoked, fetching revocation data if the host can reach it. Only a
definite revocation stops the load; an offline host still starts.

**macOS:** install the native package system-wide, to `/Library/Application Support/HkdfGuard/v1`.
A per-user install at `~/.hkdfguard/v1` is not loaded: anything running as you can replace it, even
between the moment it is checked and the moment it is loaded. If you can't install system-wide on
your own development machine, build with `-tags hkdfguard_macos_user_install`; that binary loads
the per-user install when there is no system-wide one (from your account's home folder, as the
account database gives it; setting `$HOME` doesn't move it). Never deploy a binary built with that
tag.

> **TODO (maintainer):** give the package's file name and where to download it.

Check that it installed, with the same requirement the library applies when it loads:

```sh
codesign --verify --strict \
  -R='identifier "libhkdfguard" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "MFW3T8R8J3"' \
  "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib" && echo OK
```

On every platform the library must be release 0.9.4 or later; an older one is refused even though
it is genuinely signed.

## 2. Provision a KEK for your service

Choose a service name. It is 1 to 128 ASCII letters, digits or dots, doesn't start with a dot,
and never contains `..`. Reverse-DNS style works well: `com.example.myapp`. Hyphens are not
allowed.

**Windows:** open PowerShell **as administrator** and run:

```powershell
& "$env:ProgramFiles\HkdfGuard\v1\hkdfguard.exe" provision --service-name com.example.myapp
```

This creates the KEK in the TPM. Running it again is safe: if the KEK already exists, the command
only checks that its properties and access list are still correct.

Then let the account your application runs as use the KEK by adding it to the `HkdfGuardUsers`
group:

```powershell
Add-LocalGroupMember -Group HkdfGuardUsers -Member "$env:USERDOMAIN\$env:USERNAME"
```

Sign out and back in, so your session picks up the new group.

> **Security:** add only the accounts that run your application. Any member of the group can use
> every KEK the group is allowed to use.

**macOS:** run, as the account your application will run as (not with `sudo`):

```sh
"/Library/Application Support/HkdfGuard/v1/hkdfguard" provision --service-name com.example.myapp
```

This creates the KEK in the Secure Enclave and prints its **fingerprint**: record it, `wrap` and
`retire` can be told to insist on it. Running it again is safe. The KEK's keychain item is created
in that account's login keychain, so provision as the account that will use it.

> **Security:** in this mode the keychain item's access list names the binary that created it, the
> tool. The first time any other binary - your application, after each rebuild - uses the KEK in a
> logged-in session, macOS asks whether to allow it; choose **Always Allow**. In a session with no
> UI (ssh, a launch daemon outside a login session), the library reports status -18 instead. Run
> unattended consumers as a LaunchAgent inside a logged-in session.

## 3. Encrypt and decrypt with an in-memory key

Create a program and add the modules:

```sh
mkdir hkdfguarddemo && cd hkdfguarddemo
go mod init hkdfguarddemo
go get github.com/runsecure/hkdfguard-go github.com/runsecure/hkdfguard-go/native
```

> **TODO (maintainer):** confirm these module paths resolve once the modules are tagged. Until
> then, add `replace` directives pointing at a checkout of `hkdfguard-go` (the root, and the
> `native` and `cryptoprovider/managed` module directories).

Write `main.go`:

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/native"
)

func main() {
	ctx := context.Background()

	ring, err := dek.Build(ctx, dek.Config{
		CryptoProviderFactory: native.NewFactory(),
		ServiceName:           "com.example.myapp",
		EphemeralKeyStorage:   hkdfguard.EphemeralKeysNative,
		EphemeralKeys:         []dek.EphemeralKey{{Version: 1}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer ring.Close()

	protector, err := ring.CreateProtector("customer-notes")
	if err != nil {
		log.Fatal(err)
	}
	encrypted, err := protector.Encrypt(ctx, []byte("The launch code is 0000"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(encrypted)

	size, err := protector.MaxDecryptedLength(ctx, encrypted)
	if err != nil {
		log.Fatal(err)
	}
	buffer := make([]byte, size)
	defer hkdfguard.Wipe(buffer)
	n, err := protector.Decrypt(ctx, encrypted, buffer)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", buffer[:n])
}
```

Run it with `go run .` on Windows, or `CGO_ENABLED=1 go run .` on macOS. You should see something
like:

```text
enc::v1::35zt4fIdLUCinFy3S6/8N1yf53CaMBiU+eRmC2PyVVIJV+LwFzm7Q3xf2sU/JmatNCgp
The launch code is 0000
```

What happened:

- `dek.Build` asked the native library to generate a fresh DEK and wrap it under your KEK. The
  ring keeps only the wrapped form, in memory. The plaintext DEK was never on disk, and never in
  your process.
- `enc::v1::...` is the stored form: `v1` is the key version, and the rest is the ciphertext in
  base64. It is the same format the .NET libraries write and read. The key is AES-256-GCM, the
  default; `Algorithm: hkdfguard.ChaCha20Poly1305` in `dek.Config` would make it
  ChaCha20-Poly1305.
- `"customer-notes"` is the protector's **purpose**. It is bound into every value, so a value
  encrypted by one protector never decrypts under a protector with another name.
- The native library re-checks the KEK on a timer, once a minute by default. If the KEK stops being
  available (it was deleted, or your account lost access), encryption and decryption stop after
  three failed checks, with `hkdfguard.ErrKeyAccessSuspended`, until access returns. The machine's
  HkdfGuard policy sets those numbers, not your code.
- Plaintext travels as `[]byte`, never as a `string`, so it can be zeroed: `hkdfguard.Wipe`
  clears the buffer when you are done, and `Encrypt` zeroes what it was given.

**The catch:** an ephemeral key exists only in this process. Run the program again and the first
value can't be decrypted, because that key is gone. That's right for short-lived data such as
session tokens. Data you store needs a key file.

Without `EphemeralKeyStorage: hkdfguard.EphemeralKeysNative`, the ephemeral key is a managed one: a
random DEK in your process's memory, with no KEK. It needs no native library at all (build the
ring with `managed.NewFactory()` from `cryptoprovider/managed`), but a crash dump or debugger that
reads your process can read it.

## 4. Understand key files

A **key file** holds one wrapped DEK. It is useless without the KEK, so it is not a secret in the
usual sense, but its permissions still matter. Anyone who can replace it controls the key your
application encrypts new data with.

You create a key file once per release, or per key rotation, with `hkdfguard wrap`. The tool
reads the DEK on standard input, wraps it under the service's KEK, and writes the file so that
only its owner can read and write it. Its `--group` option adds a local group whose members can
read the file too: the group your application's account is in.

Only the native library reads key files. Your application passes it the path; the Go library never
opens the file. The native library refuses:

- a file, or a folder above it, that an untrusted account could write or replace, and a path
  through a symbolic link, junction or other reparse point, an 8.3 short name (`PROGRA~1`), or a
  network, mapped or SUBST drive - a folder created directly under `C:\` inherits "Authenticated
  Users: Modify" and is refused until its permissions are narrowed;
- a file that isn't beneath a key file root of the native policy (status -40; step 5 lists the
  defaults);
- a file holding what looks like an *unwrapped* key - 32 raw bytes, optionally followed by one
  line ending (LF or CRLF), or 64 hex digits, or base64, with or without surrounding whitespace.
  Treat that as a key exposure: the key is compromised;
- a file of the wrong size, or the right size but not a valid wrapped key. A key file written
  before 0.9.4 is refused this way too.

Each refusal is a `*native.Error` naming the service, the file, the status and what it means.

Whether `wrap` needs elevation, and which accounts may use a service's KEK, is up to the native
library on each platform; see `hkdfguard wrap --help` and the native library's documentation.

Where does the DEK come from? In a deployment pipeline, `managed.PipelineDataProtector` (module
`cryptoprovider/managed`) generates it in memory and encrypts your configuration secrets under it.
At the end of the pipeline it hands the same DEK to `wrap`, and nowhere else. This tutorial skips
the configuration secrets and only creates the file.
[Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) shows the whole pipeline.

## 5. Create a key file

Add the managed module (`go get github.com/runsecure/hkdfguard-go/cryptoprovider/managed`) and this
function. It generates a DEK and writes it to `wrap`'s standard input, from a buffer it zeroes
afterwards:

```go
import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
	"github.com/runsecure/hkdfguard-go/dek"
)

// createKeyFile generates a DEK, writes it to the tool's wrap command on standard input, and
// zeroes every copy it controls. group is the local group allowed to read the key file (Windows
// requires it; leave it empty elsewhere).
func createKeyFile(ctx context.Context, toolPath, serviceName, keyFilePath, group string) error {
	// The pipeline protector generates the DEK in memory; Close zeroes it and its base64 form.
	protector, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), 1, hkdfguard.AES256GCM)
	if err != nil {
		return err
	}
	defer protector.Close()

	args := []string{"wrap", "--service-name", serviceName, "--key-file-path", keyFilePath, "--dek-stdin"}
	if group != "" {
		args = append(args, "--group", group)
	}
	tool := exec.CommandContext(ctx, toolPath, args...)
	tool.Stdout, tool.Stderr = os.Stdout, os.Stderr
	stdin, err := tool.StdinPipe()
	if err != nil {
		return err
	}
	if err := tool.Start(); err != nil {
		return err
	}

	// The DEK crosses to the tool from the protector's own buffer, straight into the pipe.
	writeErr := protector.WriteDEK(ctx, stdin)
	closeErr := stdin.Close() // the tool sees the end of its input
	if err := tool.Wait(); err != nil {
		return fmt.Errorf("hkdfguard wrap: %w", err)
	}
	return errors.Join(writeErr, closeErr)
}
```

The key file doesn't record the algorithm. Whatever registers it must name the one its protector
used, here AES-256-GCM.

Before you call it on Windows, prepare the folder it writes to. The native library reads key files
only beneath its key file roots (`KeyRootPaths`, by default `%SystemDrive%\HkdfGuardKeys`), refuses
one anywhere under `C:\ProgramData`, where every user may create entries, and refuses a folder
created directly under `C:\` with its default permissions. From an elevated PowerShell, give the
key files a folder of their own, with inherited permissions removed:

```powershell
New-Item -ItemType Directory -Force C:\HkdfGuardKeys\com.example.myapp | Out-Null
icacls C:\HkdfGuardKeys /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" "HkdfGuardDeployers:(OI)(CI)M"
icacls C:\HkdfGuardKeys /setowner "*S-1-5-32-544" /T
```

On Linux, use a folder per service beneath one of the policy's key file roots, by default
`/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys`: for example
`/etc/hkdfguard/keys/com.example.myapp/`. On macOS the roots are `KeyFileRoots`: by default
`/Library/Application Support/HkdfGuard/keys`, and `~/.hkdfguard` while no policy is installed.
The library refuses a key file anywhere else with status -40, unless the policy lists its folder.

Then, on Windows, make the call from an elevated prompt, or as a member of `HkdfGuardDeployers`.
Under the production security model, the Windows default, `wrap` refuses any other account, and
the library doesn't trust a key file that the application's own account wrote. The native
library's
[administration guide](https://github.com/runsecure/hkdfguard-native-windows/blob/main/docs/admin-guide.md#where-to-keep-key-files)
explains both rules.

Call it once. On Windows:

```go
err := createKeyFile(ctx,
	filepath.Join(os.Getenv("ProgramFiles"), `HkdfGuard\v1\hkdfguard.exe`),
	"com.example.myapp",
	`C:\HkdfGuardKeys\com.example.myapp\v1.key`,
	"HkdfGuardUsers")
```

On macOS, as the account that provisioned the KEK, on a development Mac with no policy installed,
after creating the folder with `mkdir -p -m 0700 ~/.hkdfguard/com.example.myapp` (the native
library trusts a key file in a folder owned by you or root that no one else can write):

```go
home, err := os.UserHomeDir()
if err != nil {
	log.Fatal(err)
}
err = createKeyFile(ctx,
	"/Library/Application Support/HkdfGuard/v1/hkdfguard",
	"com.example.myapp",
	filepath.Join(home, ".hkdfguard/com.example.myapp/v1.key"),
	"")
```

> **Security:** pass the DEK on standard input, as above, and give `WriteDEK` the pipe itself, never
> a `*bufio.Writer` or `bytes.Buffer`, which keep a copy nothing wipes. Never pass it as a
> command-line argument or an environment variable: process listings, shell history, CI logs and
> crash dumps record those. Don't build it in a PowerShell or Bash variable either, and never
> convert `KeyBase64()` to a Go `string`. Those can't be cleared from memory. And never store it
> anywhere else: the key file is its only durable copy.

## 6. Use the key file

Replace the ephemeral key with the key file:

```go
ring, err := dek.Build(ctx, dek.Config{
	CryptoProviderFactory: native.NewFactory(),
	ServiceName:           "com.example.myapp",
	KeyFiles: []dek.KeyFile{
		{Version: 1, Path: keyFilePath, Algorithm: hkdfguard.AES256GCM},
	},
})
```

Now values survive a restart: encrypt, run the program again, and decrypt the earlier value.
`dek.Build` opens the key file in the native library straight away, with a probe that runs every
check a first call would, so a missing or untrusted key file fails here, not at the first
`Encrypt`.

The `Version` you give a `dek.KeyFile` is what appears as `v1` in every value. When you rotate,
add a `v2.key` as `{Version: 2, Path: v2Path}`. New values use the highest version, and older
values still decrypt as long as their key file stays registered. Rotate by adding a version: if you
replace a version's key file in place, values the old DEK wrote stop decrypting.

> This step makes the key file the key your program encrypts with, so you can watch a value survive
> a restart. In an application, key files hold what your deployment pipeline encrypted, and are
> read at runtime to decrypt it. For values the application encrypts while it runs, add an
> ephemeral key at a higher version (`EphemeralKeys: []dek.EphemeralKey{{Version: 2}}`): its
> encryption budget is counted exactly, in the one process that holds it. See the README's
> *Key concepts*.

On Windows, the native library locks each open key's memory into RAM, 28 KiB per key file or
native ephemeral key, plus 4 KiB once per process. Windows limits how much a process may lock by
its minimum working set. The default fits about six keys, and the library leaves raising it to your
application. If the process holds more than two or three keys at once, raise it once at startup,
before building the key ring:

```go
// SessionMaxSessions, plus the native ephemeral keys held at once.
if err := native.ReserveSessionMemory(8 + 2); err != nil {
	log.Fatal(err)
}
```

Count every session the process holds at once: each key file once per identity that uses it (up to
the policy's `SessionMaxSessions`, 8 by default, at most 64), plus each native ephemeral key it
holds (up to `SessionMaxWrappedSessions`, 16 by default, at most 256). Sizing for the policy's
limits covers anything the library will open. Each call adds to what earlier calls reserved, so call
it once.

It raises the maximum working set and then the minimum, keeping each limit hard or soft as it was,
and changes nothing if Windows refuses. It needs the "Increase a process working set" right
(`SeIncreaseWorkingSetPrivilege`), which Windows grants to Users by default. On Linux and macOS it
does nothing, so cross-platform code can call it unconditionally: there the library locks with
`mlock`, bounded by `RLIMIT_MEMLOCK`, which the service's configuration sets (`LimitMEMLOCK=` in a
systemd unit). Don't set the policy's `SessionRequireLockedMemory` to 0 to avoid this: keys could
then be paged out to disk.

How old a DEK may get before it stops encrypting is the native library's policy, not your code's:
its `encrypt_max_age_seconds` and `max_age_seconds` limits, which are unset by default. Past the
first, encrypting fails with `hkdfguard.ErrEncryptionLimitReached` and values under that key file
still decrypt; deploy a new key file at a higher version.

The same settings can come from a file shared with the .NET port: `dek.OptionsFromJSON` reads the
`HkdfGuard` section of an `appsettings.json`, with the same field names (`ServiceName`,
`Algorithm`, `EphemeralKeyStorage`, `KeyFiles` - each a `Version`, `Path` and optional
`Algorithm` - `EphemeralKeys`, ...), and `Options.Config(native.NewFactory())` turns it into the
`dek.Config` above.

## If something goes wrong

Every error wraps a sentinel you can test with `errors.Is`. A key the native library refused is a
`*native.Error` (`errors.As`) whose message names the service and the key file and includes the
status code and its meaning. The status codes are the same on Windows, Linux and macOS.

| You see | Cause | Fix |
|---|---|---|
| `native.ErrNotInstalled` | The native package isn't installed at its fixed location | Step 1 |
| `native.ErrUntrusted` | The installed library, or a folder above it, failed verification: wrong signature, older than 0.9.4, writable by non-administrators, or (macOS) a `DYLD_LIBRARY_PATH` entry shadows it, or `DYLD_INSERT_LIBRARIES` or another dyld variable that injects or substitutes code is set | Reinstall the native package, 0.9.4 or later; don't change that folder's permissions; clear the linker variables |
| `native.ErrUnsupportedPlatform` | Built with `CGO_ENABLED=0` on macOS or Linux, or an Intel Mac / an amd64 binary under Rosetta | Build with `CGO_ENABLED=1` for `darwin/arm64` |
| `hkdfguard.ErrUnsupported` saying the library does not support something | The installed library is older than 0.9.4, or broken | Install 0.9.4 or later |
| `native.Error` status `-17` | No KEK is provisioned for this service name | Step 2, with the same service name |
| `native.Error` status `-18` (Windows) | The KEK exists, but this account may not use it | Add the account to `HkdfGuardUsers`, then sign out and in |
| `native.Error` status `-18` (macOS) | The keychain would not answer: locked, no UI session for the access prompt, or the prompt was declined | Run from a logged-in session and choose Always Allow |
| `native.Error` status `-16` or `-11` | The key file was wrapped under a different service's KEK, or altered | Use the service name the file was created with, or restore the file from your deployment artifacts |
| `fs.ErrNotExist`, status `-32` | The key file, or a folder in its path, does not exist | Check the path in `KeyFiles` |
| `fs.ErrPermission`, status `-33` or `-39` | This account may not read the key file, or its path isn't trusted: a link, junction or short name in it, or a file or folder another account can write | Grant read access; move the file to a folder only administrators (and deployers) can write to, and use its full path |
| `fs.ErrPermission`, status `-40` | The key file isn't beneath a key file root of the policy | Move it to a folder per service under a root: Linux `/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys`; macOS `/Library/Application Support/HkdfGuard/keys`, or `~/.hkdfguard` with no policy installed; Windows `%SystemDrive%\HkdfGuardKeys` |
| `hkdfguard.ErrInvalidKeyFile`, status `-37` | The "key file" holds what looks like an **unwrapped** key | Treat the key as exposed: replace it, delete the file, and create a key file with `wrap` |
| `hkdfguard.ErrInvalidKeyFile`, status `-35`, `-36` or `-38` | The file isn't a key file: wrong size, or not a valid wrapped key. `-35` is also what a key file written before 0.9.4 gives | Check the path; recreate it with `wrap` |
| `hkdfguard.ErrAuthenticationFailed` naming the key and an algorithm | The value was altered, or was written under another algorithm or DEK | Register the key file with the algorithm its pipeline used |
| `hkdfguard.ErrInvalidAlgorithm` saying the key file was opened with the other algorithm | One key file registered under both algorithms in one process | A DEK has one algorithm: register it with the one its pipeline used, everywhere |
| `hkdfguard.ErrInvalidServiceName` | The name breaks the rule in step 2 | Use letters, digits and dots only |
| `native.Error` status `-118` | Windows: the process's minimum working set is too small to lock another key's memory | Raise the working set at startup (step 6) |
| `hkdfguard.ErrKeyAccessSuspended`, status `-112` | The KEK stopped answering for three refreshes in a row and the policy fails closed | Restore access to the KEK; operations resume on the next successful refresh |
| `hkdfguard.ErrEncryptionLimitReached` naming `encrypt_max_age_seconds` | The key file's DEK is older than the policy allows for encrypting | Wrap a new key file and register it at a higher version (step 6); old values keep decrypting |

## Next steps

- [`hkdfguard` tool reference](reference/cli.md): every command and option.
- [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md).
- [Protect a certificate's password](how-to/protect-a-certificate-password.md).
- The README's *Key rotation*, `dek`, `encryptedconfig` and `cache` sections, until their how-to
  pages are written.
