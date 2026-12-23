# `hkdfguard` tool reference

The `hkdfguard` tool is installed with each platform's native HkdfGuard package: as
`hkdfguard.exe` on Windows, `/usr/bin/hkdfguard` on Linux, and `hkdfguard` beside
`libhkdfguard.dylib` on macOS. It does the jobs the Go library deliberately can't:

- **`provision`** creates a service's KEK. Wrapping and unwrapping never create one.
- **`wrap`** turns a DEK into a key file, from plaintext or from a signed envelope.
- **`protect`** wraps a password into a protected-secret file, for `native.SecretSource` (Linux
  only).
- **`rewrap`** moves a key file to the service's current KEK, keeping its DEK.
- **`decrypt`** decrypts one value, for checking a deployment by hand.
- **`seal-dek`** and its companions seal a DEK into a signed envelope in a pipeline.
- **`status`** reports a service's KEK without changing anything.
- **`retire`** deletes a KEK. Only the tool can delete one; the library has no delete.

The Windows section below was taken from the tool's own `--help` output and checked against its
behavior, before 0.9.4. [Commands added in 0.9.4](#commands-added-in-094) was taken from the Linux
tool's `--help`. The macOS section is from the installed tool's `--help` output and observed
behavior, before 0.9.4.

The same tools serve the .NET port: a key file written by `wrap` is read by either library, and a
service provisioned once serves both.

- [Windows](#windows)
- [Commands added in 0.9.4](#commands-added-in-094)
- [Status codes](#status-codes)
- [macOS](#macos)
- [Linux](#linux)

## Windows

Installed at `%ProgramFiles%\HkdfGuard\v1\hkdfguard.exe`, beside `HkdfGuard.dll`.

```text
hkdfguard provision --service-name|-sn <name>
hkdfguard wrap --key-file-path|-kf <path> --service-name|-sn <name> (--dek-stdin | --dek-file <path>)
     [--group|-g <name>] [--force|-f]
hkdfguard retire --service-name|-sn <name> (--fingerprint|-fp <hex> | --corrupt)
     [--provider tpm|software]
hkdfguard status --service-name|-sn <name>
```

`--help`, or no arguments, shows the summary above.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or `--help`. For `status`, a definite answer (present, absent, corrupt or unusable) |
| 1 | The command ran and failed; the reason is on standard error. For `status`, it couldn't tell (for example, access denied) |
| 2 | Usage error: unknown command, or a required option missing |

Errors are written to standard error as `error: <reason>`. A native failure names the failing
call and its meaning.

### Service names

Every command takes `--service-name`. A service name is 1 to 128 characters, each an ASCII
letter, digit or `.`; it doesn't start with `.` and doesn't contain `..`. For example,
`com.example.myapp`. Use exactly the same name in the tool and in your application
(`dek.Config.ServiceName`, `dek.Options.ServiceName`, `native.NewSecretSource`). The tool checks
the name before anything else: `provision --service-name bad..name` fails with
`may not start with '.' or contain ".."`. The Go library checks it too
(`hkdfguard.ValidateServiceName`), before any native call.

### `provision`

```text
hkdfguard provision --service-name|-sn <name>
```

Makes sure the service's machine-wide KEK exists and passes verification. If it is missing,
`provision` creates it; if it exists, `provision` re-verifies its properties and access list. It
never wraps a DEK and never touches a file, so it is safe to run repeatedly, for example from
every deployment. It prints the KEK's fingerprint: record it, because `retire` requires it.

| Option | Short | Required | Meaning |
|---|---|---|---|
| `--service-name <name>` | `-sn` | Yes | The service whose KEK to create or verify |

**Run it elevated.** Creating a machine-wide KEK needs administrator rights.

The KEK is a non-exportable P-256 key in the Microsoft Platform Crypto Provider (the TPM), or in
the Microsoft Software Key Storage Provider when no TPM is available.

How the provider is chosen, the access list a new KEK gets, and the `KeyStoragePolicy` and
`KeyUseGroups` machine policies under `HKLM\Software\Policies\HkdfGuard` belong to the native
library. See the `hkdfguard-native-windows` documentation and `hkdfguard --help`.

Failures you may see:

| Status | Meaning | What to do |
|---|---|---|
| -18 | Not authorized, for example not elevated | Run from an elevated prompt |
| -4 | The key storage provider or key couldn't be opened or created | Check the TPM is enabled, or the storage policy |
| -9 | A machine policy value, such as `KeyStoragePolicy`, is invalid | Fix the policy value |
| -64 | A `KeyUseGroups` entry is unresolvable, not a group, not on this host, or over-broad | Fix the policy entry |
| -19 | The existing KEK's access list is missing, lacks SYSTEM or Administrators, or grants an over-broad principal | Investigate before re-provisioning: the KEK may have been tampered with |

### `wrap`

```text
hkdfguard wrap --key-file-path|-kf <path> --service-name|-sn <name> (--dek-stdin | --dek-file <path>)
     [--group|-g <name>] [--force|-f]
```

Wraps a DEK under the service's existing KEK and writes the result to a key file. It never creates
a KEK: run `provision` for the service first.

| Option | Short | Required | Meaning |
|---|---|---|---|
| `--key-file-path <path>` | `-kf` | Yes | Where to write the key file |
| `--service-name <name>` | `-sn` | Yes | The service whose KEK wraps the DEK |
| `--dek-stdin` | | One of these two | Read the DEK from standard input |
| `--dek-file <path>` | | One of these two | Read the DEK from a file. The file must be readable by its owner only, since it holds the plaintext DEK |
| `--group <name>` | `-g` | No | A local group allowed to read the key file, read-only: the group your application's account is in. Without it, only the file's owner can read it |
| `--force` | `-f` | No | Overwrite an existing key file |

**Input.** The DEK is exactly 32 random bytes, base64-encoded, which is 44 characters. One
trailing newline is allowed. `--dek-stdin` refuses an interactive console: pipe the DEK in.

> **Security:**
> - Never put the DEK in a command-line argument or an environment variable, where process
>   listings, shell history, CI logs and crash dumps can record it. Prefer `--dek-stdin`: a
>   `--dek-file` leaves the key on disk until it is securely deleted.
> - Don't build or hold the DEK in a PowerShell or Bash variable either: those strings can't be
>   cleared from memory. Write it to the tool's input from a byte buffer you zero afterwards. See
>   [Getting started, step 5](../getting-started.md#5-create-a-key-file) for a Go example using
>   `managed.PipelineDataProtector.WriteDEK`.
> - The key file must be a real file on a local drive, reached through real folders: the tool
>   refuses links, junctions, 8.3 short names (`PROGRA~1`), and mapped or SUBST drives. Keep it in
>   a folder only administrators can write to, beneath a key file root (`KeyRootPaths`, by default
>   `%SystemDrive%\HkdfGuardKeys`). A key file is not a secret, but anyone who can replace it
>   decides which key your application encrypts new data with.

**Reading it back.** Only the native library reads key files: the Go library passes it the path,
and the library applies the same rules when it opens the key file's session, at `dek.Build` and
again at every refresh. It refuses a key file that another account could have written or replaced,
one outside its key file roots, and one that holds what looks like an unwrapped key. See
[Status codes](#status-codes) for the refusals.

The key file doesn't record which algorithm its DEK encrypts with. Register it in the application
(`dek.KeyFile.Algorithm`) with the algorithm the pipeline that made the DEK used.

Failures you may see:

| Status | Meaning | What to do |
|---|---|---|
| -17 | No KEK is provisioned for this service | Run `provision` first |
| -18 | The KEK exists, but this account may not use it | Run as an account in `HkdfGuardUsers` or a `KeyUseGroups` group |
| -1 | Invalid argument, for example a DEK that isn't 32 bytes | Check the input is 44 base64 characters |

For the full set of `wrap` failures, including a `--group` that doesn't exist or isn't allowed,
see `hkdfguard wrap --help` and the native library's documentation.

### `status`

```text
hkdfguard status --service-name|-sn <name>
```

Read-only. Reports whether the service has a KEK (`present`, `absent`, `corrupt` or `unusable`),
which provider holds it, and its fingerprint. It also lists any other key under the service's
name in the key store the storage policy doesn't select. Run it from any account that can use the
key.

### `retire`

```text
hkdfguard retire --service-name|-sn <name> (--fingerprint|-fp <hex> | --corrupt) [--provider tpm|software]
```

Deletes the service's KEK. **Every DEK wrapped under it becomes permanently unrecoverable**, so
retire a KEK only after every application has moved to a new service name and no key file
wrapped under the old one is still needed. Run it elevated.

| Option | Short | Required | Meaning |
|---|---|---|---|
| `--service-name <name>` | `-sn` | Yes | The service whose KEK to delete |
| `--fingerprint <hex>` | `-fp` | One of these two | The 64 hex characters `provision` printed. Deletes only a KEK with exactly this fingerprint |
| `--corrupt` | | One of these two | Deletes a key under the service's name only if `status` reports it as corrupt: not a P-256 key at all |
| `--provider tpm\|software` | | No | Which key to delete when both key stores hold one for the service |

Each retirement is logged to the Windows Application event log as event 1004.

## Commands added in 0.9.4

> **TODO (maintainer):** these were taken from the Linux tool's `--help`. Confirm the options on
> Windows and macOS, whose libraries share the 0.9.4 ABI.

```text
hkdfguard wrap --key-file-path|-kf <path> --service-name|-sn <name>
     (--dek-stdin | --dek-file <path> | --dek-envelope-stdin | --dek-envelope-file <path>)
     [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]
hkdfguard protect --service-name|-sn <name> --secret-name|-sid <name>
     (--secret-stdin | --secret-file <path>) [--base64] [--fingerprint|-fp <64 hex chars>]
     (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout)
hkdfguard rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <64 hex chars>]
hkdfguard decrypt --key-file-path|-kf <path> --service-name|-sn <name> --algorithm|-alg <aesgcm256|chachapoly>
     (--value|-v <base64> | --value-stdin | --value-file <path>)
     (--secret-name|-sid <name> [--purpose configuration|cache] | --purpose none | --aad-hex <hex>)
     [--raw | --base64]
hkdfguard seal-dek --service-name|-sn <name> --to <encapsulation-key-file> --to-fingerprint <64 hex chars>
     --expires-in <seconds | Ns | Nm | Nh> (--dek-stdin | --dek-file <path>) --out <path>
     (--sign-key <signing-key-file>
      | --unsigned --signer-public-key <path> --message-out <path> --mu-out <path>)
```

### `wrap`, from an envelope

`wrap` also takes the DEK from a signed envelope that `seal-dek` made in the pipeline
(`--dek-envelope-stdin` or `--dek-envelope-file`), in place of `--dek-stdin` or `--dek-file`. It
verifies the envelope's signature against the signers the host's policy pins for the service
before it touches any key, then wraps the DEK exactly as it wraps a plaintext one. The key file is
the same either way.

`--fingerprint <hex>`, on `wrap`, `protect` and `rewrap`, makes the command write nothing unless the
service's KEK has that fingerprint, the one `provision` printed.

### `protect`

Linux only. Wraps a password, 1 to 256 bytes, under the service's KEK, bound to `--secret-name`,
and writes it to `--key-file-path` as `wrap` writes a key file. `native.SecretSource` reads it
back. On macOS and Windows a certificate lives in the keychain or certificate store, which needs no
password, so their tools have no `protect`.

| Option | Short | Required | Meaning |
|---|---|---|---|
| `--service-name <name>` | `-sn` | Yes | The service whose KEK wraps the password |
| `--secret-name <name>` | `-sid` | Yes | 1 to 64 lowercase ASCII letters, digits, `.`, `_` or `-` (`native.IsValidSecretName`). The application must give the same name to read the password |
| `--secret-stdin` | | One of these two | Read the password from standard input |
| `--secret-file <path>` | | One of these two | Read the password from a file |
| `--base64` | | No | The input is base64 of the password: for a binary password, or one that ends in a newline. Otherwise one trailing newline is ignored |
| `--key-file-path <path>` | `-kf` | Yes, for Go | Where to write the protected-secret file |
| `--group <name>` | `-g` | No | A group allowed to read the file: the application's |
| `--force` | `-f` | No | Overwrite an existing file |
| `--stdout` | | No | Print the wrapped password as base64 instead of writing a file. `native.SecretSource` doesn't read this form: only a file gets the library's ownership and trust checks |

See [Protect a certificate's password](../how-to/protect-a-certificate-password.md).

### `rewrap`

Re-wraps a key file in place under the service's current KEK: the same DEK, with the same creation
time, in a new payload. It is for moving a service to a new KEK, not for rotating its DEK, and
values under the key file keep decrypting. It fails, changing nothing, if the file is already
under the current KEK, unless `--fingerprint` names that KEK; with `--fingerprint`, it re-wraps
only to that KEK. The file keeps its owner and group, and is replaced atomically.

Because a rewrapped file keeps its DEK, a key file's write time says nothing about its DEK's age.
The native policy's `[payloads]` limits measure the DEK's own creation time instead.

### `decrypt`

Decrypts one value that a Go or .NET application or pipeline wrote, under a key file, and prints
the plaintext. It is for checking a deployment by hand, and needs only what the application needs:
to read the key file and reach the KEK.

- The value is the base64 after `enc::v<n>::`: strip the prefix first.
- `--algorithm` is the key file's: `aesgcm256` (AES-256-GCM) or `chachapoly` (ChaCha20-Poly1305).
- `--secret-name` with `--purpose configuration` (the default) reproduces the AAD `encryptedconfig`,
  the pipeline writers and the secrets-file caches (`cache/filepersecret`,
  `cache/jsonsecretsfile`) use (`hkdfguard.ConfigurationAAD`); `--purpose cache` a `cache.Cache`
  entry's (`hkdfguard.CacheAAD`). `--purpose none` is an empty AAD.

```sh
hkdfguard decrypt -kf /etc/hkdfguard/keys/com.company.orders/v3.key -sn com.company.orders \
    -alg aesgcm256 -sid ConnectionStrings:Db -v "${VALUE#enc::v*::}"
```

> **Security:** `--value` puts the ciphertext on the command line, which is harmless. The plaintext
> goes to standard output: don't run it where output is logged.

### `seal-dek` and signed delivery

`seal-dek` runs in the pipeline and needs no policy, provider or KEK. It seals one DEK, read on
standard input or from a file, into an envelope for one service on one host: encrypted to the
host's delivery key (`--to`, pinned by `--to-fingerprint`) and signed by the pipeline's signer
(`--sign-key`, or `--unsigned` and `attach-signature` for a KMS or HSM). `--expires-in` is 60
seconds to 24 hours, and must not exceed the host's `max_envelope_lifetime_seconds` (one hour by
default). `managed.PipelineDataProtector.WriteDEK` writes the DEK in the form it reads.

The host side - `delivery-key`, `delivery-signer`, and pinning signers in the policy - and the
envelope's limits are in [Deliver a DEK from a pipeline to a host](../how-to/deliver-a-dek.md) and
the native library's
[Delivering a DEK in an envelope](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/usage.md#delivering-a-dek-in-an-envelope).

## Status codes

The tool reports the native library's status codes, and the Go library reports the same codes in
its `*native.Error` messages. The table is shared, number for number, by the Windows, Linux and
macOS native libraries; the full list with meanings is the `statusDescriptions` table in
[`native/status.go`](../../native/status.go), with each platform's hints beside it
(`windowsStatusHints`, `linuxStatusHints`, `macStatusHints`).

A `*native.Error` unwraps to a sentinel, so `errors.Is` works without knowing the codes. Opening a
key file or a protected-secret file can fail with:

| Status | Meaning | `errors.Is` |
|---|---|---|
| -32 | The file, or a folder in its path, does not exist | `fs.ErrNotExist` |
| -33 | This account may not read the file | `fs.ErrPermission` |
| -34 | Not a regular file, in use by a writer, or a read failed | - |
| -35 | Shorter than a wrapped DEK. A key file or protected-secret file written before 0.9.4's payload change is 8 bytes short: wrap or protect it again | `hkdfguard.ErrInvalidKeyFile` |
| -36 | Longer than a wrapped DEK | `hkdfguard.ErrInvalidKeyFile` |
| -37 | Holds what looks like an **unwrapped** DEK: 32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64. Treat it as a key exposure | `hkdfguard.ErrInvalidKeyFile` |
| -38 | The right size, but not a valid wrapped DEK | `hkdfguard.ErrInvalidKeyFile` |
| -39 | Untrusted: a link, junction or 8.3 short name in the path, a network, mapped or SUBST drive, or a file or folder another account could write or replace | `fs.ErrPermission` |
| -40 | Not beneath a folder the policy allows key files in (Linux `[key_files] roots`, macOS `KeyFileRoots`, Windows `KeyRootPaths`); by default, Linux: `/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys`; macOS: `/Library/Application Support/HkdfGuard/keys`, or `~/.hkdfguard` with no policy installed; Windows: `%SystemDrive%\HkdfGuardKeys`. The file is never opened | `fs.ErrPermission` |

At `dek.Build` these are returned as shown. During an `Encrypt` or `Decrypt`, which can reopen a
key file's session, the message says the key could not be reopened, and the error unwraps the same
way.

Encrypting and decrypting can also fail with:

| Status | Meaning | `errors.Is` |
|---|---|---|
| -112 | Key access is suspended: the library's refreshes of the KEK failed too often | `hkdfguard.ErrKeyAccessSuspended` |
| -113 | The policy's `max_sessions` (key files) or `max_wrapped_sessions` (native ephemeral keys) is reached | - |
| -114 | The key reached its encryption limit, 2^31 | `hkdfguard.ErrEncryptionLimitReached` |
| -115 | The library can't use the key's algorithm (when the key is opened) | `hkdfguard.ErrUnsupported` |
| -117 | The value didn't authenticate: altered, another AAD, or written under another algorithm or DEK | `hkdfguard.ErrAuthenticationFailed` |
| -118 | The library couldn't lock the key's memory as the policy demands (on Windows, usually a minimum working set too small: call `native.ReserveSessionMemory` at startup) | - |
| -119 | The DEK is older than the policy's `encrypt_max_age_seconds`. Decrypting still works | `hkdfguard.ErrEncryptionLimitReached` |
| -120 | The DEK is older than the policy's `max_age_seconds`, or dated in the future | `hkdfguard.ErrKeyExpired` |

Others you are likely to meet: -17 no KEK for this service (run `provision`), -18 this identity may
not use the KEK (on macOS, the keychain denied access: locked, or no UI session for the prompt),
-16 the payload was wrapped under a different KEK, -11 the payload was altered or wrapped under
another service. A call into a function group the installed library lacks fails with
`hkdfguard.ErrUnsupported`: install 0.9.4 or later.

## macOS

Installed system-wide at `/Library/Application Support/HkdfGuard/v1`, or per user at
`~/.hkdfguard/v1`, beside `libhkdfguard.dylib`. The Go library loads only the system-wide
install, unless the binary was built with `-tags hkdfguard_macos_user_install`. The KEK is a
Secure Enclave key, so it needs Apple silicon and macOS 13 or later.

```text
hkdfguard provision --service-name|-sn <name>
hkdfguard wrap --key-file-path|-kf <path> --service-name|-sn <name> \
                          ( --dek-stdin | --dek-file <path> ) [--fingerprint|-fp <hex>] [--force|-f]
hkdfguard retire --service-name|-sn <name> ( --fingerprint|-fp <hex> | --corrupt )
hkdfguard status --service-name|-sn <name>
```

`--help`, or no arguments, shows the summary above. Every command shares one usage text. `rewrap`,
`decrypt` and `seal-dek` are described [above](#commands-added-in-094); there is no `protect`: keep
a certificate in the keychain (`certificate.Options.MacOS`).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or `--help` |
| 1 | The command ran and failed; the reason is on standard error |
| 2 | Usage error: no or unknown command, or a required option missing |

Errors are written to standard error as `error: <reason>`, for example
`error: --dek-stdin: no data on standard input`.

### Service names

As on Windows: 1 to 128 ASCII letters, digits or `.`, not starting with `.`, never containing
`..`. On macOS the native library lowercases the name before everything else, so
`Com.Example.App` and `com.example.app` are the same KEK. The Go library still rejects a name that
breaks the rule before any native call.

### Keychain modes

The native library keeps the KEK's keychain item in one of two keychains, chosen from the calling
process's own code-signing entitlements, never from configuration:

- **legacy** (`keychain: legacy` in `status`): the process has no `keychain-access-groups`
  entitlement - a bare executable such as this tool, or a Go program that loads the library.
  Items live in the login keychain, protected by its lock and by a per-item access list that
  names the binary that created the item. Any other binary gets an interactive prompt in a
  logged-in session ("Always Allow" adds it to the list), or status -18 where there is no UI.
- **data-protection** (`keychain: data-protection`): the process is a Team-signed app bundle with
  that entitlement. Access is decided from the signed identity: no prompts, no per-item lists.

The two keychains are disjoint: provision a service in the mode its consumers run in, or they
report -17 (no KEK). Every KEK is created usable only while the device is unlocked, and never
leaves the device: no backup or restore carries it.

### `provision`

Creates the Secure Enclave KEK for the service if it doesn't exist yet, and prints the KEK's
fingerprint (the SHA-256 of its public key, 64 hex characters) - record it. The only command that
creates keys; safe to run repeatedly. Run it as the account that will use the KEK, without `sudo`:
in legacy mode the item is created in that account's login keychain.

### `wrap`

Wraps the pipeline's 32-byte DEK under the already-provisioned KEK and writes it to the key file.
Never creates a KEK: fails if none exists for the service. Prints the fingerprint of the KEK the
payload was wrapped under.

| Option | Short | Required | Meaning |
|---|---|---|---|
| `--key-file-path <path>` | `-kf` | Yes | Where to write the wrapped payload |
| `--service-name <name>` | `-sn` | Yes | The service whose KEK wraps the DEK |
| `--dek-stdin` | | One of the two | Read the base64 DEK from standard input |
| `--dek-file <path>` | | One of the two | Read the base64 DEK from a file |
| `--fingerprint <hex>` | `-fp` | No | Refuse to write unless the KEK actually used has this fingerprint, as printed by `provision` |
| `--force` | `-f` | No | Securely overwrite an existing key file |

> **Security:** prefer `--dek-stdin`; a `--dek-file` leaves the key on disk until it is securely
> deleted. Pass `--fingerprint` too, so the tool refuses to write a key file under any KEK other
> than the one recorded at provisioning. The DEK is never accepted as a command-line argument.

**Where key files go.** `wrap` and `rewrap` write, and the library reads, a key file only beneath
a folder the policy's `KeyFileRoots` allows: by default `/Library/Application Support/HkdfGuard/keys`,
and, in development mode (no policy installed), `~/.hkdfguard` (create it with
`mkdir -m 700 ~/.hkdfguard`). Anywhere else is status -40.

> **TODO (maintainer):** document the permissions written on the key file.

### `retire`

```text
hkdfguard retire --service-name|-sn <name> ( --fingerprint|-fp <hex> | --corrupt )
```

Deletes the KEK for the service, only if its fingerprint matches, or, with `--corrupt`, only if
the library reports the item as corrupt (-19) and the Secure Enclave is proven usable in this
session, so a healthy KEK that merely couldn't be loaded right now is never mistaken for a corrupt
one. The only command that deletes keys. **Everything wrapped under that KEK becomes permanently
unrecoverable**: migrate to a new service name first.

### `status`

Read-only: never creates or deletes anything. Reports the keychain mode, whether a KEK exists for
the service, and its fingerprint:

```text
service: com.example.myapp
keychain: legacy
kek: present
fingerprint: 820eac654e8eaae4911a49cf646263dd8a035a0b645d71182501b1ca63e19a1c
```

Because the tool created the KEK, `status` never triggers the keychain prompt; it is how the Go
test suite tells whether a test service is provisioned.

For the full options, exit codes, keychain modes and key file permissions, run `hkdfguard --help`
and see the macOS native library's documentation.

## Linux

The `hkdfguard` package installs the tool as `/usr/bin/hkdfguard`, beside `libhkdfguard.so.1`
from `libhkdfguard1` (`hkdfguard-libs` on RPM distributions), installed to `/usr/lib/<multiarch>/`
or `/usr/lib64/`. The KEK is a TPM 2.0 key. Every command above is available; `status` is not, and
`retire` takes `--fingerprint` only (TPM2 and PKCS#11 KEKs). See `man hkdfguard` and the native
library's [usage](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/usage.md) and
[configuration](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/configuration.md)
guides for the policy file, providers and key file permissions.

- **The policy** is `/etc/hkdfguard/policy.toml`, owned by root. It chooses the provider, the
  security model, the key file roots, the `[session]` settings every key's session runs under
  (refresh interval, failures before suspension, idle wipe, session limits) and the `[payloads]`
  age limits. The package installs none: write one before you `provision`. With
  `tpm.require_pinned_names = true`, only services whose TPM Name is listed under
  `[tpm.pinned_names]` have a KEK; `provision` prints the Name an unlisted service would get.
- **Who may run what.** Under the production security model (the default), `provision` and
  `retire` need root, and `wrap`, `rewrap` and `protect --key-file-path` need root or a member of
  `hkdfguard-deployers` (or a group the policy lists in `deployer_groups`): the library trusts only
  key files they write.
- **Where key files go.** `wrap`, `rewrap` and `protect` write, and the library reads, a key file
  or protected-secret file only beneath a `[key_files]` root: by default `/etc/hkdfguard/keys` and
  `/var/lib/hkdfguard/keys`, which the package creates. Give each service a folder of its own
  inside one, such as `/etc/hkdfguard/keys/com.company.orders/`. Anywhere else fails with -40
  unless the policy lists the folder; listing roots replaces the defaults.
- **The application's account** needs to read its key files (`wrap -g <its group>`) and to reach
  the provider (for a TPM, the `tss` group and the TPM key directory's group, `hkdfguard`), and
  nothing more.

`native/scripts/provision-linux-test-key.sh` shows every step for a test host.
