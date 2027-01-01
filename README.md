# hkdfguard-go
HkdfGuard Secrets Protection Library for GoLang

The Go port of the HkdfGuard .NET libraries: Go modules for encrypting data at rest, and secrets
held in memory, under keys a native, platform-backed library protects - TPM2 on Linux, Secure
Enclave on macOS, the Platform Crypto Provider (TPM) on Windows - see the `native` module.
Application code works against a `KeyRing` to encrypt and decrypt byte payloads, with versioned
keys, AES-256-GCM or ChaCha20-Poly1305, and purpose-scoped Additional Authenticated Data (AAD).
Values, key files, purposes and names are byte-identical between the ports, so one deployment
serves both.

**Documentation:** [docs/](docs/README.md) - a [getting-started tutorial](docs/getting-started.md),
the [`hkdfguard` tool reference](docs/reference/cli.md),
[Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md),
[Protect a certificate's password](docs/how-to/protect-a-certificate-password.md) and the
[release notes](docs/release-notes.md).

## Key concepts

- **On a host, the DEK never enters this process.** A data encryption key (DEK) lives in a key
  file, wrapped under a key encryption key (KEK) that the native HkdfGuard library holds for a
  service. The library opens the key file, reveals the DEK into its own protected memory, and does
  every encrypt and decrypt there (`native.Factory`'s providers). Go hands it the key file's path,
  the plaintext and the value, never sees the DEK, and never opens a key file itself. A DEK is in Go
  memory in only two places: a deployment pipeline, which generates it
  (`managed.PipelineDataProtector`), and a managed ephemeral key (below).
- **Identified by service name, not a shared master key.** A KEK is identified to the native
  library by a service name - not by any secret this library holds itself. `dek.Config.ServiceName`
  carries it, and it is required whenever the ring has a key file or a native ephemeral key.
- **The native library runs each key's session, under the machine's policy.** A key file's DEK
  stays in a native session between calls. A background thread re-reads the key file and reveals
  the DEK again every `refresh_seconds` (60 by default), so a revoked KEK, a removed key file or a
  tightened policy stops a running process within a few intervals: after `max_refresh_failures`
  (3) failed refreshes in a row the library wipes the key, and every `Encrypt` and `Decrypt` fails
  with an error matching `hkdfguard.ErrKeyAccessSuspended` until a refresh succeeds, with no
  restart. An idle session is wiped after `idle_seconds` (900) and reopened by the next call. These
  settings, and fail-open, are in the native policy's `[session]` table, owned by an administrator;
  application code can't change or weaken them. The library writes an audit event for each
  suspension, resumption and failed refresh. `dek.Build` opens every key file's session with a
  probe, so a missing, untrusted or unusable key file fails at startup, not at the first `Encrypt`.
- **One DEK, one algorithm.** Each key is AES-256-GCM (`hkdfguard.AES256GCM`, the default) or
  ChaCha20-Poly1305 (`hkdfguard.ChaCha20Poly1305`), fixed when the ring is built:
  `dek.Config.Algorithm` sets the ring's default, and `dek.KeyFile.Algorithm` and
  `dek.EphemeralKey.Algorithm` can override it per key. Values are `enc::v<version>::<base64>`
  either way, and nothing in a value says which algorithm made it: the key version decides. A key
  file records no algorithm either, so **every consumer of a key file configures the algorithm that
  came with it** (the pipeline delivers the two together - see
  [Deliver a DEK](docs/how-to/deliver-a-dek.md)). A key configured with the wrong algorithm never
  yields wrong plaintext: every value fails with an error matching
  `hkdfguard.ErrAuthenticationFailed` that names the key and the algorithm configured.
  ChaCha20-Poly1305 is keyed by a key derived from the DEK exactly as the native library derives
  it, so a value the pipeline writes decrypts on the host, and in every port.
- **Versioned, rotatable keys via `KeyRing`.** A `dek.KeyRing` tracks any number of keys by an
  integer version. The highest version added automatically becomes the ring's `CurrentVersion` -
  no separate "mark as current" step, so it can never drift out of sync with what's registered.
- **Three kinds of key, two lifetimes.** The intended operating model:
  - *Key files* exist so the application can **decrypt** what its pipeline wrote. Each deployment
    gets a fresh random DEK: the pipeline generates it (`managed.PipelineDataProtector`), protects
    that deployment's configuration with it, and delivers it to the host, where `hkdfguard wrap`
    turns it into a key file. Nothing is carried forward from a previous deployment, so keys are
    never rotated in place and old versions never need to stay registered. How often keys rotate
    is therefore set by how often you deploy. The library has no rotation setting for key files;
    how old a DEK may get is the native policy's `[payloads]` limits (see
    [Key rotation](#key-rotation)).
  - *Ephemeral keys* (`dek.Config.EphemeralKeys`, registered at a higher version so they become
    `CurrentVersion`) are what the running process **encrypts** with - caches and other in-process
    protected values. One is generated at startup and is gone at the next restart, deliberately,
    and so is everything encrypted under it. **Never persist runtime ciphertext** - in a database,
    a file, a distributed cache, or anywhere else that outlives the process: after a restart
    nothing can decrypt it. An ephemeral key is one of two kinds, chosen for the whole ring with
    `dek.Config.EphemeralKeyStorage`:
    - *Managed* (`hkdfguard.EphemeralKeysManaged`, the default): a random DEK in this process's
      memory, with no KEK. It works where no native library is installed (`managed.NewFactory`).
      Unlike a key file's DEK, it is protected only by the process's memory.
    - *Native* (`hkdfguard.EphemeralKeysNative`): the native library generates the DEK, wraps it
      under the service's KEK, and runs a session for it exactly as for a key file. The ring holds
      only the wrapped payload, in memory, and the DEK never reaches Go memory. Closing the key
      (when retention retires it, or the ring is closed) releases its native session at once. A
      copy of the payload, from a memory dump say, still opens for as long as the KEK exists; a
      service whose keys must not outlive the process at all should use a KEK from the native
      library's ephemeral provider.

  What bounds any key's life is the cipher itself: with random 96-bit nonces, NIST SP 800-38D caps
  one AES-GCM key at 2^32 encryptions, past which a repeated nonce - which breaks both
  confidentiality and integrity for everything under that key - is no longer negligible, and the
  same nonce rule applies to ChaCha20-Poly1305. Decryption never consumes any of this, and a
  pipeline's few hundred writes are nothing against it. What consumes it is runtime encryption,
  and the budget belongs to the key, not the application: with an ephemeral key as
  `CurrentVersion`, every process has its own key, so the budget is per process per lifetime. Per
  key:

  | Key lifetime (e.g. one process's uptime) | Sustained encrypt rate under that key that reaches 2^32 |
  |---|---|
  | 30 days | ~1,650 / s |
  | 90 days | ~550 / s |
  | 1 year | ~135 / s |

  Every key counts its own encryptions and refuses to encrypt - decryption keeps working - past
  2^31 (half the NIST limit, because a per-process counter cannot see the other instances sharing
  a key), with `hkdfguard.ErrEncryptionLimitReached`. A managed key counts in Go
  (`managed.MaxEncryptionsPerKey`), and raises a warning at 2^28
  (`managed.EncryptionWarningThreshold`). A native key is counted by the library, which writes
  audit event 1011 at 2^28.

  **The count is kept per process, by design.** It is exact for an ephemeral key, which only one
  process ever holds, and when the current ephemeral key reaches its limit the ring rotates early
  (see [Key rotation](#key-rotation)). Key files carry what the deployment pipeline encrypted and
  are meant to be decrypted at runtime; every process that loads one starts a fresh count for it.
  **For encrypt operations, add an ephemeral key** (`EphemeralKeys: []dek.EphemeralKey{{Version: 2}}`
  beside a key file at version 1) so new values are encrypted under it. If an application does
  encrypt values that must outlive the process under a key file, bound that key's use by deploying
  a new key file at a higher version regularly, and set the native policy's
  `encrypt_max_age_seconds` to enforce it.
- **Purpose-scoped protectors.** `ring.CreateProtector(name)` binds a `name` (purpose) to every
  operation as AAD, so a value protected for one purpose can never be decrypted under another -
  even using the same underlying key.
- **Secrets as `[]byte`, zeroed after use.** Plaintext travels as `[]byte`, never as a `string`, so
  it can be zeroed (`hkdfguard.Wipe`); `Encrypt` zeroes what it was given. This is a reduction of
  exposure, not a guarantee: Go's garbage collector may have copied a buffer before it was wiped,
  Go's AES and ChaCha20-Poly1305 implementations keep their own copy of a managed key until the
  garbage collector frees it, and anything that reaches the library as a `string` can never be
  zeroed at all. [Process hardening](#process-hardening) keeps debuggers and crash dumps away.
- **The value form, end to end.** A ciphertext is held everywhere as its value: the canonical base64
  of `nonce ‖ ciphertext ‖ tag`, exactly the text after `enc::v<version>::`
  (`hkdfguard.EncodeValue`, `DecodeValue`, `IsCanonicalValue`). The native library reads and writes
  that form, so on a host Go does no base64 work on an encrypt or decrypt; formatting and parsing a
  value only copy it.
- **Built-in telemetry.** The key ring, data protectors, managed crypto provider, protected cache
  and encrypted configuration emit OpenTelemetry spans and metrics with errors recorded on failure,
  and an opt-in sensitive-logging mode that emits operation metadata (never raw
  key/plaintext/ciphertext bytes). See [`diagnostics`](#diagnostics).

## Key rotation

The library has no rotation schedule for key files, by design. Each kind of key is rotated by an
event outside the running process, or by the ring itself:

| Key | Rotated when | How |
|---|---|---|
| Data encryption keys in key files | Every release | The release pipeline generates a fresh DEK, re-encrypts that release's configuration under it, delivers it to the host, which wraps it into a new key file, and deploys the file at a new version. Nothing is carried over from the previous release. |
| Ephemeral keys (`dek.Config.EphemeralKeys`) | Every 24 hours by default, on every application restart, and early when the current one can no longer encrypt | Generated fresh, never written anywhere. On a schedule the ring generates a new one and adds it as the next version, so every later `Encrypt` uses it. A restart discards them all and builds a new ring. |

A rotation adds the new key and keeps the one it replaced for a **retention** period (24 hours
by default), so values encrypted just before the rotation still decrypt. Once a superseded key
has been out of use for that long, the next rotation retires it: it is removed from the ring and
closed - zeroing a managed key's DEK, or releasing a native key's session - and anything still
encrypted under it fails with `hkdfguard.ErrKeyNotFound`. A ring therefore holds at most about
`retention / interval` superseded ephemeral keys, however long the process runs. Keys from key
files are never retired. Configure both in `dek.Config`, or in `dek.Options`:

```go
config := dek.Config{
	// ...
	EphemeralKeyRotation:  6 * time.Hour,  // at least 1 hour; default 24 hours
	EphemeralKeyRetention: 12 * time.Hour, // at least 1 minute; default 24 hours
	// DisableEphemeralKeyRotation: true,  // keep the startup key until restart (early rotation still happens)
	Logger: logger, // logs each rotation, retirement and failure
}
```

```jsonc
{ "EphemeralKeyRotationHours": 6 }          // 1-1193
{ "EphemeralKeyRetentionHours": 12 }        // at least 1; default 24
{ "DisableEphemeralKeyRotation": true }
```

Rotation can't be set below one hour. A native ephemeral key is generated through the KEK, which
on a TPM takes tens to hundreds of milliseconds, so rotating faster buys nothing.

**Early rotation.** When an `Encrypt` under the ring's current version fails with
`hkdfguard.ErrEncryptionLimitReached` and that version is an ephemeral key - its encryption budget
is spent, or a native key has reached the policy's `encrypt_max_age_seconds` - the ring starts a
rotation in the background. The failing call still fails: it never waits for a new key, which for
a native key is a KEK operation. A caller that retries after a short delay finds the new key
current. Further failures while that rotation runs are merged into it, and early rotations start at
most once a minute (`dek.DefaultEarlyRotationMinimumGap`). The scheduled rotations keep their
cadence. A ring built with `DisableEphemeralKeyRotation` still rotates early, since the alternative
is a ring that can't encrypt until it restarts.

A ring built only from key files never rotates; its highest key-file version stays current. If
creating a new key fails, for example because the KEK is unreachable, the current key stays in
use, the failure is logged as an error, and the next interval (or the next early rotation) tries
again. Rotation must never supersede a key file, so while the schedule is enabled `dek.Build`
refuses a key file at a version above every ephemeral one.

Rotation applies to everything that encrypts through the ring:

- **Protectors.** Each one from `ring.CreateProtector` asks the ring for its current key on every
  `Encrypt`.
- **`cache.Cache`.** It takes the ring rather than a single key. Every `Add`/`AddOrUpdate` encrypts
  under the current key and records that key's version with the entry, and `Decrypt` uses the
  recorded version. When the ring rotates, the cache re-encrypts every value under the new key
  while the old one still decrypts, so values outlive the retirement of the key they were stored
  under. A value that can't be re-encrypted is logged and keeps its old key, and fails with
  `hkdfguard.ErrKeyNotFound` once that key is retired. The ring notifies the cache through
  `AddRotationCallback`, the `hkdfguard.RotationNotifier` interface that `*dek.KeyRing` implements;
  a custom `hkdfguard.KeyRing` that doesn't gets no re-encryption.
- **Remote and read-only caches** re-encrypt a value under the current key when they read it, and
  fetch a secret again from its store once the key it was cached under has retired. A value
  given to a `WithSource` cache by `Add` or `AddOrUpdate` is never replaced from the source: once
  its key retires it fails with `hkdfguard.ErrKeyNotFound` until it is stored again.

**How old a DEK may get is the native policy's.** Every wrapped DEK records, authenticated, when
it was created. The policy's `[payloads]` table limits its age, for key files and native ephemeral
keys alike:

```toml
[payloads]
encrypt_max_age_seconds = 7776000    # 90 days: past it, Encrypt fails with ErrEncryptionLimitReached; Decrypt still works
max_age_seconds = 63072000           # 2 years: past it, the key can't be used at all (ErrKeyExpired)
```

Neither is set by default. Go has no age setting of its own: a key file's write time stopped
meaning its DEK's age once `hkdfguard rewrap` could rewrite a file without changing its DEK. When
`encrypt_max_age_seconds` stops a key file, the native provider logs a critical message naming the
key, once per key (give `native.NewFactory` a logger with `native.WithLogger`); the remedy is a new
key file at a higher version. The library writes audit event 2014 whenever a limit is reached.
With native ephemeral keys, set the rotation interval below `encrypt_max_age_seconds`, so early
rotation stays the exception, and the retention below `max_age_seconds`. Managed ephemeral keys
have no age limit; rotation bounds them.

What this means in practice:

- **Release regularly.** A data encryption key lives exactly as long as its release, so release
  cadence is rotation cadence. If a release stays in production for a long time, schedule a
  redeployment, even one with no code changes, to rotate its key.
- **Rotate by adding a version.** A key file replaced in place takes effect at the library's next
  refresh, and values the old DEK wrote then fail to decrypt. Replace a version's key file only in
  the same deployment that replaces every value under that version.
- **Expect the cache to be empty after a restart.** Everything encrypted under an ephemeral key
  becomes unreadable once the process restarts, so treat cached values as rebuildable.
- **A background refresh is not a rotation.** The library's refresh re-reveals the same DEK, to
  confirm the KEK is still reachable. It never changes which key encrypts.
- **Size the retention to the cache's life.** With the defaults (24-hour rotation, 24-hour
  retention) a value written just before a rotation stays readable for at least 24 hours and at
  most 48.
- **Keep native ephemeral keys within the session limit.** Each native ephemeral key the rings in a
  process hold is one wrapped-key session, about `retention / interval + 1` per ring, and the
  policy's `[session] max_wrapped_sessions` (16 by default) caps them. Past it, creating a key
  fails with a message naming `max_wrapped_sessions`. Key files have a limit of their own,
  `max_sessions` (8 by default), per process and caller identity.

## Architecture overview

```
                 +---------------------------------------------+
                 | Hardware-backed KEK (TPM2 / Secure Enclave) |
                 +---------------------------------------------+
                                       |
                              (Wraps / unwraps)
                                       v
   +--------------------------------------------------------------+
   | Native HkdfGuard library                                     |
   |  reads key files, holds each DEK in protected memory,        |
   |  refreshes it under the machine policy, does the AEAD        |
   +--------------------------------------------------------------+
                                       ^
                 (native: verified load, cgo dlopen / syscall)
                                       |
          +-------------------------------------------------------+
          |               hkdfguard.CryptoProvider                |
          |  native.Factory (key files, native ephemeral keys)    |
          |  managed.InMemoryProvider (managed ephemeral keys)    |
          +-------------------------------------------------------+
                                       |
                           (AEAD in the value form)
                                       v
                      +-----------------------------------+
                      |    hkdfguard.DataEncryptionKey    |
                      |             (dek.Key)             |
                      +-----------------------------------+
                                       |
                          (Version management / AAD)
                                       v
          +-------------------------------------------------------+
          |                      dek.KeyRing                      |
          +-------------------------------------------------------+
                /                      |                       \
               v                       v                        v
 +-------------------------+  +---------------------------+  +---------------------------+
 | hkdfguard.DataProtector |  | cache.Cache, the caches   |  | encryptedconfig.Reader    |
 | (ring.CreateProtector)  |  | (ProtectedReadOnlyCache)  |  | (configuration lookups)   |
 +-------------------------+  +---------------------------+  +---------------------------+
```

1. **KEK (Key Encryption Key)** - a hardware-backed key managed by the OS/TPM/Enclave, referenced
   only by a service name. The plaintext KEK never enters this process's memory.
2. **DEK (Data Encryption Key)** - a 256-bit symmetric key. On a host it is wrapped by the KEK, in
   a key file or a native ephemeral key's payload, and revealed only inside the native library; a
   managed ephemeral key's DEK is generated in memory and never wrapped. Each is a `dek.Key` around
   a `hkdfguard.CryptoProvider` minted by a `hkdfguard.CryptoProviderFactory` (`OpenKeyFile`,
   `CreateNativeEphemeral` or `CreateEphemeral`).
3. **`hkdfguard.CryptoProvider`** - encrypts and decrypts under one key, with one algorithm, in the
   value form.
4. **`dek.KeyRing`** - manages multiple versioned keys. Adding a new key version doesn't break
   decryption of data already protected under older versions.
5. **Formatted encrypted value** - the standardized `enc::v<version>::<base64>` string, handled by
   `hkdfguard.EncryptedFormatProvider`/`dek.DefaultFormatProvider`. Values are capped at 4096
   characters by default (`dek.DefaultMaxEncryptedLength`; `dek.NewDefaultFormatProviderWithLimit`
   changes it): `Parse` rejects longer input before decoding it, and `Format` refuses to produce a
   value `Parse` would then reject. `Parse` also refuses base64 that isn't canonical (missing
   padding, non-zero trailing bits), as the native library does.

Three kinds of file sit on a host, and only one is read by Go:

| File | Holds | Read by |
|---|---|---|
| Key file | A wrapped DEK, from `hkdfguard wrap` | The native library only |
| Protected-secret file | A wrapped password, from `hkdfguard protect` | The native library, for `native.SecretSource` |
| Secrets file | `enc::v<n>::` values, one per file (`cache/filepersecret`) or a JSON document (`cache/jsonsecretsfile`) | Go, through `securefile.ReadTrustedFile` and a `securefile.KeyFileTrust`; each value is decrypted through the ring |

The native library opens a key file or protected-secret file only beneath a folder its policy
allows - on Linux the `[key_files] roots`, by default `/etc/hkdfguard/keys` and
`/var/lib/hkdfguard/keys`; on macOS `KeyFileRoots`, by default
`/Library/Application Support/HkdfGuard/keys`; on Windows `KeyRootPaths`, by default
`%SystemDrive%\HkdfGuardKeys` - and refuses any other with status -40 (an error matching
`fs.ErrPermission`). Give each service a folder of its own in one of them, such as
`/etc/hkdfguard/keys/com.company.orders/`; to keep key files elsewhere, list that folder in the
policy.

## Getting started

Key files, native ephemeral keys and protected secrets all need the native HkdfGuard library,
0.9.4 or later, and its tool, `hkdfguard`, on the host. A ring of managed ephemeral keys alone
needs neither: build it with `managed.NewFactory()` from `cryptoprovider/managed`.

No native library creates a KEK when it encrypts, decrypts or wraps. Provision each service once
with `hkdfguard provision --service-name <name>` (as root, or elevated on Windows), or every call
fails. A service name is 1-128 ASCII letters, digits or dots, never starts with a dot and never
contains `..`, so `my.service` rather than `my-service` (`hkdfguard.ValidateServiceName`). Then
deliver each key file to the host, as [Deliver a DEK](docs/how-to/deliver-a-dek.md) shows, and
protect any certificate password with `hkdfguard protect`, as
[Protect a certificate's password](docs/how-to/protect-a-certificate-password.md) shows.

```go
ring, err := dek.Build(ctx, dek.Config{
	CryptoProviderFactory: native.NewFactory(native.WithLogger(logger)),
	ServiceName:           "com.company.orders",
	KeyFiles: []dek.KeyFile{
		{Version: 1, Path: "/etc/hkdfguard/keys/com.company.orders/v1.key"},                  // AES-256-GCM, the default
		{Version: 2, Path: "/etc/hkdfguard/keys/com.company.orders/v2.key", Algorithm: hkdfguard.ChaCha20Poly1305}, // as its pipeline wrote it
	},
	EphemeralKeys: []dek.EphemeralKey{{Version: 3}},
})
if err != nil { ... }
defer ring.Close()

protector, err := ring.CreateProtector("cookie-auth") // "cookie-auth" becomes this protector's AAD
encrypted, err := protector.Encrypt(ctx, []byte("secret value"))   // "enc::v3::..."
```

[Getting started](docs/getting-started.md) walks through it on one machine.

## Packages

### `hkdfguard` (module root)

Go port of `HkdfGuard.Abstractions`: the interfaces every implementation satisfies
(`CryptoProviderFactory`/`CryptoProvider`, `DataEncryptionKey`, `KeyRing`, `RotationNotifier`,
`EncryptedFormatProvider`, `DataProtector`, `PipelineDataProtector`, `SecretPipelineWriter`,
`ProtectedCache`/`ProtectedReadOnlyCache`), the algorithms (`AeadAlgorithm`: `AES256GCM`,
`ChaCha20Poly1305`) and ephemeral key storage (`EphemeralKeysManaged`, `EphemeralKeysNative`), the
value form (`EncodeValue`, `DecodeValue`, `IsCanonicalValue`, `AeadValueLength`), the shared
cross-port rules (`ConfigurationPurpose`/`ConfigurationAAD`, `CacheAAD`, `ValidateServiceName`),
the sentinel errors (`ErrAuthenticationFailed`, `ErrKeyAccessSuspended`,
`ErrEncryptionLimitReached`, `ErrKeyExpired`, `ErrInvalidKeyFile`, `ErrUnsupported`, ...), and the
`Wipe`/`IsZero` secret-memory helpers. Implementation packages import this one and never each
other, so each can be swapped independently.

### `diagnostics`

Go port of `HkdfGuard.Diagnostics`: OpenTelemetry tracing, metrics, a per-component
sensitive-logging toggle, and `log/slog` helpers. Span, event, metric, and attribute names are
identical to the .NET port.

```go
ctx, span := diagnostics.Cache.Start(ctx, diagnostics.SpanCacheAdd)
defer span.End()

if err := doWork(ctx); err != nil {
	// Never the raw error: it may quote the secret's name. LoggedError removes it, in every
	// spelling, unless sensitive logging is on.
	logged := diagnostics.Cache.LoggedError(err, name)
	diagnostics.RecordError(span, logged)
	diagnostics.OperationFailed(ctx, logger, diagnostics.SpanCacheAdd, logged)
	diagnostics.CacheOperations().Add(ctx, 1, metric.WithAttributes(
		diagnostics.AttrOperationName.String(diagnostics.SpanCacheAdd),
		diagnostics.AttrResult.String(diagnostics.ResultError)))
	return err
}
diagnostics.Cache.LogSensitiveOperation(span, diagnostics.SpanCacheAdd, diagnostics.AttrName.String(name))
```

Tracers and meters come from the global providers (`otel.SetTracerProvider` /
`otel.SetMeterProvider`) at call time, so providers can be installed at any point. Each key's
encrypt and decrypt carry an `hkdfguard.algorithm` attribute, and an ephemeral rotation an
`hkdfguard.trigger` (`schedule` or `limit`). The native module records no spans of its own: a
native encrypt or decrypt shows up inside the key's span. Key file sessions - refreshes,
suspensions, budget warnings and age limits - are the native library's, written to its own audit
log (on Linux, the systemd journal).

### `dek`

Go port of `HkdfGuard.DataEncryptionKey`: `Key`, `KeyRing` (keys by version, with ephemeral-key
rotation, early rotation, retention and rotation callbacks), its `DataProtector`s,
`DefaultFormatProvider` (`enc::v<version>::<base64>`), and `Build`, which assembles a ring from key
files and ephemeral keys through a `CryptoProviderFactory`:

```go
ring, err := dek.Build(ctx, dek.Config{
	CryptoProviderFactory: native.NewFactory(),
	ServiceName:           "com.example.orders",
	Algorithm:             hkdfguard.AES256GCM, // the ring's default; the zero value means the same
	KeyFiles:              []dek.KeyFile{{Version: 1, Path: "/etc/hkdfguard/keys/com.example.orders/v1.key"}},
	EphemeralKeys:         []dek.EphemeralKey{{Version: 2}},
	EphemeralKeyStorage:   hkdfguard.EphemeralKeysNative, // or EphemeralKeysManaged, the default
})
protector, err := ring.CreateProtector("orders")
```

`Build` never reads a key file: it passes each absolute path to the factory's `OpenKeyFile`, and
only the native library opens it, with its own ownership, permission and key-file-root checks. It
checks that a factory and at least one key were configured, that a service name was given if any
key file or native ephemeral key needs one, and that no key file is registered at two versions,
before opening anything. Opening a key file runs every check the library makes - the file's trust
and location, the KEK, the policy, memory locking - so a bad key file fails here, with a
`*native.Error` (see [`native`](#native-separate-module)). If anything fails or is cancelled
partway through, every key it already created is closed.

**Every registered version is trusted for every purpose.** A value's AAD is its purpose name only;
the version in `enc::v<n>::` picks the key but isn't itself authenticated. So whoever holds the DEK
of any version still in the ring can make values the ring accepts for any purpose. Give the ring
only the key files for the configuration it actually reads, normally just the current release's,
and drop an old version once nothing under it is read.

The ring owns its keys: `Close` closes every key. A managed key's DEK is zeroed, and a native
ephemeral key's session is released. A key file's native session is the library's: it wipes it
after `idle_seconds` without a call, or at process exit.

Settings can also come from a file. `dek.Options` has the field names and units of the .NET
port's `HkdfGuardOptions` (`ServiceName`, `Algorithm`, `EphemeralKeyStorage`, the rotation and
retention hours, `KeyFiles` - each a `Version`, `Path` and optional `Algorithm` - and
`EphemeralKeys`), so one `appsettings.json` section configures both ports. The algorithm and
storage are named as in .NET: `"ChaCha20Poly1305"`, `"Native"`.

```go
options, err := dek.OptionsFromJSON(appsettingsJSON, "HkdfGuard")
config, err := options.Config(native.NewFactory()) // validates, and lists every rule broken
ring, err := dek.Build(ctx, config)
```

### `native` (separate module)

Go port of `HkdfGuard.Native` and `HkdfGuard.Native.Interop`: the `hkdfguard.CryptoProviderFactory`
for a host with the native HkdfGuard library installed. The library does every encryption and
decryption under a key file's DEK or a native ephemeral key's; the DEK is unwrapped by the
platform KEK into the library's own protected memory, and never enters this process. Only the
native library reads key files.

```go
factory := native.NewFactory(native.WithLogger(logger)) // dek.Config.CryptoProviderFactory
```

`native.Factory` opens three kinds of key:

- a key file (`OpenKeyFile`): a DEK wrapped under the service's KEK by `hkdfguard wrap`;
- a native ephemeral key (`CreateNativeEphemeral`): a DEK the library generates and wraps, its
  payload held in this process's memory only;
- a managed ephemeral key (`CreateEphemeral`): `cryptoprovider/managed`'s in-memory key.

Each key has one algorithm for its whole life, and is opened with a probe that runs every check a
first call would. Within a process, the factory remembers the algorithm each key file was opened
with and refuses to open it under the other (`hkdfguard.ErrInvalidAlgorithm`). `WithLogger`
receives each native key's state changes, once per change: key access suspended (critical) and
resumed, its encryption limit reached, and its DEK past the policy's `encrypt_max_age_seconds` or
`max_age_seconds`.

**Errors.** A native refusal is a `*native.Error`, whose message names the service and the key file
(or native ephemeral key, or protected-secret file) and what the status means on this platform, and
never carries plaintext, AAD, a value, a payload or a secret. It unwraps to a sentinel, so
`errors.Is` works without knowing the codes:

| `errors.Is` | Status | Meaning |
|---|---|---|
| `fs.ErrNotExist` | -32 | The file, or a folder in its path, does not exist |
| `fs.ErrPermission` | -33, -39, -40 | This account may not read it, its location isn't trusted, or it isn't beneath a key file root |
| `hkdfguard.ErrInvalidKeyFile` | -35..-38 | Too short or too long (a file written before 0.9.4 is too short), holds what looks like an unwrapped key, or not a valid wrapped key |
| `hkdfguard.ErrKeyAccessSuspended` | -112 | The key's refreshes failed and its policy fails closed |
| `hkdfguard.ErrEncryptionLimitReached` | -114, -119 | The key reached its encryption budget, or the policy's `encrypt_max_age_seconds`; values under it still decrypt |
| `hkdfguard.ErrKeyExpired` | -120 | The key passed the policy's `max_age_seconds`, or its DEK is dated in the future |
| `hkdfguard.ErrAuthenticationFailed` | -117 | The value was altered, its AAD differs, or it was encrypted under another algorithm or DEK |
| `hkdfguard.ErrUnsupported` | -115, or a missing function group | The library can't use the key's algorithm, or lacks the call's functions (older than 0.9.4, or broken) |

Any other status (-17 no KEK, -18 access denied, -11 a payload that fails authentication under the
KEK, -113 a session limit, -118 memory that can't be locked, ...) unwraps to nothing. The full
table is [the CLI reference's](docs/reference/cli.md#status-codes) and `native/status.go`.

**Locked memory on Windows.** The Windows library locks 28 KiB per session (each key file per
identity, each native ephemeral key) plus 4 KiB once per process, against a minimum working set
whose default fits about six; past that, opening a key fails with -118. Call
`native.ReserveSessionMemory(sessions)` once at startup, before the first ring is built, to raise
it (`native.SessionMemoryBytes` gives the size); on Linux and macOS it does nothing. See
[getting started](docs/getting-started.md).

**Protected secrets.** `native.SecretSource` (Linux only) is a `hkdfguard.ProtectedReadOnlyCache`
over passwords written by `hkdfguard protect`, each wrapped under a service's KEK and bound to its
secret name - for `options/certificate`'s password:

```go
passwords, err := native.NewSecretSource("com.company.orders", map[string]string{
	"tls-pfx-password": "/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret",
})
loader := certificate.NewLoader(passwords, certificate.LoaderOptions{})
```

Only the native library reads the files, with its ownership, permission and key file root checks.
Nothing is cached: every lookup reads the file and unwraps the secret again. Secret names are 1-64
lowercase ASCII letters, digits, `.`, `_` and `-` (`native.IsValidSecretName`). On macOS and
Windows `NewSecretSource` fails with `hkdfguard.ErrUnsupported`: keep the certificate in the
keychain or certificate store, which needs no password. See
[Protect a certificate's password](docs/how-to/protect-a-certificate-password.md).

**What the installed library supports.** `native.LibraryCapabilities()` reports the function groups
it exports: `CapabilityAead` (key files), `CapabilityWrapped` (native ephemeral keys),
`CapabilityHardening` and, on Linux only, `CapabilitySecrets`. Every 0.9.4 library has all of
them; one that lacks a group is broken, and a call that needs it fails with
`hkdfguard.ErrUnsupported`, saying to install 0.9.4 or later.

#### Loading the native library

The library performs every operation under every key, so loading an impostor would hand over every
plaintext. It is therefore never found by a search: each platform's library is installed
separately, to a fixed location, and loaded only from there after verification:

| Platform | Library | Tool |
|---|---|---|
| Windows | `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll` | `hkdfguard.exe` beside it |
| macOS | `/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib` | `hkdfguard` beside it |
| Linux | `/usr/lib/<multiarch>/libhkdfguard.so.1` or `/usr/lib64/libhkdfguard.so.1`, from `libhkdfguard1` | `/usr/bin/hkdfguard` |

Verification checks the ownership and permissions of every path component, the platform code
signature (Authenticode on Windows, Developer ID on macOS), the dynamic linker's environment, and -
after loading - which file the dynamic linker actually mapped. Every platform's library must be
release 0.9.4 or later. On macOS that is its `LC_ID_DYLIB` current version, covered by the
signature, so an older signed release can't be planted in its place. A second signature pass checks
revocation and refuses a library whose signing certificate or notarization Apple has revoked; a
host that can't reach Apple's revocation servers still starts. The load is refused if a
`DYLD_LIBRARY_PATH` directory holds a file named like the library or like any library it uses, and
the file mapped must be the same file (device and inode) that was verified, unmodified since. macOS
can't verify and load in one step, so these checks catch a file swapped around the load but can't
stop code already running as the file's owner. The library is therefore loaded only from the
system-wide install, which root owns; the per-user install (`~/.hkdfguard/v1`) is not loaded. A
developer with no system-wide install can build with `-tags hkdfguard_macos_user_install` to load
it (its location comes from the account database, never `$HOME`); never deploy a binary built that
way.

On Windows the same 0.9.4 floor applies to `HkdfGuard.dll`'s signed version resource, and a DLL
with none is refused. Once the signature and its pins have passed, the loader asks WinVerifyTrust
once more, now checking revocation across the signing chain and allowed to fetch revocation data
over the network. It refuses the library only when a certificate is definitely revoked, or is in
the machine's Untrusted Certificates store; if revocation can't be determined (offline, no data),
it loads. A host whose network silently drops traffic, rather than refusing it, may stall once, on
the first load, until that lookup times out.

On Linux, before loading, the process's own dynamic linker is asked in list mode (`ld.so --list`,
what `ldd` uses) where it would find every library `libhkdfguard.so.1` pulls in; each must pass the
same ownership checks, so a dependency found somewhere writable is refused before any of its code
runs. So must every folder on the executable's own `DT_RPATH`, if it has one and no `DT_RUNPATH`. The
Linux library is not content-pinned; verify a release before installing it, naming the workflow and
branch that must have built it: `gh attestation verify <file> --repo runsecure/hkdfguard-native-linux
--signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml --source-ref
refs/heads/main` (0.9.4 was released from its tag: use `--source-ref refs/tags/v0.9.4` for it). Its 0.9.4 floor is checked
against the version the library states in an ELF note, which it has from 0.9.5 on, however it was
installed: by a package, from the container overlay image or from the tarball. 0.9.4 has no note, so its
installed package's version is used: `libhkdfguard1` in dpkg's database (`/var/lib/dpkg/status`), or on
an RPM distribution the `hkdfguard-libs` (SUSE: `libhkdfguard1`) package that owns the file, as
`/usr/bin/rpm` reports it - run only if it passes the same path checks, with an environment of its own.
A library with neither is refused, and so is one without a note whose package is recorded as 0.9.5 or
later, since it can't be that package's file.

Any failed check returns an error wrapping `native.ErrUntrusted` (`native.ErrNotInstalled` when
nothing is there, `native.ErrUnsupportedPlatform` without cgo or on an unsupported architecture);
there is deliberately no fallback and no run-time override. On macOS and Linux the library is loaded
through cgo (`dlopen`), so those builds need `CGO_ENABLED=1` and a C toolchain; Windows needs
neither. That is why `native` is its own module
(`github.com/runsecure/hkdfguard-go/native`).

No call here creates a KEK: a service must be provisioned first with
`hkdfguard provision --service-name <name>`.

#### Process hardening

DEKs pass through your process's memory - a managed ephemeral key's, and the pipeline's - and
plaintext always does, so a crash dump, or another process of the same user attaching a debugger
or reading that memory, could recover them. `native.HardenProcess()` calls the native library's
`hkdfguard_harden_process_with_flags` to close that off, on every platform:

| Platform | What it does |
|---|---|
| Windows | Crash reports leave out the heap, and the process's and its threads' access lists are replaced so only SYSTEM can read or write its memory, inject threads or duplicate its handles. Its own account keeps only query, synchronize and terminate. |
| Linux | Core dumps off (hard limit included), and the process marked non-dumpable, which also stops ptrace and `/proc/<pid>/mem` access by the same user. |
| macOS | Core dumps off and debugger attachment denied. Whether code can be injected depends on the host executable's code signature, which the library checks but can't change. |

Neither the native library nor any machine policy does this for you: it changes process-wide
state your application owns, so it is opt-in. Call it once, early in startup - the first thing in
`main` on Windows, and after any privilege drop on Linux:

```go
if err := native.HardenProcess(); err != nil {
    log.Fatal(err) // a *native.StatusError if the hardening failed: don't start
}
```

Debuggers, crash dumps and core dumps stop working for the process. It is a same-user barrier: it
does not stop administrators, root, SYSTEM, `SeDebugPrivilege`, `CAP_SYS_PTRACE` or the kernel,
and it does not keep memory out of swap, the page file or hibernation files.

`native.HardenProcessWithOptions(native.RequireProtectedSignature)` is the strict form the native
command-line tools use: it fails unless no other process of the same user can debug or inject into
this one. `HardenProcessOptions` is a bitmask; a bit this package doesn't define is refused before
any native call.

- **Windows:** it also closes threads started later, and everything else the process creates
  afterwards without its own security descriptor (child processes, named pipes, named events), to
  its own account. Use it in a service that shares no objects with other processes by name.
- **macOS:** it fails unless the host executable is signed with the Hardened Runtime and without
  the `get-task-allow` or `DYLD_*` entitlements, so unsigned or ad-hoc signed binaries (`go run`,
  `go test`, a plain `go build`) can't use it. Without it, a weak signature is only logged.
- **Linux:** it adds nothing; the plain call already guarantees it.

**Go on Windows:** the plain call closes the threads that exist when it runs, and threads started
later keep the default access, which lets other processes of the same user read and change their
registers. A Go program can't call it "before starting threads": the runtime starts OS threads
before `main` (even before `init` functions run), and keeps starting more whenever it needs them -
a goroutine blocked in a system call, more runnable goroutines, the garbage collector. Calling it
first thing in `main` covers the threads that exist then, not the ones the runtime adds later, so
**use `RequireProtectedSignature` for a Windows service**: it closes later threads too.

### `cryptoprovider/managed` (separate module)

Go port of `HkdfGuard.CryptoProvider.Managed`: everything that encrypts in Go, with no native
library - the AES-256-GCM and ChaCha20-Poly1305 sessions (ChaCha20-Poly1305 keyed by `K_chacha`,
derived from the DEK exactly as the native library derives it), `InMemoryProvider` (a managed
ephemeral key), `Factory` (a `CryptoProviderFactory` for rings of managed ephemeral keys alone;
its `OpenKeyFile` and `CreateNativeEphemeral` fail with `hkdfguard.ErrUnsupported`), the
encryption budget, and `PipelineDataProtector`. Values are byte-compatible with the native library
and every port.

```go
ring, err := dek.Build(ctx, dek.Config{
	CryptoProviderFactory: managed.NewFactory(),
	EphemeralKeys:         []dek.EphemeralKey{{Version: 1}},
})
```

**Encryption budget.** With random nonces a key is limited: each managed key counts its
encryptions, warns at 2^28 (`managed.EncryptionWarningThreshold`), and refuses to encrypt past
2^31 (`managed.MaxEncryptionsPerKey`) with `hkdfguard.ErrEncryptionLimitReached`. Decryption is
never limited. See [Key concepts](#key-concepts) for why the count is per process.

**Memory.** A key is held in a `[]byte` zeroed when its session is closed, but Go's AES and
ChaCha20-Poly1305 implementations keep their own key schedule or key copy inside the cipher they
build, which can't be zeroed and stays in the heap until the garbage collector reclaims it. Process
hardening keeps it out of reach of debuggers and crash dumps. A managed ephemeral key is protected
only by this process's memory; where that matters, use native ephemeral keys.

#### Pipeline protection - encrypt now, wrap on the host

`hkdfguard.PipelineDataProtector` is for the deployment pipeline, which has no native library, TPM
or policy, and must encrypt secrets before any key file exists. Rather than binding one purpose at
construction, every `Encrypt`/`Decrypt` takes a `secretIdentifier` - the configuration key the
value will be stored under, as its full path (`"ConnectionStrings:Admin"`). One instance - one key
- protects many secrets, each bound to its own identifier (`hkdfguard.ConfigurationAAD`), and a
value moved to a different key fails authentication.

`managed.PipelineDataProtector` implements it: a random 32-byte DEK generated in memory, one
algorithm for its whole lifetime, and every value stamped with the key version the DEK's key file
will be registered under. Once the DEK is wrapped on the host and registered at that version, with
that algorithm, `encryptedconfig` reveals each value (or, directly,
`ring.CreateProtector(hkdfguard.ConfigurationPurpose(secretIdentifier))`).

```go
protector, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), 3,
	hkdfguard.AES256GCM) // or hkdfguard.ChaCha20Poly1305
if err != nil { ... }
defer protector.Close() // zeroes the DEK
formatted, err := protector.Encrypt(ctx, []byte("secret value"), "ConnectionStrings:Admin") // "enc::v3::..."

// At the end of the pipeline, pipe the DEK to hkdfguard: wrap --dek-stdin on the host, or
// seal-dek --dek-stdin here for signed delivery. stdin is exec.Cmd.StdinPipe's writer.
err = protector.WriteDEK(ctx, stdin)
```

**The DEK exists in memory only, and is persisted only on the host.** The protector generates it,
and no exported API accepts one, so every pipeline run, and every protector, has its own. It leaves
the process only through `WriteDEK` or `KeyBase64`, to the `hkdfguard` tool, and must never be
written to a secret store, a pipeline variable, an artifact, a cache or a log. Both hand over the
DEK itself; for ChaCha20-Poly1305 the host derives the cipher's key from it, as the protector did.
`WriteDEK` writes base64 of the DEK, with no line ending, from a buffer zeroed afterwards. Give it
the pipe itself, never a `*bufio.Writer` or `bytes.Buffer`, which keep a copy of the key that
nothing wipes. `KeyBase64` returns a buffer the protector owns and zeroes on `Close`; never convert
it to a string.

The host must register the key file at `KeyVersion()`, with the same `Algorithm()`: neither the key
file nor the DEK records the algorithm. So have the pipeline emit the key file's configuration (the
host's `KeyFiles` entry: `Version`, `Path`, `Algorithm`) along with the values, rather than set it
by hand. [Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md) shows a whole
pipeline: reading a secret store, signed and plaintext delivery, and that entry.

Hand the DEK to the tool on **standard input** with `--dek-stdin`, never as a command-line argument
or environment variable. Process listings, shell history, CI logs and crash reports capture those;
a pipe is visible only to the two processes on either end.

### `cryptoprovider/pipelineagent` (separate module)

For a pipeline on Linux, a protector whose DEK never enters the Go process. It drives
`hkdfguard-pipeline`, the native library's pipeline tool (0.9.5 or later): `Start` has the tool
generate the DEK in an agent process, in locked memory, `Encrypt` sends it one value at a time, and
`ExportSealed` has it seal the DEK, signed, to each host pinned in `hosts.toml`, and end. `Agent`
implements `hkdfguard.PipelineValueEncryptor`, so every [pipeline writer](#pipeline-writers-pipeline-pipelineawssecretsmanager-pipelineazurekeyvault-pipelinegooglesecretmanager-pipelinehashicorpvault-separate-modules)
takes one in place of a `managed.PipelineDataProtector`, and the values are the same.

```go
agent, err := pipelineagent.Start(ctx, pipelineagent.Options{
	ServiceName: "com.company.orders", HostsFile: "deploy/hosts.toml",
	KeyVersion: 3, Algorithm: hkdfguard.AES256GCM,
})
if err != nil { ... }
defer agent.Close() // ends the agent, unless ExportSealed already has
```

Secret values still pass through Go, and each secret's name is an argument of the tool's, which other
accounts on the machine may be able to read. Elsewhere than Linux, `Start` fails with
`hkdfguard.ErrUnsupported`: use `managed.PipelineDataProtector`. [Deliver a DEK from a pipeline to a
host](docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux) shows a whole run.

### `cache`

Go port of `HkdfGuard.Cache` and `ProtectedCacheBase`: values encrypted under a `KeyRing` and bound
to their names (`hkdfguard.CacheAAD`), matched ignoring ASCII case only.

- `cache.New(ring)` - the read/write `ProtectedCache` (`Add`, `AddOrUpdate`, `Decrypt`). When the
  ring is a `hkdfguard.RotationNotifier` (a `*dek.KeyRing` is), every value is re-encrypted under
  the new key each time the ring rotates (see [Key rotation](#key-rotation)), recorded as the
  `hkdfguard.cache.re_encrypt` span and operation.
- `cache.NewReadOnly(ring, source)` - filled on demand from a `cache.Source`, one value per name.
- `cache.NewRemote(ring, store, options)` - the port of `RemoteSecretCache`: a read-only cache over a
  remote secret store, filled one secret per fetch. A name is a secret's name, optionally followed
  by `#` and a key (`"app-config#password"`); one fetch caches the whole value and every member of a
  JSON object it holds, and concurrent misses on the same secret share one fetch. A store
  implements only `cache.SecretStore` (`IsValidName`, `Fetch`); `cache.CaptureJSONBody` and
  `cache.CaptureJSONKeys` take a secret out of a JSON response body before an SDK can turn it into
  a string, so a fetched secret is never a Go string. The stores HkdfGuard ships are the
  `cache/*` modules below.
- `cache.NewCollection(a, b, ...)` - several caches behind one lookup, first match wins. A source
  that fails fails the lookup, even when a later source holds the name, so add local sources (a
  `cache.Cache`, a `cache/filepersecret` or `cache/jsonsecretsfile` cache) before remote ones: a
  remote cache doesn't remember a name its store lacks, so one added first makes a network call for
  every local-only name.

### `encryptedconfig`

Go port of `HkdfGuard.EncryptedConfiguration`: reads the secrets a deployment pipeline encrypted
into configuration (with `managed.PipelineDataProtector`), each bound to its configuration key.
It works with any configuration source through a `Lookup` function, with helpers for the .NET
conventions so one pipeline output serves both ports:

```go
values, _ := encryptedconfig.FlattenJSON(appsettingsJSON) // {"A":{"B":..}} -> "A:B"
lookup, _ := encryptedconfig.NewMapLookup(values)         // ASCII-case-insensitive
// or: lookup := encryptedconfig.EnvLookup("APP_")       // "A:B" -> APP_A__B
secrets := encryptedconfig.New(ring, lookup)
n, err := secrets.Decrypt(ctx, "ConnectionStrings:Admin", buf)
```

A `Reader` is a `ProtectedReadOnlyCache`, so it can join a `cache.Collection`. `Decrypt` returns 0
both for a missing key and for a protected empty value; `TryDecrypt` also reports whether the key
was found, when the two must be told apart.

### Secret caches: `cache/awssecretsmanager`, `cache/azurekeyvault`, `cache/googlesecretmanager`, `cache/hashicorpvault` (separate modules)

Go ports of `HkdfGuard.Cache.AwsSecretsManager`, `.AzureKeyVault`, `.GoogleSecretManager` and
`.HashiCorpVault`: each `New` returns a `*cache.RemoteCache` over one secret store, reading one
secret per miss (never listing), encrypting it under the key ring, and serving it from memory after
that. A secret holding a JSON object is cached whole and by key (`"db-login#password"`); Vault's KV
secrets, which are sets of keys, read `Options.DefaultKey` (`"value"`) for a name without one.

| Module | `New` | Names | How the secret is kept out of Go strings |
|---|---|---|---|
| `cache/awssecretsmanager` | `New(client, ring, options)` - the application's `*secretsmanager.Client` | exact | a per-call middleware below the SDK's deserializer captures `SecretString`/`SecretBinary` from the raw body and hands the SDK a redacted copy; response-body logging is forced off for the call; a plain-http endpoint anywhere but loopback, or an HTTP client with `InsecureSkipVerify`, is refused |
| `cache/azurekeyvault` | `New(vaultURL, credential, ring, options)` - builds its own `azsecrets.Client` from a copy of `Options.ClientOptions` | ignoring ASCII case | a per-retry pipeline policy reads the unbuffered body and hands the SDK a redacted copy; options that log bodies are refused |
| `cache/googlesecretmanager` | `New(ctx, projectID, ring, options)` - a `*secretmanager.Client` of its own, built from `Options.ClientOptions` with its debug log discarded, closed by `Close` | exact | the payload is `[]byte`, zeroed once encrypted; a per-call gRPC codec zeroes gRPC's pooled receive buffers; CRC32C and the secret's name are checked |
| `cache/hashicorpvault` | `New(client, ring, options)` - the application's `*api.Client` from `github.com/hashicorp/vault/api` | exact | raw reads (`ReadRawWithContext`) parsed straight into zeroed buffers; https only (http and `unix://` only on a loopback address - `localhost` only when it resolves to loopback alone), and the client must set `DisableRedirects` unless `Options.AllowRedirects`; the address is checked again on each connection, so nothing is sent if `localhost` turns out to be elsewhere; its CA pool and client certificate only as `hashicorpvault.ConfigureTLS` loads them, each file (`VAULT_CACERT`, `VAULT_CAPATH`, `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`, or `TLSOptions`) through `securefile.ReadTrustedFile` with `TLSOptions.FileTrust` (`VAULT_CACERT_BYTES` and `TLSOptions.CACertPEM`, read from no file, are trusted as given); TLS 1.2 or later; a client whose address is plain http when `Options.RequireHTTPS` is set, a mount path (or version 1 secret path) holding `sys`, `auth` or `identity` unless `Options.AllowReservedMountSegments`, and a CA chosen by an environment variable unless `TLSOptions.AllowEnvironmentCA` are refused; a refused address is named without its credentials, query or fragment |

Each is its own module so that only applications that use it depend on that SDK. What stays beyond
reach is below the SDK - TLS and socket buffers - plus, for Vault, the token the client holds. See
[Cache AWS Secrets Manager secrets](docs/how-to/use-aws-secrets-manager-cache.md),
[Cache Azure Key Vault secrets](docs/how-to/use-azure-key-vault-secret-cache.md),
[Cache Google Cloud Secret Manager secrets](docs/how-to/use-google-secret-manager-cache.md) and
[Cache HashiCorp Vault secrets](docs/how-to/use-hashicorp-vault-secret-cache.md); each covers its
real-store integration tests, which skip unless a secret is named.

### `cache/filepersecret` (separate module): reading secrets from a folder, one file per secret

Go port of the .NET `FilePerSecretCache`: `filepersecret.New` returns a `*filepersecret.Cache`, a
`hkdfguard.ProtectedReadOnlyCache` over a local folder holding one file per secret - the file named
`Db-Password` holds that secret's value, already encrypted and formatted (`enc::v3::...`). Nothing
is read up front: the first lookup of a name reads that one file, checks its value authenticates,
and caches it in memory still encrypted, exactly as the file holds it. Every later lookup is served
from memory:

```go
deployers := securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{
	WindowsPrincipals: []string{"S-1-5-21-...-1005"}, // the account that deploys secrets
})
secrets, err := filepersecret.New(`C:\HkdfGuardSecrets\myapp`, deployers, ring, dek.NewDefaultFormatProvider(), filepersecret.Options{})
if err != nil { ... }

buffer := make([]byte, 256)
n, err := secrets.Decrypt(ctx, "Db-Password", buffer) // 0 if there's no such file
```

Each file must be encrypted for its own name, with the purpose `hkdfguard.ConfigurationPurpose(name)`.
That is what a `hkdfguard.PipelineDataProtector` writes for the secret identifier `name`, and what
`ring.CreateProtector(hkdfguard.ConfigurationPurpose(name))` writes. A file copied under another
name fails with `hkdfguard.ErrAuthenticationFailed` when it is loaded, and isn't cached, so a
corrected file is read on the next lookup.

Every file is read through `securefile.ReadTrustedFile`, so it is refused - with a
`*securefile.KeyFileError` matching `securefile.ErrUntrusted` and `fs.ErrPermission` - unless it and
every folder above it are owned and modifiable only by the operating system's administrators and the
principals the `securefile.KeyFileTrust` adds. Add the account that deploys secrets, never the one
the application runs as: one that can rewrite its own secrets can be made to roll one back.

A name is a file name: 1-255 ASCII letters, digits, `-`, `_` and `.`, neither starting nor ending
with `.`, and not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`,
with or without an extension) (`filepersecret.IsValidName`), so it can't reach outside the folder
or open something else. Any other name (for example `ConnectionStrings:Admin`), a missing or empty
file and a missing folder all return 0, so the cache can sit in a `cache.Collection` beside other
sources; a missing secret isn't remembered, so a file added later is found. Names match ignoring
ASCII case on every platform, as values are bound: `DB-PASSWORD` finds the file `db-password`, on
Linux too, and a folder holding both fails with `filepersecret.ErrAmbiguousName`. A file over 64 KiB
(`filepersecret.MaxFileLength`) fails with `securefile.ErrTooLarge`, a value under a key version the
ring doesn't hold with `hkdfguard.ErrKeyNotFound`, one not in the format with
`dek.ErrInvalidFormat`; any other read failure is returned as `securefile` reports it. A cached
value isn't refreshed: a changed file is picked up by a new cache. It is its own module because it
reads through `securefile`, which depends on the root module the `cache` package is in.

### `cache/jsonsecretsfile` (separate module): reading secrets from one JSON file

Go port of the .NET `JsonSecretsFileReadOnlyCache`: `jsonsecretsfile.New` returns a
`*jsonsecretsfile.Cache`, a `hkdfguard.ProtectedReadOnlyCache` over one JSON file holding every
secret, as a pipeline writer's `WriteJSONSecrets` (or `WriteJSONSecretsTo`) writes it - a single
object mapping each secret's name to its already-encrypted value. The whole file is read through
`securefile.ReadTrustedFile` on the first lookup, every value authenticated under its name, and the
values kept in memory still encrypted; every later lookup is served from memory:

```go
secrets, err := jsonsecretsfile.New("/etc/myapp/secrets.json", deployers, ring, dek.NewDefaultFormatProvider(), jsonsecretsfile.Options{})
if err != nil { ... }

n, err := secrets.Decrypt(ctx, "Db-Password", buffer) // 0 if the file holds no such secret
```

The file is delivered as one, so it is loaded as one: a value that fails authentication
(`hkdfguard.ErrAuthenticationFailed`), names a key version the ring doesn't hold
(`hkdfguard.ErrKeyNotFound`) or isn't in the format fails the whole load, and nothing is kept, so
the file is read again on the next lookup. So is a file that isn't exactly the secrets object -
not valid JSON, not one object, a name `filepersecret.IsValidName` refuses or one given twice
ignoring case, a value that isn't a non-empty string - which fails with
`jsonsecretsfile.ErrInvalidData`. Names are looked up ignoring ASCII case, whatever the
filesystem; any name that couldn't be one returns 0, as does every name while the file (or a
folder above it) is missing, which isn't remembered. A file over `Options.MaxFileLength` (default
1 MiB, `jsonsecretsfile.DefaultMaxFileLength`) fails with `securefile.ErrTooLarge`, and an
untrusted location as for `cache/filepersecret`. One load runs at a time; a lookup waiting for it
stops when its context ends. The loaded values are kept for the life of the cache. Depends on the
root module, `securefile` and `cache/filepersecret` (for its name rule).

### Pipeline writers: `pipeline`, `pipeline/awssecretsmanager`, `pipeline/azurekeyvault`, `pipeline/googlesecretmanager`, `pipeline/hashicorpvault` (separate modules)

Go ports of `HkdfGuard.Pipeline` and its four store writers: the end of a provisioning pipeline,
before the DEK reaches a host. A writer pulls a fixed list of secrets from a secret store, encrypts
each at once with a `hkdfguard.PipelineValueEncryptor` (a `managed.PipelineDataProtector`, or on Linux
a `pipelineagent.Agent`, whose DEK never enters Go) bound
to its file name, keeps only the ciphertext, and writes one file per secret - the folder layout
`cache/filepersecret` reads at runtime - or one JSON file of them all (`WriteJSONSecrets`), the file
`cache/jsonsecretsfile` reads. Each can also be written to an `io.Writer`, for a remote command's
stdin: `WriteProtectedSecretFilesTo` as a PAX tar archive of the files (for
`ssh -T host sudo -n tar -x --no-same-owner -f - -C folder`), `WriteJSONSecretsTo` as the JSON (for
`ssh -T host sudo -n tee /etc/app/secrets.json`). No key ring is involved: once the files are
written, the protector's DEK goes to the host - `WriteDEK` writes it to `hkdfguard seal-dek` or
`hkdfguard wrap --dek-stdin` from a buffer zeroed afterwards. Give `WriteDEK` the pipe itself, not a
`*bufio.Writer` or other buffering writer, whose copy of the key nothing wipes.

```go
protector, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), 3, hkdfguard.AES256GCM)
if err != nil { ... }
defer protector.Close()
writer, err := awssecretsmanager.New(secretsmanager.NewFromConfig(cfg), protector,
	[]string{"prod/app#username", "prod/app#password", "prod/api-key"}, awssecretsmanager.Options{})
if err != nil { ... }
defer writer.Close()
if err := writer.PullSecrets(ctx); err != nil { ... }
if err := writer.WriteProtectedSecretFiles(`C:\HkdfGuardSecrets\myapp`); err != nil { ... }
// Then hand the DEK to the hkdfguard tool - protector.WriteDEK(ctx, stdin) - and register its key
// file at version 3, with AES-256-GCM.
```

Or straight onto another host, over ssh, with nothing written locally:

```go
unpack := exec.CommandContext(ctx, "ssh", "-T", "app-host", "sudo", "-n", "tar", "-x", "--no-same-owner", "-f", "-", "-C", "/etc/myapp/secrets")
stdin, err := unpack.StdinPipe()
if err != nil { ... }
if err := unpack.Start(); err != nil { ... }
writeErr := writer.WriteProtectedSecretFilesTo(ctx, stdin)
closeErr := stdin.Close() // tar sees the end of its input
if err := errors.Join(writeErr, closeErr, unpack.Wait()); err != nil { ... }
```

**Secret names.** A file name is the secret name with each `/` and `#` replaced by `__`
(`pipeline.FileName`). So that one file name can come from only one secret, `pipeline.New` refuses
a name that holds `__` (N1), has `_` beside `/` or `#` (N2), has an empty part - a leading or
trailing `/`, or `//` (N3) - or has `/` or `#` in its key (N4). The one pair left, `a/b` and `a#b`,
is refused within one writer; across runs sharing a folder,
`WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false))` writes nothing if any of its
files is already there. See [Name the secrets](docs/how-to/deliver-a-dek.md#name-the-secrets).

| Module | Purpose |
|---|---|
| `pipeline` | `pipeline.New` returns a `*pipeline.Writer` (a `hkdfguard.SecretPipelineWriter`) over a `pipeline.SecretStore`: it takes secret names - `name` or `name#key` - reads each secret once however many of its keys are listed, encrypts every value bound to its file name (the rules above, and a file name `filepersecret.IsValidName` accepts; two differing only in case are refused), reports every missing value in one `*pipeline.MissingSecretsError` (`pipeline.ErrSecretNotFound`) after keeping the rest - which it then refuses to write (`pipeline.ErrIncomplete`) unless `Options.AllowPartial` is set - keeps nothing when a read fails otherwise, and writes UTF-8 files without a BOM, replacing only its own unless `ReplaceExisting(false)` - or one JSON object of them all (`WriteJSONSecrets`: a member per file name, in ordinal order, laid out byte for byte as .NET's indented `Utf8JsonWriter` with relaxed escaping writes it, `\r\n` line endings on Windows and `\n` elsewhere, as .NET's `Environment.NewLine`), replacing the file. `WriteProtectedSecretFilesTo` and `WriteJSONSecretsTo` write a PAX tar of the files (one regular file per secret, ordinal order, mode 0644, modified now - GNU tar and bsdtar both read it) or the JSON to an `io.Writer`, flushed when it has `Flush() error` and left open; every write checks the context. A key's value is a string's text, or a number's, `true`'s or `false`'s JSON text; a JSON object holding a key twice, or a value that isn't UTF-8 text, is refused (`pipeline.ErrInvalidSecretData`). A store supplies only `IsValidName` and `ReadSecret`; `pipeline.ReadBody` reads a response body into a buffer zeroed by the caller. Depends on the root module and `cache/filepersecret` (for its file-name rule). |
| `pipeline/hashicorpvault` | `New(client, protector, names, options)` over one KV engine, version 1 or 2, through the application's `*api.Client`: `path` or `path#key`, a name without a key reading `Options.DefaultKey` (`"value"`); raw reads parsed straight into zeroed buffers; https only (http and `unix://` only on a loopback address, `localhost` only when it resolves to loopback alone), and the client must set `DisableRedirects` unless `Options.AllowRedirects`; its CA pool and client certificate only as `hashicorpvault.ConfigureTLS` loads them, through `securefile`, TLS 1.2 or later, and `RequireHTTPS`, `AllowReservedMountSegments` and `AllowEnvironmentCA`, all as for the cache. Failures are `*hashicorpvault.Error` (`ErrVault`). |
| `pipeline/awssecretsmanager` | `New(client, protector, names, options)` through the application's `*secretsmanager.Client`: `name` for the whole `SecretString`, `name#key` for a member of a key/value secret; a per-call middleware below the deserializer takes the body and hands the SDK `{}`, with response-body logging forced off; a `SecretBinary` is refused, as are a plain-http endpoint anywhere but loopback and an HTTP client with `InsecureSkipVerify`. |
| `pipeline/azurekeyvault` | `New(vaultURL, credential, protector, names, options)` - its own `azsecrets.Client` from a copy of `Options.ClientOptions`: `name` or `name#key`; a per-retry policy reads the unbuffered body and hands the SDK `{}`; options that log bodies are refused. |
| `pipeline/googlesecretmanager` | `New(ctx, projectID, protector, names, options)` through a `*secretmanager.Client` of its own, built from `Options.ClientOptions` with its debug log discarded and closed by `Close`: each secret's latest version, its CRC32C and name checked (`ErrInvalidResponse`), the payload encrypted straight from the decoded `[]byte` and zeroed, as are gRPC's receive buffers. |

The store writers never depend on the runtime caches (`cache/...`), and each is its own module so
that only pipelines that use it depend on that SDK. Missing secrets - not found, an absent key, an
empty or non-scalar value - are reported, never written; the protector is the caller's and is never
closed by a writer.

### `integration/configurationresolver` (separate module): templates resolved from the caches

Go port of the .NET `HkdfGuard.Integration.ConfigurationResolver`, together with the parts of
[ConfigurationResolver](https://github.com/runsecure/configurationresolver-dotnet) it uses - the
token, the reader, the resolver and the value-provider contract - in one package, depending only
on the root module. It fills the `${name}` items in a template, such as a connection string, with
secrets from any `ProtectedReadOnlyCache`:

```go
token := configurationresolver.NewDefaultToken() // "${", "}", and "$" escapes: "$${x}" is "${x}"
reader, _ := configurationresolver.NewConfigurationItemReader(token)
reader.ReadKeysString(template) // only the keys of this trusted template may be resolved

resolver, err := configurationresolver.NewConfigurationResolverBuilder().
	WithToken(token).
	WithReader(reader).
	AddProtectedCache(secrets). // a cache.Cache, a cache.Collection, a remote cache, ...
	Build()
n, err := resolver.Resolve(ctx, []byte(template), destination) // destination wiped on failure
```

Each value is decrypted straight into the destination, or through a scratch buffer that is wiped,
and never becomes a Go string. Providers are asked highest priority first, and an empty value counts
as missing, so the next provider supplies it. With `WithMaxResolutionDepth` above 1, the items
inside any provider's values are resolved too, unless that provider is marked values-only
(`AddValuesOnlyValueProvider`, `AddValuesOnlyProtectedCache` or `configurationresolver.ValuesOnly`).
`configurationresolver.NewResolvingProtectedCacheCollection` is a
`ProtectedReadOnlyCache` over several sources that resolves a value holding items on its first
lookup - when it comes from a source added with `AddTemplateSource`; one added with `Add` is
answered exactly as stored - from those same sources, and keeps the result encrypted under the key ring until
`Invalidate` or `Clear`. See
[Resolve configuration templates from protected caches](docs/how-to/resolve-configuration-templates.md).

### `options/certificate` (separate module): a certificate and its key from configuration

Go port of `HkdfGuard.Options.Certificate`: `certificate.Options` is a plain-data description of
where one certificate and its private key are opened from - exactly one of a Windows certificate
store or a macOS keychain (a `StoreLocation`, a `StoreName` and the certificate's subject
distinguished name), an OpenSSL 3 provider on Linux (kept for configuration parity; see below), or
a PKCS#12 or PEM file. Its JSON names are the .NET configuration keys, so the same configuration
binds. A file's key must be password-protected, and the password is never in the options:
`PasswordSecretName` names the secret it is read from - on Linux, a `native.SecretSource` over a
file written by `hkdfguard protect` - unless `AllowUnprotectedPrivateKey` is set for development.
`certificate.Validator` refuses a native source on another operating system, a subject that isn't a
distinguished name, a relative path and an unprotected key file, listing every failure in one
`*certificate.ValidationError` (`certificate.ErrInvalidOptions`).

A store certificate is chosen by subject: of those valid now, the one that expires last. Two
optional `StoreOptions` fields narrow the choice: `Issuer` is the issuer distinguished name the
certificate must carry, and `Thumbprint` pins one exact certificate by its SHA-256 (or SHA-1) hash.
A thumbprint over 256 characters is refused before it is read. A pinned thumbprint doesn't follow a
renewal. When the chosen certificate's private key can't be opened, the next match is tried.

```go
loader := certificate.NewLoader(passwords, certificate.LoaderOptions{}) // passwords: any hkdfguard.ProtectedReadOnlyCache, or nil
cert, err := loader.LoadContext(ctx, &certificate.Options{
	Windows: &certificate.StoreOptions{StoreLocation: certificate.LocalMachine, Subject: "CN=api.example.com"},
}, "tls")
if err != nil { ... }
defer cert.Close()
tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert.TLSCertificate()}}
```

`Loader.Load`/`LoadContext` validate the options and open a `*certificate.Certificate`: `Leaf()`,
the DER chain its source gave, and a `crypto.Signer` (a `crypto.Decrypter` too, for RSA) that
fails with `certificate.ErrClosed` once the certificate is closed; `TLSCertificate()` is all three
as `crypto/tls` takes them. The key signs SHA-2 digests only, wherever it is held: MD5, SHA-1 and
TLS 1.0/1.1's MD5+SHA1 fail with `certificate.ErrUnsupported`, so TLS negotiates a SHA-2 signature
or fails. From a store, the certificate with that subject - compared whole and
decoded, ignoring case, never as a substring - that is valid now (with its private key, when
required) and expires last; every other is released. A certificate that isn't valid now, or lacks a
required key, is refused (`ErrNotValidNow`, `ErrNoPrivateKey`, `ErrNotFound` for a store). The
clock is `LoaderOptions.Now`.

- **Windows store:** `CertOpenStore` (system store, read-only, existing only) and
  `CryptAcquireCertificatePrivateKey` with CNG alone, through `golang.org/x/sys/windows`, with no
  cgo. The key is never exported: every signature is an `NCryptSignHash` call (RSA PKCS #1 v1.5 and
  PSS, ECDSA, its IEEE P1363 signature converted to ASN.1) and every decryption an `NCryptDecrypt`
  call (PKCS #1 v1.5, OAEP), through a lazily loaded `ncrypt.dll`; `Close` frees the key and
  certificate handles. A key only a legacy CryptoAPI provider holds is refused.
- **macOS keychain:** the Security framework through cgo, as the `native` module reaches native
  code on darwin: `SecItemCopyMatching` for `kSecClassIdentity` (and certificates without keys),
  restricted to one keychain - CurrentUser the login keychain, LocalMachine the System keychain -
  and `SecKeyCreateSignature` behind the `crypto.Signer` (RSA PKCS #1 v1.5 and PSS with a salt the
  hash's length, ECDSA). Only `StoreName` My is a keychain. Without cgo the macOS store is refused
  (`ErrUnsupported`).
- **Linux OpenSSL provider:** Go has no OpenSSL binding, so a provider key can't be opened: the
  validator refuses `Linux` with a required key, saying so, and with `RequirePrivateKey` false only
  the certificate file is read. Use a `File` source, with its password in a `native.SecretSource`,
  or a store on Windows or macOS, for a key.
- **Files:** a PKCS#12 file or a PEM certificate with an encrypted PKCS#8 key. The password is
  decrypted from the `hkdfguard.ProtectedReadOnlyCache` into a `[]byte` wiped as soon as the key is
  read. The PKCS#12 and PBES2 decryption is the module's own, on the standard library - the
  libraries take the password as a string, which can't be wiped: PBES2 (PBKDF2 with HMAC-SHA-1/2,
  AES-CBC or 3DES-CBC), PKCS#12's own 3DES, HMAC-SHA-1/2 integrity MACs, and BER as well as DER -
  what OpenSSL 3, .NET and Windows write. Legacy RC2/RC4 files (`openssl -legacy`), public-key
  PKCS#12 contents and the PBMAC1 MAC are refused with `ErrUnsupported`. A PKCS#12 file given a
  password must be protected by it: one with no integrity MAC (`openssl pkcs12 -nomac`), or whose
  key isn't encrypted (`-keypbe NONE`), is refused with `ErrInvalidFile`, and so is an iteration count
  below 2,000, the lowest any mainstream tool writes: a lower one makes the password quicker to guess. A file key is wiped on
  `Close` as far as Go lets it be reached: `crypto/rsa` and `crypto/ecdsa` keep precomputed copies
  of their own until the garbage collector frees them.
- **Every file is a trusted file.** The PKCS#12 file, the PEM certificate and key, and the Linux
  certificate file are each read through `securefile.ReadTrustedFile` (see `securefile` below), at
  most 1 MiB, and refused - an error matching `securefile.ErrUntrusted` and `fs.ErrPermission` -
  unless only administrators, or the principals `LoaderOptions.FileTrust` adds, could have written
  or replaced it. The zero value trusts administrators alone; add the account that deploys the
  certificate, never the one the service runs as. A key file's buffer is wiped once it is parsed.

The real-store tests run on Windows against CurrentUser\My - read-only always, and, with
`HKDFGUARD_TEST_WINDOWS_CERT_STORE=1`, round trips through throwaway certificates
`New-SelfSignedCertificate` makes (with non-exportable CNG keys) and removes. On macOS,
`HKDFGUARD_TEST_MACOS_KEYCHAIN=1` imports and deletes throwaway identities in the login keychain.
Depends on the root module and `golang.org/x/sys`.

### `securefile` (separate module)

Go port of `HkdfGuard.SecureFile`'s `TrustedFile` and `KeyFileTrust`, for the files Go does read -
secrets files and certificates, never key files (the native library alone reads those, under its
own rules). `securefile.ReadTrustedFile` (and `securefile.ParseTrustedFile`, which hands the
contents to a parser and zeroes them once it returns, for contents that are themselves secret)
reads a file only from where no untrusted account could have written or replaced it, with a
caller-chosen size limit, read at most one byte past whatever the file reports.

- **Windows:** the file must be on a local fixed drive, reached through real folders (no symbolic
  link, junction, mount point or substituted drive; 8.3 short names are expanded first). Each
  folder, and the file, is checked for being a link from the drive root down before anything is
  opened through it, so a link to another machine is refused without contacting it. It
  and every folder above it must be owned by, and modifiable only by, SYSTEM, Administrators,
  TrustedInstaller or a trusted principal. Owner and DACL are read with `golang.org/x/sys/windows`
  (no cgo); the file's own through the handle it is read from, opened with read sharing only.
- **Linux and Apple silicon macOS:** it and every directory above it must be owned by root or a
  trusted user and writable by nobody else (by its group only if that group is trusted); only
  symbolic links a trusted user owns are followed, and the resolved path is opened with
  `O_NOFOLLOW` and must be the file that was checked (device, inode, owner, group and mode). ACL
  write grants count too: on Linux every named
  user and group a group-writable item's POSIX access ACL lets write must be trusted; on macOS
  every user and group an allow entry of any item's extended ACL (`chmod +a`) lets write, delete,
  rewrite the ACL or take ownership must be, so `everyone allow write` is refused - and so is an
  entry granting only the generic write or all right, which `ls -le` shows as granting nothing. Each must also
  be on a filesystem where that ownership is this machine's to enforce: a network filesystem (NFS,
  SMB, 9p, Ceph and the like), a folder shared with a virtual machine's host, a macOS volume
  mounted with ownership ignored, and a FUSE filesystem served by anyone but root or a trusted user
  are refused.

The checks say whether the file at a path is trusted, not whether it is the right path: an
administrator must choose the path, in configuration or the deployment's environment, never a
user. On Linux the filesystem check lists remote types, so one it doesn't name counts as local -
a disk image a desktop user mounted under `/run/media`, whose files can show as root's, or a
network filesystem missing from the list.

`securefile.KeyFileTrust` names who besides administrators is trusted (Windows SIDs, Unix uids and
gids); its zero value, `securefile.AdministratorsOnly()`, trusts no one else. A secret
file (`ParseTrustedFile` - a PEM private key, a PKCS#12 file, a Vault client key) is also refused if
anyone but the administrators, the trusted principals, the process's own account and
`SecretReaderUnixGroupIDs` / `SecretReaderWindowsPrincipals` may *read* it.
`KeyFileTrustOptions.AllowSharedSecrets` turns that off, but never for a private key no password
protects, or a Vault client key. `securefile.MakePrivateFolder` creates a folder to write into,
checking each folder on the way before making anything in it. A refusal is a
`*securefile.KeyFileError`, matchable with `errors.Is` against `fs.ErrNotExist`, `fs.ErrPermission`
(`securefile.ErrUntrusted` for a location that isn't trusted), `securefile.ErrTooLarge` (a file
over its limit) or `securefile.ErrBusy`. On Windows any account that may read a file can hold it
open without sharing it, or take an opportunistic lock on it: the read tries again briefly (for up
to 5 seconds, or until `ctx` ends, for a lock) and then fails with `ErrBusy` rather than hanging,
so keep files the service depends on unreadable by untrusted accounts there. It is its own module because it depends on
`golang.org/x/sys` and holds platform-specific code; it does not load the native library.

### `integration` (test-only module)

The end-to-end tests that cross module boundaries - a pipeline encrypting configuration and
delivering its DEK with `hkdfguard wrap`, the application reading it back through the native
library, native ephemeral keys protecting values and the cache - the port of the .NET native
integration tests - and, on Linux, a `pipelineagent.Agent` against the real `hkdfguard-pipeline`. It is a module of its own so the published modules never depend on each other;
it is never tagged. `integration/configurationresolver`, inside its folder, is a separate,
published module.

## Testing

Every package has tests beside it. `scripts/check.sh` runs what CI runs - formatting, tidy module
files, vet, build, every module's tests under the race detector, govulncheck, and a type-check of
`native`, `securefile` and `options/certificate` for every platform - from any host:

```sh
scripts/check.sh                     # every module
scripts/check.sh native integration  # one or more modules
```

The `native` module's unit tests run against a fake native library on every platform: every native
status's error and sentinel, the plaintext zeroed on every path, and bad lengths from the library
refused.

### Native integration tests

The native integration tests make real calls against an installed native library (0.9.4 or later)
and a provisioned service, alongside the round trips in `native/native_test.go` and the end-to-end
tests in `integration`. They are reported as skipped, never passed, where their platform, library
or service isn't there:

| Platform | Files | Gated on |
|---|---|---|
| Linux | `kms_linux_test.go`, `kms_linux_cgo_test.go` (`TestLinuxSystem_*`, `TestLinuxNative_*`) | `linux`, and `cgo` for the dynamic-linker checks and native calls. The loader's system checks run on any Linux host (libc stands in for the library); installed-library checks skip without the `libhkdfguard1` package; the native contract needs `HKDFGUARD_TEST_SERVICE` (and `HKDFGUARD_TEST_SERVICE_OTHER`) |
| macOS | `kms_darwin_test.go` (`TestDarwin_*`) | `darwin && cgo`; skips without the installed library or the provisioning tool, and the round trips without the provisioned test service |
| Windows | `kms_windows_test.go` (`TestWindows_*`), `harden_windows_test.go` (`TestWindowsNative_*`) | `windows`; the loader's refusals of planted, unsigned, junctioned and non-PE files always run; installed-library checks skip without `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll`; round trips need the provisioned test KEK |

`HKDFGUARD_TEST_SERVICE` names the service. On Windows and macOS the tests find
`com.hkdfguard.integration.test.221`, which every HkdfGuard port shares, by themselves (through
the library on Windows, and the provisioning tool's `status` command on macOS); on Linux, and for
any other service, set it. `HKDFGUARD_TEST_SERVICE_OTHER` names a second provisioned service for
the cross-service checks.

The library reads key files only beneath its key file roots, so the tests write every key file in
a folder there: on Linux `/var/lib/hkdfguard/keys/<user>-tests` (`HKDFGUARD_TEST_KEY_DIRECTORY`
names another), on Windows `%SystemDrive%\HkdfGuardKeys\<user>-tests`, both made by the
provisioning scripts, and on macOS `~/.hkdfguard/go-tests`, made on first use (the development
key file root while no policy is installed). Set `HKDFGUARD_TEST_KEY_FILE_ROOTS=1` where the
library enforces key file roots, to check that a key file outside them is refused with -40. To
provision a test host, run from `native`:

- Linux: `sudo scripts/provision-linux-test-key.sh` from the account that runs the tests (the TPM-backed test KEKs, the policy and the key folder; `--remove` undoes it). The derivation secret is made readable by the test account's primary group, which must be that account's alone; `--group NAME` names another group only it is in
- macOS: `scripts/provision-macos-test-key.sh` as the account that runs the tests (`--remove` retires the KEK)
- Windows: `./scripts/provision-windows-test-key.ps1` from an elevated PowerShell (`-Remove` retires
  the KEK; a provisioning run also retires the legacy `com.hkdfguard.native.windows.test`, after
  asking - `-KeepLegacyKey` keeps it)

Each checks the installed `hkdfguard` tool against the same pins the loader applies before
running it, and prints the `go test` command to run next. They provision the same KEKs as the .NET
port's copies, so one host serves both ports' tests.

```sh
cd native && CGO_ENABLED=1 go test ./...        # the factory, loader and native contract
cd integration && CGO_ENABLED=1 go test ./...   # end to end across the modules
```

`HKDFGUARD_TEST_PROCESS_HARDENING=1` adds the tests that harden the test process itself, on Linux
(the dumpable flag and core dump limit) and Windows (the process is no longer open to its own
account for memory reads; in strict mode neither are threads started afterwards). Run each in a
test binary of its own, since what one does to the process outlives it:

```sh
HKDFGUARD_TEST_PROCESS_HARDENING=1 go test -run 'HardenProcess_ClosesTheProcessToItsOwnAccount$|DisablesCoreDumps' -v
HKDFGUARD_TEST_PROCESS_HARDENING=1 go test -run 'HardenProcess_WithRequireProtectedSignature' -v   # Windows
```

**macOS:** in the native library's legacy keychain mode the KEK's access list names the binary
that created it, so the first native call from each freshly built test binary is answered with a
keychain dialog in a logged-in session - click "Always Allow" - and with status -18 where there is
no UI. The tests fail with a message saying so after 60 seconds rather than hang; this is a
property of the native library, shared with the .NET port.

### Pipeline agent tests

`cryptoprovider/pipelineagent` is tested end to end against the real `hkdfguard-pipeline`, on Linux.
The tests need no installed library or provisioned service, only a checkout of
`hkdfguard-native-linux` and Rust to build it with:

```sh
scripts/check-pipeline-agent.sh ../hkdfguard-native-linux
```

### Secret-store tests

The secret-store caches have integration tests of their own against real stores
(`HKDFGUARD_TEST_AWS_*`, `HKDFGUARD_TEST_AZURE_*`, `HKDFGUARD_TEST_GOOGLE_*`,
`HKDFGUARD_TEST_VAULT_*`), skipped unless their variables are set.

## Continuous integration and releases

The **CI** workflow (`.github/workflows/ci.yml`) runs on every push to `main` or `develop`, every
pull request, and on demand. It calls the reusable `build.yml`, which runs `scripts/check.sh` on
Ubuntu, macOS (Apple silicon) and Windows. GitHub's runners have no HkdfGuard native library, so
the native round trips are reported as skipped there; a self-hosted runner with a provisioned test
service runs them too. The real-store tests of the secret caches are skipped there as well: CI
names no test secrets and holds no AWS, Azure, Google or Vault credentials. So are
`options/certificate`'s real-store and real-keychain round trips, which would change the runner's
certificate store or keychain: each runs only when its `HKDFGUARD_TEST_*` variable asks. No
secrets, no write permissions.

A second job runs `scripts/check-pipeline-agent.sh` against a commit of `hkdfguard-native-linux`
pinned in `build.yml`. Nothing moves that commit automatically: when `hkdfguard-pipeline` changes,
update it there, so that CI tests the agent against the new tool.

A Go module is released by its tag alone: the Go module proxy serves the tagged source, so there
is nothing to pack, sign or push to a feed. The eighteen published modules - the root,
`securefile`, `cryptoprovider/managed`, `cryptoprovider/pipelineagent`, `native`, the six `cache/...` modules, `pipeline` and its
four store writers, `integration/configurationresolver` and `options/certificate` - share one
version and are tagged together, at the same commit. `scripts/tag-release.sh` does it: set
`VERSION` in it, and run it with no arguments, as often as needed. Each run works out from
GitHub's `develop` and `main` what is left to do, does the next step, and says what comes after
it: first a branch pointing every module's requirement on this repository's own modules at
`VERSION`, for you to merge; then, on `main`, a tag per module, each pushed on its own so each
starts its own release run. Before it tags, it checks that CI has passed on `main`'s commit (with
the `gh` CLI, or `GITHUB_TOKEN` for a private repository), and each tag is an annotated tag signed
with your git signing key, which must be one `main`'s `.github/release-signers` lists.

A pushed tag is published at once: the Go module proxy serves, and the checksum database pins, a
tag's source the first time anyone asks for it, whatever the release workflow then finds. So the
checks that keep a bad version from being published are the ones `tag-release.sh` makes before
it pushes, and who may push a tag at all.

The nested modules keep `replace` directives pointing the root module and `securefile` at their
directories in this repository, so they build against this commit's code in development and CI. Go
ignores a `replace` in a dependency, so a consumer gets the tagged versions instead - the same
commit, because every module is tagged there.

The **Release** workflow (`release.yml`) runs for each tag:

1. **version**: refuses a tag whose commit isn't on `main`, that isn't an annotated tag signed by a
   key `main`'s `.github/release-signers` lists (read from `main`, never from the tag), or whose
   commit has no successful CI run. Then it turns the tag into the module it releases
   (`scripts/release-tag.sh`). A nested module is refused while its `go.mod` requires a
   placeholder version of the root module or `securefile`, or has a `replace` other than one of
   this repository's modules by its own directory.
2. **build**: the same `build.yml` CI runs, on every OS.
3. **publish**, in the `release` environment: downloads the module zip from the tagged source as
   the module proxy builds it (`go mod download` from git, so nested modules are left out, as the
   proxy leaves them out), attests its build provenance
   (`gh attestation verify <file> --repo runsecure/hkdfguard-go --signer-workflow
   runsecure/hkdfguard-go/.github/workflows/release.yml --source-ref refs/tags/<tag>`; `--repo`
   alone would accept what any workflow there attested, on any branch), and creates the GitHub Release
   with the zip, its SHA-256 and its `h1:` hash - the hash `go.sum` records, so you can compare
   what you downloaded with what was attested. Versions `0.x`, and any with a pre-release suffix
   (`v1.2.0-rc.1`), are published as GitHub pre-releases.

Unlike the .NET port there is no Azure sign-in: Go modules are source, with nothing to
Authenticode-sign. Third-party actions are pinned to full commit SHAs.

The workflow runs from the tagged commit's own copy of `release.yml`, so its checks catch a
mistake but not someone who can push tags and edits them out. Two repository settings, which need
an administrator, are what hold against that:

- **Tag ruleset.** A ruleset (Settings > Rules > Rulesets) for `v*` and `*/v*` tags that restricts
  creating, updating and deleting them to the people who cut releases. This is the one that
  matters most, as anyone who can push such a tag publishes that source through the module proxy.
- **`release` environment.** Restrict it (Settings > Environments) to those tags, and add required
  reviewers if a person should approve each GitHub Release and attestation.
