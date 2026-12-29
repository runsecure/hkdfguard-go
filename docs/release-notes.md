# Release notes

## Unreleased

The native HkdfGuard libraries now do the encryption and decryption, as in the .NET port's 0.9.4
(the Go port of its `native-integration-v1` specification). On a host, every data encryption key
(DEK) stays inside the native library, in protected memory, and Go never sees it or reads a key
file. Every DEK, from any pipeline, reaches the host through the `hkdfguard` tool, and certificate
passwords come from `hkdfguard protect`. Each key uses AES-256-GCM or ChaCha20-Poly1305.

### Host requirements

- **The native library 0.9.4 or later** on every host: Linux, macOS and Windows. The loader refuses
  anything older (`native.ErrUntrusted`): its signed version on Windows and macOS, and on
  Linux the version the library states itself, which it does from 0.9.5 on. For 0.9.4 it is the
  installed package's version, as dpkg records it (`libhkdfguard1`) or, on an RPM distribution, as rpm
  reports the package that owns the file (`hkdfguard-libs`). So a 0.9.4 library copied from the
  container overlay image or the tarball is still refused; 0.9.5's loads. A library that passes
  the version check but lacks a function group fails the call that needs it with
  `hkdfguard.ErrUnsupported`.
- **Key files wrapped by 0.9.4.** Its wrapped payload records when the DEK was created. A key file
  or protected-secret file written by an earlier build fails with `hkdfguard.ErrInvalidKeyFile`
  (status -35). Deliver the DEK to `hkdfguard wrap` again, or redeploy.
- **Key files beneath a key file root.** The library opens a key file or protected-secret file
  only beneath a folder its policy allows. On Linux the defaults are `/etc/hkdfguard/keys` and
  `/var/lib/hkdfguard/keys`; on macOS `/Library/Application Support/HkdfGuard/keys` (and
  `~/.hkdfguard` while no policy is installed); on Windows `%SystemDrive%\HkdfGuardKeys`. Any other
  path fails with an error matching `fs.ErrPermission` (status -40). Give each service its own
  folder there, such as `/etc/hkdfguard/keys/com.company.orders/`, or add its folder to the policy.
- **cgo on macOS and Linux**, as before: the `native` module loads the library through `dlopen`.

### Breaking changes

- **`ResolvingProtectedCacheCollection.Add` no longer reads templates.** A source added with `Add` is
  answered exactly as stored, `${...}` and all, as in the .NET port, so whoever can write a value
  there can't reveal other secrets through it. Add the source that holds your templates with the new
  `AddTemplateSource`. `AddValuesOnly` now does what `Add` does, and is deprecated.
- **A certificate file that also holds a private key is refused.** `File.Path` for a PEM certificate
  and `Linux.CertificateFile` must hold the certificate alone; a combined file fails with
  `certificate.ErrInvalidFile`. Put the key in its own file, `File.KeyPath`.
- **A PKCS#12 file read without a password must be protected too.** With `RequirePrivateKey` false and
  no `File.PasswordSecretName`, a file with no integrity check (MAC), or with an unencrypted private
  key in it, used to load. It now fails with `certificate.ErrInvalidFile`, as it already did with a
  password, unless `File.AllowUnprotectedPrivateKey` is set. As in the .NET port. A key encrypted
  under the empty password is unprotected too: without that setting, only the certificate is loaded.
- **A Vault 200 without Vault's data is an error.** The HashiCorp Vault cache and pipeline writer read
  a success body with no `data` object (KV version 1) or `data.metadata` object (KV version 2) - `{}`,
  a proxy's own JSON - as a secret with no keys, so a `cache.Collection` answered from a later
  source. It now fails with `ErrInvalidSecretData`. `cache.CaptureJSONKeysRequiring` does the same
  for other stores.
- **A writer refuses to write an incomplete set of secrets.** After a pull that found some values
  missing, `WriteProtectedSecretFiles`, `WriteJSONSecrets` and their stream forms fail with the new
  `pipeline.ErrIncomplete`. Set `Options.AllowPartial` on any of the pipeline modules to write what was
  found. `pipeline/awssecretsmanager.New` takes an `Options` for it.
- **A folder is created only inside a folder that passes the checks.** The writers used to make the
  whole path first. `securefile.MakePrivateFolder` does it for any caller.
- **An iteration count below 2,000 is refused** in a PKCS#12 file or encrypted PEM key read with a
  password (`certificate.ErrInvalidFile`), and every way a file fails to decrypt gives one error.
- **The environment no longer chooses Vault's CA.** `ConfigureTLS` fails while `VAULT_CACERT`,
  `VAULT_CACERT_BYTES`, `VAULT_CAPATH`, `SSL_CERT_FILE` or `SSL_CERT_DIR` is set and `TLSOptions` names
  no CA, unless `TLSOptions.AllowEnvironmentCA` is set; `New` refuses an https client, or one that
  follows redirects, under the last two.
- **A Vault mount path holding `sys`, `auth` or `identity` is refused**, as is a KV version 1 secret
  path, unless `Options.AllowReservedMountSegments` is set; never as the first segment. The cache
  fails a lookup of such a path with an error matching `ErrInvalidArgument`; it doesn't report it missing,
  so a `cache.Collection` doesn't go on to a later source.
- **The AWS modules refuse a plain-http endpoint** anywhere but loopback, and an HTTP client with
  `InsecureSkipVerify`.
- **A key version must fit 32 bits**, in `managed.NewPipelineDataProtector` and when a value is formatted,
  as it always had to when one was read.
- **A private key others can read is refused.** `securefile.KeyFileTrustOptions.RequirePrivateSecrets`
  and `KeyFileTrust.RequirePrivateSecrets()`, off by default in 0.9.4, are gone, so code that sets the
  option no longer compiles: delete it. The check is now always made, unless you turn it off. It covers
  every file read through `securefile.ParseTrustedFile`, as a certificate's PEM private key or PKCS#12
  file and a Vault client key are, and fails with `securefile.ErrUntrusted` when anyone may read the
  file but the administrators, the trusted principals and the process's own account: by the mode's
  other or group bits, an ACL entry, or a Windows DACL entry. For a key the service reads through a
  group, as in `root:app 0640`, name the group in the new `SecretReaderUnixGroupIDs` or
  `SecretReaderWindowsPrincipals`. `AllowSharedSecrets` turns the check off, except for a private key no
  password protects and a Vault client key (`KeyFileTrust.WithoutSharedSecrets`).
- **Trusted files are refused on more filesystems**: BeeGFS, OCFS2, GFS2, OrangeFS, PanFS, StorNext,
  ACFS, Ibrix and Parallels shared folders on Linux, whose owners and modes another machine can set.
  They fail with `securefile.ErrUntrusted`, as NFS and SMB already did. Move the file to a local disk.
- **A Google Cloud project ID is checked in full.** The Google Secret Manager cache and pipeline writer
  took any ASCII letters, digits, hyphens, dots and colons. They now take a project number, or an ID that
  starts with a lowercase letter, holds only lowercase letters, digits and hyphens, and doesn't end in a
  hyphen; it may follow a domain and a colon, as in `example.com:my-project`. Anything else fails with
  `ErrInvalidArgument`.
- **The file caches log "completed" (event 1) only once the operation has succeeded**, as the other
  caches do.

**Removed.** Key wrapping in Go is gone, with everything built on it:

| Removed | Instead |
|---|---|
| `hkdfguard.KeyWrapper`, `hkdfguard.KeyFileModTimeReader`, `hkdfguard.MaxWrappedKeyBytes` | The native library reads and unwraps key files itself |
| `dek.Config.KeyWrapper` | `dek.Config.CryptoProviderFactory: native.NewFactory()` and `dek.Config.ServiceName` |
| `dek.Config.KeyRefreshInterval`, `RefreshFailurePolicy`; `hkdfguard.RefreshFailurePolicy`, `FailClosedAfter`, `FailOpen`, `ErrInvalidRefreshFailurePolicy`; `dek.MinKeyRefreshInterval`, `MaxKeyRefreshInterval` | The native policy's `[session]` table (`refresh_seconds`, `max_refresh_failures`, `allow_fail_open`, `idle_seconds`) |
| `dek.Config.KeyFileMaxAgeDays`, `dek.DefaultKeyFileMaxAgeDays` and its limits, `dek.KeyFileAgeWarningFraction`, `dek.EncryptionDeadline`, `dek.NewKeyWithDeadline`, `Key.Deadline`, `Key.CheckDeadline` | The native policy's `[payloads]` limits (`encrypt_max_age_seconds`, `max_age_seconds`), measured from the DEK's own creation time |
| The `KeyRefreshInterval`, `MaxRefreshFailures`, `FailOpenOnRefreshFailure` and `KeyFileMaxAgeDays` fields of `dek.Options` | The same native policy settings. `OptionsFromJSON` ignores them if an `appsettings.json` still has them |
| The cloud KMS key wrappers: modules `keywrapping/awskms`, `keywrapping/azurekeyvault`, `keywrapping/googlekms` and `keywrapping/hashicorpvault`, and `internal/kmswrap` | Deliver each pipeline's DEK to the host and wrap it there under the native KEK: [Deliver a DEK](how-to/deliver-a-dek.md) |
| `securefile.ReadTrustedKeyFile` and `ReadTrustedKeyFileWithModTime` | Nothing reads key files in Go. `securefile.ReadTrustedFile` and `ParseTrustedFile` remain, for secrets files and certificates |
| The `systemdcredentials` module | `native.SecretSource` over files written by `hkdfguard protect`: [Protect a certificate's password](how-to/protect-a-certificate-password.md) |
| `CryptoProviderFactory.Create` | `OpenKeyFile(ctx, serviceName, keyFilePath, algorithm)`, `CreateNativeEphemeral(ctx, serviceName, algorithm)` and `CreateEphemeral(algorithm)` |
| The `docs/how-to/use-*-kms.md`, `use-azure-key-vault.md`, `use-hashicorp-vault-transit.md` and `run-*-integration-tests.md` pages | This page, and the two how-tos above |

**Renamed.**

| Before | Now |
|---|---|
| Module `keywrapping/nativev1`, package `nativev1` | Module `github.com/runsecure/hkdfguard-go/native`, package `native` |
| `nativev1.New(serviceName)` (a key wrapper) | `native.NewFactory(native.WithLogger(logger))`, given to `dek.Config.CryptoProviderFactory` |
| `*nativev1.StatusError`, `*nativev1.KeyFileError` for a key the library refused | `*native.Error`, unwrapping to a sentinel (below) |
| Module `cryptoprovider/aesgcm256`, package `aesgcm256` | Module `github.com/runsecure/hkdfguard-go/cryptoprovider/managed`, package `managed` |
| `aesgcm256.NewPipelineDataProtector(format, version)` | `managed.NewPipelineDataProtector(format, version, algorithm)` |
| `aesgcm256.NewFactory()` | `managed.NewFactory(...)`, for rings of managed ephemeral keys alone; `native.NewFactory` mints those too |
| Span names `hkdfguard.crypto_provider_aes_gcm256.*` | `hkdfguard.crypto_provider_managed.encrypt` and `.decrypt`; the background-refresh span is gone |

**Changed.**

- `dek.Config.KeyFiles` is a `[]dek.KeyFile{{Version, Path, Algorithm}}` (was `map[int]string`), and
  `dek.Config.EphemeralKeys` a `[]dek.EphemeralKey{{Version, Algorithm}}` (was `[]int`).
  `dek.Config.ServiceName` is required with any key file or native ephemeral key. `dek.Options`
  keeps `EphemeralKeys` as a list of versions, and `KeyFileOptions` gains an optional `Algorithm`.
- **The value form.** The stored format is still `enc::v<n>::<base64>`. Inside Go, a ciphertext is
  now held as its value: the canonical, padded base64 of `nonce ‖ ciphertext ‖ tag` as ASCII bytes,
  exactly the text after `enc::v<n>::`. `hkdfguard.CryptoProvider` and
  `hkdfguard.DataEncryptionKey` take and return values (`ValueBufferLength`, `MaxPlaintextLength`,
  `Key.EncryptTo`), and the native library reads and writes that form, so a host does no base64
  work of its own. `hkdfguard.EncodeValue`, `DecodeValue`, `IsCanonicalValue` and
  `AeadValueLength` are the helpers. `dek.DefaultFormatProvider` refuses base64 that isn't
  canonical (missing padding, or non-zero unused bits), as the native library does. The stored
  format itself is unchanged, so an AES-256-GCM value written before this release decrypts under
  the same DEK.
- `dek.Build` opens each key file in the native library straight away, with a probe that runs every
  check a first call would. A missing, untrusted or unusable key file fails the build, not the
  first `Encrypt`. It also refuses the same key file at two versions.
- `pipeline.New` refuses secret names that could make the same file name (below), and
  `SecretPipelineWriter.WriteProtectedSecretFiles` takes options:
  `WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false))`.
- `cache/filepersecret` names may no longer end with `.` or be a Windows device name (`CON`, `NUL`,
  `COM1`, ...).
- **Vault TLS files are read through `securefile`.** `cache/hashicorpvault` and
  `pipeline/hashicorpvault` gain `ConfigureTLS(ctx, config, TLSOptions)`, which reads the CA file or
  folder and the client certificate and key - from `TLSOptions`, or `VAULT_CACERT`, `VAULT_CAPATH`,
  `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY` - through `securefile.ReadTrustedFile`, and refuses
  any that anyone but administrators and the principals `TLSOptions.FileTrust` names could have
  written. `New` now refuses a client whose CA pool or client certificate came from anywhere else,
  including `api.DefaultConfig()`'s own reading of those variables: call `ConfigureTLS` on the
  `api.Config` before `api.NewClient`. **This refuses files a deployment or developer owns until
  `FileTrust` names that account.** A client with no CA or client certificate, which trusts the
  system's roots, is unaffected.
- **The Google Secret Manager modules make their own client.** `cache/googlesecretmanager.New` is
  now `New(ctx, projectID, ring, Options)` and `pipeline/googlesecretmanager.New` is
  `New(ctx, projectID, protector, secretNames, Options)`. Each builds its `*secretmanager.Client`
  from the new `Options.ClientOptions` (credentials, endpoint and so on, as for
  `secretmanager.NewClient`), over gRPC unless `Options.REST` is set, and closes it when the cache
  or writer is closed. The exported `Client` interfaces are gone. The new `cache.RemoteCache.Close`
  closes a store that is an `io.Closer`, then refuses lookups with `hkdfguard.ErrClosed`.
- `options/certificate` reads every certificate and key file through `securefile.ReadTrustedFile`
  (at most 1 MiB), as `cache/filepersecret` reads secrets files. A file that anyone but
  administrators could have written or replaced is refused with an error matching
  `securefile.ErrUntrusted` and `fs.ErrPermission`; trust the account that deploys it with the new
  `certificate.LoaderOptions.FileTrust`.

### Building a ring

```go
ring, err := dek.Build(ctx, dek.Config{
	CryptoProviderFactory: native.NewFactory(native.WithLogger(logger)),
	ServiceName:           "com.company.orders",
	KeyFiles: []dek.KeyFile{
		{Version: 1, Path: "/etc/hkdfguard/keys/com.company.orders/v1.key"}, // AES-256-GCM by default
	},
	EphemeralKeys: []dek.EphemeralKey{{Version: 2}},
})
```

- `dek.Config.Algorithm` sets the ring's default algorithm, `hkdfguard.AES256GCM` if not set.
  `dek.KeyFile.Algorithm` and `dek.EphemeralKey.Algorithm` can each name their own.
  `dek.Config.EphemeralKeyStorage` chooses managed (`hkdfguard.EphemeralKeysManaged`, the default)
  or native (`hkdfguard.EphemeralKeysNative`) ephemeral keys. `dek.Options` has the same settings,
  spelled as the .NET port's `HkdfGuardOptions` (`"Algorithm": "ChaCha20Poly1305"`,
  `"EphemeralKeyStorage": "Native"`), and `Options.Config(factory)` turns them into a `dek.Config`.
- Within a process, `native.Factory` remembers the algorithm each key file was opened with and
  refuses to open it under the other (`hkdfguard.ErrInvalidAlgorithm`): one DEK, one algorithm.

### Set in the native policy, not in Go

- **Refresh and fail-open.** The library refreshes each key's session itself, under the
  `[session]` table: `refresh_seconds` (60 by default), `max_refresh_failures` (3),
  `allow_fail_open` and `idle_seconds` (900). While a key is suspended, every `Encrypt` and
  `Decrypt` fails with an error matching `hkdfguard.ErrKeyAccessSuspended`, which says to see the
  native audit log.
- **Key age.** The `[payloads]` limits measure the DEK's own authenticated creation time:

  ```toml
  [payloads]
  encrypt_max_age_seconds = 31536000   # stop encrypting with a DEK after a year
  ```

  Past it, `Encrypt` fails with `hkdfguard.ErrEncryptionLimitReached`, and values still decrypt.
  `max_age_seconds` stops decryption too (`hkdfguard.ErrKeyExpired`). Neither limit is set by
  default. When a limit is reached, the library writes audit event 2014.

### Features

- **A pipeline's DEK can stay out of Go.** The new module `cryptoprovider/pipelineagent` drives the
  native library's `hkdfguard-pipeline` (0.9.5 or later, Linux only): its agent process generates the
  DEK, encrypts each value, and seals the DEK to each host. The pipeline writers' `New` functions now
  take a `hkdfguard.PipelineValueEncryptor`, which its `Agent` and every `PipelineDataProtector` are,
  so calls to them don't change. See
  [Keep the DEK out of the pipeline's process](how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux).
- **Values-only value providers for the resolver.** At `WithMaxResolutionDepth` 2 or more, the
  resolver resolves the items inside every provider's values, so a lower-trust provider whose
  value is `${db-password}` copies that secret into its own field. `configurationresolver.ValuesOnly`,
  and the builder's `AddValuesOnlyValueProvider` and `AddValuesOnlyProtectedCache`, mark a
  provider whose values are inserted as they are at any depth, as
  `ResolvingProtectedCacheCollection.Add` does for its sources. The mark holds through a
  `CompositeValueProvider`. The resolver's documentation, and the how-to, now state the rule, and
  that an empty value is missing, so it falls through to the next provider.
- **`native.ReserveSessionMemory`** makes room for what the Windows native library locks: 28 KiB per
  key file or native ephemeral key, plus 4 KiB once per process, against a minimum working set
  whose default fits about six. It raises the maximum and then the minimum working set, keeping
  each limit hard or soft, and changes nothing if Windows refuses; on Linux and macOS it does
  nothing. `native.SessionMemoryBytes` gives the size. The Go port of the Python and Ruby ports'
  `SessionMemory.reserve`. Without it, a process holding more than about six keys fails with
  status -118 - possibly weeks in, when a rotation adds a key.
- **`Options.RequireHTTPS`** in the Vault modules refuses plain http on loopback too. Without it, each
  connection is now checked to be to loopback before anything is sent on it.
- **ChaCha20-Poly1305** (`hkdfguard.ChaCha20Poly1305`) alongside AES-256-GCM
  (`hkdfguard.AES256GCM`), chosen per key: native keys, managed keys and the pipeline. A
  ChaCha20-Poly1305 value from the pipeline decrypts on the host, and in every port.
- **Native ephemeral keys** (`hkdfguard.EphemeralKeysNative`): the library generates and wraps the
  DEK, and the ring holds only the wrapped payload. They count against the policy's
  `max_wrapped_sessions` (16 by default).
- **Early rotation.** When the current ephemeral key can no longer encrypt (its encryption budget,
  or the policy's `encrypt_max_age_seconds`), the ring rotates at once instead of waiting for its
  schedule. The failing call still fails; a retry after a moment finds the new key current. A ring
  with `DisableEphemeralKeyRotation` still rotates early.
- **Rotation callbacks.** `dek.KeyRing.AddRotationCallback` (the new `hkdfguard.RotationNotifier`
  interface) tells a registrant each time a new version becomes current, before any key retires.
- **The cache follows rotation.** A `cache.Cache` over a ring that is a `RotationNotifier`
  re-encrypts every value under the new key each time the ring rotates, while the old key still
  decrypts, so values the application added no longer expire with their key. It is recorded as the
  `hkdfguard.cache.re_encrypt` span and operation. A value that can't be re-encrypted is logged and
  keeps its old key.
- **Signed DEK delivery.** `managed.PipelineDataProtector.WriteDEK` feeds `hkdfguard seal-dek` as
  well as `hkdfguard wrap --dek-stdin`. The host's `hkdfguard wrap --dek-envelope-file` accepts the
  envelope only from a signer its policy pins. See
  [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md).
- **`native.SecretSource`** (`native.NewSecretSource(service, map[name]path)`), a
  `hkdfguard.ProtectedReadOnlyCache` over passwords written by `hkdfguard protect` - for
  `options/certificate`'s `certificate.NewLoader`. Linux only (macOS and Windows keep the
  certificate in the keychain or certificate store, which needs no password). Secret names are 1-64
  lowercase `[a-z0-9._-]` (`native.IsValidSecretName`).
- **`native.Error`**, matchable with `errors.Is` against `fs.ErrNotExist`, `fs.ErrPermission`,
  `hkdfguard.ErrInvalidKeyFile`, `hkdfguard.ErrKeyAccessSuspended`,
  `hkdfguard.ErrEncryptionLimitReached`, `hkdfguard.ErrKeyExpired`,
  `hkdfguard.ErrAuthenticationFailed` and `hkdfguard.ErrUnsupported`. Its message names the service
  and the key file (or native ephemeral key, or protected-secret file) and what the status means on
  this platform.
- **`native.LibraryCapabilities()`**, which reports the function groups the installed library
  exports (`CapabilityAead`, `CapabilitySecrets`, `CapabilityHardening`, `CapabilityWrapped`).
- **`native.WithLogger`**: each native key logs, once per change, when its access is suspended or
  resumed, when it reaches its encryption limit, and when its DEK passes the policy's age limits.

### Fixes

- **Formatting or logging a `native.Provider` no longer prints its fields**, a native ephemeral key's
  wrapped payload among them. Every `fmt` verb and `log/slog` now shows `native.Provider(redacted)`.
- **Azure: `DisableChallengeResourceVerification` and a vault URL with more than a host are refused.**
  The option sent the bearer token to whatever a server's challenge named. The Azure Key Vault cache
  and pipeline writer now fail with `ErrInvalidArgument` when it is set, and unless the vault URL is
  `https://{vault}...` alone: no path, query, fragment or credentials. As in the .NET port.
- **Pipeline writers can write a file name of 234 to 255 characters.** The temporary file's name was
  the final name and 22 characters more, too long for the filesystem, so the write failed partway
  through and left new and old values side by side. It is now random alone.
- **macOS: the native loader no longer trusts a folder administrators can rearrange.** `/`, `/Library`,
  `/Library/Application Support` and `/Users` could be writable by `wheel` or `admin`, so a process
  of an administrator's could, with no password, rename the install's folder aside between its
  verification and its loading. **Group write is now accepted there only if the folder is also
  sticky, and an extended ACL entry for a group is refused on every folder.** The folders macOS
  27.3 ships pass as they are. If one is refused, run `sudo chmod g-w` on it, or `chmod -a` for an
  ACL entry.
- **`securefile.VerifyPrivateFolder` refuses a path holding `..`** on Linux and macOS, with an error. It checked the
  path with `..` removed as text, but the system resolves `..` after following symbolic links, so a
  caller that then wrote to the path it had passed could write to a folder that wasn't checked. Pass
  `filepath.Abs`'s result, and write to that same path. The pipeline writers already did.
- **Certificate keys refuse MD5 and SHA-1 signatures.** Every key `options/certificate` loads - from
  a file, the Windows store or the macOS keychain - now fails a signature over an MD5 or SHA-1
  digest, or TLS 1.0 and 1.1's MD5+SHA1, with `ErrUnsupported`, so TLS negotiates a SHA-2 signature
  algorithm or fails. Signing with nil options fails the same way rather than panicking.
- **Windows store RSA session-key decryption is constant-time.** A PKCS #1 v1.5 decryption with a
  `SessionKeyLen` (crypto/tls's RSA key exchange) now reads its random fallback key before
  decrypting and chooses between it and the decrypted key without a branch, as
  `rsa.DecryptPKCS1v15SessionKey` does, so a malformed ciphertext takes the same path as a good one.
- **RPM installs of the Linux native library load.** The version check read only dpkg's database,
  so a library from the `hkdfguard-libs` RPM, at `/usr/lib64`, was always refused. Where dpkg has
  no record, the loader now asks `/usr/bin/rpm` which package owns the file - only if rpm passes
  the same path checks as the library, with an environment of its own - and accepts
  `hkdfguard-libs` (SUSE: `libhkdfguard1`) at 0.9.4 or later.
- **An ELF dependency with an empty name is refused.** The Linux loader's dependency walk accepted
  a `DT_NEEDED` entry naming nothing, found by a new fuzz target; no linker can load one.
- **Releases are checked before the tag is pushed, and the attestation covers what `go get`
  downloads.** `scripts/tag-release.sh` now refuses to tag a commit CI hasn't passed, and creates
  annotated tags signed by a key `.github/release-signers` lists (the same key as the .NET and
  native ports). `release.yml` refuses a tag that isn't on `main`, isn't signed by such a key, or
  whose commit has no successful CI run, and publishes from a `release` environment. Its attested
  archive is now the module zip the Go module proxy serves, built by `go mod download` from git, with
  its `h1:` hash; it was a `git archive` that for the root module held every nested module, so its
  hash matched nothing a consumer downloads. The workflow's comments no longer claim it keeps a tag
  off a failing commit: a pushed tag is live through the module proxy at once.
- **On Windows, a reader can no longer hang a trusted-file read, and a brief hold is waited out.**
  `securefile.ReadTrustedFile` and `ParseTrustedFile` - the certificate loader, Vault TLS files and
  file-per-secret among them - opened the file in a way any account able to read it could block
  without limit by taking an opportunistic lock on it, and failed at once if it was held open
  without sharing. The open no longer waits on such a lock (`FILE_COMPLETE_IF_OPLOCKED`) and is
  tried again for up to 5 seconds while one is held, and after waits of 25, 50, 100 and 200 ms while
  the file is held without sharing; `ctx` ends either wait. A file still held then fails with
  `ErrBusy`, whose message (and the sentinel's text) now says the file is *held* by another process
  rather than open for writing. Keep files the service depends on unreadable by untrusted accounts.
- **Plain http to `localhost` requires it to resolve to loopback.** The HashiCorp Vault cache and
  pipeline writer allowed an `http` Vault address by the name `localhost` alone. It's now allowed
  for a loopback IP address, or for `localhost` only when every address it resolves to is loopback.
- **Vault errors keep the address's secrets out of logs.** A refused Vault address is named by its
  scheme, host and path only, never quoting user information, a query or a fragment it may hold;
  one that can't be parsed isn't quoted at all.
- **The secret-store caches remember a missing secret for 5 seconds.** Every lookup of a name the
  store doesn't hold, or of a key its secret lacks, used to call the store again. Now one call
  answers for `MissLifetime`, in `cache.RemoteOptions` and each store's `Options`: 5 seconds when
  zero, at most an hour, and off when negative, which is the old behaviour. So a secret created
  after a lookup missed it can take up to 5 seconds to appear. A failed fetch is never remembered,
  and at most 1,024 names are. As in every port.
- **A certificate thumbprint over 256 characters is refused before it is read.**
  `certificate.StoreOptions.Thumbprint` is checked for length first, and the validation message
  gives its length rather than quoting it.
- **Plain http to a loopback Vault address must not go through a proxy.** http is allowed only on
  loopback, so the token never leaves the host. But `VAULT_PROXY_ADDR` and `VAULT_HTTP_PROXY` make
  the Vault client send every request to the proxy, which doesn't exempt loopback, so the token
  crossed the network in the clear and the proxy's answer was taken as the secret. The HashiCorp
  Vault cache and pipeline writer now refuse a plain-http client whose transport would use a
  proxy. https addresses and Unix-socket (`unix://`) addresses are unaffected.
- **Google Secret Manager payloads never reach the SDK's debug log.** That log writes every
  response in full, secret payloads included, to stderr when `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` is
  set, or to a logger given to the client; with an application-made client, the cache and pipeline
  writer could not prevent either. Each now makes its own client with a logger that discards
  everything, which overrides any logger in `Options.ClientOptions` and the environment variable.
- **A closed native key refuses new calls at once.** `native.Provider.Close` stopped new calls only
  once no call was in flight, so under steady concurrent traffic a closed key - a rotated or retired
  native ephemeral key included - kept encrypting, and its native session was never released nor
  its payload zeroed. Every call that starts after `Close` now fails with `hkdfguard.ErrClosed`;
  calls already in flight finish, and the key is released when the last of them returns.
- **A certificate password that decrypts to nothing is not found.** `options/certificate` checked
  only `MaxDecryptedLength`; a secret that was empty, or gone by the time it was read, was used as
  the empty password - so a file exported with no password (.NET's, its key encrypted under "")
  loaded where a password was required. It now fails with `ErrPasswordNotFound`.
- **An oversized private key is refused before it is parsed.** Parsing validates an RSA key in time
  quadratic in its size, so one of hundreds of KiB, within the 1 MiB file cap, took minutes. A key
  over 16 KiB as DER (beyond RSA-16384) now fails with `ErrInvalidFile`.
- **The password-derivation budget counts the hashing done.** It counted each derivation's stated
  iterations once, though PBKDF2 runs a chain per output block and PKCS#12 3DES derives a key and an
  IV. It now charges every chain, so a crafted file costs at most what the limits say. Files written
  by OpenSSL, Windows and .NET are well within it.
- **Certificate subjects compare ignoring ASCII case only.** Unicode folding let `CN=ſervice` match
  `CN=service`. A subject attribute whose value isn't text never matches.
- **Fewer stray copies of a key.** A PEM file holding a certificate and its key is wiped once its
  certificates are read, as are the key blocks decoded on the way; and a BER-encoded PKCS#12 file
  no longer leaves an unwiped copy of its contents.
- **An unsupported signing hash is refused, not a panic.** The macOS keychain and Windows CNG
  signers asked for a caller-chosen hash's size before checking it, which panics for a hash crypto
  doesn't know.
- **Only Vault's own 404 means a secret is missing.** The HashiCorp Vault cache and pipeline writer
  took any 404 with a JSON body - `{}`, `null`, a gateway's or a Kubernetes `Status` - as "not
  found", so a `cache.Collection` answered from a later source. A 404 now means missing only when
  its body is `{"errors":[]}` or a deleted KV version 2 secret's metadata; any other fails.
- **Key Vault answers must come from the vault asked.** The Azure Key Vault cache and pipeline
  writer now also require a response's `id` to be an https URL on the vault URL's host, so a
  same-named secret from another vault is refused with `ErrInvalidResponse`.
- **A refused response never names the secret it answered with.** `ErrInvalidResponse` from the AWS,
  Azure and Google modules quoted the other secret's name, or the Key Vault id or Secret Manager
  resource name holding it, which `LoggedError` couldn't redact. It now says only what kind of
  mismatch it was.
- **`LoggedError` removes escaped spellings of a name.** As well as the name as written and
  URL-escaped, it now removes it as Go's `%q` and `%+q` and JSON encoders escape it (`prod\/orders`,
  `my\u0020secret`, `caf\u00e9`), which a wrapped service's error may quote.
- **A duplicated member on a response's path is refused.** A Vault body naming `data` twice had both
  objects merged by the cache, and all but the first ignored by the pipeline writer; both now fail
  with `ErrInvalidSecretData`.
- **A lone UTF-16 surrogate in a secret is refused.** A `\u` escape for one has no UTF-8 form and was
  read as U+FFFD, a different value; it now fails with `ErrInvalidSecretData`.
- **Vault error bodies are read up to 64 KiB, whoever configured the client.** Only `ConfigureTLS`
  limited them, so a client that never went through it, such as a local Vault Agent's over plain http,
  read an error response of any size into memory. `New` in both Vault modules now installs the same
  limit, through the client's `CheckRetry`, which still decides as it did. It applies to every request
  that client makes. An error longer than that is reported by its status alone.
- **Names and server messages in errors can't forge log lines.** Some errors quoted text from outside the
  process as it came, line breaks and terminal escape sequences included. It is now escaped (`\n`, `\x1b`):
  the messages of Google Secret Manager and AWS Secrets Manager, also cut to 2,048 characters, and the
  names, keys and settings that `jsonsecretsfile`, `encryptedconfig`, `dek`, `cache`, `native` and the
  algorithm and key storage parsers refuse. An AWS error whose message needed it is now wrapped, so reach
  the SDK's error with `errors.As`, which always worked, not a type assertion.
- **Google Secret Manager responses are limited over REST too.** With `Options.REST`, the client read a
  response of any size into memory. One over 1 MiB now fails with an error, as it does over gRPC, and
  at most 64 KiB of an error response is read. An `option.WithHTTPClient` client is copied, not changed.
- **Azure error bodies are read up to 64 KiB.** azcore reads an error response's body whole and
  quotes it in its error. The Azure Key Vault cache and pipeline writer now wrap the client's
  transport - yours, or one configured as azcore's default - so no more is read.
- **A refused Azure vault URL isn't quoted whole.** It is named by scheme, host and path, never its
  user information or query; one that can't be parsed isn't quoted.
- **A panicking store or source is named by the panic's type.** The error, which is logged and
  traced, quoted the panic's value, which could hold anything; it does now only while sensitive
  logging is on.
- **A native `Decrypt` that fails before the library is called zeroes its result too.** A closed
  key, an ended context, an impossible value or a result buffer too small now zero `result`, as a
  native failure already did, so a reused buffer never keeps an earlier plaintext.
- **macOS: `DYLD_FALLBACK_LIBRARY_PATH` and `DYLD_FALLBACK_FRAMEWORK_PATH` refuse the load**, as
  `DYLD_INSERT_LIBRARIES` and the other substituting variables already did (`native.ErrUntrusted`).
  dyld finds a library missing from its install path by name in those directories, and the loader
  checked only `DYLD_LIBRARY_PATH`.
- **Protected-secret names ignore ASCII case only.** A name holding anything but ASCII is missing:
  Unicode case folding made the Kelvin sign (U+212A) match `k` in a configured name.
- **Windows: native buffers are passed as `SyscallN` requires.** Each buffer's address is now
  converted inside the call's argument list, so the runtime keeps it valid for the call whatever
  the caller passes.
- **A failed `dlopen` reports its own error.** The dynamic linker's message is read in the same C
  call as the failed load, so it can't be another thread's.
- **A failed native call leaves nothing in its output.** Whatever the native library wrote into
  the value or result buffer is zeroed when `Encrypt` or `Decrypt` fails - a decrypt whose
  authentication fails, say - instead of relying on the library to have left it clean.
- **Remote secret bodies refuse an expected property in another case.** The AWS Secrets Manager,
  Azure Key Vault and HashiCorp Vault caches and pipeline writers matched `SecretString`,
  `SecretBinary`, `value` and path steps such as `data` exactly, and passed over a property that
  differed only in case - which an SDK matching names ignoring case might still read into a string.
  Such a property is now refused with `ErrInvalidSecretData`; other properties are left alone.
- **AWS and Azure responses must be for the secret asked for.** The caches and pipeline writers
  check the response's secret name - Secrets Manager's `Name`, exactly; Key Vault's `id`, ignoring
  case as Key Vault does - and fail with the module's new `ErrInvalidResponse` otherwise, keeping
  nothing from it. (The Google Secret Manager modules already checked.)
- **On macOS, the native loader reads extended ACLs.** It checked only owners and mode bits, so
  `chmod +a "everyone allow write"` on the library or a folder above it went unseen. An ACL entry
  that lets anyone but root or the install's owner change a file or folder now refuses it, as the
  same grant in the mode bits would; an entry for a group always does. Deny entries, read-only grants and entries that
  only pass to new children are ignored. (`securefile` already read them.)
- **Pipeline secret names can no longer make the same file name.** A pipeline file name is the
  secret name with each `/` and `#` replaced by `__`, so `a/b`, `a#b` and `a__b` all wrote `a__b`,
  and runs sharing a folder could replace each other's values. `pipeline.New` now refuses a name
  that holds `__` (N1), has `_` beside `/` or `#` (N2), has an empty part - a leading or trailing
  `/`, or `//` (N3) - or has `/` or `#` in its key (N4). File names are unchanged for every other
  name. The one pair left, `a/b` and `a#b`, is refused within one writer, and
  `WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false))` writes nothing if any of its
  files is already in the folder, so runs sharing it can't replace each other's. See
  [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets).
- **The Linux native loader checks the executable's own library search path.** An executable with a
  `DT_RPATH` (and no `DT_RUNPATH`) makes the dynamic linker look there first for the native library's
  dependencies. Each folder on it must now be one only root can change, or the load is refused.
- **The Windows native loader refuses an explicitly distrusted certificate**: one in the machine's
  Untrusted Certificates store (`TRUST_E_EXPLICIT_DISTRUST`), and one reported revoked as
  `CRYPT_E_REVOKED`, as well as `CERT_E_REVOKED`.
- **The macOS native loader refuses a library whose notarization Apple has revoked**, as well as
  one whose signing certificate is revoked. A host that can't reach Apple's servers still loads it.
- **The Linux native loader works on arm64.** On arm64, glibc's dependency listing starts with an
  entry that has no name (the listed library itself). The loader refused it as a line it couldn't
  read, so it refused the native library on every arm64 Linux host. That entry is now skipped.
- **A cache with `WithSource` never replaces an added value from the source.** A value given by
  `Add` or `AddOrUpdate` whose key had retired was dropped, and the next lookup fetched the
  source's value for that name in its place. It now fails with `hkdfguard.ErrKeyNotFound` until it
  is stored again; a fetched value is still fetched again.
- **A replaced file never keeps group or other write.** `pipeline` writes a file over an existing
  one with that file's mode less group and other write (`&^ 0o022`), so a `0666` file becomes
  `0644`.
- **`enc::v<n>::` versions are canonical.** A version with a leading zero (`v01`, `v00`) or `-0`
  is refused, so each key version has one spelling. Negative versions are still valid.
- **JSON naming a member twice in one object is refused.** `encryptedconfig.FlattenJSON` fails with
  `ErrDuplicateKey`, and `dek.OptionsFromJSON` with an error naming the member, for an exact
  duplicate at any depth - .NET's configuration refuses one too - instead of taking the last.
- **`cache/filepersecret` matches names ignoring ASCII case on every platform**, as values are bound
  and as .NET does: `DB-PASSWORD` finds the file `db-password` on Linux too. Every spelling shares one
  cached value, where a filesystem that ignores case had one cached for each, without limit.
- **A resolving collection can't cache one value once per spelling of its name.**
  `ResolvingProtectedCacheCollection` keeps at most eight spellings (`MaxCachedSpellings`) that differ
  only in ASCII case, forgetting the oldest; it kept every one.
- **`Invalidate` on a resolving collection forgets every case spelling.** `Invalidate("conn")` left
  `Conn` holding the value resolved before a rotation.
- **The read loops are bounded.** `pipeline.ReadBody` and the configuration resolver's
  `ReadKeysFrom` fail with `io.ErrNoProgress` after 100 reads in a row that return no bytes and no
  error, instead of spinning; `ReadKeysFrom` also refuses a source of 64 MiB or more.
- **macOS: an ACL whose first entry can't be read is refused.** `securefile` took `EINVAL` from
  `acl_get_entry` on the first entry as an empty ACL; macOS reports no entries as no ACL, so it now
  refuses the location (`ErrUntrusted`). `EINVAL` after an entry still ends the list.
- **`securefile` refuses a file path with a trailing separator.** `/x/file/`, `/x/file/.` and
  `/x/file//` were read as `/x/file`; they now fail as not found (`fs.ErrNotExist`), as the
  kernel's `ENOTDIR` would, including through a symbolic link.
- **Vault clients use TLS 1.2 or later.** `hashicorpvault.ConfigureTLS` (cache and pipeline) kept
  whatever minimum TLS version the transport had. It now raises a lower or unset minimum to TLS
  1.2, explicitly, so `GODEBUG=tls10server=1` can't lower it, and `hashicorpvault.New` refuses a
  client whose transport sets a minimum below TLS 1.2 (`ErrInvalidArgument`).
  `TLSOptions.CACertPEM` and `VAULT_CACERT_BYTES` are now documented as trusted as given, since no
  file is read, and `New`'s documentation says the client is checked once and must not be changed
  afterwards.
- **The Linux test-key script never follows a link as root.** `provision-linux-test-key.sh` now
  refuses a TPM key folder that is a symbolic link, not root-owned, or writable by a group or
  others (the package makes it `root:hkdfguard 0750`), and refuses an authValue file that is a
  symbolic link before shredding it or changing its group, which it now does with `chgrp -h`.
  Anyone who could write in that folder could otherwise have turned either onto any file on the
  host.
- **The Windows test-key script's `-Remove` can't be redirected mid-removal.** It deleted the test
  account's folder by path, after checking each entry for a link, so the test account - which has
  full control there - could swap a subfolder for a junction in between. It now opens each entry
  without following a link, checks the handle resolves to exactly where the entry should be, and
  deletes it through that handle; an entry that resolves anywhere else stops the removal.
- **Windows: the pipeline writers check who can change the output folder.** `securefile.VerifyPrivateFolder`
  looked only for a link or junction there. It now also reads the owner and access control list of the
  folder and of every folder above it, as it already did on Linux and macOS, and refuses one that
  anyone but the account writing and administrators could change, or swap for another. That includes
  most folders made directly under a drive's root, and a folder whose permissions let anyone else
  change only the files created in it. See
  [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets).
- **macOS: an ACL entry granting only a generic right is seen.** `securefile` read each extended
  ACL entry's rights through libc, which has no name for the generic rights, so an entry granting
  only `GENERIC_WRITE` or `GENERIC_ALL` - which the kernel honours, and `ls -le` shows as granting
  nothing - let anyone it named write a trusted file unseen. Each entry's rights word is now read
  whole, and those rights, or any right the check doesn't know, count as write.
- **`securefile` on Linux and macOS checks that it opened the file it checked.** The opened file
  must have the device, inode, owner, group and mode the path check saw, and it is opened with
  `O_NONBLOCK` and `O_NOCTTY`, so any future gap in the path rules is a refusal rather than a race.
- **More Windows principals can't be trusted.** `KeyFileTrustOptions.WindowsPrincipals` now also
  refuses CREATOR OWNER, OWNER RIGHTS, SELF, IUSR, IIS_IUSRS and Power Users
  (`securefile.ErrInvalidTrust`).

### Telemetry and logging

- The managed provider's spans are `hkdfguard.crypto_provider_managed.encrypt` and `.decrypt`.
- Log events 15-19 name the key (its service and file) in the `hkdfguard.key` attribute.
- Each key's encrypt and decrypt carry an `hkdfguard.algorithm` attribute. Ephemeral rotation
  carries `hkdfguard.trigger` (`schedule` or `limit`).
- Log event 14 is `EphemeralKeyRotationStarted`. The native provider logs events 15-19: key access
  suspended, key access resumed, encryption limit reached, DEK past `encrypt_max_age_seconds`, and
  DEK past `max_age_seconds`. Give `native.NewFactory` a logger (`native.WithLogger`) to receive
  them. Events 3-5 (the Go refresh loop) and 11-12 (key file age) are retired.
- The native library writes session refreshes, suspensions and budget warnings to its own audit
  log.
