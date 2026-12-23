# Security review findings

Review date: 2026-12-22. Reviewed: branch `feature/AddNativeEncryptDecrypt` at commit `567fdb7`.

The review found no critical or high-severity issues: 3 medium findings, 22 low findings, and 24
informational items and documentation divergences.

- **Scope:** all non-test Go code (about 30,000 lines), the CI workflows and the provisioning
  scripts.
- **Baseline:** `go vet` and `go test -race` pass in every module that was run (Go 1.27.5, Linux
  amd64).
- **Not executed:** Windows and macOS code was reviewed by reading and cross-compilation only. The
  native library was not installed, so no end-to-end native call was made. No live secret store was
  contacted.

## How to use this file

Each finding has an ID, a location, the mechanism, a way to reproduce it and a suggested fix. Line
numbers refer to commit `567fdb7`.

The **Evidence** line says how far each finding was verified:

- **Test** means a proof-of-concept test reproduced it. The test files were not kept, so the
  reproduction steps are written out here.
- **Code read** means the code was traced but nothing was run.
- **Plausible** means the code side is established but exploitability depends on something that was
  not checked, which the finding names.

Work through the findings in the order of the [remediation plan](#remediation-plan): the three
medium findings first, then batches grouped by module so that each batch is one reviewable change.
Tick a finding off in the checklist below when its fix and regression test are merged, and delete
this file once everything is resolved or deliberately accepted.

## Remediation plan

Each batch is about one pull request. The batch is noted against each finding in the checklist.

### Phase 1: medium findings (one change each)

| Batch | Findings | Change |
| --- | --- | --- |
| 1 | M3 | `enter()` refuses once `closed` is set, and re-checks after its compare-and-swap. **Done.** |
| 2 | M1 | For an `http` address, `vaultcheck.Check` asks the transport's `Proxy` function and refuses any proxy. **Done.** |
| 3 | M2 | Both Google Secret Manager modules build their own client, with a logger that discards everything placed last, so neither a caller's logger nor `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` reaches it; the spec is corrected. **Done** (decision D1). |

### Phase 2: small, self-contained fixes, by module

| Batch | Findings | Change |
| --- | --- | --- |
| A, native | L18, L14, L17, I2, I4, I5 | Wipe `result` on every failure path; inline the `SyscallN` pointer conversions; refuse the `DYLD_FALLBACK_*` variables; ASCII-only folding for secret names; document post-`dlopen` checks on Linux; call `dlopen` and `dlerror` in one helper. **Done.** |
| B, remote stores and logging | L1, L3, L4, L8, I6, I7, I8, I10, I20 | A Vault 404 is missing only with Vault's body shape; the Key Vault check compares host and scheme; the answered name is logged only with sensitive logging on; redaction covers JSON-escaped and quoted names; refuse duplicated path steps and lone surrogates; cap error bodies; redact the Azure URL; log only a panic's type. **Done**, with two departures: the answered name is never quoted, sensitive logging or not; and the Vault client's error bodies are documented, not capped, since capping them means changing the application's client (a clone would stop seeing its token renewals). |
| C, certificate | L19, L20, L21, I21, I22, I23 | A zero-byte password is not found; cap private-key DER at 16 KiB before parsing; charge the iteration budget per PRF chain; ASCII-only DN folding; wipe the stray key copies; validate the hash before the salt length. **Done**; the Windows CNG signer got the same hash check as macOS. |
| D, other small fixes | L2, I11, I13, I14, I15, I16, I18 | An added cache entry never falls back to the source; clamp a replaced file's mode; canonical `enc::v<n>::` versions; refuse exact duplicate JSON keys; cap and bound the read loops; `EINVAL` on the first ACL entry is an error; refuse trailing separators on a file path. **Done**; negative versions stay valid, and `ReadKeysFrom` is capped at 64 MiB. |

### Phase 3: hardening that needs design

| Batch | Findings | Change |
| --- | --- | --- |
| E, securefile | L9, L11, L13, I17 | A "private" read option refusing files others can read, off by default (decision D3), offered for the PEM key, the PKCS#12 file and the Vault client key; compare the opened descriptor with the checked path, at minimum by `fstat` against `lstat`, and open with `O_NONBLOCK`; count macOS generic-right ACL bits as write; extend the Windows never-trusted SIDs and guarded rights. **Done.** L13 is confirmed, not only plausible: a raw `GENERIC_WRITE` entry is stored and honoured by the kernel, and `ls -le` and libc show it granting nothing. Each entry's rights now come from `acl_copy_ext_native`. The L9 option is `KeyFileTrustOptions.RequirePrivateSecrets`, for `ParseTrustedFile` only, with reader groups (`SecretReaderUnixGroupIDs`, `SecretReaderWindowsPrincipals`) because the service usually reads its key through a group it must not be trusted to write with; the process's own account may always read. L11 compares device, inode, owner, group and mode, not a full `openat` walk. I17 extends the never-trusted SIDs, but `FILE_WRITE_ATTRIBUTES` stays unguarded, as in .NET and the macOS rules: it changes timestamps and attribute flags, never contents. The Windows read check is tested by its rules only, not on a Windows host. |
| F, securefile on Windows | L10 | Retry sharing violations briefly; request `FILE_COMPLETE_IF_OPLOCKED` or cancel the open on context expiry. Test on a Windows host. **Done**, but not yet run on a Windows host: the file's open requests `FILE_COMPLETE_IF_OPLOCKED`, and `STATUS_OPLOCK_BREAK_IN_PROGRESS` (a success code, so its handle is closed) is busy. A sharing violation is retried after 25, 50, 100 and 200 ms, as in the Node port; an oplock every 50 ms for up to 5 seconds, Node's open timeout. `ctx` ends either wait, and the rest is `ErrBusy` with a reworded message. The retry loop is tested on every platform with a fake clock. The Windows tests (a handle with no sharing, one released mid-retry, and a real `FSCTL_REQUEST_OPLOCK` lock that is never acknowledged) compile for amd64 and arm64 but have not run. The docs say to keep such files unreadable by untrusted accounts, and point to `RequirePrivateSecrets` for secret ones. |
| G, resolver trust | L5, L6 | Document that an empty value is missing and falls through to the next provider (decision D2); add a values-only marker per provider for depths above 1; document both rules. **Done.** L5's behaviour is unchanged and now documented on `CompositeValueProvider`, `ProtectedCacheValueProvider`, the package and the how-to, with a test that pins it. L6's marker is `ValuesOnly(provider)`, a wrapper the resolver recognises, also through a `CompositeValueProvider`, plus the builder's `AddValuesOnlyValueProvider` and `AddValuesOnlyProtectedCache`. Unmarked providers behave as before, so this is opt in; `WithMaxResolutionDepth` and the how-to describe the risk. |
| H, Vault TLS | I9 | Enforce a TLS 1.2 floor in `vaulttls.Install`; settle `VAULT_CACERT_BYTES` (decision D5). **Done**: `New` also refuses an explicit minimum below TLS 1.2, and documents that the client is checked once. |

### Phase 4: process, scripts and documentation

| Batch | Findings | Change |
| --- | --- | --- |
| I, release pipeline | L7 | Check that a tagged commit is on `main` and passed CI; sign tags; attest the module zip the proxy serves; add a tag ruleset in the repository settings, which needs an administrator. **Done in code; the settings are not.** `release.yml`'s `version` job requires the tagged commit on `main`, an annotated tag signed by a key in `main`'s `.github/release-signers` (as in the .NET port, with the same key), and a successful `ci.yml` run on the commit. `publish` runs in a `release` environment and attests the zip `go mod download` builds from git, with its `h1:` hash. That zip was checked byte for byte against proxy.golang.org's for `securefile/v0.9.2`. `tag-release.sh` checks CI before tagging and creates and verifies signed tags. The scripts were tested in a scratch repository: a good key, an unlisted key, a lightweight tag, and a reused tag object. actionlint is clean. The comments are corrected. Still to do in the repository settings: the `v*` and `*/v*` tag ruleset, and optionally reviewers on the `release` environment. These are documented in the README and the workflow header. |
| J, test-host scripts | L15, L16 | The Linux script refuses symlinks and uses `chgrp -h`; the Windows `-Remove` takes ownership before recursing. **Done**, with the Windows fix through handles instead: taking ownership doesn't revoke a handle the test account already holds, through which it could still turn an empty subfolder into a junction. Each entry is opened without following a link, its final path checked, and deleted through that handle. Not yet run on a Windows host. |
| K, documentation and certificate algorithms | L12, I1, I3, I12, I19, L22, I24 | Trusted-file paths must be chosen by an administrator; the RPM version source, or drop the lib64 candidate; the ELF walk's limits; multi-file writes aren't atomic as a set; keep the test helper out of production. Code (decision D4): constant-time PKCS#1 v1.5 session-key decryption in the Windows store, and refuse MD5 and SHA-1 digests for signing. Then one more fuzz pass on the ELF, Mach-O and dpkg parsers. **Done.** D4: every certificate key refuses MD5, SHA-1 and MD5+SHA1 signatures in `closableKey.Sign`, so file, Windows store and keychain keys alike; the dead SHA-1 and raw paths are removed from both platform signers. The Windows session-key decryption reads its random key first and chooses with `subtle.ConstantTimeCopy` (`sessionKey`, tested everywhere; the store test is Windows-only and has not run here). L12 is documented in `securefile` and the README. The `0x6a656a63` entry turned out to be Docker Desktop's `fakeowner` share, not virtiofs, which reports the FUSE magic; it is relabelled. I1 gets an RPM version source (`/usr/bin/rpm`, path-checked, with an empty environment, as in the Node port), tested in Fedora as root and as a user. I3 is a comment on `elf.go`. I12 is documented on `WriteProtectedSecretFiles` and in the how-to. I19 gets a test that fails if any non-test file imports `internal/keyfiledir`. The fuzz pass added `FuzzELF`, `FuzzMachO`, `FuzzDpkgStatus` and `FuzzPackageVersionText`, 2 minutes each. FuzzELF found that an empty `DT_NEEDED` name was accepted; it is now refused, with a regression test and corpus entry. |

### Decisions

- **D1 (M2), resolved:** the Google Secret Manager modules build their own client, configured
  through `Options.ClientOptions`. This breaks the API (the `Client` interfaces and the client
  argument are gone) but closes the exposure fully.
- **D2 (L5), resolved:** an empty value is missing, as throughout `ProtectedReadOnlyCache`, so it
  falls through to the next provider. The resolver's documentation says so, and that a source
  can't hold a key as deliberately empty to keep a lower provider's value out.
- **D3 (L9), resolved:** the read-permission check is opt in: a "private" read option, off by
  default, so deployments that leave keys readable by others keep working.
- **D4 (L22, I24), resolved:** the Windows store's PKCS#1 v1.5 session-key decryption is made
  constant-time, and signing refuses MD5 and SHA-1 digests.
- **D5 (I9), resolved:** `VAULT_CACERT_BYTES` and `TLSOptions.CACertPEM` are documented as trusted
  as given: no file is read, and whoever sets them already controls the process. Refusing it
  would break deployments that inject the CA through the environment, for no protection.

Several findings probably exist in the .NET port too, among them L1, L3, L5, L19 and the M3
reference-count pattern: check each there when fixing it here.

## Resolution checklist

Medium:

- [x] M1 Vault: proxy sends the token off-host in cleartext (batch 2)
- [x] M2 Google Secret Manager: SDK debug logging writes secret payloads (batch 3)
- [x] M3 Native provider: `Close` does not stop new calls (batch 1)

Low:

- [x] L1 Vault: any 404 with a JSON-object body reads as "secret missing" (batch B)
- [x] L2 Cache with `WithSource` drops an added value whose key retired (batch D)
- [x] L3 Azure: response check ignores the vault host (batch B)
- [x] L4 `ErrInvalidResponse` messages log another secret's name (batch B)
- [x] L5 Resolver: empty value falls through to a lower-priority provider (batch G; documented, per D2)
- [x] L6 Resolver: depth 2 or more re-scans values from every provider (batch G)
- [x] L7 Release process: tag is live before any check (batch I; tag ruleset still to set in GitHub)
- [x] L8 `LoggedError` redaction misses escaped names (batch B)
- [x] L9 securefile: read permission is never checked (batch E)
- [x] L10 securefile, Windows: a reader can block or hang the read (batch F; Windows host run pending)
- [x] L11 securefile, Unix: opened descriptor is re-checked only for type (batch E)
- [x] L12 securefile, Linux: unlisted filesystem types are treated as local (batch K; documented)
- [x] L13 securefile, macOS: generic-right ACL entries are not seen (batch E)
- [x] L14 Native, Windows: buffer addresses computed outside `SyscallN` (batch A)
- [x] L15 Linux provisioning script follows symlinks as root (batch J)
- [x] L16 Windows provisioning script: junction race in recursive delete (batch J)
- [x] L17 Native, macOS: `DYLD_FALLBACK_*` variables not refused (batch A)
- [x] L18 Native `Decrypt` does not zero `result` on early failures (batch A)
- [x] L19 Certificate: zero-byte password secret is used as the empty password (batch C)
- [x] L20 Certificate: oversized RSA key burns minutes of CPU (batch C)
- [x] L21 Certificate: iteration budget counts iterations, not PRF work (batch C)
- [x] L22 Certificate, Windows: PKCS#1 v1.5 session-key decryption is not constant-time (batch K; Windows host run pending)

Informational: I1 to I24, listed at the end; their batches are in the remediation plan. Done: I2, I4, I5 (batch A); I6, I7, I8, I10, I20 (batch B; I8 documented only for Vault); I21, I22, I23 (batch C); I11, I13, I14, I15, I16, I18 (batch D); I9 (batch H); I17 (batch E, never-trusted SIDs only); I1, I3, I12, I19, I24 (batch K).

---

## Medium findings

### M1. Vault: a proxy sends the token off-host in cleartext despite the loopback-only rule

- **Where:** `internal/vaultcheck/vaultcheck.go:25-43` (`Check`) and `:57-69` (`Address`). Used by
  `cache/hashicorpvault/cache.go:123-126` and `pipeline/hashicorpvault/writer.go:117`.
- **Evidence:** Test, reproduced independently by two reviewers. The absence of any proxy check in
  `vaultcheck` was also confirmed by reading.
- **Mechanism:** `Address` allows `http` when the host is loopback, on the stated ground that the
  token never leaves the host. Nothing inspects `http.Transport.Proxy`. The Vault client
  (`vault/api` v1.23.0, `client.go:459-522`) turns `VAULT_PROXY_ADDR` or `VAULT_HTTP_PROXY` into
  `http.ProxyURL(u)`, which does not exempt loopback the way `http.ProxyFromEnvironment` does. The
  plain-HTTP request, including `X-Vault-Token`, goes to the proxy, and the proxy's answer is
  accepted as the secret.
- **Reproduce:** set `VAULT_ADDR=http://127.0.0.1:8200` and `VAULT_PROXY_ADDR` to an `httptest`
  server. `New` accepts the client, the test server receives the token header, and its response
  body is cached (or, in the pipeline writer, encrypted) as the secret.
- **Impact:** in a Vault Agent sidecar deployment with a proxy variable set, the token crosses the
  network in cleartext, and whoever controls the path or the proxy can substitute secret values. An
  attacker who controls the environment could already point `VAULT_ADDR` elsewhere, so the main
  exposure is a fleet-wide proxy setting. An `https` address is unaffected (the proxy sees only a
  CONNECT tunnel), as are Unix-socket addresses.
- **Fix:** in `vaultcheck.Check`, when the scheme is `http`, call the transport's `Proxy` function
  for a request to the client's address and refuse a non-nil result. Recover from panics as
  `followsHTTPRedirects` does. Document that a custom `RoundTripper` cannot be inspected.

### M2. Google Secret Manager: SDK debug logging writes every secret payload to stderr and is not refused

- **Where:** `pipeline/googlesecretmanager/writer.go:77-93` (`New`) and `:112-131` (`ReadSecret`).
  The cache module has the same exposure and documents it at
  `cache/googlesecretmanager/cache.go:81`. The contradicting claim is in
  `docs/specs/pipeline-tool-v1.md:667`.
- **Evidence:** Code read, against the pinned SDK sources. Not run end to end.
- **Mechanism:** the generated client logs the whole decoded response before returning it:
  `secretmanager@v1.25.0/apiv1/helpers.go:103` calls
  `logger.DebugContext(ctx, "api response", ..., grpclog.ProtoMessageResponse(resp))`. The logger
  is active when `GOOGLE_SDK_GO_LOGGING_LEVEL=debug`
  (`gax-go/v2@v2.27.1/internallog/internal/internal.go:46`) or when the client was built with a
  debug `option.WithLogger`. The response includes `payload.data`. The writer's `Wipe(payload)` and
  the `receiveBufferScrubber` codec act too late or at another layer.
- **Divergence:** the AWS writer forces `LogResponseWithBody` off and the Azure writer refuses
  `Logging.IncludeBody`. The GSM writer only says "keep the client's debug logging off", while the
  spec states "SDK logging that would include response bodies is refused, as the store writers
  already do".
- **Impact:** a CI job with `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` set (commonly done to debug
  Workload Identity) writes every pulled secret, base64-encoded, to the job log. No attacker action
  is needed.
- **Fix:** in both `googlesecretmanager.New` functions, refuse with `ErrInvalidArgument` when
  `GOOGLE_SDK_GO_LOGGING_LEVEL` is `debug`, ignoring case. This is a heuristic: the logger is fixed
  when the application builds the client, so `New` cannot see a debug `option.WithLogger`. Full
  coverage needs the module to build its own client, as the Azure writer does, or to require one
  built with a discard logger. Correct spec line 667 if GSM stays documentation-only.

### M3. Native provider: `Close` does not stop new calls while any call is in flight

- **Where:** `native/provider.go:249-259` (`enter`), `:261-265` (`exit`), `:294-299` (`Close`).
- **Evidence:** Test, and the code was confirmed by reading.
- **Mechanism:** `enter()` tests only the reference count and never reads `closed`. `Close()`
  removes only its own reference. While one call is in flight the count stays above zero, so every
  later `Encrypt` or `Decrypt` enters and succeeds.
- **Reproduce:** with the fake library, block one `Encrypt` inside the native call, call `Close()`,
  then start a second `Encrypt`. It returns a value and a nil error, and the payload is still
  intact.
- **Impact:** the doc comment promises "later calls fail with hkdfguard.ErrClosed" and release "as
  soon as calls already in flight finish". Under steady concurrent traffic, overlapping calls keep
  the count above zero indefinitely. A retired or rotated native ephemeral key keeps encrypting,
  `hkdfguard_wrapped_key_release` is never called, the wrapped payload is never zeroed, and the
  session stays counted against `max_wrapped_sessions`.
- **Fix:** in `enter()`, return false when `p.closed.Load()` is set. After a successful
  compare-and-swap, re-check `closed` and call `exit()` if it is set. Add the reproduction above as
  a regression test.

---

## Low findings: cache and secret stores

### L1. Vault: any 404 with a JSON-object body is reported as "secret missing"

- **Where:** `cache/hashicorpvault/cache.go:174-176`. The pipeline writer has the same condition at
  `pipeline/hashicorpvault/writer.go:167`.
- **Evidence:** Test, and the condition was confirmed by reading.
- **Mechanism:** a 404 counts as missing when `!refused.RawError && len(refused.Errors) == 0`.
  `api.Response.Error()` decodes the body into `ErrorResponse`, so `{}`, `null`,
  `{"message":"no route matched","code":404}` and a Kubernetes-style `Status` object all qualify.
- **Reproduce:** serve each of those bodies with status 404 from an `httptest` server. The lookup
  returns 0 bytes and a nil error; only a non-JSON body fails.
- **Impact:** a gateway or wrong-service 404 becomes "not found" instead of an error.
  `cache.Collection` then answers from a later source, which its own documentation says it must not
  do when a source could not answer.
- **Fix:** treat a 404 as missing only when the body has Vault's shape: an explicit `"errors"`
  array that is empty, or KV v2's `data.metadata`. The body is still available in `response.Body`
  after `Error()`.

### L2. A cache with `WithSource` silently drops an added value whose key retired

- **Where:** `cache/store.go:111-118` (`lookup`) and `:132` (`canRefetch`).
- **Evidence:** Test by the reviewer. Not re-traced independently; check the line numbers first.
- **Mechanism:** when `canRefetch()` is true and the entry's key is retired, the entry is deleted
  and the source is asked. For a value the application stored with `Add` or `AddOrUpdate` that the
  source does not hold, the result is "not found". Without a source the same situation fails closed
  with `ErrKeyNotFound`.
- **Reproduce:** build `Collection(localCacheWithSource, remote)`, add a local override, let its
  key version retire after a failed rotation re-encrypt, then read. The collection returns the
  remote value instead of the override.
- **Impact:** needs a rotating ring with retention, a re-encrypt failure at rotation, and no read
  before retirement. Narrow, but the override is lost for good and nothing reports it.
- **Fix:** delete and refetch only entries that came from the source. For added entries return
  `ErrKeyNotFound`, as the no-source cache does.

### L3. Azure: the response check compares the secret name but not the vault host

- **Where:** `internal/answercheck/answercheck.go:30-55`, used at
  `cache/azurekeyvault/cache.go:153`.
- **Evidence:** Test, and the code was confirmed by reading.
- **Mechanism:** `KeyVaultSecretName` requires only an absolute URL with a host and the path
  `secrets/{name}[/{version}]`. Host and scheme are never compared with the configured vault URL.
- **Reproduce:** call
  `KeyVault("db-password", "https://attacker-vault.vault.azure.net/secrets/Db-Password/abc")`. It
  returns the empty string, meaning accepted. An `http://` id is accepted too.
- **Impact:** the "response is for the secret asked for" check does not catch a misrouted answer
  from another vault holding a same-named secret, such as dev versus prod behind a misconfigured
  private endpoint.
- **Fix:** pass the configured vault URL into the check and require `https` and a case-insensitive
  host match. Related: the AWS check compares `Name` only, with no ARN, account or region.

### L4. `ErrInvalidResponse` messages put another secret's name into logs

- **Where:** messages built at `internal/answercheck/answercheck.go:22,37` and
  `internal/gsmcheck/gsmcheck.go:59`; redaction at `cache/remote.go:288-290`.
- **Evidence:** Code read.
- **Mechanism:** the message reads "answered a request for secret '%s' with '%s'", where the second
  value comes from the response. `LoggedError` redacts only the requested name, so the answered
  name, or a full Key Vault id or GSM resource name, reaches logs and span status with sensitive
  logging off.
- **Fix:** quote the answered name only when `diagnostics.Cache.SensitiveLoggingEnabled()` is true,
  or return it as a typed field and add it to the redaction list.

---

## Low findings: resolver, diagnostics and release process

### L5. Resolver: an empty value in a higher-priority source falls through to a lower-priority provider

- **Where:** `integration/configurationresolver/protectedcache.go:85-111` (lines 93 and 104) and
  `valueprovider.go:159-170` (line 165).
- **Evidence:** Test with a stub cache, and the code was confirmed by reading. The
  `encryptedconfig.Reader` source of an empty value rests on its documented behaviour, not a run.
- **Mechanism:** `ProtectedCacheValueProvider.TryGetBytes` turns "present but zero bytes" into
  `NotFound` (`if err != nil || written == 0`). `CompositeValueProvider` then continues to the next
  provider.
- **Reproduce:** put a cache whose key K is found but decrypts to 0 bytes ahead of a second
  provider that holds K. Resolve a template naming K. The second provider's value appears in the
  output.
- **Impact:** the documentation says "the first provider that has the key supplies the value" and
  "put the provider you trust most first". Whoever can write the lower-trust provider supplies K's
  value when the trusted source holds K as deliberately empty.
- **Fix:** use `MaxDecryptedLength`'s `found` result as the presence signal and return `Found` with
  length 0, or a distinct error. The "empty means missing" contract of
  `ProtectedReadOnlyCache.Decrypt` makes this a design choice to revisit, not a one-line change.

### L6. Resolver with `WithMaxResolutionDepth` of 2 or more re-scans values from every provider

- **Where:** `integration/configurationresolver/resolver.go:222-271` (lines 255 and 266); the
  option is at `:118-125`.
- **Evidence:** Test by the reviewer.
- **Mechanism:** above depth 1, any value containing the start sequence is resolved again against
  the same global allow-list, whichever provider it came from. The default depth is 1, so this is
  opt-in.
- **Reproduce:** with depth 2, resolve a template naming `${db-password}` and `${banner}`, where a
  lower-trust provider sets `banner` to `${db-password}`. The secret is copied into the banner
  field.
- **Impact:** only keys the trusted template already names can be pulled, so the set of secrets is
  not widened, only where they land. A secret whose own content contains `${...}` is rewritten or
  fails. Cycles fail with `KeyCycle`.
- **Fix:** add a per-provider "values only" marker, as `ResolvingProtectedCacheCollection` does
  with `AddValuesOnly`. Document the trust rule in
  `docs/how-to/resolve-configuration-templates.md`, which does not mention the option.

### L7. Release process: the tag is live before any check, and nothing ties a tag to `main`

- **Where:** `.github/workflows/release.yml:4-5`, `:43-62`, `:135-150`;
  `scripts/tag-release.sh:160`, `:181`.
- **Evidence:** Code read. Repository settings (tag rulesets, branch protection) could not be
  inspected.
- **Mechanism:**
  - The workflow comment says it "makes sure a tag only ever lands on a commit that passes every
    check". The workflow runs after the tag exists, and the Go module proxy serves and pins tagged
    source on first request whether `build` passes or not. Only the GitHub Release is gated.
  - Any matching tag on any commit is accepted, with no ancestry check against `main` and no
    `release` environment. The `publish` job holds `contents: write`, `id-token: write` and
    `attestations: write`.
  - Tags are lightweight and unsigned.
  - For the root module, `git archive HEAD` includes every nested module directory, which the
    proxy's module zip excludes. The attested SHA-256 matches nothing a `go get` consumer
    downloads.
- **Fix:** add a tag ruleset restricting who can create `v*` and `*/v*` tags. In the `version` job,
  verify the tagged commit is an ancestor of `origin/main` and has a successful CI run. Have
  `tag-release.sh` check CI status and create signed tags. Build the attested archive with
  `golang.org/x/mod/zip`, or attest the `h1:` hash, and correct the two comments.

### L8. `LoggedError` redaction misses escaped spellings of a secret name

- **Where:** `diagnostics/redact.go:79-91`; the example at `README.md:375-380`.
- **Evidence:** Test by the reviewer.
- **Mechanism:** `redactName` matches the name as written, path-escaped and query-escaped. It does
  not match JSON-escaped forms (`"prod\/orders"`, `my\u0020secret`) or Go `%q` and `%+q` forms of
  names with control or non-ASCII characters.
- **Impact:** secret names, never values, can reach spans and logs with sensitive logging off when
  a wrapped SDK or JSON error quotes the name escaped. Names containing `/` are the realistic case.
- **Fix:** also match the JSON-escaped and `strconv.Quote` / `QuoteToASCII` inner spellings. Change
  the README example, which passes the raw `err` to `RecordError` and `OperationFailed`, to use
  `diagnostics.Cache.LoggedError(err, name)`.

---

## Low findings: securefile

No way was found for an unprivileged local user, or a member of an untrusted group, to get
attacker-chosen content accepted as trusted on Linux. The review sandbox had a single uid, so
cross-uid cases were reasoned, not exercised.

### L9. Read permission is never checked: world-readable private keys are accepted

- **Where:** `securefile/unixrules.go:338-378` (`requireTrusted`),
  `securefile/windowsrules.go:153-154` (`guardedRights`), `securefile/darwinacl.go:67-68`.
- **Evidence:** Test on Linux, and `requireTrusted` was confirmed by reading. Windows and macOS by
  code read.
- **Mechanism:** the rules look only at owner and write access. A file with mode 0644 in a 0755
  directory is returned.
- **Consumers that pass real secrets:** `options/certificate/loader.go:334` (PEM private key),
  `options/certificate/loader.go:355` (PKCS#12), and `internal/vaulttls/vaulttls.go:213` (Vault
  client key).
- **Impact:** an operator deploys `client-key.pem` as root:root 0644 and the library accepts it
  silently, so any local user can read the Vault client key. The package documentation promises
  only write-trust, so this is a missing safeguard, not a broken promise.
- **Fix:** add an option, used by the three private-key call sites, that refuses files readable by
  "other" or by an untrusted group or ACL reader. On Windows, refuse an allow ACE granting
  `FILE_READ_DATA`, `GENERIC_READ` or `GENERIC_ALL` to an untrusted SID. Check on the opened
  descriptor.

### L10. Windows: any account that can read the file can block or hang the service's read

- **Where:** `securefile/read_windows.go:214-216`, `:221`, `:305-306`;
  `securefile/trustedfile.go:68-77`.
- **Evidence:** Plausible. The code was read; the Windows sharing and oplock behaviour is from
  documented semantics and was not exercised.
- **Mechanism:** the file is opened with `GENERIC_READ|SYNCHRONIZE` and `FILE_SHARE_READ` through a
  synchronous `NtCreateFile`. An account with read access can hold the file with share mode 0, so
  every service open fails with `ERROR_SHARING_VIOLATION`, reported as "is open for writing by
  another process". The same account can take an exclusive oplock, and the service's open then
  blocks with no timeout, because `ctx` is checked only before the open and after the read.
- **Impact:** denial of service only. A CA bundle under `C:\ProgramData` with the usual
  `BUILTIN\Users:(RX)` passes the location checks, and a standard user can then fail or hang
  `ConfigureTLS`, the certificate loader and `filepersecret`.
- **Fix:** document that trusted files on Windows should not be readable by untrusted accounts, or
  add an opt-in check. Retry `ERROR_SHARING_VIOLATION` briefly and reword the message. Request
  `FILE_COMPLETE_IF_OPLOCKED` and treat `STATUS_OPLOCK_BREAK_IN_PROGRESS` as busy, or cancel the
  open on `ctx` expiry.

### L11. Unix: trust is checked by path and the opened descriptor is re-checked only for file type

- **Where:** `securefile/read_unix.go:32-56` and `:72-79`.
- **Evidence:** Code read, confirmed independently. No cross-uid exploit was found.
- **Mechanism:** `resolveTrusted` checks each component by path. The resolved string is then
  reopened with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, and only `S_IFREG` is checked on the descriptor.
  There is no device and inode comparison, no owner, mode or ACL re-check with `fstat`, no `openat`
  chain and no `O_NONBLOCK`.
- **Why it holds today:** every component must be owned by a trusted uid with no untrusted writer,
  and world-writable directories are refused even when sticky. An untrusted uid cannot swap
  anything between check and open.
- **Impact:** hardening. Soundness rests on every individual rule being complete; any future gap
  becomes a content-swap race instead of a refusal.
- **Fix:** walk with `openat(O_PATH|O_NOFOLLOW|O_DIRECTORY)`, check each descriptor, and check
  owner, mode and ACL on the leaf descriptor. At minimum, compare `st_dev`, `st_ino`, `st_uid` and
  `st_mode` from the final `fstat` with the `lstat`, and add `O_NONBLOCK|O_NOCTTY`.

### L12. Linux: any filesystem type not on a list is treated as local

- **Where:** `securefile/unixrules.go:93-121`; `securefile/filesystem_linux.go:17-30`.
- **Evidence:** Code read. The scenario was not exercised.
- **Mechanism:** the remote-filesystem list is a deny-list. On a desktop host, a session user can
  have udisks mount a crafted ext4 image at `/run/media/<user>/<label>`, where on-disk ownership is
  honoured and files show as uid 0. Unlisted network filesystems such as BeeGFS or OCFS2 are also
  classed as local.
- **Impact:** exploitable only if the attacker influences the path. Every in-repo consumer takes
  paths from configuration or `VAULT_*` variables.
- **Fix:** document that the path itself must be chosen by an administrator. Consider an allow-list
  of local filesystem magics, or refusing user-mount locations unless opted in. Also check the
  `0x6a656a63: "virtiofs"` entry, which may be the wrong magic; it fails closed either way.

### L13. macOS: ACL entries carrying only generic-right bits are not seen

- **Where:** `securefile/acl_darwin.go:29-33`, `:121-129`; `securefile/darwinacl.go:67-68`.
- **Evidence:** Plausible. The code side was read; the kernel behaviour is recalled from xnu and
  was not verified on a Mac.
- **Mechanism:** only the 13 named permission bits are queried through `acl_get_perm_np`. An allow
  entry carrying only `KAUTH_ACE_GENERIC_ALL` or `KAUTH_ACE_GENERIC_WRITE` yields no write right in
  the check and is skipped.
- **Impact:** setting such an entry requires being the owner, and `chmod +a` cannot express it, so
  a trusted party has to make the mistake.
- **Fix:** read the raw rights word and treat generic all, generic write or any unknown bit as
  write, as the Windows rules already do.

---

## Low findings: native module and provisioning scripts

### L14. Windows FFI computes buffer addresses outside the `SyscallN` call expression

- **Where:** `native/kms_windows.go:442-447` (`winBytes`), used at `:470-473`, `:496-499`,
  `:522-523`, `:534-535`, `:548-550`.
- **Evidence:** Code read, plus `GOOS=windows go build -gcflags=-m` escape analysis. Not
  exploitable today.
- **Mechanism:** `winBytes(b)` returns `uintptr(unsafe.Pointer(unsafe.SliceData(b)))` from a
  helper, so the conversion is not in the syscall's argument list as `unsafe.Pointer` rule 4
  requires. The compiler reports `aad`, `in` and `out` as not escaping in `winCallAEAD`.
- **Why it holds today:** every production caller reaches these functions through the `kmsLibrary`
  interface, which forces heap allocation, and `runtime.KeepAlive` follows each call.
- **Impact:** a future direct or inlined call with a stack-backed slice could have the native
  library write plaintext or ciphertext through a stale address after a stack move.
- **Fix:** write the conversion inline in each `SyscallN` argument list, or pin the slices with
  `runtime.Pinner`.

### L15. Linux provisioning script follows symlinks as root in the TPM key directory

- **Where:** `native/scripts/provision-linux-test-key.sh:157` (`shred -u`) and `:315-316`
  (`chgrp`).
- **Evidence:** Plausible. The precondition, group write on `/var/lib/hkdfguard/tpm`, could not be
  checked because the package was not installed.
- **Mechanism:** both commands dereference symlinks and neither path is tested with `-L`. The
  `stat -c %G` on line 315 reads the link itself while `chgrp` changes the target.
- **Impact:** if the directory is group-writable, a group member plants `<service>.tpmauth` as a
  symlink to a file such as `/etc/shadow`, and the next `--reprovision` or `--remove` shreds the
  target, or a plain run changes its group. With a root-only-writable directory this is not
  exploitable.
- **Fix:** refuse when the path is a symlink, use `chgrp -h`, and assert that the key directory is
  root-owned and not group- or other-writable, as the script already does for `KEY_FILE_ROOT`.

### L16. Windows provisioning script: elevated recursive delete can be raced into following a junction

- **Where:** `native/scripts/provision-windows-test-key.ps1:319-337`
  (`Remove-TreeWithoutFollowingLinks`), called at `:384`.
- **Evidence:** Plausible, by code read. Test-host script; the attacker is the test account.
- **Mechanism:** each entry is checked for a reparse point and then acted on by path. The test
  account has Full Control below the test folder and can swap a subdirectory for a junction between
  the check and the enumeration.
- **Impact:** an elevated `-Remove` run can enumerate and delete inside the junction target. The
  script's own comment says this cannot happen.
- **Fix:** before recursing, remove the test account's rights on the top folder and take ownership
  of the subtree, or operate on directory handles opened with `FILE_FLAG_OPEN_REPARSE_POINT` and
  re-check by handle.

### L17. macOS: `DYLD_FALLBACK_LIBRARY_PATH` and `DYLD_FALLBACK_FRAMEWORK_PATH` are neither refused nor checked

- **Where:** `native/macpolicy.go:186-188` (`macRefusedDyldVariables`), `:199-226`, `:233-247`.
- **Evidence:** Plausible. Exploitability is uncertain; the real dylib could not be inspected.
- **Mechanism:** `macVerifyNewImages` compares new images only against `DYLD_LIBRARY_PATH`
  directories. A dependency missing at its install path would be resolved by leaf name from the
  fallback directories and pass unnoticed.
- **Impact:** needs a host not running under the Hardened Runtime, an attacker who sets the
  service's environment, and a signed library with a dependency that does not resolve at its
  recorded path.
- **Fix:** add both variables to `macRefusedDyldVariables`, or check the location of every newly
  loaded image.

### L18. Native `Decrypt` does not zero `result` on early failures

- **Where:** `native/provider.go:146-148` (doc comment) and `:155-169` (early returns).
- **Evidence:** Code read, confirmed independently.
- **Mechanism:** the doc comment says "result is zeroed on failure". The closed, cancelled-context,
  `ErrInvalidValue` and `ErrBufferTooSmall` paths return without wiping. Nothing from the failed
  call was written, so only stale caller data remains.
- **Fix:** wipe `result` on those paths, or narrow the doc comment to native failures.

---

## Low findings: options/certificate

The BER, PKCS#12 and password-based-encryption parsers held up to reading and to about 2 million
coverage-guided fuzz executions, with no panic, hang or integrity bypass. `validator.go` validates
configuration only: the module contains no chain building, hostname or peer-certificate
verification, so there is no peer-validation surface to bypass.

### L19. A password secret that decrypts to zero bytes is used as the empty password

- **Where:** `options/certificate/loader.go:119-132`.
- **Evidence:** Test, and the code was confirmed by reading.
- **Mechanism:** only `MaxDecryptedLength` is checked for "not found". `Decrypt` returning
  `0, nil`, which the `ProtectedReadOnlyCache` contract defines as "nothing stored", is not
  checked, and the loader calls `open` with `hasPassword=true` and an empty password.
  `MaxDecryptedLength` is only an upper bound, so the two calls can disagree for an empty secret or
  a name that disappears between them.
- **Reproduce:** give the loader a fake cache that returns `(64, true, nil)` from
  `MaxDecryptedLength` and `(0, nil)` from `Decrypt`. With `PasswordSecretName` set and
  `AllowUnprotectedPrivateKey=false`, `testdata/dotnet-nopassword.pfx` loads with its private key.
- **Impact:** the "must be protected by a password" policy is satisfied by a file with no password.
  It needs either an operator storing an empty secret, or an attacker who can both replace the PFX
  inside the file trust boundary and make the secret lookup miss.
- **Fix:** treat `n == 0` after `Decrypt` as `ErrPasswordNotFound`. Consider refusing an empty
  password outright when `PasswordSecretName` is set.

### L20. One oversized RSA private key inside the 1 MiB cap burns minutes of CPU

- **Where:** `options/certificate/keys.go:19-25` (`parsePKCS8`), `:107-123` (PEM keys);
  `pkcs12.go:308` and `:350` (key bags).
- **Evidence:** Test up to a 295 KB key; the 1 MiB figure is extrapolated. Timings were taken on a
  loaded machine and are inflated roughly 2 to 3 times.
- **Mechanism:** `x509.ParsePKCS8PrivateKey` and `ParsePKCS1PrivateKey` validate the key with
  arithmetic that is quadratic in modulus size. Nothing bounds the key size except the file cap.
  Measured parse times for bogus keys: 37 KB took 0.42 s, 74 KB took 2.0 s, 147 KB took 7.1 s and
  295 KB took 25.9 s.
- **Impact:** denial of service at load time, contradicting the stated intent at `pbe.go:27-28`
  that a file cannot make loading take minutes. Reachable through a plain PEM key, a no-password
  PFX, or an encrypted key whose password the attacker knows. With a password set, the MAC is
  checked first, so an attacker without the password cannot reach it through a PFX.
- **Fix:** cap private-key DER length before parsing, for example at 16 KiB, which covers
  RSA-16384.

### L21. The iteration budget counts iterations, not PRF work

- **Where:** `options/certificate/pbe.go:30-33`, `:100-106`, `:353-375`, `:427` with `:180-206`.
- **Evidence:** Code read, with timings measured.
- **Mechanism:** `budget.spend(iterations)` is charged once per derivation. PBKDF2 with a key
  longer than the PRF output runs the chain once per block, and PKCS#12 3DES derives a key and an
  IV, which is three chains per unit charged. Worst-case cost is 2 to 3 times what the constants
  suggest. The MAC's own iteration count, up to 1,000,000 with SHA-512, is chosen by the file and
  paid before the MAC can fail.
- **Impact:** bounded denial of service from a crafted file: a file spending the whole 4,000,000
  budget cost roughly 25 to 40 s on the loaded review machine.
- **Fix:** charge `iterations × blocks` and the IV derivation, or lower `maxTotalIterations`.

### L22. Windows: PKCS#1 v1.5 decryption with `SessionKeyLen` is not constant-time

- **Where:** `options/certificate/ncrypt_windows.go:209-222`.
- **Evidence:** Code read, confirmed independently. Not run.
- **Mechanism:** on a padding failure the code allocates a key and reads randomness; on success it
  does neither. `rsa.DecryptPKCS1v15SessionKey` does the same job in constant time.
- **Impact:** a possible Bleichenbacher-style timing oracle against a TLS server using a store-held
  RSA key. Relevant only if the application enables RSA key-exchange cipher suites, which Go has
  disabled by default since 1.22. Whether the signal is measurable over a network is unknown.
- **Fix:** generate the fallback key unconditionally before the call and select with
  `subtle.ConstantTimeCopy`, or document that RSA key exchange must not be enabled with store keys.

---

## Informational items and documentation divergences

None of these is exploitable as far as the review could tell. Each is a hardening gap, a parser
differential or a place where code and documentation disagree. All were established by code read
unless the item says otherwise.

| ID | Where | Item | Suggested action |
| --- | --- | --- | --- |
| I1 | `native/linuxversion.go:53-59`, `native/kms_linux.go:52-58` | RPM hosts can never load the library: `/usr/lib64/libhkdfguard.so.1` is a documented candidate, but the version check requires a dpkg status record. Fails closed. | Add an RPM version source or remove the lib64 candidate from the documentation. |
| I2 | `native/secretsource.go:115-121` | Secret lookup is not ASCII-only case folding: `strings.ToLower` and `EqualFold` map U+212A (Kelvin sign) to `k`. Confirmed by test; no impact found. | Reject names that fail `IsValidSecretName` after ASCII-only lowercasing. |
| I3 | `native/elf.go:138-245` | The dependency walk reads only `DT_NEEDED`, not `DT_AUXILIARY` or `DT_FILTER`, and finds the dynamic segment by `p_offset`. It parses only root-owned files that already passed path checks. | Note the limit in a comment, or extend the walk. |
| I4 | `native/kms_linux.go:80-89` | Post-`dlopen` checks run after library constructors. The comments acknowledge this for macOS but not Linux. | Document for Linux. |
| I5 | `native/dl_unix.go:87-89`, `:103-108` | `dlerror()` is called in a separate cgo call from the failed `dlopen`, so it can report another thread's message. Error text only. | Call both in one C helper. |
| I6 | `cache/jsonbody.go:104-123` | `CaptureJSONKeys` and `CaptureJSONBody` descend into every duplicate object-path member and merge them, though the documentation says a duplicate member fails. Confirmed by test. | Refuse a second occurrence of a path step. |
| I7 | `internal/secretjson/secretjson.go:248-259` | A lone-surrogate `\u` escape in a secret is silently replaced with U+FFFD. Confirmed by test. | Refuse with `ErrInvalidSecretData`. |
| I8 | Vault `api/response.go:40-41`; `cache/azurekeyvault/policy.go:46` | The 1 MiB cap covers only 2xx bodies. Error bodies are read without limit by the SDKs, and Azure lookups have no default overall timeout. | Wrap error bodies in a limited reader; document that lookups need a deadline. |
| I9 | `internal/vaultcheck`, `internal/vaulttls/vaulttls.go:57-59`, `:105-112` | Vault client checks run once in `New`; later mutation is never re-checked. `Install` keeps an existing `MinVersion`, so no TLS 1.2 floor is enforced. `VAULT_CACERT_BYTES` is accepted with no trust check while `VAULT_CACERT` files must pass securefile. | Enforce a TLS 1.2 floor; decide whether `VAULT_CACERT_BYTES` should be refused or documented. |
| I10 | `cache/azurekeyvault/cache.go:85` | The invalid-URL error quotes the vault URL whole, unlike Vault's redacted form. | Redact to scheme, host and path. |
| I11 | `pipeline/rootwrite.go:79-80`, `:104-106` | Replacing a file keeps its existing mode, so a pre-existing `0666` file stays world-writable. Confirmed by test; only ciphertext is exposed. | Clamp to `mode &^ 0o022`. |
| I12 | `pipeline/writer.go:273-277` | Multi-file writes are atomic per file, not per set. A failure mid-loop leaves a folder mixing two runs' files. | Recommend `WriteJSONSecrets` or write to a new folder and rename. |
| I13 | `dek/format.go:122-129`, `:139-150` | Version parsing is not canonical: `enc::v0001::`, `enc::v-0::` and `enc::v-1::` all parse. Harmless unless something compares ciphertext strings. | Refuse leading zeros and `-0`. |
| I14 | `encryptedconfig/lookup.go:64-124`; `dek/options.go` (`OptionsFromJSON`) | Exact-duplicate JSON keys silently keep the last value. Only case-variant duplicates are refused. | Refuse exact duplicates too. |
| I15 | `integration/configurationresolver/reader.go:91-109`; `pipeline/body.go:24-52` | `readAllWiping` has no size cap, and both loops spin on a reader returning `(0, nil)`. Inputs are trusted. | Add a cap and a no-progress limit. |
| I16 | `securefile/acl_darwin.go:74-78` | Every `EINVAL` from `acl_get_entry` is treated as end of list, including on the first entry. | Treat `EINVAL` on the first entry as an error when the ACL is non-NULL. |
| I17 | `securefile/windowsrules.go:77-108`, `:153-158` | The never-trusted SID list omits IUSR, CREATOR OWNER, OWNER RIGHTS, SELF, IIS_IUSRS and Power Users. `FILE_WRITE_ATTRIBUTES` is not a guarded right. | Extend both lists. |
| I18 | `securefile/unixrules.go:275-281` | `/x/file/`, `/x/file/.` and `/x/file//` are accepted as the file, where the kernel returns `ENOTDIR`. Confirmed by test. | Refuse trailing separators on a file. |
| I19 | `internal/keyfiledir/keyfiledir.go` | Test-only helper with no ACL or filesystem check. | Keep it out of production code paths. |
| I20 | `cache/store.go:272`, `cache/remote.go:317` | The recovered panic value is formatted into the logged error. | Log the type only unless sensitive logging is on. |
| I21 | `options/certificate/dn.go:222-227`, `:240` | Distinguished-name matching is loose: `strings.EqualFold` uses Unicode folding, so `CN=ſervice` matches `CN=service`, and non-string attribute values are rendered with `fmt.Sprint`. Confirmed by test. No privilege is gained, since anyone who can add a certificate to the store can add an exact match. | Use the existing `equalFoldASCII` and reject non-string value types. |
| I22 | `options/certificate/pkcs12.go:390-391`; `loader.go:311-317` with `keys.go:135-163` | Unwiped copies: in the BER path `cloneBytes` re-copies a slice and drops the first copy unwiped; with a combined certificate and plaintext-key PEM, the key's PEM and DER stay in the heap. | Delete the `*[]byte` case and wipe skipped PEM blocks. |
| I23 | `options/certificate/store_darwin.go:355` | `pss.SaltLength != hash.Size()` runs before the hash is validated, so a zero hash with an explicit salt length panics. Caller-controlled. | Validate the hash first. |
| I24 | `options/certificate/ncrypt_windows.go:119`; `options.go:132-154` | Legacy algorithms accepted: SHA-1 thumbprints, SHA-1 MAC, PBKDF2-HMAC-SHA-1 and 3DES for reading; `cngHashName` allows MD5 and SHA-1 digests for signing. | Consider refusing MD5 and SHA-1 for signing. |

### Behaviours that are documented and worth keeping in view

- **No refresh or TTL in the secret caches.** A revoked, deleted or rotated secret is served for
  the life of the cache.
- **Mixed snapshots.** A later fetch adds keys but never replaces cached ones, so `name#username`
  and `name#password` can come from different secret versions.
- **No negative caching.** A caller who controls lookup names forces one remote call per lookup.
- **Revocation soft-fail** in the Windows and macOS library signature checks is deliberate.

---

## Coverage

### Checked and found sound

- **Core crypto** (root package, `dek`, `cryptoprovider/managed`): random 96-bit nonces with a
  per-key limit of 2^31 encryptions; AAD binding by purpose, with the cache prefix reserved; strict
  canonical base64 before any decryption; output wiped on authentication failure; key and plaintext
  wiped on every path, including after close; the ChaCha20-Poly1305 subkey derivation; key ring
  rotation, retention and close ordering.
- **Native loader:** absolute, resolved `dlopen` path; root-ownership checks on every path
  component including `/`; `LD_LIBRARY_PATH`, `LD_PRELOAD` and `LD_AUDIT` checked in both the
  initial and current environment; the dpkg version check; macOS signature, team and version
  pinning; Windows signature chain, DACL and reparse-point checks.
- **Native FFI:** lengths bounds-checked before and after each call; only status 0 is success, with
  no fail-open path; plaintext and output wiped on failure; no secret in any error string. The ELF,
  Mach-O and dpkg parsers were fuzzed for several minutes. One 60-second run reported a failing
  input (`"Y\n\n\n"`) that passed when replayed, and its failure message was not captured; two
  longer runs were clean. A parallel reviewer sent a stray signal to another reviewer's fuzz worker
  during the session, which may be the cause; the timing was not matched up. Worth one more fuzz
  pass.
- **securefile:** the Unix path walk, POSIX ACL parsing and mask handling, FUSE mount lookup, FIFO
  and device refusal without hanging, size limits and buffer wiping; the Windows handle-relative
  walk, DACL evaluation and UNC refusal; the macOS libc trampolines.
- **Secret caches:** the shared fetch is keyed per secret with no cross-key result sharing; no byte
  slice is aliased between callers; name escaping is injective; path and URL injection is blocked
  in all four store providers; file providers read only through securefile and authenticate each
  value under its name.
- **Pipeline:** no plaintext becomes a Go string; the AWS and Azure capture layers blank the body
  before the SDK or its logger sees it; file names are collision-free apart from the documented
  `a/b` versus `a#b` case; writes use a temp file, fsync and rename.
- **Resolver:** unknown keys fail closed; cycle detection works; the destination is wiped on
  failure; error messages carry only an index and a code.
- **Certificate parsers:** the PKCS#12 MAC is verified before any content is parsed or decrypted,
  with `hmac.Equal`; a PFX without a MAC is refused whenever a password is configured; certificate
  and key are paired by public-key equality; the PKCS#12 KDF and PBKDF2 match their RFCs; BER
  recursion is capped at depth 32.
- **CI:** no `pull_request_target`; no event data interpolated into `run` steps; actions pinned to
  commit SHAs that match their upstream tags; read-only default permissions; no secrets reach fork
  pull requests.

### Not covered

- Windows and macOS code paths were read and cross-compiled but never executed.
- The native library itself, including key-file root enforcement and policy parsing, which the Go
  code delegates to it.
- Cross-uid, foreign-principal ACL, FUSE, NFS and udisks scenarios in securefile.
- Live AWS, Azure, Google and Vault endpoints.
- GitHub repository settings: tag and branch protection, environments.
- The .NET port. Differentials against it are inferred from comments.
- `govulncheck` was not run in this review; CI runs it.
