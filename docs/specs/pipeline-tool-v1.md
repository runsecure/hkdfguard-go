# Specification: the HkdfGuard pipeline tool, version 1

**Status:** Superseded by [version 2](pipeline-tool-v2.md) on 2026-12-23. Kept for history; do not
implement it. · **Date:** 2026-12-19
**Builds on**, in `hkdfguard-native-linux` (the canonical native repository):
[ADR-0004](../../../hkdfguard-native-linux/docs/adr/0004-signed-ml-kem-dek-delivery.md) and
[dek-delivery-v1](../../../hkdfguard-native-linux/docs/specs/dek-delivery-v1.md) (signed,
ML-KEM-encrypted DEK delivery; "delivery §n" below), and
[aead-sessions-v1](../../../hkdfguard-native-linux/docs/specs/aead-sessions-v1.md) (native encrypt
and decrypt, both algorithms; "native §n" below).
**Aligned with**, without changing it: `hkdfguard-dotnet`
[native-integration-v1](../../../hkdfguard-dotnet/docs/specs/native-integration-v1.md) §7 and §9
(in progress on `feature/AddNativeEncryptDecrypt`; ".NET §n" below).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Purpose and scope

A deployment pipeline has to do the same four things whatever runs it:

1. read the application's secrets from a secret store;
2. encrypt each one, at once, under a new DEK, bound to the name it will be stored under;
3. hand the DEK to the host's native library, in plaintext or in a signed ML-KEM envelope;
4. tell the host which key version and algorithm that DEK has.

Today each language port has the pieces for 1 and 2 as a library (`pipeline/*` here), and the
caller writes 3 and 4 themselves. This spec defines **`hkdfguard-pipeline`**: one Go program that
does all four, shipped as a static binary and a container image, so that any CI system (GitHub
Actions, Azure DevOps, GitLab, AWS CodeBuild, Google Cloud Build, Jenkins, and others) runs the
same tested code through a thin adapter.

In scope:

- the decisions behind the tool (§3) and the flow of one run (§4);
- a pipeline protector that supports both native algorithms (§5);
- secret sources, including identity-token sign-in (§6);
- the run and target files (§7);
- DEK delivery: plaintext (§8.2) and signed envelope (§8.3), and envelope signers (§8.4);
- what a run writes, including the deployment descriptor (§9);
- the command line and exit codes (§10);
- security rules (§11), FIPS (§12), distribution (§13), CI adapters (§14) and tests (§15).

Out of scope for v1:

- **Any change to `hkdfguard-dotnet`** or the other ports. Their pipeline libraries stay as they
  are. Whether they are retired in favour of this tool is a separate decision (§16).
- **A Go implementation of `seal-dek`.** Envelopes are made by the native `hkdfguard` CLI, which
  already reproduces the delivery vectors byte for byte (§3, D2).
- The runtime side (key rings, caches and configuration readers), except the change that lets
  Go applications read both algorithms, which is step B1 of §18. Native encrypt and decrypt in the
  Go runtime get their own specification (§18, B2).
- Moving envelopes or release files to hosts. The tool writes them; the deployment moves them
  (§8.1).
- Attestation of host delivery keys (ADR-0004, "Not in this decision").

---

## 2. Terms

| Term | Meaning |
|---|---|
| Tool | `hkdfguard-pipeline`, the program this spec defines |
| Sealer | The native `hkdfguard` CLI, running beside the tool, for `seal-dek` and `attach-signature` |
| Run | One invocation of `hkdfguard-pipeline run`: one service, one key version, one DEK |
| Release | The run's encrypted secrets: one file per secret, or one JSON file (§9.1) |
| Target | One host and service that receives the run's DEK (§7.2) |
| Envelope | A signed, ML-KEM-1024-encrypted DEK for one target (delivery §4) |
| Deployment descriptor | `deployment.json`: what each target must configure for the run's key file (§9.2) |
| DEK | The run's 32-byte data encryption key |
| `K_chacha` | The ChaCha20-Poly1305 key derived from the DEK (native §3.2) |
| Adapter | A CI system's wrapper around the tool (§14) |

---

## 3. Decisions

**D1. One program, in Go.** The four secret-store writers, the format and name binding, and the
AES-256-GCM protector already exist here and pass the cross-port interop matrix. Go builds a
static binary for every OS and architecture a runner uses.

**D2. Go talks to the network; the sealer does the post-quantum cryptography.** The tool makes
every network call: secret stores, identity-token exchange, and KMS signing. It runs the native
`hkdfguard` CLI as a child process for `seal-dek` and `attach-signature`, over pipes. There is no
cgo and no FFI. The envelope format has exactly one sender implementation per platform: Rust on
Linux, CNG on Windows.

**D3. One DEK, one algorithm, chosen when the run starts.** A run's DEK is used with exactly one
algorithm, `aesgcm256` (the default) or `chachapoly`, for every value. This matches .NET §7.2:
neither the value, the key file nor the envelope records the algorithm, so the run reports it
(D6).

**D4. The tool generates the DEK and never accepts one.** Every run makes a new DEK in memory.
There is no flag, setting or input that supplies a DEK, and none may be added (.NET §9.1). A DEK
is never shared by two runs.

**D5. Values are encrypted in the tool, in the existing format.** Each value is
`enc::v<KeyVersion>::<base64(nonce ‖ ciphertext ‖ tag)>`, bound to its file name through
`hkdfguard.ConfigurationAAD`, exactly as `pipeline.Writer` writes it today. AES-256-GCM values are
byte-identical in structure to every port's.

**D5a. Secret encryption and decryption are pure Go, for both algorithms.** The protector
encrypts and decrypts secret values itself, with AES-256-GCM and with ChaCha20-Poly1305, in Go
code (§5.4). It does not call the native library, the `hkdfguard` CLI or any cgo code to encrypt
or decrypt a value. The sealer is used only for the DEK's envelope (D2). So a run needs no native
library unless it seals, and the same Go code produces and checks every value on every OS.

**D6. The run reports its key version and algorithm.** The deployment descriptor (§9.2) carries,
for every target, the `KeyFiles` entry (`Version`, `Path`, `Algorithm`) the host's application
must configure. Nobody sets the algorithm by hand.

**D7. Hosts are pinned in a reviewed file.** Each target's delivery-key fingerprint is in the
target file (§7.2), committed and reviewed like code. The tool never takes a fingerprint from the
channel that carries the encapsulation key (delivery §8.3), and never trusts a key on first use.

**D8. Envelope signing keys stay out of the pipeline where possible.** The preferred signer is a
KMS or HSM that signs the envelope's 64-byte `mu` (§8.4). A signing-key file is for development.

**D9. Adapters hold no cryptography and touch no secret.** An adapter installs the tool, maps its
platform's inputs to the tool's arguments, and passes an identity token. Everything else is in the
tool (§14).

**D10. Plaintext and the DEK go only where §11 allows.** Never to arguments, environment
variables, files, logs, telemetry or step outputs.

---

## 4. One run

```text
identity token ─► sign in to the source (§6)
               ─► generate DEK (and K_chacha) in memory (§5)
               ─► read each secret ─► encrypt at once, bound to its file name ─► wipe the plaintext
               ─► write the release (§9.1)
               ─► for each target (§8), in the target file's order:
                     plaintext: DEK ─► stdin of the target's WrapCommand
                     envelope:  key ─► check fingerprint ─► DEK ─► stdin of `hkdfguard seal-dek`
                                ─► sign mu ─► `hkdfguard attach-signature` ─► envelopes/<target>
               ─► wipe DEK and K_chacha
               ─► write deployment.json (§9.2) and the summary (§10.3)
```

A run MUST finish every target's sealing before the shortest `MaxEnvelopeLifetimeSeconds` among
them has passed since the first envelope was sealed. It does not wait between targets.

Order matters to hosts: a host refuses an envelope older than the newest one it has accepted for
the service (delivery §5.3). Sealing targets in file order, in one run, keeps each host's
envelopes in sealing order as long as the deployment delivers them in that order.

---

## 5. The pipeline protector

### 5.1 API

A new module, `github.com/runsecure/hkdfguard-go/cryptoprovider/managed`, named after .NET's
`HkdfGuard.CryptoProvider.Managed`:

```go
type Algorithm int

const (
	Aes256Gcm        Algorithm = 1 // HKDFGUARD_AEAD_AES_256_GCM; keyed by the DEK
	ChaCha20Poly1305 Algorithm = 2 // HKDFGUARD_AEAD_CHACHA20_POLY1305; keyed by K_chacha
)

func NewPipelineDataProtector(formatProvider hkdfguard.EncryptedFormatProvider, keyVersion int,
	algorithm Algorithm) (*PipelineDataProtector, error)

func (p *PipelineDataProtector) Algorithm() Algorithm

// Encrypt encrypts one secret value under the run's DEK with Algorithm(), bound to
// secretIdentifier, and returns the formatted enc::v<n>:: value. plaintext stays the caller's.
func (p *PipelineDataProtector) Encrypt(ctx context.Context, plaintext []byte,
	secretIdentifier string) (string, error)

// Decrypt decrypts one formatted value made under this protector's DEK with Algorithm(), bound
// to secretIdentifier, into result, and returns the plaintext length.
func (p *PipelineDataProtector) Decrypt(ctx context.Context, encrypted, secretIdentifier string,
	result []byte) (int, error)

// KeyVersion, EncryptionCount, KeyBase64, WriteDEK, MaxDecryptedLength and Close as
// hkdfguard.PipelineDataProtector defines them.
```

- The values of `Algorithm` are the native constants, and its `String` and parse forms are the
  native CLI's names, `aesgcm256` and `chachapoly`. The descriptor's spellings are in §9.2.
- For `Aes256Gcm`, the protector MUST produce values that earlier releases' AES-256-GCM protector
  decrypts, and decrypt that protector's values, under the same key. A test checks this both ways.

### 5.2 Keys

- **AES-256-GCM:** the DEK itself.
- **ChaCha20-Poly1305:** `K_chacha`, derived once at construction as native §3.2 specifies:

  ```text
  K_chacha = HMAC-SHA-256(key = DEK,
                          msg = 00 00 00 01 ‖ "hkdfguard-aead-v1" ‖ 00 ‖ 02 ‖ 00 00 01 00)   // 27 bytes
  ```

  This is a single `crypto/hmac` call; no general SP 800-108 implementation is needed. A test
  MUST check the 27-byte input and the output against `chachapoly_key.kdf_input` and
  `chachapoly_key.key` in the native vectors (§15.1) before anything else relies on it.
- The cipher is `golang.org/x/crypto/chacha20poly1305` (RFC 8439, 96-bit nonce, 128-bit tag).
  The value layout is the same as AES-256-GCM's: `nonce(12) ‖ ciphertext ‖ tag(16)`.

### 5.3 Rules

- **`WriteDEK` and `KeyBase64` hand over the DEK, never `K_chacha`.** The host derives `K_chacha`
  itself. Handing over `K_chacha` would make every ChaCha20-Poly1305 value fail on the host.
- Every nonce is 12 random bytes from `crypto/rand`. The existing per-key encryption budget
  applies to both algorithms.
- `Close` wipes the DEK, `K_chacha` and the base64 buffer. As everywhere in this module, wiping
  is best effort: Go cannot pin memory, and neither `crypto/aes` nor `x/crypto/chacha20poly1305`
  wipes its own copy of the key (§11.4).
- `Encrypt` and `Decrypt` are both supported, public operations for both algorithms. The tool
  uses `Decrypt` to check its own output (§9.1), and library callers may use it on values made
  under the same protector. Neither ever accepts a DEK from outside (D4).

### 5.4 Encrypting and decrypting a secret value

Both algorithms are implemented in this module's Go code (D5a), on one shared path that differs
only in the cipher and its key:

| | AES-256-GCM | ChaCha20-Poly1305 |
|---|---|---|
| Implementation | `crypto/aes` + `crypto/cipher.NewGCM` (standard library) | `golang.org/x/crypto/chacha20poly1305.New` |
| Key | The DEK (32 bytes) | `K_chacha` (§5.2) |
| Nonce | 12 bytes from `crypto/rand`, new for every value | Same |
| Tag | 16 bytes | 16 bytes |
| AAD | `hkdfguard.ConfigurationAAD(secretIdentifier)` | Same |
| Value | `enc::v<KeyVersion>::` + base64(`nonce ‖ ciphertext ‖ tag`) | Same |

**Encrypt**, for one secret:

1. Refuse after `Close` (`hkdfguard.ErrClosed`), and a cancelled `ctx`.
2. Derive the AAD from `secretIdentifier`. An empty or non-UTF-8 identifier is
   `hkdfguard.ErrInvalidConfigurationKey`.
3. Take one count from the encryption budget. Past the limit, refuse.
4. Draw the nonce, seal the plaintext into a buffer the protector owns, and format it with the
   format provider and `KeyVersion`.
5. Wipe the intermediate buffers. The caller's plaintext is the caller's to wipe; the pipeline
   writers already wipe theirs once encrypted.

**Decrypt**, for one value:

1. Refuse after `Close`, and a cancelled `ctx`.
2. Parse the value with the format provider. A value whose version is not `KeyVersion` is
   refused without decrypting.
3. Refuse a body shorter than nonce plus tag (28 bytes).
4. Open it with the protector's algorithm and key and the AAD from `secretIdentifier`, into
   `result`. If `result` is too small, refuse and write nothing (`MaxDecryptedLength` gives the
   size).
5. A failed authentication (wrong name, wrong algorithm, wrong DEK, or a changed byte) returns
   one error that names the key version and the protector's algorithm, and never says which
   check failed. `result` is wiped.

The two algorithms share every step except the cipher constructor and key. There is no fallback
from one algorithm to the other: a value made with one never decrypts with the other.

### 5.5 ChaCha20-Poly1305 output is gated

The native §13 says ChaCha20-Poly1305 values need a marker at the `enc::v<n>::` layer before any
port writes them. .NET §7.2 and D6 decide against a marker: the algorithm belongs to the key.
Until one decision is recorded for every port (§17, question 1), and the Go runtime reads both
algorithms (§18, step B1), the tool MUST refuse `chachapoly` unless
`--allow-unratified-algorithm` is given, and a run that uses it MUST say so on
standard error. This gate is on the **tool's output only**. The protector's encrypt and decrypt
(§5.4) are complete and tested for both algorithms from the first step (§18), for library
callers and tests alike.

---

## 6. Sources

### 6.1 Secret stores

A run reads from exactly one source. The four stores reuse the existing writers unchanged:

| `Source.Type` | Module | Settings (§7.1) |
|---|---|---|
| `hashicorpvault` | `pipeline/hashicorpvault` | `Address`, `MountPath`, `KVVersion`, `DefaultKey`, `Namespace`, `Auth` |
| `awssecretsmanager` | `pipeline/awssecretsmanager` | `Region`, `Auth` |
| `azurekeyvault` | `pipeline/azurekeyvault` | `VaultUrl`, `Auth` |
| `googlesecretmanager` | `pipeline/googlesecretmanager` | `ProjectId`, `Auth` |
| `stdin-json` | in the tool | none |

Secret names, `#key` selection, the file-name rule and the value rules are `pipeline.Writer`'s
(see `pipeline/doc.go`). All of a store's refusals keep their meaning.

### 6.2 `stdin-json`

For secrets that come from no store, such as a password an infrastructure-as-code program
generates during the deployment:

```sh
pulumi stack output --json --show-secrets dbCreds | hkdfguard-pipeline run --config run.json --out out/
```

- Standard input is one JSON object whose members map secret names to string values. Member names
  follow the same file-name rule as a store's secret names.
- The input is read into a buffer the tool owns, each value is encrypted as soon as it is parsed,
  and the buffer is wiped. A duplicate member, a non-string value or invalid UTF-8 is refused, as
  in `pipeline.Writer`.
- `Secrets` in the run file MUST list exactly the names expected. A member not listed, or a listed
  name missing, fails the run before anything is written.
- Standard input MUST NOT be a terminal.

### 6.3 Signing in

The tool signs in with short-lived identity tokens wherever the store accepts them. `Auth` is one
of:

| `Auth.Method` | Stores | What the tool does |
|---|---|---|
| `default` | AWS, Azure, Google | The SDK's default credential chain: environment, workload identity files, instance metadata |
| `web-identity` | AWS | `AssumeRoleWithWebIdentity` with `RoleArn` and the identity token |
| `federated` | Azure | `ClientAssertionCredential` with `TenantId`, `ClientId` and the identity token |
| `workload-identity` | Google | STS token exchange with `Audience` (the workload identity provider), then `ServiceAccount` impersonation if set |
| `jwt` | Vault | `auth/<Mount>/login` with `Role` and the identity token |
| `token` | Vault | The `VAULT_TOKEN` environment variable, as the Vault CLI reads it |

The identity token comes from `Auth.IdentityToken`:

| `From` | Settings | Source |
|---|---|---|
| `github-actions` | `Audience` | `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` |
| `env` | `Variable` | The named variable, as GitLab's `id_tokens` and others provide it |
| `file` | `Path` | A file, as Kubernetes projected tokens and some CI systems provide it |

- A token is held as `[]byte`, used once, and wiped. It is never logged or passed to a child
  process.
- The tool MUST NOT read long-lived credentials from its own run file. Store credentials come
  only from the mechanisms above.

---

## 7. Files

Both files are JSON. Unknown members, duplicate members and comments are refused. Every member
name is PascalCase, as in the ports' `appsettings.json` options.

### 7.1 The run file

```json
{
  "Version": 1,
  "ServiceName": "com.company.orders",
  "KeyVersion": 4,
  "Algorithm": "aesgcm256",
  "Source": {
    "Type": "awssecretsmanager",
    "Region": "us-east-1",
    "Auth": {
      "Method": "web-identity",
      "RoleArn": "arn:aws:iam::111122223333:role/orders-deploy",
      "IdentityToken": { "From": "github-actions", "Audience": "sts.amazonaws.com" }
    }
  },
  "Secrets": [ "prod/orders#db-password", "prod/orders#api-key" ],
  "Output": { "Layout": "files" },
  "Delivery": {
    "Mode": "envelope",
    "ExpiresIn": "15m",
    "Signer": { "Type": "awskms", "KeyId": "alias/orders-delivery-signer", "Region": "us-east-1",
                "PublicKey": "delivery/signer.pub" }
  },
  "Targets": "delivery/targets.json"
}
```

| Member | Required | Meaning |
|---|---|---|
| `Version` | yes | `1` |
| `ServiceName` | yes | The native service name. Every target's `ServiceName` MUST equal it. |
| `KeyVersion` | yes | 1 or more: the version stamped on every value and registered on every host |
| `Algorithm` | no | `aesgcm256` (default) or `chachapoly` (§5.5) |
| `Source` | yes | §6 |
| `Secrets` | yes | The secret names to read, 1 or more |
| `Output.Layout` | no | `files` (default): one file per secret, as `cache/filepersecret` reads. `json`: one `secrets.json`, as `cache/jsonsecretsfile` reads. |
| `Delivery.Mode` | yes | `envelope` or `plaintext`: the run's default. A target may override it (§7.2). |
| `Delivery.ExpiresIn` | envelope | `seal-dek --expires-in`, 60 s to 24 h. MUST be no more than every envelope target's `MaxEnvelopeLifetimeSeconds`. |
| `Delivery.Signer` | envelope | §8.4 |
| `Delivery.SealerPath` | no | The `hkdfguard` CLI. Default: `/usr/bin/hkdfguard` on Linux; `%ProgramFiles%\HkdfGuard\v1\hkdfguard.exe` on Windows. |
| `Targets` | yes | Path to the target file, relative to the run file |

### 7.2 The target file

```json
{
  "Version": 1,
  "Targets": [
    {
      "Name": "orders-lnx-01",
      "Platform": "linux",
      "ServiceName": "com.company.orders",
      "Mode": "envelope",
      "DeliveryKeyFingerprint": "3f9a…64 hex…",
      "EncapsulationKey": { "File": "delivery/keys/orders-lnx-01.ek" },
      "MaxEnvelopeLifetimeSeconds": 3600,
      "KeyFilePath": "/etc/hkdfguard/keys/com.company.orders/orders.v4.key",
      "AcceptedAlgorithms": [ "aesgcm256" ]
    },
    {
      "Name": "orders-mac-01",
      "Platform": "macos",
      "ServiceName": "com.company.orders",
      "Mode": "plaintext",
      "WrapCommand": [ "ssh", "-T", "deploy@orders-mac-01", "--",
                       "hkdfguard", "wrap", "-sn", "com.company.orders",
                       "-kf", "/Users/orders/Library/HkdfGuard/keys/orders.v4.key", "--dek-stdin" ],
      "KeyFilePath": "/Users/orders/Library/HkdfGuard/keys/orders.v4.key"
    }
  ]
}
```

| Member | Required | Meaning |
|---|---|---|
| `Name` | yes | Unique, `[a-z0-9][a-z0-9._-]{0,62}`. Names the envelope file. |
| `Platform` | yes | `linux`, `windows` or `macos`. Used for checks and messages only. |
| `ServiceName` | yes | MUST equal the run's |
| `Mode` | no | Overrides `Delivery.Mode` |
| `DeliveryKeyFingerprint` | envelope | 64 lower-case hex: `SHA-256(ek)` as `delivery-key create` printed it. Pinned. |
| `EncapsulationKey` | envelope | Exactly one of `File` (1568 raw bytes, committed beside the target file) or `FetchCommand` (an argument vector whose standard output is the key as `delivery-key show --stdout` prints it) |
| `MaxEnvelopeLifetimeSeconds` | envelope | The host's `max_envelope_lifetime_seconds`. Default 3600. |
| `WrapCommand` | plaintext | An argument vector that runs `hkdfguard wrap … --dek-stdin` on the host |
| `KeyFilePath` | yes | Where the host's key file is, for the descriptor |
| `AcceptedAlgorithms` | no | Algorithms the host's applications are configured for. If present, the run's algorithm MUST be in it. |

Checks, all made before the source is read:

- `ServiceName` matches, `Name`s are unique, and each target has what its mode needs.
- `Platform` is `macos` and `Mode` is `envelope`: allowed, but the run warns that the service must
  be user-scoped (macOS delivery §7.4).
- Commands are argument vectors, never strings. The tool runs them directly, with no shell (§11.2).

**Security:** the target file is the trust anchor for envelope delivery. Keep it in the repository,
change it only through reviewed pull requests, and protect the branch the deploy runs from. A
fingerprint that arrives in the same change as its key file, from the same unreviewed source,
proves nothing.

---

## 8. Delivery

### 8.1 What the tool does and doesn't do

The tool produces everything a host needs: the release, one envelope per envelope target, and the
descriptor. **It does not copy files to hosts.** The deployment does that with whatever it already
uses (an artifact, SSM Run Command, Azure Run Command, `scp`, a configuration-management run),
and then runs `hkdfguard wrap --dek-envelope-file` on each host. Envelopes and the release hold no
plaintext, so any channel works.

Plaintext delivery is different: the DEK must not be written anywhere, so the tool itself starts
the `WrapCommand` and writes the DEK to its standard input.

### 8.2 Plaintext

For each plaintext target:

1. Start `WrapCommand` with standard input a pipe, and standard output and error captured.
2. `WriteDEK` into the pipe, then close it.
3. Wait for the command. Exit status 0 is success. The captured output goes into the summary
   (§10.3) after the tool checks that it does not contain the DEK's base64 form.

Use plaintext only when the runner is the host, or the command's channel is protected end to end
(OpenSSH 10's default `mlkem768x25519-sha256` key exchange makes an SSH channel post-quantum in
transit). The run warns for every plaintext target, and the summary marks it.

### 8.3 Envelope

For each envelope target, in file order:

1. **Get the encapsulation key.** Read `File`, or run `FetchCommand` and decode its standard
   output from base64.
2. **Check the pin.** The key MUST be 1568 bytes and `SHA-256` of it MUST equal
   `DeliveryKeyFingerprint`. If not, stop the run before any DEK is sealed for this target (exit
   code 4). `seal-dek --to-fingerprint` checks the same again.
3. **Seal.** In a private temporary folder (mode `0700`, removed at the end), run:

   ```text
   hkdfguard seal-dek -sn <ServiceName> --to <ek file> --to-fingerprint <pin>
       --expires-in <ExpiresIn> --dek-stdin --out <unsigned>
       ( --sign-key <file>
       | --unsigned --signer-public-key <Signer.PublicKey> --message-out <M> --mu-out <mu> )
   ```

   with `WriteDEK` into its standard input. The DEK goes once per target, and only to this pipe.
4. **Sign**, for a signer other than `file` (§8.4): sign `mu`, write the 4627-byte signature to
   the temporary folder, and run
   `hkdfguard attach-signature --envelope <unsigned> --signature <sig> --out <envelope>`, which
   verifies before writing.
5. **Check the result.** Parse the envelope's header (delivery §4.1). Its `service` MUST equal the
   target's, its `delivery_key_id` MUST equal the pin, and its `signer_pubkey` MUST equal the
   signer's public key. Record `created_at` and `expires_at` for the descriptor.
6. Move the envelope to `envelopes/<Name>.envelope` in the output folder.

The sealer's own checks and messages are authoritative. The tool reports its exit status and
standard error unchanged.

The sealer is needed on the machine that runs the tool: the container image has the Linux one
(§13). On Windows the native `hkdfguard.exe` seals (CNG, Windows 11 24H2 or Server 2025). macOS
has no `seal-dek`, so envelope mode on a macOS runner is refused with exit code 2.

### 8.4 Signers

| `Signer.Type` | What signs | Settings |
|---|---|---|
| `awskms` | AWS KMS `Sign`, key spec `ML_DSA_87`, `MessageType` `EXTERNAL_MU`, over the 64-byte `mu` | `KeyId`, `Region`, `Auth` (§6.3), `PublicKey` |
| `command` | Any HSM or signing service: an argument vector that reads `mu` (64 bytes) on standard input and writes the raw 4627-byte ML-DSA-87 signature (pure, empty context) on standard output | `Command`, `PublicKey` |
| `file` | `seal-dek --sign-key` with an ML-DSA-87 seed file from `hkdfguard signer-key create` | `SigningKeyFile` |

- `PublicKey` is the signer's ML-DSA-87 public key: 2592 raw bytes or the 2614-byte DER form
  (delivery §8.4). Its fingerprint is what hosts pin.
- `file` is for development and pipelines without a KMS. The run warns that the signing key exists
  as a file. The file MUST NOT come from a pipeline variable or secret written to disk by the CI
  system's own mechanisms unless the adapter removes it after the run.
- Azure Key Vault, Google Cloud KMS and Vault transit signers are added when the service can sign
  `mu` or the 4.3 KB message with ML-DSA-87 and an empty context (§17, question 2). Until then,
  `command` covers them.
- A signer key MUST sign delivery envelopes and nothing else (ADR-0004 §2). Access to a signer
  that signs `mu` blind is as sensitive as the key itself.

---

## 9. What a run writes

`--out` MUST be a folder that does not exist or is empty. The tool creates it:

```text
out/
  release/                 the encrypted secrets (§9.1)
    secrets/<file name>    Layout "files": one file per secret
    secrets.json           Layout "json"
  envelopes/<target>.envelope
  deployment.json          the deployment descriptor (§9.2)
```

Nothing in it is secret. Files are `0644`, folders `0755`.

### 9.1 The release

Exactly the bytes `pipeline.Writer.WriteProtectedSecretFiles` or `WriteJSONSecrets` writes today,
under the run's algorithm. Before writing, the tool decrypts every value it encrypted with the
same protector and compares lengths, so a broken encrypt path fails the run rather than a
deployment.

### 9.2 The deployment descriptor

```json
{
  "Version": 1,
  "Tool": { "Version": "1.0.0", "Commit": "…" },
  "ServiceName": "com.company.orders",
  "KeyVersion": 4,
  "Algorithm": "aesgcm256",
  "Release": { "Layout": "files", "Names": [ "prod__orders__api-key", "prod__orders__db-password" ] },
  "Targets": [
    {
      "Name": "orders-lnx-01",
      "Mode": "envelope",
      "Envelope": "envelopes/orders-lnx-01.envelope",
      "DeliveryKeyFingerprint": "3f9a…",
      "SignerFingerprint": "8c21…",
      "CreatedAt": 1798000000,
      "ExpiresAt": 1798000900,
      "WrapArguments": [ "wrap", "-sn", "com.company.orders",
                         "-kf", "/etc/hkdfguard/keys/com.company.orders/orders.v4.key",
                         "--dek-envelope-file", "<envelope>" ],
      "KeyFiles": [ { "Version": 4, "Path": "/etc/hkdfguard/keys/com.company.orders/orders.v4.key",
                      "Algorithm": "Aes256Gcm" } ]
    },
    {
      "Name": "orders-mac-01",
      "Mode": "plaintext",
      "Wrapped": true,
      "KeyFiles": [ { "Version": 4, "Path": "/Users/orders/Library/HkdfGuard/keys/orders.v4.key",
                      "Algorithm": "Aes256Gcm" } ]
    }
  ]
}
```

- `KeyFiles` is the entry the host's application adds to its configuration. Its `Algorithm` uses
  the .NET options' spelling, `Aes256Gcm` or `ChaCha20Poly1305` (.NET §8.3), since that is what
  the hosts' configuration files hold. The Go reader's `dek.KeyFileOptions` gains the same
  optional member in step B1 of §18.
- `WrapArguments` is the host command after the program name, with `<envelope>` standing for the
  envelope file's path on the host. The deployment substitutes it. It is given so no one writes it
  by hand.
- `CreatedAt` and `ExpiresAt` come from the envelope (§8.3, step 5). A deployment that runs `wrap`
  after `ExpiresAt` will be refused.

---

## 10. Command line

### 10.1 Commands

```text
hkdfguard-pipeline run      --config <run file> --out <folder> [--allow-unratified-algorithm]
hkdfguard-pipeline validate --config <run file>
hkdfguard-pipeline targets check --config <run file>
hkdfguard-pipeline version
```

- `run` does §4.
- `validate` parses and checks both files (§7) and the signer's public key, without signing in,
  reading a secret, generating a DEK or starting any command.
- `targets check` gets each envelope target's encapsulation key (§8.3, step 1) and compares its
  fingerprint with the pin, without making a DEK. Use it when enrolling or rotating a host.
- `version` prints the tool's version and commit, and the sealer's when one is found.

There are no flags for anything the run file holds, so that a pipeline's behaviour is in its
reviewed files and not in its YAML.

### 10.2 Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected failure |
| 2 | Usage, run file or target file invalid, or a feature unsupported here |
| 3 | Source failure: sign-in, a missing secret, or invalid secret data |
| 4 | A target's encapsulation key does not match its pin |
| 5 | Sealing or signing failed |
| 6 | Delivery failed for one or more plaintext targets after others succeeded |

A run that fails writes no `deployment.json`, except with code 6. That descriptor lists which
targets were wrapped (`"Wrapped": true`) and which were not.

### 10.3 Output

- Standard output: one JSON summary of the run (targets, modes, results, warnings), for adapters
  to read.
- Standard error: progress and diagnostics for people.
- Neither ever holds a secret value, a token or the DEK.

---

## 11. Security rules

### 11.1 Where secrets may go

| Secret | Allowed to reach |
|---|---|
| A plaintext secret | The tool's own buffers only, wiped after encryption |
| The DEK | The protector; the standard input of `seal-dek`; the standard input of a `WrapCommand` |
| `K_chacha` | The protector only |
| An identity token or store credential | The SDK call that uses it |

Nothing in that table may reach an argument, an environment variable, a file, a log, telemetry, a
summary or the CI system's outputs.

### 11.2 Child processes

- Every child is started from an argument vector, never through a shell.
- Its environment is `PATH`, `HOME`, `LANG` and `TZ` from the tool's environment, and nothing
  else. In particular, no cloud, Vault or CI credential variables reach it.
- The sealer path is absolute. The tool records the sealer's version in the summary.

### 11.3 The process

- On Linux, at start: `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE` set to 0, so no core dump or
  same-user `ptrace` exposes memory.
- No SDK logger can write a response body. The Google Secret Manager writer builds its own client
  and gives it a logger that discards everything, so neither a caller's logger nor
  `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` reaches it; the tool does the same for any client it makes.
- Telemetry uses the existing `diagnostics` names, with no values.

### 11.4 Limits

Go has a moving garbage collector and no pinned memory. Wiping is best effort, as everywhere in
this module: copies made by the TLS stack, HTTP clients, SDK decoders and the AEAD
implementations are out of reach. The tool's guarantee is about where secrets are *sent*
(§11.1), not about every byte of process memory. A runner that can't be trusted with a run's
plaintext secrets must not run the tool.

---

## 12. FIPS

- With `GODEBUG=fips140=on` or `only`, the tool refuses `chachapoly` (exit code 2).
  ChaCha20-Poly1305 is not FIPS-approved, and `x/crypto` is outside Go's FIPS 140-3 module.
- AES-256-GCM, SHA-256, HMAC and the TLS used by the store SDKs run inside the Go module in that
  mode.
- The sealer's FIPS status is the native library's, not the tool's. On Linux, RustCrypto
  `ml-kem`/`ml-dsa` are not a validated module (ADR-0004 §7).

---

## 13. Distribution

- **Binaries:** `linux`, `windows` and `darwin`, each `amd64` and `arm64`, built with
  `CGO_ENABLED=0`, `-trimpath` and a pinned toolchain. Each release has SHA-256 checksums, GitHub
  artifact attestations (SLSA provenance), and an SBOM.
- **Container image:** a distroless static, non-root image holding `/usr/bin/hkdfguard-pipeline`
  and `/usr/bin/hkdfguard`, the Linux sealer built static (musl) with default features (no
  `tpm2`, no `pkcs11`). Signed with cosign, with the same provenance and SBOM. Tagged by version,
  never only `latest`.
- The image has no shell and no `ssh`. A run whose `WrapCommand` or `FetchCommand` needs a program
  uses an image built from this one that adds it.
- The tool lives in its own module, `github.com/runsecure/hkdfguard-go/cmd/hkdfguard-pipeline`,
  so only it depends on all four store SDKs.

---

## 14. CI adapters

Adapters live outside this repository. Each one installs the tool (download plus checksum, or the
image), maps its inputs to `--config` and `--out`, provides the identity token in the form §6.3
reads, and publishes `out/` as the CI system's artifact.

| CI system | Adapter | Identity token |
|---|---|---|
| GitHub Actions | A TypeScript action that installs the binary | `github-actions`, with `id-token: write` |
| Azure DevOps | A TypeScript task (Node handler) that installs the binary | `env`, from the service connection's federated token |
| GitLab CI | A CI/CD component that runs the image | `env`, from `id_tokens` |
| AWS CodeBuild | A sample `buildspec.yml` that runs the image | `default` (the build role) |
| Google Cloud Build | A sample `cloudbuild.yaml` step | `default` (the build service account) |
| Jenkins | A Shared Library step that runs the binary on an agent | `env` or `file`, from an OIDC provider plugin |

An adapter MUST NOT read secret values, put the DEK anywhere, or log the summary's warnings away.
The GitHub Actions and Azure DevOps adapters SHOULD share one installer package.

---

## 15. Testing

### 15.1 Vectors

`testdata/aead-sessions-v1-vectors.json` and `testdata/dek-delivery-v1-vectors.json` are
byte-for-byte copies of the native repository's files, as the native repositories copy them from
each other. A test checks their SHA-256 against the native checkout when it is beside this one.

- `K_chacha` from `chachapoly_key` (§5.2).
- Every `valid` AEAD vector of either algorithm decrypts through the protector's decrypt path
  with the vector's DEK, nonce and AAD, and encrypting with the same nonce gives the same value.
- Every `invalid` AEAD vector is refused.
- The envelope header parser of §8.3 step 5 reads every valid delivery vector's `service`,
  `delivery_key_id`, `signer_pubkey`, `created_at` and `expires_at`.

### 15.2 Unit tests (no network, no sealer)

- Encrypt and decrypt (§5.4), each for **both** algorithms:
  - a round trip of empty, one-byte, multi-byte UTF-8 and large values;
  - a value decrypted under another secret identifier, another key version, the other algorithm,
    another protector's DEK, or with any one byte changed, fails with the one authentication
    error and wipes `result`;
  - two encryptions of one plaintext differ (fresh nonces);
  - a short body, a `result` too small, a cancelled `ctx`, and use after `Close` are refused;
  - the budget is shared by both algorithms' paths and enforced.
- Run and target file parsing: every member, every refusal in §7.
- The old and new AES protectors decrypt each other's values (§5.1).
- `stdin-json`: exact-name matching, duplicates, non-strings, terminals.
- §11: a fake sealer and fake `WrapCommand` record their arguments, environment and standard
  input. The DEK appears only on standard input, and no credential variable reaches them.
- The release layout matches committed expected files for both layouts, with the ciphertexts
  masked, so that a layout change is a reviewed diff.

### 15.3 With the sealer

On Linux in CI, with the sealer built from `hkdfguard-native-linux`:

- envelope runs with `file`, `command` (a test signer that signs `mu`) and, when configured,
  `awskms` signers;
- a pin mismatch stops before sealing (exit code 4);
- an `attach-signature` over a wrong signature fails (exit code 5);
- each envelope opens with `hkdfguard wrap --dek-envelope-file` on a test host with
  `external-secret` and a pinned test signer, and `hkdfguard decrypt --algorithm` decrypts a value
  from the release, for both algorithms.

### 15.4 Across operating systems

In `hkdfguard-interop-tests`, a delivery matrix of **sealer × host × algorithm × signer**:

- sealers: the Linux image, and `hkdfguard.exe` on Windows;
- hosts: Linux (vTPM), Windows (TPM, 24H2 or Server 2025) and macOS 26 on Apple-silicon hardware;
- phases: enrol (once per host), seal (the tool), open (`wrap` on each host, then every port's
  reader for the algorithms it supports, or `hkdfguard decrypt` where none does yet);
- negative rows: an envelope for another host, a replay, an older envelope after a newer one, an
  unpinned signer, a wrong service, plaintext refused under `require_signed_delivery`, and a macOS
  machine-scoped service.

A host without its hardware MUST fail the matrix, not skip: on macOS the Secure Enclave tests
skip silently where there is no enclave.

---

## 16. Relationship to the other ports (non-normative)

The ports' pipeline libraries, including .NET's `PipelineDataProtector` with both algorithms
(.NET §9), are unchanged by this spec. Once this tool ships, a separate decision will consider
retiring the store pipeline writers in .NET, Java, Node and Python in favour of it, keeping each
port's runtime readers. Nothing in this spec depends on that decision.

---

## 17. Open questions for maintainers

1. **How a reader knows a value's algorithm.** Native §13 (a marker at `enc::v<n>::`) and
   .NET §7.2 (no marker; the algorithm belongs to the key) disagree. One decision, recorded for
   every port, gates the tool's `chachapoly` output (§5.5). This spec follows .NET.
2. **More KMS signers.** Which of Azure Key Vault, Google Cloud KMS and Vault transit can sign
   ML-DSA-87 over `mu` or the full message with an empty context, and from which versions.
3. **One DEK per run, or per target.** v1 sends one run's DEK to every target, with one release.
   A DEK per target limits a host compromise to that host's values, at the cost of a release per
   target. Is a `PerTargetDek` option wanted in v1?
4. **Run file format.** JSON avoids a dependency and matches the ports' options. Is YAML wanted
   for CI users?

Resolved:

- **The Go runtime reads both algorithms before the tool writes ChaCha20-Poly1305.** Today
  `dek.KeyFileOptions` has no `Algorithm` and the Go readers decrypt AES-256-GCM only. The runtime
  work is track B of §18. The tool's `chachapoly` output stays gated until step B1 has shipped
  (§5.5), so no release is made that Go applications can't read.

---

## 18. Order of work

Each step builds and passes its tests on its own. Two tracks run side by side: **A**, the tool,
and **B**, the Go runtime that applications use to read what the tool writes. B depends only on
A1.

### Track A: the tool

1. **The protector** (§5): `cryptoprovider/managed` with encrypt and decrypt in Go for both
   AES-256-GCM and ChaCha20-Poly1305 (§5.4), `K_chacha`, the vectors (§15.1), the unit tests
   (§15.2) and the cross-check with earlier releases' AES-256-GCM values.
2. **Files and validation** (§7, §10.1 `validate`): run and target files with every check.
3. **Sources** (§6): the four stores through the existing writers, `stdin-json`, and identity
   tokens.
4. **Release and descriptor** (§9) with plaintext delivery (§8.2).
5. **Envelope delivery** (§8.3) with the `file` and `command` signers, and `targets check`.
6. **The `awskms` signer** (§8.4).
7. **Distribution** (§13): binaries, image, signing and provenance.
8. **The delivery matrix** (§15.4) in `hkdfguard-interop-tests`.
9. **Adapters** (§14), starting with GitHub Actions.

### Track B: the Go runtime

When this spec was written, the runtime revealed each DEK in Go and decrypted with a managed
provider. B1 is the smallest change that lets Go applications read both
algorithms within that model. B2 moves decryption into the native library, as .NET is doing.

**B1. One algorithm per key, in the existing providers.** Required before `chachapoly` output is
ungated.

- **Options.** `dek.Options` gains `Algorithm` (the ring's default) and `dek.KeyFileOptions`
  gains an optional `Algorithm`, spelled `Aes256Gcm` or `ChaCha20Poly1305` as in .NET §8.3 and the
  descriptor (§9.2). Absent means `Aes256Gcm`, so every existing configuration reads exactly as
  before.
- **The ring.** The builder gets the same settings, matching .NET's `WithAlgorithm` and the
  optional algorithm on `WithKeyFile` and `WithEphemeralKey`. Each version's algorithm is resolved
  once when the ring is built and never changes. A key file registered at two versions is refused.
- **Providers.** A provider is built for one algorithm and uses it for every encrypt and decrypt.
  The ChaCha20-Poly1305 session, `K_chacha` and their wipe come from `cryptoprovider/managed`
  (A1), so there is one Go implementation of each algorithm for both the pipeline and the
  runtime. The AES-256-GCM provider's output and its existing tests are unchanged.
- **Errors.** A value under a key configured with the wrong algorithm fails authentication. The
  error names the key version and its configured algorithm, as .NET §11 does, so that cause is
  easy to spot.
- **Readers.** `cache/filepersecret`, `cache/jsonsecretsfile`, the remote caches, `dataprotection`
  and `encryptedconfig` need no change beyond going through the ring. Tests show each one reading
  values of both algorithms.
- **Interop.** `hkdfguard-interop-tests` gains the tool as a producer of both algorithms, the Go
  driver as a consumer of both, and rows checking Go-written ChaCha20-Poly1305 values with
  `hkdfguard decrypt --algorithm chachapoly` on each OS.

**B2. Native encrypt and decrypt in the Go runtime.** Not required for anything in this spec. It
gets its own specification, the Go counterpart of .NET's `native-integration-v1`: a provider over
`hkdfguard_encrypt` / `hkdfguard_decrypt` in `native`'s loader, so that on a host the
DEK never enters Go memory. It covers both algorithms through the native library. It has since
landed as the `native` module, following .NET's `native-integration-v1`.

### When `chachapoly` is ungated

`chachapoly` output stays behind `--allow-unratified-algorithm` (§5.5) until **both** hold:

- question 1 of §17 is closed for every port; and
- B1 has shipped, so Go applications can read what the tool writes.
