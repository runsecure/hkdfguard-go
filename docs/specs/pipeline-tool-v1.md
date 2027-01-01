# Specification: the HkdfGuard release tool, version 1

**Status:** Draft, revision 2. The library (§5) is built; the program, `hkdfguard-release`, is on hold (§18) · **Date:** 2026-12-19, revised 2026-12-29
**Builds on**, in `hkdfguard-native-linux` (the canonical native repository):
[ADR-0006](../../../hkdfguard-native-linux/docs/adr/0006-pipeline-sealing-package.md) (the
`hkdfguard-pipeline` agent; "ADR-0006 §n" below),
[ADR-0004](../../../hkdfguard-native-linux/docs/adr/0004-signed-ml-kem-dek-delivery.md) and
[dek-delivery-v1](../../../hkdfguard-native-linux/docs/specs/dek-delivery-v1.md) (signed,
ML-KEM-encrypted DEK delivery; "delivery §n" below), and
[aead-sessions-v1](../../../hkdfguard-native-linux/docs/specs/aead-sessions-v1.md) (the value
format, both algorithms; "native §n" below).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

**What revision 2 changes.** Revision 1 specified a Go program, also named `hkdfguard-pipeline`, that
generated the DEK, encrypted the values in Go, and ran `hkdfguard seal-dek`. The native
repository has since built `hkdfguard-pipeline` in Rust (ADR-0006), which does all three in
protected memory. So:

- the Rust `hkdfguard-pipeline` owns the DEK, the encryption and the sealing. The Go code owns the
  secret stores, signing in, the output files and the descriptor;
- the Go program is renamed `hkdfguard-release`, a working name (§17, question 5);
- the Go side of the agent is a library, `cryptoprovider/pipelineagent` (§5), which is built. The
  program is not;
- plaintext delivery, `FetchCommand` and `targets check` are gone from version 1 (§8.2);
- the program runs on Linux only (§13).

---

## 1. Purpose and scope

A deployment pipeline has to do the same four things whatever runs it:

1. read the application's secrets from a secret store;
2. encrypt each one, at once, under a new DEK, bound to the name it will be stored under;
3. hand the DEK to the host's native library in a signed ML-KEM envelope;
4. tell the host which key version and algorithm that DEK has.

The `pipeline/*` modules do 1, `hkdfguard-pipeline` does 2 and 3, and `cryptoprovider/pipelineagent`
joins the two, so a Go program can do all of it today. This spec defines that library's rules and
**`hkdfguard-release`**: one program over it that does all four from a reviewed file, shipped with
`hkdfguard-pipeline` as a container image and a Linux archive, so that any CI system (GitHub
Actions, Azure DevOps, GitLab, AWS CodeBuild, Google Cloud Build, Jenkins, and others) runs the same
tested code through a thin adapter.

In scope:

- the decisions behind the tool (§3) and the flow of one run (§4);
- driving the agent from Go (§5);
- secret sources, including identity-token sign-in (§6);
- the run, hosts and target files (§7);
- sealed DEK delivery and envelope signers (§8);
- what a run writes, including the deployment descriptor (§9);
- the command line and exit codes (§10);
- security rules (§11), FIPS (§12), distribution (§13), CI adapters (§14) and tests (§15).

Out of scope for v1:

- **Any change to `hkdfguard-dotnet`** or the other ports (§16).
- **Any cryptography in the Go code.** It neither encrypts a value nor sees the DEK.
- **Plaintext delivery** to hosts that can't take an envelope (§8.2).
- **Runners other than Linux.** `hkdfguard-pipeline` runs on Linux only (§13).
- Moving envelopes or release files to hosts. The tool writes them; the deployment moves them
  (§8.1).
- Attestation of host delivery keys (ADR-0004, "Not in this decision").

---

## 2. Terms

| Term | Meaning |
|---|---|
| Tool | `hkdfguard-release`, the Go program this spec defines |
| Agent | The process `hkdfguard-pipeline start` leaves running, which holds the run's DEK (ADR-0006 §4) |
| `pipelineagent` | The Go module `cryptoprovider/pipelineagent`, which starts and uses an agent (§5) |
| Run | One invocation of `hkdfguard-release run`: one service, one key version, one DEK |
| Release | The run's encrypted secrets: one file per secret, or one JSON file (§9.1) |
| Hosts file | `hosts.toml`: the hosts the DEK may be sealed to, each by its pinned fingerprint (§7.2) |
| Target | One of those hosts, as the target file describes it for the descriptor (§7.3) |
| Envelope | A signed, ML-KEM-1024-encrypted DEK for one host (delivery §4) |
| Deployment descriptor | `deployment.json`: what each target must configure for the run's key file (§9.2) |
| DEK | The run's 32-byte data encryption key |
| Adapter | A CI system's wrapper around the tool (§14) |

---

## 3. Decisions

**D1. Go talks to the network; Rust holds the key.** The Go code makes every network call: secret
stores, identity-token exchange, and KMS signing. `hkdfguard-pipeline` generates the DEK, encrypts
every value and seals the DEK. The four secret-store writers and the name binding already exist in
Go and pass the cross-port interop matrix; protected memory, which Go doesn't have, exists in the
native library.

**D2. The boundary is the command line.** Go runs `hkdfguard-pipeline` as a child process, over
pipes. There is no cgo and no FFI. Go MUST NOT speak the agent's socket protocol, which is internal
to `hkdfguard-pipeline` and may change with any version of it.

**D3. One DEK, one algorithm, chosen when the run starts.** A run's DEK is used with exactly one
algorithm, `aesgcm256` (the default) or `chachapoly`, for every value. The agent itself would take
another for each value; `pipelineagent` fixes one, because every port configures an algorithm per
key. Neither the value, the key file nor the envelope records it, so the run reports it (D6).

**D4. The agent generates the DEK, and nothing gives it one.** Every run makes a new DEK. There is no
flag, setting or input that supplies a DEK, and none may be added. A DEK is never shared by two
runs, and never enters the Go process.

**D5. Values are in the existing format.** Each value is
`enc::v<KeyVersion>::<base64(nonce ‖ ciphertext ‖ tag)>`, bound to its file name as
`hkdfguard.ConfigurationAAD` binds it, exactly as `pipeline.Writer` writes it with
`managed.PipelineDataProtector`. Every port reads it.

**D6. The run reports its key version and algorithm.** The deployment descriptor (§9.2) carries,
for every target, the `KeyFiles` entry (`Version`, `Path`, `Algorithm`) the host's application
must configure. Nobody sets the algorithm by hand.

**D7. Hosts are pinned in a reviewed file.** Each host's delivery-key fingerprint is in the hosts
file (§7.2), committed and reviewed like code, and fixed when the agent starts, before a DEK exists.
Nothing takes a fingerprint from the channel that carries the encapsulation key (delivery §8.3), and
nothing trusts a key on first use.

**D8. Envelope signing keys stay out of the pipeline where possible.** The preferred signer is a
KMS or HSM that signs the envelope's 64-byte `mu` (§8.4). A signing-key file is for development.

**D9. Adapters hold no cryptography and touch no secret.** An adapter installs the tool, maps its
platform's inputs to the tool's arguments, and passes an identity token. Everything else is in the
tool (§14).

**D10. Plaintext goes only where §11 allows.** Never to arguments, environment variables, files,
logs, telemetry or step outputs.

---

## 4. One run

```text
check the run, hosts and target files (§7)
identity token ─► sign in to the source (§6)
               ─► start the agent: it checks every pinned key, then generates the DEK (§5)
               ─► read each secret ─► agent encrypts it, bound to its file name ─► wipe the plaintext
               ─► write the release (§9.1)
               ─► agent seals the DEK to every host and ends, wiping it (§8.3)
               ─► for an outside signer: sign each mu ─► `hkdfguard attach-signature` (§8.4)
               ─► write deployment.json (§9.2) and the summary (§10.3)
```

- The release MUST be written before the DEK is sealed. The agent ends with its one export, so a
  release that can't be written then costs nothing: no envelope exists.
- An envelope's lifetime starts at the export, so a slow secret store doesn't shorten it. Signing by
  an outside signer does, and MUST finish well inside `Delivery.ExpiresIn`.
- A run that fails or is interrupted MUST end its agent (`Agent.Close`). One that is killed leaves the
  agent to end by itself, when its lifetime runs out or the CI system ends the job's processes.
- A host refuses an envelope older than the newest one it has accepted for the service (delivery
  §5.3). Two runs for one service MUST be delivered to each host in the order they were sealed.

---

## 5. Driving the agent from Go

### 5.1 API

`pipeline.New` and every store's `New` take a `hkdfguard.PipelineValueEncryptor`, the one method a
writer needs:

```go
type PipelineValueEncryptor interface {
	Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error)
}
```

Every `hkdfguard.PipelineDataProtector` is one, so existing callers don't change. The agent can't be a
`PipelineDataProtector`: it never decrypts, and in sealed mode it never gives up the DEK.

The module `github.com/runsecure/hkdfguard-go/cryptoprovider/pipelineagent` provides the other one:

```go
func Start(ctx context.Context, options Options) (*Agent, error)

func (a *Agent) Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error)
func (a *Agent) ExportSealed(ctx context.Context, folder string, options SealOptions) (*Release, error)
func (a *Agent) Close() error
func (a *Agent) KeyVersion() int
func (a *Agent) Algorithm() hkdfguard.AeadAlgorithm
```

`Options` holds the service name, hosts file, key version, algorithm, format provider, the tool's
path, the agent's folder and its lifetime. The package documentation describes each.

### 5.2 Commands

| Call | Runs |
|---|---|
| `Start` | `start --service-name … --export sealed --hosts … --ttl … --agent-dir …` |
| `Encrypt` | `encrypt --agent … --secret-name … --purpose configuration --algorithm … --key-version … --value-stdin` |
| `ExportSealed` | `export --agent … --out … --expires-in … (--sign-key … \| --unsigned --signer-public-key …)` |
| `Close` | `stop --agent …`, unless the DEK has been exported |

### 5.3 Rules

- **Always `--export sealed`.** The agent then refuses to export its DEK in plaintext to anyone,
  whatever else runs as the same user.
- **The tool's path is a full path**, by default `/usr/local/bin/hkdfguard-pipeline`, and is never
  looked up on `PATH`: whatever runs is given the secrets.
- **A value is checked before it is kept.** The host's format provider MUST parse it, it MUST carry
  the run's key version, and it MUST be exactly as long as the plaintext's encryption. The tool
  encrypts up to 1 MiB, but hosts refuse a formatted value over their limit (4096 characters by
  default, about 3 KB of plaintext), so a longer one MUST fail the run and not a deployment.
- **Nothing is encrypted after the export**, and a second export is refused.
- **`Start` isn't interrupted part-way.** A `start` that is killed could leave behind an agent whose
  socket nobody knows. When its context ends, `Start` waits for the socket and then ends the agent.
- **An error never quotes the arguments**, which name secrets. The tool's own message and exit status
  are reported as they are, made printable.

### 5.4 What the agent needs

- Linux. Elsewhere `Start` fails with `hkdfguard.ErrUnsupported`.
- At least 4 MiB of lockable memory (`RLIMIT_MEMLOCK`; `docker run --ulimit memlock=…`).
- A folder for its socket that only this user or root can change, all the way up: `$XDG_RUNTIME_DIR`
  or `Options.AgentFolder`. Nothing beneath `/tmp` is accepted.
- `hkdfguard-pipeline` 0.9.5 or later. It has no command that prints its version, so a mismatch shows
  as a usage error (exit code 2) from the first command that differs (§17, question 6).

### 5.5 ChaCha20-Poly1305 output is gated

The native §13 says ChaCha20-Poly1305 values need a marker at the `enc::v<n>::` layer before any
port writes them. The ports have built the other choice: the algorithm belongs to the key, and each
key file's configuration names it. Until one decision is recorded for every port (§17, question 1),
the tool MUST refuse `chachapoly` unless `--allow-unratified-algorithm` is given, and a run that uses
it MUST say so on standard error. This gate is on the **tool's output only**. `pipelineagent`
supports both algorithms for library callers.

---

## 6. Sources

### 6.1 Secret stores

A run reads from exactly one source. The four stores reuse the existing writers, each
given the agent (§5.1):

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
pulumi stack output --json --show-secrets dbCreds | hkdfguard-release run --config run.json --out out/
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

The run and target files are JSON. Unknown members, duplicate members and comments are refused, and
every member name is PascalCase, as in the ports' `appsettings.json` options. The hosts file is
`hkdfguard-pipeline`'s own TOML file.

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
    "Hosts": "delivery/hosts.toml",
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
| `ServiceName` | yes | The native service name, for every host |
| `KeyVersion` | yes | 1 to 2147483647: the version stamped on every value and registered on every host |
| `Algorithm` | no | `aesgcm256` (default) or `chachapoly` (§5.5) |
| `Source` | yes | §6 |
| `Secrets` | yes | The secret names to read, 1 or more |
| `Output.Layout` | no | `files` (default): one file per secret, as `cache/filepersecret` reads. `json`: one `secrets.json`, as `cache/jsonsecretsfile` reads. |
| `Delivery.Hosts` | yes | Path to the hosts file (§7.2), relative to the run file |
| `Delivery.ExpiresIn` | yes | `export --expires-in`, 60 s to 24 h. MUST be no more than every target's `MaxEnvelopeLifetimeSeconds`. |
| `Delivery.Signer` | yes | §8.4 |
| `Delivery.PipelinePath` | no | `hkdfguard-pipeline`, a full path. Default: `/usr/local/bin/hkdfguard-pipeline`. |
| `Delivery.HkdfGuardPath` | no | `hkdfguard`, a full path, used only for `attach-signature` (§8.4). Default: `/usr/bin/hkdfguard`. |
| `Targets` | yes | Path to the target file, relative to the run file |

### 7.2 The hosts file

The file `hkdfguard-pipeline start --hosts` takes (ADR-0006 §6), passed to it unchanged:

```toml
[[hosts]]
name = "orders-lnx-01"
encapsulation_key = "keys/orders-lnx-01.ek"   # relative to this file
fingerprint = "3f9a…64 hex…"
```

The agent reads it, checks every key against its pin, and refuses the file if anyone but this user or
root can change it. The tool reads only the names, for the check in §7.3.

**Security:** this file is the trust anchor for delivery: it decides who can read the release. Keep it
in the repository, change it only through reviewed pull requests, and protect the branch the deploy
runs from. A fingerprint that arrives in the same change as its key file, from the same unreviewed
source, proves nothing.

### 7.3 The target file

What the descriptor needs to know of each host, and nothing that decides where the DEK goes:

```json
{
  "Version": 1,
  "Targets": [
    {
      "Name": "orders-lnx-01",
      "Platform": "linux",
      "MaxEnvelopeLifetimeSeconds": 3600,
      "KeyFilePath": "/etc/hkdfguard/keys/com.company.orders/orders.v4.key",
      "AcceptedAlgorithms": [ "aesgcm256" ]
    }
  ]
}
```

| Member | Required | Meaning |
|---|---|---|
| `Name` | yes | The host's name in the hosts file |
| `Platform` | yes | `linux`, `windows` or `macos`. Used for checks and messages only. |
| `MaxEnvelopeLifetimeSeconds` | no | The host's `max_envelope_lifetime_seconds`. Default 3600. |
| `KeyFilePath` | yes | Where the host's key file will be, for the descriptor |
| `AcceptedAlgorithms` | no | Algorithms the host's applications are configured for. If present, the run's algorithm MUST be in it. |

Checks, all made before the source is read:

- The target file and the hosts file name exactly the same hosts, each once.
- `Platform` is `macos`: allowed, but the run warns that the service must be user-scoped (macOS
  delivery §7.4).
- Commands (§8.4) are argument vectors, never strings. The tool runs them directly, with no shell
  (§11.2).

---

## 8. Delivery

### 8.1 What the tool does and doesn't do

The tool produces everything a host needs: the release, one envelope per host, and the descriptor.
**It does not copy files to hosts.** The deployment does that with whatever it already uses (an
artifact, SSM Run Command, Azure Run Command, `scp`, a configuration-management run), and then runs
`hkdfguard wrap --dek-envelope-file` on each host. Envelopes and the release hold no plaintext, so
any channel works.

### 8.2 No plaintext delivery

Version 1 delivers sealed only. `hkdfguard-pipeline` can export a plaintext DEK for a legacy host
(`--export plain`), but any process of the same user could then take it, and the DEK would pass
through Go again. A pipeline that must reach a host that takes no envelopes uses
`managed.PipelineDataProtector` and `hkdfguard wrap --dek-stdin`, as
[Deliver a DEK](../how-to/deliver-a-dek.md) shows, or `hkdfguard-pipeline` directly.

### 8.3 Sealing

1. Call `ExportSealed` with a new folder and `Delivery.ExpiresIn`. The agent seals the DEK to every
   host in the hosts file, writes one envelope each and `manifest.json`, wipes the DEK and ends.
2. For an outside signer, complete each envelope (§8.4).
3. Move each envelope to `envelopes/<Name>.envelope` in the output folder, and `manifest.json` beside
   the descriptor.

`hkdfguard-pipeline`'s own checks and messages are authoritative. The tool reports its exit status
and standard error unchanged. A refused export leaves the agent running, but the tool doesn't retry:
it ends the agent and fails the run.

### 8.4 Signers

| `Signer.Type` | What signs | Settings |
|---|---|---|
| `awskms` | AWS KMS `Sign`, key spec `ML_DSA_87`, `MessageType` `EXTERNAL_MU`, over the 64-byte `mu` | `KeyId`, `Region`, `Auth` (§6.3), `PublicKey` |
| `command` | Any HSM or signing service: an argument vector that reads `mu` (64 bytes) on standard input and writes the raw 4627-byte ML-DSA-87 signature (pure, empty context) on standard output | `Command`, `PublicKey` |
| `file` | The agent, with an ML-DSA-87 seed file from `hkdfguard signer-key create` (`export --sign-key`). The seed never enters the Go process. | `SigningKeyFile` |

For `awskms` and `command`, the export is `--unsigned`. For each host the tool signs the 64 bytes of
`dek.mu`, writes the 4627-byte signature to a private temporary folder, and runs

```text
hkdfguard attach-signature --envelope <dek.envelope> --signature <sig> --out <envelope>
```

which verifies before writing. The unsigned envelope, `dek.message` and `dek.mu` are not part of the
run's output.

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
  manifest.json            hkdfguard-pipeline's own record of the export (ADR-0006 §8)
  deployment.json          the deployment descriptor (§9.2)
```

Nothing in it is secret. Files are `0644`, folders `0755`.

### 9.1 The release

Exactly the bytes `pipeline.Writer.WriteProtectedSecretFiles` or `WriteJSONSecrets` writes. The
agent can't decrypt, so the tool can't read a value back before a deployment does. The checks of
§5.3 on every value, and the tests of §15.2, stand in for that.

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
    }
  ]
}
```

- `KeyFiles` is the entry the host's application adds to its configuration. Its `Algorithm` is
  `hkdfguard.AeadAlgorithm`'s name, `Aes256Gcm` or `ChaCha20Poly1305`, the spelling every port's
  configuration files hold.
- `WrapArguments` is the host command after the program name, with `<envelope>` standing for the
  envelope file's path on the host. The deployment substitutes it. It is given so no one writes it
  by hand.
- `CreatedAt` and `ExpiresAt` come from the export's manifest. A deployment that runs `wrap`
  after `ExpiresAt` will be refused.

---

## 10. Command line

### 10.1 Commands

```text
hkdfguard-release run      --config <run file> --out <folder> [--allow-unratified-algorithm]
hkdfguard-release validate --config <run file>
hkdfguard-release version
```

- `run` does §4.
- `validate` checks the run and target files (§7) and the signer's public key, without signing in,
  reading a secret or starting any command. The hosts file's pins are checked by the agent, so by
  `run` alone, before it reads a secret.
- `version` prints the tool's version and commit.

There are no flags for anything the run file holds, so that a pipeline's behaviour is in its
reviewed files and not in its YAML.

### 10.2 Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected failure |
| 2 | Usage, run file or target file invalid, or a feature unsupported here |
| 3 | Source failure: sign-in, a missing secret, or invalid secret data |
| 4 | The agent didn't start: a key that doesn't match its pin, a hosts file it doesn't trust, or too little lockable memory |
| 5 | Encrypting, sealing or signing failed |

A run that fails writes no `deployment.json`.

### 10.3 Output

- Standard output: one JSON summary of the run (targets, envelope IDs, results, warnings), for adapters
  to read.
- Standard error: progress and diagnostics for people.
- Neither ever holds a secret value or a token.

---

## 11. Security rules

### 11.1 Where secrets may go

| Secret | Allowed to reach |
|---|---|
| A plaintext secret | The tool's own buffers, wiped after encryption, and the standard input of `hkdfguard-pipeline encrypt` |
| The DEK | The agent's memory only. It never enters the Go process. |
| A signing-key file's seed | The agent's memory only |
| An identity token or store credential | The SDK call that uses it |

Nothing in that table may reach an argument, an environment variable, a file, a log, telemetry, a
summary or the CI system's outputs.

**Secret names are not secret.** Each is an argument of `hkdfguard-pipeline encrypt`, readable by other
accounts on the runner while it runs, and is listed in `manifest.json` and the descriptor. The Go
libraries still keep names out of failure logs and traces, as they do everywhere.

### 11.2 Child processes

- Every child is started from an argument vector, never through a shell.
- Its environment is `PATH`, `HOME`, `LANG` and `TZ` from the tool's environment, and nothing
  else. In particular, no cloud, Vault or CI credential variables reach it.
- The paths of `hkdfguard-pipeline` and `hkdfguard` are absolute.

### 11.3 The process

- On Linux, at start: `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE` set to 0, so no core dump or
  same-user `ptrace` exposes memory. The agent hardens itself.
- No SDK logger can write a response body. The Google Secret Manager writer builds its own client
  and gives it a logger that discards everything, so neither a caller's logger nor
  `GOOGLE_SDK_GO_LOGGING_LEVEL=debug` reaches it; the tool does the same for any client it makes.
- Telemetry uses the existing `diagnostics` names, with no values.

### 11.4 Limits

- **Plaintext values pass through Go**, which has a moving garbage collector and no pinned memory.
  Wiping them is best effort: copies made by the TLS stack, HTTP clients and SDK decoders are out of
  reach. The DEK has no such copies.
- **Other processes of the same user can use the agent** while it runs: encrypt a value, end it, or
  export it early, though only to the pinned hosts (ADR-0006 §5). None can read the DEK.

A runner that can't be trusted with a run's plaintext secrets must not run the tool.

---

## 12. FIPS

- The values are encrypted and the DEK is sealed by the native library's code (RustCrypto), which is
  not a validated module (ADR-0004 §7). `GODEBUG=fips140=on` covers only what stays in Go: the TLS and
  request signing of the store SDKs.
- So a run can't claim FIPS-validated encryption. With `GODEBUG=fips140=on` or `only`, the tool MUST
  say so on standard error, and MUST refuse `chachapoly`, which is not FIPS-approved (exit code 2).
- A pipeline that needs values encrypted inside the Go FIPS 140-3 module uses
  `managed.PipelineDataProtector` with AES-256-GCM, whose DEK is in Go's memory (§17, question 7).

---

## 13. Distribution

- **Container image:** a distroless static, non-root image holding `hkdfguard-release`,
  `/usr/local/bin/hkdfguard-pipeline` and `/usr/bin/hkdfguard` (for `attach-signature`), the two
  native tools at one version. Signed with cosign, with provenance and an SBOM. Tagged by version,
  never only `latest`.
- **Binaries:** `hkdfguard-release` for `linux`, `amd64` and `arm64`, built with `CGO_ENABLED=0`,
  `-trimpath` and a pinned toolchain. Each release has SHA-256 checksums, GitHub artifact
  attestations (SLSA provenance), and an SBOM. `hkdfguard-pipeline` comes from the native
  repository's release, `hkdfguard-pipeline-<version>-linux-<arch>.tar.gz`.
- **Windows and macOS runners** use the image, or a Linux job. The hosts may be any platform that
  accepts envelopes.
- The image has no shell. A run whose signer `Command` needs a program uses an image built from this
  one that adds it.
- The container needs lockable memory and a private folder for the agent (§5.4): the image sets
  `XDG_RUNTIME_DIR` to a folder only its user can change.
- The tool lives in its own module, `github.com/runsecure/hkdfguard-go/cmd/hkdfguard-release`,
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

### 15.1 Without the native tools

A fake `hkdfguard-pipeline` records its arguments, environment and standard input:

- a value appears only on standard input, and no credential variable reaches any child;
- every refusal in §5.3: a value of another version or length, one over the format limit, use after
  the export or `Close`;
- a context that ends while the agent starts leaves no agent;
- a refused export can be repeated, and a manifest that isn't the export asked for is refused;
- `Close` succeeds for an agent whose lifetime ran out or that was killed;
- off Linux, `Start` is `hkdfguard.ErrUnsupported`.

For the tool: run and target file parsing, every member and every refusal in §7; `stdin-json`'s
exact-name matching, duplicates, non-strings and terminals; and a release layout that matches
committed expected files for both layouts, with the ciphertexts masked.

### 15.2 With the native tools

On Linux, with `hkdfguard-pipeline` and a test build of `hkdfguard`
(`integration/pipelineagent_linux_test.go`), for both algorithms:

- a `pipeline.Writer` given an agent writes a release, and the DEK is sealed;
- `hkdfguard wrap --dek-envelope-file` accepts the envelope, and `hkdfguard decrypt` reads each value
  under its own name and refuses it under another;
- an outside signer's envelopes are unsigned, and a host refuses them as they are;
- no agent, socket or folder is left behind.

These run where `HKDFGUARD_TEST_PIPELINE_TOOL` and `HKDFGUARD_TEST_PIPELINE_HOST_TOOL` name the two
tools, and are reported as skipped elsewhere. `scripts/check-pipeline-agent.sh` builds
both and runs the tests; CI runs it against a pinned commit of `hkdfguard-native-linux`.

### 15.3 For the tool, with the native tools

- Runs with `file`, `command` (a test signer that signs `mu`) and, when configured, `awskms` signers.
- A pin mismatch stops the run before a secret is read (exit code 4).
- `attach-signature` over a wrong signature fails (exit code 5).

### 15.4 Across operating systems

In `hkdfguard-interop-tests`, a delivery matrix of **host × algorithm × signer**:

- hosts: Linux (vTPM), Windows (TPM, 24H2 or Server 2025) and macOS 26 on Apple-silicon hardware;
- phases: enrol (once per host), seal (the tool, on Linux), open (`wrap` on each host, then every
  port's reader);
- negative rows: an envelope for another host, a replay, an older envelope after a newer one, an
  unpinned signer, a wrong service, and a macOS machine-scoped service.

A host without its hardware MUST fail the matrix, not skip: on macOS the Secure Enclave tests
skip silently where there is no enclave.

---

## 16. Relationship to the other code (non-normative)

- `managed.PipelineDataProtector` stays, for pipelines on Windows and macOS, for hosts that take no
  envelopes, and for FIPS (§12). It is not deprecated.
- The other ports' pipeline libraries are unchanged by this spec. Once this tool ships, a separate
  decision will consider retiring their store pipeline writers in favour of it, keeping each port's
  runtime readers. Nothing in this spec depends on that decision.

---

## 17. Open questions for maintainers

1. **How a reader knows a value's algorithm.** Native §13 (a marker at `enc::v<n>::`) and what the
   ports built (no marker; the algorithm belongs to the key) disagree. One decision, recorded for
   every port, ungates the tool's `chachapoly` output (§5.5).
2. **More KMS signers.** Which of Azure Key Vault, Google Cloud KMS and Vault transit can sign
   ML-DSA-87 over `mu` or the full message with an empty context, and from which versions.
3. **One DEK per run, or per host.** v1 seals one run's DEK to every host, with one release. A DEK per
   host limits a host compromise to that host's values, at the cost of an agent and a release per
   host.
4. **Run file format.** JSON avoids a dependency and matches the ports' options. Is YAML wanted
   for CI users?
5. **The program's name**, `hkdfguard-release`, if it is taken off hold (§18).
6. **Changes wanted in `hkdfguard-pipeline`:** a `version` command, so that `Start` can refuse a tool
   it doesn't know; and a way to pass a secret's name other than as an argument.
7. **FIPS.** Is encryption outside a validated module acceptable for this tool's users, or does the
   tool also need to run over `managed.PipelineDataProtector`?

---

## 18. Order of work

1. **The library** (§5): `hkdfguard.PipelineValueEncryptor`, `cryptoprovider/pipelineagent`, and the
   tests of §15.1 and §15.2. **Done.**
2. **The native tools in this repository's CI**, so that §15.2 runs there and isn't skipped.
   **Done**, against a pinned commit; to move to the release's commit once one has the tool.
3. **Files and validation** (§7, §10.1 `validate`): the run and target files with every check.
4. **Sources** (§6): the four stores through the existing writers, `stdin-json`, and identity
   tokens.
5. **A run** (§4) with the `file` signer: the release, sealing and the descriptor (§8, §9).
6. **The `command` and `awskms` signers** (§8.4).
7. **Distribution** (§13): the image and binaries, signing and provenance.
8. **The delivery matrix** (§15.4) in `hkdfguard-interop-tests`.
9. **Adapters** (§14), starting with GitHub Actions.

**Steps 3 to 9 are on hold** (decided 2026-12-29): a short Go program over `pipelineagent` does the
same job. Take them up if one ready-made tool for every CI system is wanted.
