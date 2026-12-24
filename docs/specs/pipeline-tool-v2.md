# Specification: `hkdfguard-pipeline`, version 2

**Status:** Draft for review · **Date:** 2026-12-23
**Supersedes:** [pipeline-tool-v1](pipeline-tool-v1.md)
**Builds on**, in `hkdfguard-native-linux`:
[ADR-0006](../../../hkdfguard-native-linux/docs/adr/0006-pipeline-sealing-package.md) (the DEK agent;
"ADR §n" below) and
[dek-delivery-v1](../../../hkdfguard-native-linux/docs/specs/dek-delivery-v1.md) (envelopes;
"delivery §n").

The native facts here were read from `feature/PipelineEncryptAndSeal` at `0f7c7c5` (0.9.5). That
branch is not released, and ADR-0006 is still marked Proposed.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

---

## 1. Purpose and scope

`hkdfguard-pipeline` is a Go program, shipped as a small container image, that:

1. reads an application's secrets from a secret store;
2. has the native agent encrypt each one under a new DEK;
3. gets the DEK to `hkdfguard wrap`: directly, as a sealed envelope, or as a plaintext file.

It runs in two places:

- **As a Kubernetes sidecar**, beside the application (`serve`, §5). This is the main use.
- **As a one-shot job** in CI, for hosts outside the cluster (`run`, §6).

Out of scope: copying files to hosts; Windows and macOS (the agent is Linux only, ADR §12); refreshing
secrets in a running pod (§5.5); and any change to the envelope or value formats.

### 1.1 Names

| Name | What it is | Path in the image |
|---|---|---|
| **Pipeline** | `hkdfguard-pipeline`, the Go program this spec defines | `/usr/bin/hkdfguard-pipeline` |
| **Agent** | The native Rust program that holds the DEK | `/usr/libexec/hkdfguard/hkdfguard-pipeline-agent` |
| **Host CLI** | `hkdfguard`, for `wrap` and `attach-signature` | `/usr/bin/hkdfguard` |

The native build also calls its binary `hkdfguard-pipeline`. The image installs it under the name
above. That works unchanged, because the agent restarts itself by its own path, not by name. Outside the
image the two would collide (N1).

## 2. Decisions

**D1. The DEK never enters Go.** The agent generates it in locked memory, encrypts with it, and
exports it. The Go program never reads it, in any mode.

**D2. Go drives the agent through its CLI.** The agent's socket protocol is internal and unversioned.
The CLI is the interface ADR-0006 defines. The cost is one short process per secret.

**D3. One run, one DEK, one service, one export mode.** The agent fixes sealed or plaintext when it
starts, and never exports in plaintext a DEK it has sealed.

**D4. In a pod, the DEK goes from the agent to `wrap` through a pipe.** It is never written to a
file, even one in memory.

**D5. Each pod has its own DEK.** Every pod reads the store and makes its own DEK, so no DEK is shared
between replicas or outlives its pod. §5.4 gives the consequence for applications.

**D6. The DEK is never written to the container's standard output.** Kubernetes and Docker store it on
disk.

**D7. Both algorithms are available with no opt-in.** `aesgcm256` is the default, and `chachapoly`
needs no extra flag. The algorithm belongs to the key, not the value, so the output always reports it.

**D8. The image holds only what a run needs** (§8): three binaries, CA certificates, and the Ubuntu
libraries they link. It has no shell or package manager.

## 3. One run

```text
check files and environment ─► sign in to the store
  ─► agent start                   (generates the DEK)
  ─► per value: fetch ─► agent encrypt --value-stdin ─► wipe plaintext
  ─► write the release into staging
  ─► agent export                  (seals or exports, wipes the DEK, ends)
  ─► wrap │ sign envelopes │ nothing more, by mode
  ─► publish, with deployment.json last
```

### 3.1 Starting the agent

- The pipeline MUST make every check it can before `start`: its files, every host key against its pin,
  the output paths, the work folder, and an `RLIMIT_MEMLOCK` of at least 4 MiB. The agent's CLI exits 1
  for every failure, so checking first is what allows distinct exit codes (§7.4).
- It writes the agent's `hosts.toml` and key copies into its own work folder. The agent accepts
  only a hosts file owned by root or its own user, which a mounted checkout often isn't.
- `--ttl` is the run's `Timeout`: default 15 minutes, 1 minute to 1 hour.

### 3.2 Encrypting

- A value goes to `encrypt` on standard input, never as an argument or in the environment.
- `--secret-name` is `pipeline.FileName(name)`, `--purpose` is `configuration`, and `--key-version`
  and `--algorithm` are the run's. The associated data is then the same bytes as
  `hkdfguard.ConfigurationAAD`, so every port's reader opens the value.
- The existing store writers are reused. They require a full `hkdfguard.PipelineDataProtector`, whose
  `Decrypt`, `KeyBase64` and `WriteDEK` the agent can't provide. They call only `Encrypt`, so the
  root module gains:

  ```go
  // SecretEncryptor encrypts one value bound to secretIdentifier.
  type SecretEncryptor interface {
  	Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error)
  }
  ```

  `PipelineDataProtector` embeds it, and `pipeline.New` and the four stores' `New` accept it. Code that
  calls them with a protector compiles unchanged.
- A returned value MUST be exactly `enc::v<KeyVersion>::` and strict base64 of `len(plaintext) + 28`
  bytes. This catches a broken pipe or a wrong binary, not a value that won't decrypt. The agent has no
  decrypt, so the end-to-end tests cover that (§10).

### 3.3 Failure and signals

- On any failure or `SIGTERM` before the export, the pipeline runs `stop`, which wipes the DEK, and
  removes what it staged.
- After the export the agent has gone. A later failure means a new run with a new DEK. The pipeline
  removes everything it wrote, including a plaintext DEK file.

## 4. Export modes

| `Export.Mode` | What happens to the DEK | Commands |
|---|---|---|
| `wrap` | Piped from the agent to `hkdfguard wrap --dek-stdin` in the same container | `serve` |
| `sealed` | One signed ML-KEM-1024 envelope per pinned host | `run` |
| `plaintext` | A `0600` file, for a legacy host's `wrap --dek-stdin` | `run` |

There is no default. A command given another command's mode exits 2.

`serve` has no sealed mode. A sealed DEK needs a long-lived delivery key whose fingerprint is pinned in
advance, and replay state on persistent storage (delivery §5). A pod has neither, and inside one pod
an envelope would protect the DEK only from the pod itself.

## 5. The sidecar

### 5.1 Shape

```text
pod
 ├─ init     prepare    makes private folders in a memory-backed emptyDir, then exits
 ├─ sidecar  serve      fetch ─► encrypt ─► wrap ─► publish ─► ready ─► idle
 └─ app      starts once the sidecar is ready; reads its key file and values, read-only
```

It is a native sidecar: an init container with `restartPolicy: Always`, stable since Kubernetes 1.33.
Its startup probe holds back the application until the files are complete.

### 5.2 Volumes

The library refuses any folder that others can write, at every level above a file. An `emptyDir`'s
root is `1777` (memory) or `0777` (disk). `wrap` won't write a key file there, the agent won't put
its socket there, and the Go readers refuse files there even when it is mounted read-only.

So `prepare` creates private folders inside the volume, and every container mounts those with `subPath`,
never the root. The native repository's Vault sidecar tests use the same pattern.

| Folder | Mode | Sidecar | Application |
|---|---|---|---|
| `work` | `0700` | `/run/hkdfguard`, read-write | not mounted |
| `keys` | `0755` | `/var/lib/hkdfguard/keys/<service>`, read-write | the same path, read-only |
| `release` | `0755` | `/release`, read-write | read-only |

`prepare` runs as the sidecar's user. It MUST refuse a folder that already exists with another owner or
a wider mode, and MUST accept its own from an earlier start.

### 5.3 `serve`

1. If `/release/deployment.json` and the key file it names exist, a previous start finished. Go to
   step 5. The new process MUST NOT make another DEK, because the application may be using the first.
2. Otherwise remove any partial output. The application can't have started, since the probe hasn't
   passed.
3. Do §3, joining `export --plain-dek-stdout` to `hkdfguard wrap --dek-stdin` with one OS pipe. The
   pipeline gives each child its end and closes its own copies, so it never reads the DEK. If either
   child fails, the run fails.
4. Publish the values, then `deployment.json` by rename. That file marks the set complete.
5. Replace itself with `hkdfguard-pipeline idle` through `execve`. This discards the memory that held
   secrets and store credentials. `idle` answers the probe and exits 0 on `SIGTERM`.

On failure `serve` exits non-zero, and Kubernetes restarts it with backoff. The application stays
blocked, so it never starts with missing or partial secrets.

`hkdfguard-pipeline ready` is the probe: it exits 0 once step 4 is done.

### 5.4 What the application must know

- **Its values die with the pod.** The DEK is new in every pod (D5). An application MUST NOT use this
  key to encrypt anything that outlives the pod or that another replica reads. That needs a separate
  key file, delivered some other way.
- **`KeyVersion` can be constant**, since no value from another DEK is ever present. The key ring
  configuration is therefore static and can live in the image or a ConfigMap.
- **The store must be reachable to start a pod**, though not to keep one running.

### 5.5 Changing a secret

A new secret value takes effect in new pods, through a rollout. `serve` doesn't watch the store. Live
refresh would need the application's key ring to pick up a new version at runtime, and is left for a
later version.

### 5.6 The KEK and the policy

`wrap` needs the service's KEK, so the sidecar mounts the same KEK Secret as the application, with
the external-secret provider. The KEK SHOULD be pinned by fingerprint. The policy comes from a ConfigMap
through a `projected` volume, because a plain ConfigMap volume is `0777` and refused.

This gives the sidecar the KEK. It already sees every secret in plaintext, so what it gains is the
ability to open the service's other key files.

If the proposed KMS provider (ADR-0007) is accepted, its broker would remove the KEK Secret from the pod.
Nothing here depends on it.

### 5.7 Users and trust

The sidecar and the application SHOULD run as different users, so the application can't replace its own
key file or values:

- The sidecar runs as uid 65532, whose primary group is `hkdfguard-deployers`. Under the production
  security model the library trusts key files only from root or a deployer.
- It looks that up in the **application image's** `/etc/passwd` and `/etc/group`. That image MUST
  have the same user and group entries.
- `Wrap.Group` is the application's group, so it can read the `0640` key file. The sidecar needs that
  group in `supplementalGroups` to assign it.
- The application's reader trusts uid 65532, through
  `securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{UnixUserIDs: []uint32{65532}})`.

The simpler alternative is one shared user and `security_model = "developer"`, at the cost of that
separation.

### 5.8 Memory locking

The agent needs an `RLIMIT_MEMLOCK` of 4 MiB and has no unlocked mode. A pod can't set ulimits, so the
limit comes from the node's container runtime. Below 4 MiB, `serve` exits 6 and names the limit.

Granting `CAP_IPC_LOCK` is not a remedy. The agent reads only the limit (N3), and Kubernetes doesn't
make an added capability effective for a non-root process. Such a node needs its runtime's limit
raised.

### 5.9 Example pod

Not yet run on a cluster.

```yaml
spec:
  serviceAccountName: orders
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    fsGroup: 10001                       # lets both containers read the KEK Secret
    supplementalGroups: [10001]
    seccompProfile: { type: RuntimeDefault }
  initContainers:
    - name: prepare
      image: ghcr.io/runsecure/hkdfguard-pipeline@sha256:<digest>
      args: [prepare, --root, /shared]
      securityContext: &locked
        runAsUser: 65532
        runAsGroup: 65532
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: shared, mountPath: /shared }
    - name: hkdfguard-pipeline
      image: ghcr.io/runsecure/hkdfguard-pipeline@sha256:<digest>
      restartPolicy: Always
      args: [serve, --config, /config/run.json]
      securityContext: *locked
      startupProbe:
        exec: { command: [/usr/bin/hkdfguard-pipeline, ready] }
        periodSeconds: 2
        failureThreshold: 60
      volumeMounts:
        - { name: shared, subPath: work, mountPath: /run/hkdfguard }
        - { name: shared, subPath: keys, mountPath: /var/lib/hkdfguard/keys/com.company.orders }
        - { name: shared, subPath: release, mountPath: /release }
        - { name: config, mountPath: /config, readOnly: true }
        - { name: policy, mountPath: /etc/hkdfguard, readOnly: true }
        - { name: kek, mountPath: /var/run/secrets/hkdfguard, readOnly: true }
        - { name: store-token, mountPath: /var/run/secrets/store, readOnly: true }
  containers:
    - name: orders
      image: registry.example.com/orders@sha256:<digest>
      securityContext: { runAsUser: 10001, runAsGroup: 10001, allowPrivilegeEscalation: false }
      volumeMounts:
        - { name: shared, subPath: keys, mountPath: /var/lib/hkdfguard/keys/com.company.orders, readOnly: true }
        - { name: shared, subPath: release, mountPath: /release, readOnly: true }
        - { name: policy, mountPath: /etc/hkdfguard, readOnly: true }
        - { name: kek, mountPath: /var/run/secrets/hkdfguard, readOnly: true }
  volumes:
    - { name: shared, emptyDir: { medium: Memory, sizeLimit: 16Mi } }
    - { name: config, configMap: { name: orders-pipeline } }
    - { name: policy, projected: { sources: [{ configMap: { name: hkdfguard-policy } }] } }
    - { name: kek, secret: { secretName: orders-kek, defaultMode: 0400 } }
    - name: store-token
      projected:
        sources:
          - serviceAccountToken: { path: token, audience: sts.amazonaws.com, expirationSeconds: 600 }
```

Only the sidecar mounts the store token, so the application has no credential for the store.

## 6. The one-shot job

`run` does §3 once and exits. The agent dies with its container, so the whole job MUST be one
`docker run`, not one per step.

```sh
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user "$(id -u):$(id -g)" --ulimit memlock=8388608:8388608 \
    --tmpfs "/run/hkdfguard:mode=0700,uid=$(id -u),gid=$(id -g)" \
    -v "$PWD/deploy:/config:ro" -v "$PWD/out:/out" \
    "ghcr.io/runsecure/hkdfguard-pipeline@sha256:<digest>" \
    run --config /config/run.json --out /out/release-4
```

The caller's own uid lets it read the output, and lets the agent accept a mounted signing key, which
must belong to root or the agent's user. The `tmpfs` mode is required: Docker's default is `1777`.

**Sealed.** The pipeline checks each host's 1568-byte key against its pinned SHA-256, then exports one
envelope per target. On the host, before it expires:

```sh
hkdfguard wrap -sn com.company.orders -kf /etc/hkdfguard/keys/com.company.orders/v4.key \
    --dek-envelope-file orders-01.envelope
```

A host refuses an envelope older than the newest it has accepted for that service, so deliver a
service's releases in the order they were made.

**Plaintext.** `--dek-out <file>` is required. The file MUST be outside `--out`, so uploading the
output can't upload the DEK. The pipeline warns when it isn't on `tmpfs`. Pipe it to
`wrap --dek-stdin` on the host, then delete it. A host that requires signed delivery refuses it.

**Signers**, for sealed mode:

| `Signer.Type` | What signs |
|---|---|
| `awskms` | AWS KMS `Sign`, an `ML_DSA_87` key, `EXTERNAL_MU` over the 64-byte `mu` |
| `command` | Any HSM or service: an argument vector reading `mu` on standard input and writing the raw 4627-byte signature |
| `file` | The agent, from an ML-DSA-87 seed file. For development: the key exists as a file. |

For the first two, the agent exports unsigned envelopes and `hkdfguard attach-signature` verifies and
completes each. A signer key MUST sign delivery envelopes and nothing else.

## 7. Interface

### 7.1 Commands

```text
hkdfguard-pipeline prepare  --root <dir>
hkdfguard-pipeline serve    --config <file>
hkdfguard-pipeline ready
hkdfguard-pipeline run      --config <file> --out <dir> [--dek-out <file>]
hkdfguard-pipeline validate --config <file>
hkdfguard-pipeline version
```

`idle` is internal. `validate` signs in to nothing and starts no agent.

### 7.2 The run file

JSON, with PascalCase members. Unknown and duplicate members are refused.

```json
{
  "Version": 2,
  "ServiceName": "com.company.orders",
  "KeyVersion": 1,
  "Algorithm": "aesgcm256",
  "Timeout": "15m",
  "Source": {
    "Type": "awssecretsmanager",
    "Region": "us-east-1",
    "Auth": {
      "Method": "web-identity",
      "RoleArn": "arn:aws:iam::111122223333:role/orders",
      "IdentityToken": { "From": "file", "Path": "/var/run/secrets/store/token" }
    }
  },
  "Secrets": [ "prod/orders#db-password", "prod/orders#api-key" ],
  "Output": { "Layout": "json" },
  "Export": {
    "Mode": "wrap",
    "Wrap": {
      "KeyFilePath": "/var/lib/hkdfguard/keys/com.company.orders/v1.key",
      "Group": "10001"
    }
  }
}
```

For `sealed`, `Export` holds `ExpiresIn` (60 s to 24 h), `Targets` and `Signer` instead of `Wrap`. For
`plaintext` it holds only `Mode`. `Output.Layout` is `files` or `json`, as `cache/filepersecret` and
`cache/jsonsecretsfile` read them.

**Sources** are `awssecretsmanager`, `azurekeyvault`, `googlesecretmanager` and `hashicorpvault`. Secret
names follow `pipeline.Writer`'s rules.

| `Auth.Method` | Stores | Signs in with |
|---|---|---|
| `default` | AWS, Azure, Google | The SDK's own chain, including each cloud's pod identity |
| `web-identity` | AWS | An identity token and `RoleArn` |
| `federated` | Azure | An identity token, `TenantId` and `ClientId` |
| `workload-identity` | Google | An identity token and `Audience`, then `ServiceAccount` if set |
| `jwt` | Vault | An identity token, `Mount` and `Role` |
| `token` | Vault | `VAULT_TOKEN` |

`IdentityToken.From` is `file` (a projected ServiceAccount token), `env`, or `github-actions`. The run
file MUST NOT hold a credential.

### 7.3 The target file

For sealed mode. It decides who can open the DEK, so it belongs in the repository and changes only
through review.

```json
{
  "Version": 2,
  "Targets": [
    {
      "Name": "orders-01",
      "ServiceName": "com.company.orders",
      "DeliveryKeyFingerprint": "<64 hex>",
      "EncapsulationKey": "keys/orders-01.ek",
      "MaxEnvelopeLifetimeSeconds": 3600,
      "KeyFilePath": "/etc/hkdfguard/keys/com.company.orders/v4.key"
    }
  ]
}
```

There are 1 to 256 targets, with unique names of 1 to 64 of `A-Z a-z 0-9 . _ -`. Each `ServiceName`
MUST equal the run's, and `ExpiresIn` MUST NOT exceed any target's `MaxEnvelopeLifetimeSeconds`.

### 7.4 Output and exit codes

```text
release/secrets.json | release/secrets/<name>   encrypted values
envelopes/<target>.envelope                     sealed mode only
manifest.json                                   the agent's record, unchanged
deployment.json                                 per key file: Version, Path, Algorithm
```

In `serve`, the same files are written directly under `/release`. None is secret, and all are `0644`.
`deployment.json` spells `Algorithm` as `dek.KeyFileOptions` reads it: `Aes256Gcm` or
`ChaCha20Poly1305`.

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected failure |
| 2 | Usage, or an invalid run or target file |
| 3 | The source failed: sign-in, a missing secret, or invalid data |
| 4 | A target's key doesn't match its pin |
| 5 | Encrypting, wrapping, sealing or signing failed |
| 6 | The environment can't hold a DEK safely: memory lock limit or folder permissions |

Standard output holds one JSON summary and standard error holds progress. Neither holds a secret.

## 8. The image

### 8.1 Contents

The final stage is `FROM scratch`, filled with chisel slices of Ubuntu 26.04 LTS:

| Slice | Why |
|---|---|
| `libc6_libs`, `libgcc-s1_libs` | The native binaries link them |
| `ca-certificates_data` | TLS to secret stores |
| `base-files_release-info`, `base-files_chisel` | Let scanners identify the release and packages |

26.04 rather than 24.04: its `libc6` package is 5.8 MB installed against 13.4 MB, and its standard
maintenance runs to 2031.

| Part (amd64) | Uncompressed | Basis |
|---|---|---|
| Ubuntu slices | 5.7 MB (2.7 MB gzipped) | Measured, chisel 1.5.1 |
| Pipeline | 19.5 MB | Measured on a stub linking the four store modules. Sign-in and KMS code will add to it. |
| Agent and host CLI | not measured | Step 1 of §11 |

Go, not Ubuntu, is most of the image, because it links four cloud SDKs. One image per store would save
more than any change of base.

- Go is built with `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`. The Rust release profile already uses LTO
  and strips.
- Packers such as UPX MUST NOT be used. They hide the binary from scanners, stop the shipped file
  matching its attested hash, and unpack code into writable memory.
- CI fails when the image grows past a budget, set from the first real build.

### 8.2 Dockerfile sketch

Not yet built. Digests are placeholders.

```dockerfile
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:<digest> AS pipeline
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN cd cmd/hkdfguard-pipeline && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/hkdfguard-pipeline .

FROM --platform=$BUILDPLATFORM ubuntu:26.04@sha256:<digest> AS rootfs
ARG TARGETARCH
# Named build contexts, each verified before the build: a pinned chisel, a pinned commit of
# chisel-releases, and the attested native release binaries.
COPY --from=chisel /chisel /usr/bin/chisel
COPY --from=chisel-releases / /chisel-releases/
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && mkdir /rootfs \
 && chisel cut --release /chisel-releases --arch "$TARGETARCH" --root /rootfs \
      base-files_release-info base-files_chisel ca-certificates_data \
      libc6_libs libgcc-s1_libs \
 && install -d -m 0755 /rootfs/usr/bin /rootfs/usr/libexec/hkdfguard \
 && printf 'root:x:0:0::/:/none\nhkdfguard-pipeline:x:65532:65532::/:/none\n' > /rootfs/etc/passwd \
 && printf 'root:x:0:\nhkdfguard-deployers:x:65532:\n' > /rootfs/etc/group
COPY --from=native /${TARGETARCH}/hkdfguard /rootfs/usr/bin/
COPY --from=native /${TARGETARCH}/hkdfguard-pipeline \
     /rootfs/usr/libexec/hkdfguard/hkdfguard-pipeline-agent
COPY --from=pipeline /out/hkdfguard-pipeline /rootfs/usr/bin/

FROM scratch
COPY --from=rootfs /rootfs/ /
ENV TMPDIR=/run/hkdfguard
USER 65532:65532
ENTRYPOINT ["/usr/bin/hkdfguard-pipeline"]
```

The host CLI is built with its default features: no TPM or PKCS#11 libraries.

### 8.3 Supply chain

- Built for `linux/amd64` and `linux/arm64`, tagged by version, never pushed over, signed with cosign,
  and published with provenance and an SBOM.
- Native binaries come only from a `hkdfguard-native-linux` release whose attestation verifies against
  its release workflow and tag.
- Ubuntu packages come from the live archive, so two builds can differ. The chisel manifest records
  what each contains. A scheduled rebuild picks up security updates as a new patch version.

## 9. Security

| Secret | May reach |
|---|---|
| DEK | The agent and its `export` client; `wrap`, through the pipe; in plaintext mode, the `--dek-out` file |
| A secret's plaintext | The pipeline's buffers, the `encrypt` client, the agent |
| A store credential or identity token | The SDK call that uses it |
| KEK | `hkdfguard wrap` and the application |

- Children get an argument vector, no shell, and an empty environment.
- The pipeline sets `PR_SET_DUMPABLE` and `RLIMIT_CORE` to 0 at start.
- The pod MUST NOT set `shareProcessNamespace`, which would let containers see each other's processes.

**What this doesn't protect:**

- Plaintext secrets pass through Go memory, TLS and the SDKs, where wiping is best effort. In a pod,
  `idle` then discards that memory (§5.3).
- Whoever controls the node, or can `exec` into the pod, can read all of it.
- With the external-secret provider, the KEK is a Kubernetes Secret, so the key file is only as safe as
  that Secret.
- The agent uses RustCrypto, which is not a FIPS 140 validated module.

## 10. Tests

- **Unit, with fake children:** arguments, environment and standard input of every call; no secret
  outside standard input; `stop` on every failure before the export; malformed values refused; every
  exit code; `serve` resuming a finished release and clearing a partial one.
- **End to end, with the real binaries:** a fake store, then `wrap` and `decrypt`, comparing every value
  byte for byte, in all three modes and both algorithms.
- **Kubernetes**, extending the native repository's `docker/k8s` approach:
  - §5.9's pod, with the application reading a value through `cache/jsonsecretsfile` and the native ring;
  - the application blocked while the store is down, then starting once it returns;
  - the sidecar killed before and after publishing: a new DEK only in the first case;
  - `emptyDir` roots mounted directly, a low memory-lock limit, and an application image without the
    deployer entries, each refused with a clear message.
- **Image:** the flags in §6 on both architectures; no shell; every file on an allow-list; size budget.
- **Leaks:** the DEK's base64 is in no container log and no file but `--dek-out`.

## 11. Order of work

**Needed from `hkdfguard-native-linux`:**

- **N1.** Release the agent for both architectures with attestations. No release workflow step
  publishes it yet (ADR-0006 step 3.4). Its binary SHOULD be renamed `hkdfguard-pipeline-agent`, since
  the Go program now has the name.
- **N2.** A `version` command, so the pipeline can refuse a mismatched agent.
- **N3.** Correct the memory-lock error, which suggests `CAP_IPC_LOCK` although the check ignores it.

**Here:**

1. **Prove the pod.** Build the native binaries, assemble §8.2 with a stub, and run §5.9's sequence by
   hand on a local cluster: `prepare`, `start`, `encrypt`, `export` piped to `wrap`, then a read by the
   application as another user. This tests the riskiest assumptions (§5.2, §5.7, §5.8) and settles the
   size budget.
2. `SecretEncryptor` (§3.2), with no change in behaviour.
3. The run file and `validate`.
4. The agent driver, then `prepare`, `serve`, `ready` and `idle` with one store.
5. The other stores and identity-token sign-in.
6. `run`: plaintext, then sealed with `file`, `command` and `awskms` signers.
7. The image release workflow, then CI adapters. An adapter only maps a CI system's inputs to
   `--config` and `--out` and passes an identity token.

Steps 1 to 6 can use binaries built from the native branch. Step 7 needs N1.

## 12. Open questions

1. **Is a DEK per pod acceptable (D5)?** It fails for an application that encrypts data other pods or
   later pods must read with this key.
2. **Which security model will pods use?** §5.7 recommends production with separate users, which needs
   two lines in each application image's `/etc/passwd` and `/etc/group`.
3. **One image for all stores, or one per store?** This draft has one.
