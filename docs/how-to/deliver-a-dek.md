# Deliver a DEK from a pipeline to a host

A deployment pipeline encrypts an application's secrets under a new data encryption key (DEK).
The DEK then has to reach the host, where the native HkdfGuard library wraps it into a key file
under the service's KEK. This page shows both ways to deliver it:

- **Signed delivery** (recommended). The pipeline seals the DEK into an envelope that only the
  host can open, signed by a key the host's policy pins. No plaintext DEK travels.
- **Plaintext delivery.** The pipeline pipes the DEK straight into `hkdfguard wrap` on the host.

Use signed delivery wherever the host's native library supports it. It works the same whichever
secret store the pipeline reads: AWS Secrets Manager, Azure Key Vault, Google Secret Manager or
HashiCorp Vault.

At the end you have, on the host:

- a key file, wrapped under the service's KEK;
- the encrypted secrets, as one file per secret or one JSON file;
- the key file's entry in the application's configuration (`Version`, `Path`, `Algorithm`), written
  by the pipeline.

## Before you start

On the **host**:

- The native HkdfGuard library and `hkdfguard` tool, 0.9.4 or later.
- A KEK for the service: `sudo hkdfguard provision -sn com.company.orders`.
- An account that may run `wrap`. Under the production security model that is root or a member
  of `hkdfguard-deployers`; the library trusts only key files they write.

In the **pipeline**:

- Go, with the root module, `cryptoprovider/managed` and the `pipeline/...` module for your secret
  store (`pipeline/awssecretsmanager` below). None of them needs the native library or cgo.
- For signed delivery, the `hkdfguard` tool. Its pipeline commands (`signer-key`, `seal-dek`,
  `attach-signature`) need no policy, provider or KEK.

The examples use the service `com.company.orders`, whose application runs as the `orders` account
in the `orders` group.

## 1. Choose where the key file goes

On Linux, the native library opens a key file only beneath a folder its policy allows, the
`[key_files] roots`. By default those are `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`.
Give each service a folder of its own inside one of them:

```sh
sudo install -d -o root -g hkdfguard-deployers -m 2775 /etc/hkdfguard/keys/com.company.orders
```

A key file anywhere else fails with status -40 (an error matching `fs.ErrPermission`), both when
`wrap` writes it and when the application opens it. To keep key files elsewhere, list that folder
in the policy's `[key_files] roots`. Listing roots replaces the defaults, so list those too if you
still use them.

macOS and Windows have key file roots too. On macOS they are the policy's `KeyFileRoots`, by
default `/Library/Application Support/HkdfGuard/keys`. On Windows they are
`HKLM\Software\Policies\HkdfGuard\KeyRootPaths`, by default `%SystemDrive%\HkdfGuardKeys`. Make
that folder, as an administrator, writable by SYSTEM and Administrators only, with deployers
allowed only to create entries in it:

```powershell
New-Item -ItemType Directory -Force C:\HkdfGuardKeys\com.company.orders | Out-Null
icacls C:\HkdfGuardKeys /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" "HkdfGuardDeployers:(CI)(RX,WD,AD)"
icacls C:\HkdfGuardKeys /setowner "*S-1-5-32-544" /T
```

A folder created under `C:\` inherits `Authenticated Users: Modify`, and the Windows library
refuses (-39) a key file beneath any folder that lets an untrusted account create entries in it,
so remove the inherited permissions as above.

> **Security:** the folder, and every folder above it, must be writable only by root or a
> deployer, never by the application's account. Whoever can replace a key file chooses the key
> new data is encrypted under.

## 2. Encrypt the secrets in the pipeline

`managed.NewPipelineDataProtector` generates a new DEK in memory and encrypts every value under it.
Give it the key version the host will register the key file at, and the algorithm:

```go
import (
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/pipeline/awssecretsmanager"
)

const keyVersion = 3

protector, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), keyVersion,
	hkdfguard.AES256GCM) // or hkdfguard.ChaCha20Poly1305
if err != nil { ... }
defer protector.Close() // zeroes the DEK

cfg, err := config.LoadDefaultConfig(ctx)
if err != nil { ... }
writer, err := awssecretsmanager.New(secretsmanager.NewFromConfig(cfg), protector,
	[]string{"prod/orders#db-password", "prod/orders#api-key"}, awssecretsmanager.Options{})
if err != nil { ... }
defer writer.Close()
if err := writer.PullSecrets(ctx); err != nil { ... }
if err := writer.WriteJSONSecrets("out/secrets.json"); err != nil { ... }
```

If the store holds no value for one of the names, `PullSecrets` fails with a
`*pipeline.MissingSecretsError` naming them all, and the writer then refuses to write
(`pipeline.ErrIncomplete`): a host would otherwise start without them. Set `Options.AllowPartial` to
write the rest anyway.

Every pipeline run makes a new DEK. No exported API gives the protector one from outside, so no
DEK is ever shared by two runs.

### Name the secrets

Each name is the store's name for a secret, with `#key` after it to read one key of a JSON
secret. The file it's written as, and the name the host reads it by, is that name with each `/`
and `#` replaced by `__` (`pipeline.FileName`): `prod/orders#db-password` is
`prod__orders__db-password`. Each value is encrypted bound to that file name.

So that one file name can come from only one secret, the writer refuses a name that:

| Rule | Refused | Why: it would be the same file as |
|---|---|---|
| N1. Holds `__` | `prod__orders` | `prod/orders` or `prod#orders` |
| N2. Has `_` beside `/` or `#` | `prod_/orders`, `prod/_orders`, `prod_#key`, `prod#_key` | each other (`prod___orders`) |
| N3. Has an empty part: starts or ends with `/`, or holds `//` | `/prod`, `prod/`, `prod//orders`, `prod/#key` | `__prod`, `prod__`, ... |
| N4. Has `/` or `#` in its key | `prod#orders/key`, `prod#a#b` | `prod/orders#key`, `prod/a#b` |

A `_` anywhere else is fine: `orders_db/api_key#value_1` is `orders_db__api_key__value_1`. The
writer also refuses a name whose file name `cache/filepersecret` can't read
(`filepersecret.IsValidName`: 1 to 255 ASCII letters, digits, `-`, `_` and `.`, neither starting
nor ending with `.`, and not a Windows device name such as `CON` or `NUL`), and any two names in one
list with the same file name, ignoring case. `pipeline.New` returns the refusal, naming the rule.

One pair still makes the same file: `a/b` (the secret at the path `a/b`) and `a#b` (the key `b`
of the secret `a`) are both `a__b`. A single writer refuses the two together. If several runs or
writers write into one folder, pass `hkdfguard.ReplaceExisting(false)`:

```go
err := writer.WriteProtectedSecretFiles("out/secrets", hkdfguard.ReplaceExisting(false))
```

Then the writer writes nothing if any of its files is already in the folder, even in another
case, and fails with an error matching `fs.ErrExist` that names them, so one run can't replace
another's value. Empty the folder before writing the next release into it. The default replaces
each file in place, which suits a folder only one run writes. A tar archive from
`WriteProtectedSecretFilesTo` is unpacked by the remote `tar`, which replaces files too: unpack
into a folder just emptied, or add GNU tar's `--keep-old-files`.

Each file is written atomically, but the set isn't: a run that fails part-way leaves some files
from it beside others from the run before. If the service must see one run's files or the other's,
never a mix, write `WriteJSONSecrets` (one file, read by `cache/jsonsecretsfile`), or write into a
new folder and rename it, or switch a link to it, once the write has succeeded.

The folder must be one that only the account writing it, and administrators, can change, all the way
up; otherwise nothing is written and the call fails with an error matching
`securefile.ErrUntrusted`. On Windows, a folder made directly
under a drive's root usually lets every signed-in user modify it. Set one up first, from an elevated
prompt, naming the account the pipeline runs as (a group is refused, even one it belongs to):

```powershell
mkdir C:\HkdfGuardSecrets
icacls C:\HkdfGuardSecrets /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "BUILD01\pipeline:(OI)(CI)M"
icacls C:\HkdfGuardSecrets /setowner "*S-1-5-32-544" /T
```

> **Security:** the DEK leaves the protector only through `WriteDEK` (or `KeyBase64`), to the
> `hkdfguard` tool, as in the next steps. Never write it to a secret store, a pipeline variable, an
> artifact, a cache or a log.

The rest of this page uses one helper, which starts a command and writes the DEK to its standard
input. `WriteDEK` writes base64 of the DEK, with no line ending, from a buffer it zeroes
afterwards:

```go
import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
)

// runWithDEK runs name with arguments, writing the protector's DEK to its standard input.
func runWithDEK(ctx context.Context, protector *managed.PipelineDataProtector, name string, arguments ...string) error {
	command := exec.CommandContext(ctx, name, arguments...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	writeErr := protector.WriteDEK(ctx, stdin) // the pipe itself: never a bufio.Writer
	closeErr := stdin.Close()                  // the command sees the end of its input
	if err := command.Wait(); err != nil {
		return fmt.Errorf("%s %s: %w", name, arguments[0], err)
	}
	return errors.Join(writeErr, closeErr)
}
```

> **Security:** pass the DEK on standard input. Never pass it as a command-line argument or an
> environment variable, and never hold it in a shell variable or a Go `string`: process listings,
> shell history, CI logs and crash dumps record those, and a string can't be wiped. Give `WriteDEK`
> the pipe itself, not a `*bufio.Writer` or `bytes.Buffer`, which keep a copy of the key that
> nothing wipes.

## 3a. Deliver it signed (recommended)

### Once per service, on the host and in the pipeline

The host makes a delivery key for the service. The pipeline makes a signer, and the host's policy
pins it:

```sh
# In the pipeline: a signer key pair. Keep signer.key as you would any signing key.
hkdfguard signer-key create --private-key-out signer.key --public-key-out signer.pub

# On the host, as root: the service's delivery key. Prints its fingerprint.
sudo hkdfguard delivery-key create -sn com.company.orders --public-key-out orders.ek

# On the host: the policy line that pins the pipeline's signer for the service.
hkdfguard delivery-signer fingerprint --public-key signer.pub -sn com.company.orders
```

Add the printed line to `/etc/hkdfguard/policy.toml` under `[delivery.pinned_signers]`. Give
`orders.ek` to the pipeline, and send its fingerprint by another channel: the pipeline pins the
host by that fingerprint.

To sign with a key in a KMS or HSM instead of a file, and to rotate the delivery key or the signer,
see [Delivering a DEK in an envelope](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/usage.md#delivering-a-dek-in-an-envelope)
in the native library's documentation.

### Each run

Seal the DEK in the pipeline:

```go
err := runWithDEK(ctx, protector, "hkdfguard", "seal-dek",
	"--service-name", "com.company.orders",
	"--to", "orders.ek", "--to-fingerprint", ordersDeliveryKeyFingerprint,
	"--expires-in", "15m",
	"--dek-stdin", "--sign-key", "signer.key",
	"--out", "out/dek.envelope")
```

Then, on the host, as root or a deployer, wrap the DEK from the envelope:

```sh
sudo hkdfguard wrap -sn com.company.orders \
    -kf /etc/hkdfguard/keys/com.company.orders/v3.key \
    --dek-envelope-file /run/deploy/dek.envelope -g orders
```

The envelope is binary ciphertext. Copy it byte for byte, with any tool that carries files, or pipe
it to `--dek-envelope-stdin` over SSH. `-g orders` lets the application's group read the key file.

Keep `--expires-in` at or below the host's `max_envelope_lifetime_seconds` (one hour by default).
The host can't tell the pipeline its limit, and refuses a longer-lived envelope as
`ENVELOPE_EXPIRED`.

**Retries and clocks.** The host refuses an envelope older than the newest one it has accepted for
the service, as `ENVELOPE_REPLAYED`. That includes this case: after the host accepts an envelope
dated ahead of its clock (within the allowed skew), it refuses a correctly dated one until its own
clock passes the earlier envelope's time. The refusal says when that is. A pipeline that retries
delivery after such a refusal must wait at least that long. Keep the sealing machine's clock
right, and deliver a service's envelopes in the order they were sealed.

### Keep the DEK out of the pipeline's process (Linux)

In the steps above the DEK is in the Go process's memory, which Go can't lock or reliably wipe. On a
Linux runner, the native library's `hkdfguard-pipeline` tool (0.9.5 or later) can hold it instead: an
agent process generates the DEK in locked memory, encrypts each value Go sends it, and seals the DEK
to your hosts itself. This replaces step 2 and the sealing above. The host's side is the same.

You need:

- `hkdfguard-pipeline` on the runner. The
  [installation guide](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/installation.md)
  puts it in `/usr/local/bin`; otherwise set `Options.ToolPath`.
- 4 MiB of lockable memory (`ulimit -l`; `docker run --ulimit memlock=...`).
- `$XDG_RUNTIME_DIR`, or in `Options.AgentFolder` another folder that only this user can change, all the
  way up. Nothing beneath `/tmp` will do.
- A hosts file, committed and changed only through review, since it decides who can read the release:

  ```toml
  # deploy/hosts.toml
  [[hosts]]
  name = "orders-01"
  encapsulation_key = "orders.ek"   # relative to this file
  fingerprint = "<64 hex>"          # what delivery-key create printed on the host
  ```

```go
import "github.com/runsecure/hkdfguard-go/cryptoprovider/pipelineagent"

agent, err := pipelineagent.Start(ctx, pipelineagent.Options{
	ServiceName: "com.company.orders",
	HostsFile:   "deploy/hosts.toml",
	KeyVersion:  keyVersion,
	Algorithm:   hkdfguard.AES256GCM, // or hkdfguard.ChaCha20Poly1305
})
if err != nil { ... }
defer agent.Close() // ends the agent and wipes the DEK, if nothing was exported

writer, err := awssecretsmanager.New(secretsmanager.NewFromConfig(cfg), agent, // in the protector's place
	[]string{"prod/orders#db-password", "prod/orders#api-key"}, awssecretsmanager.Options{})
if err != nil { ... }
defer writer.Close()
if err := writer.PullSecrets(ctx); err != nil { ... }
if err := writer.WriteJSONSecrets("out/secrets.json"); err != nil { ... }

// Last: the agent ends with its one export. out/release must not exist yet.
release, err := agent.ExportSealed(ctx, "out/release", pipelineagent.SealOptions{
	ExpiresIn:      15 * time.Minute,
	SigningKeyFile: "signer.key", // or SignerPublicKeyFile, to sign with a KMS or HSM
})
if err != nil { ... }
for _, host := range release.Hosts {
	// Deliver host.EnvelopeFile and out/secrets.json to host.Name, and run hkdfguard wrap there, as above.
}
```

In step 4, take the entry's values from `agent.KeyVersion()` and `agent.Algorithm()`.

> **Security:** a secret's name is an argument of the tool's, which other accounts on the runner may be
> able to read while it runs, and `out/release/manifest.json` lists every name. Its value goes only to the
> tool's standard input.

## 3b. Deliver it in plaintext

Where the host can't take envelopes, pipe the DEK straight to `wrap` on the host. Over SSH:

```go
err := runWithDEK(ctx, protector, "ssh", "-T", "deploy@orders-host",
	"sudo", "-n", "hkdfguard", "wrap",
	"-sn", "com.company.orders",
	"-kf", "/etc/hkdfguard/keys/com.company.orders/v3.key",
	"-g", "orders", "--dek-stdin")
```

SSH encrypts the DEK in transit, but it is plaintext at both ends and in anything in between that
reads the stream. A policy can refuse plaintext delivery for a service altogether
(`require_signed_delivery`).

Either way, you can pass `--fingerprint <hex>` to `wrap` as well, with the fingerprint `provision`
printed: `wrap` then writes nothing unless the service's KEK is that one. Do so on macOS
especially.

## 4. Emit the key file's configuration

Neither the key file nor the envelope records the DEK's algorithm. The host has to be told it,
along with the key version, and the pipeline is the only thing that knows both. So have the
pipeline write the host's `KeyFiles` entry, instead of setting it by hand where the two could
drift apart. `dek.KeyFileOptions` has the field names `dek.Options` (and the .NET port's
`HkdfGuardOptions`) read:

```go
import (
	"encoding/json"
	"os"

	"github.com/runsecure/hkdfguard-go/dek"
)

entry := map[string]any{
	"HkdfGuard": map[string]any{
		"KeyFiles": []dek.KeyFileOptions{{
			Version:   protector.KeyVersion(),
			Path:      "/etc/hkdfguard/keys/com.company.orders/v3.key",
			Algorithm: protector.Algorithm().String(), // "Aes256Gcm" or "ChaCha20Poly1305"
		}},
	},
}
document, err := json.MarshalIndent(entry, "", "  ")
if err != nil { ... }
if err := os.WriteFile("out/appsettings.KeyFiles.json", document, 0o644); err != nil { ... }
```

Deploy it with the secrets and the key file, as one unit.

## 5. Read the secrets on the host

The application reads the entry into `dek.Options` and builds its ring with the native factory,
which opens the key file in the native library:

```go
import (
	"github.com/runsecure/hkdfguard-go/cache/jsonsecretsfile"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/native"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// Whoever can change this file chooses which key file and algorithm the ring uses: read it with
// the same trust rules as the secrets.
document, err := securefile.ReadTrustedFile(ctx, "/etc/orders/appsettings.KeyFiles.json",
	securefile.AdministratorsOnly(), 64*1024)
if err != nil { ... }
options, err := dek.OptionsFromJSON(document, "HkdfGuard")
if err != nil { ... }
options.ServiceName = "com.company.orders"

config, err := options.Config(native.NewFactory(native.WithLogger(logger)))
if err != nil { ... }
ring, err := dek.Build(ctx, config) // opens v3.key in the native library now
if err != nil { ... }
defer ring.Close()

secrets, err := jsonsecretsfile.New("/etc/orders/secrets.json", securefile.AdministratorsOnly(),
	ring, dek.NewDefaultFormatProvider(), jsonsecretsfile.Options{})
if err != nil { ... }
```

Then read the values from `secrets` (or from a `cache/filepersecret` cache, for one file per
secret). They decrypt through the native library: on the host, the DEK never enters the
application's memory. If the deployer that writes those files isn't root or an administrator,
name it with `securefile.NewKeyFileTrust` instead of `securefile.AdministratorsOnly()`.

## Rules to keep

- **One DEK, one algorithm.** Every consumer of a key file configures the algorithm that came with
  it. A key configured with the wrong one decrypts nothing: every value fails with an error
  matching `hkdfguard.ErrAuthenticationFailed` that names the key and the algorithm configured.
- **Rotate by adding a version.** Deploy each run's key file at a new key version. If you replace a
  version's key file in place instead, replace every value under that version in the same
  deployment: the library switches to the new DEK at its next refresh, and values the old DEK wrote
  then fail to decrypt.
- **Deliver key files and values together.** A run's values are readable only with that run's key
  file.
- **Don't let runs share a folder unguarded.** If more than one run or writer writes into one
  folder, write with `hkdfguard.ReplaceExisting(false)`, so a run can't replace another's file (see
  [Name the secrets](#name-the-secrets)).

## If something goes wrong

| You see | Cause | Fix |
|---|---|---|
| `fs.ErrPermission`, status `-40` | The key file isn't beneath a key file root of the policy | Move it into a folder under the root (Linux: `/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys`; macOS: `/Library/Application Support/HkdfGuard/keys`, or `~/.hkdfguard` with no policy installed; Windows: `%SystemDrive%\HkdfGuardKeys`), or list its folder in the policy |
| `fs.ErrPermission`, status `-39` | The key file, or a folder above it, could be replaced by another account | Make the folder writable only by root or a deployer |
| `error: the envelope was not accepted` ... `ENVELOPE_SIGNER_UNTRUSTED` | The pipeline's signer isn't pinned for this service | Add its line under `[delivery.pinned_signers]` |
| ... `ENVELOPE_EXPIRED` | The envelope outlived `--expires-in`, or `--expires-in` is longer than the host allows | Seal again, with `--expires-in` at or below the host's limit |
| ... `ENVELOPE_REPLAYED` | An envelope as new or newer was already accepted for this service | Wait until the time the message names, then seal and deliver again |
| `hkdfguard.ErrAuthenticationFailed` naming a key and an algorithm | The configured algorithm isn't the one the pipeline used, or the values and the key file come from different runs | Deploy the pipeline's `KeyFiles` entry with its key file and values |
| `*pipelineagent.ToolError` from `Start`, naming `--agent-dir` or `RLIMIT_MEMLOCK` | The agent's folder, or one above it, can be changed by others (`/tmp` always can), or too little memory can be locked | Set `AgentFolder` to a private folder; raise the limit |
| `dek.ErrInvalidFormat` from `PullSecrets`, with an agent | The value is over the 4096-character format limit, so no host could read it | Shorten it, or raise the limit in `Options.FormatProvider` and on every host |
| `fs.ErrExist` from `WriteProtectedSecretFiles` | With `ReplaceExisting(false)`, a file by one of the names is already in the folder | Empty the folder before the run, or give each run its own |

The native library's [troubleshooting guide](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/troubleshooting.md)
lists every status and envelope reason code.
