# HkdfGuard documentation (Go)

Pick the page for what you're doing.

**New to HkdfGuard:** start with [Getting started](getting-started.md). It takes one machine, a
Windows PC or an Apple-silicon Mac, from nothing to encrypting and decrypting with a key the
platform protects (TPM or Secure Enclave), then to a durable key file.

**Running HkdfGuard in production** (installing, provisioning, creating key files): see the
[`hkdfguard` tool reference](reference/cli.md).

**Getting a pipeline's key to a host** (from any secret store, signed or in plaintext): see
[Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md).

**Opening a certificate file whose key is password-protected** (Linux): see
[Protect a certificate's password](how-to/protect-a-certificate-password.md).

**Reading secrets from a secret store** - AWS Secrets Manager, Azure Key Vault, Google Cloud Secret
Manager or HashiCorp Vault - into an encrypted in-memory cache: see the *Cache ... secrets* pages
below.

**Filling `${name}` items in a template** - a connection string, a configuration file - with
secrets from those caches: see
[Resolve configuration templates from protected caches](how-to/resolve-configuration-templates.md).

**What changed in this release:** see the [release notes](release-notes.md) - the breaking
changes, what a host needs (native library 0.9.4 or later), and the security fixes.

**Porting from the .NET libraries:** the same pages exist in `hkdfguard-dotnet/docs`, with the
same structure. Everything a value or a key file is made of - the `enc::v<version>::<base64>`
format, the AES-256-GCM and ChaCha20-Poly1305 values, the purpose and name binding, the native key
files - is byte-identical between the ports, so one deployment serves both.

## Map

| Kind | Page | Status |
|---|---|---|
| Tutorial | [Getting started](getting-started.md) | Draft |
| How-to | Provision a service on each platform | Planned (the test-host scripts under `native/scripts` show each platform's steps) |
| How-to | [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) | Draft |
| How-to | [Protect a certificate's password](how-to/protect-a-certificate-password.md) | Draft |
| How-to | [Cache AWS Secrets Manager secrets](how-to/use-aws-secrets-manager-cache.md) | Draft |
| How-to | [Cache Azure Key Vault secrets](how-to/use-azure-key-vault-secret-cache.md) | Draft |
| How-to | [Cache Google Cloud Secret Manager secrets](how-to/use-google-secret-manager-cache.md) | Draft |
| How-to | [Cache HashiCorp Vault secrets](how-to/use-hashicorp-vault-secret-cache.md) | Draft |
| How-to | [Resolve configuration templates from protected caches](how-to/resolve-configuration-templates.md) | Draft |
| How-to | Rotate keys | Planned (see the README's *Key rotation* section for now) |
| How-to | Load settings from an `appsettings.json` shared with the .NET port | Planned (see `dek.OptionsFromJSON` in the README) |
| How-to | Troubleshoot | Planned (see [If something goes wrong](getting-started.md#if-something-goes-wrong)) |
| Reference | [`hkdfguard` tool](reference/cli.md) | Draft (Windows complete; 0.9.4 commands from Linux; macOS pending) |
| Reference | Native status codes | Draft (in the [`hkdfguard` reference](reference/cli.md#status-codes); full list in `native/status.go`) |
| Reference | `dek.Options` / configuration schema | Planned |
| Specification | [The release tool over `hkdfguard-pipeline`](specs/pipeline-tool-v1.md) | Draft for review (its library, `cryptoprovider/pipelineagent`, is built; the program is on hold) |
| Reference | API | [pkg.go.dev](https://pkg.go.dev/github.com/runsecure/hkdfguard-go), generated from the doc comments |
| Explanation | Key hierarchy: KEK, wrapped DEK, native sessions, algorithms | Planned (see the README's *Key concepts*) |
| Explanation | Threat model and fail-closed behavior | Planned |
| Explanation | How the native library is verified before loading | Planned (see the package comment of `native`) |
| Release notes | [Release notes](release-notes.md): what changed, and what a host needs | Draft |

## Conventions

- Every code sample in these pages compiles against the current source. When you change one,
  build it before committing.
- Facts about the `hkdfguard` tool come from its own `--help` output and observed behavior.
  Anything not yet confirmed is marked **TODO (maintainer)**; search for that string before
  publishing.
- Security rules are stated as rules, at the step where they apply, in a block that starts with
  **Security:**.
