# Azure Key Vault wrapped-DEK envelope: signing-key version trust and a v2 format

Status: proposal, not implemented. Applies to the Azure Key Vault key wrapper in all five ports
(.NET, Java, Python, Node, Go), which share one envelope format byte for byte.

## Summary

- The v1 envelope records which signing-key version signed it, and that record is not covered by
  the signature. A reader verifies under whatever version the file names.
- The fix that matters is an **accept-list of signing-key versions** on the reader. Go has it
  (`Options.SigningKeyVersions`). The other four ports should add the same option. It needs no
  format change.
- A v2 envelope that signs the version and the key names is worth doing only as tidy-up. It does
  **not** stop the attack below on its own. This note specifies it so the ports can adopt it
  together if they choose to.

## The problem

The v1 layout:

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | magic `HGKV` |
| 4 | 1 | format version, `1` |
| 5 | 16 | wrapping-key version |
| 21 | 2 | `n`, length of the RSA-OAEP-256 ciphertext (big-endian) |
| 23 | `n` | the wrapped DEK |
| 23+`n` | 16 | signing-key version |
| 39+`n` | 64 | ES256 signature, `r \|\| s` |

The signature covers `domain || len(context) || context || bytes[0 : 23+n]`, where `domain` is
`"HkdfGuard-AzureKeyVault-wrap-v1\0"`. The signing-key version at `23+n` is outside it.

The two-key design exists so that only principals allowed to `sign` can make a key file the
application accepts. This attack gets around that:

1. The attacker can write the key file, and can add a version to the signing key (for example
   with `import`), but is not allowed to `sign`.
2. They import a version whose private key they hold, sign an envelope around a DEK they know
   on their own machine, and write that version into the file.
3. The reader asks Key Vault to verify under the version the file names. It verifies.

Two consequences follow from the same cause:

- A reader configured with a versioned signing-key identifier still verifies under any version
  the file names.
- Rotating away from a suspect signing-key version revokes nothing unless that version is also
  disabled in Key Vault.

## Why signing the version is not the fix

In step 2 the attacker builds the whole envelope. If the version were inside the signed bytes,
they would include it and sign. The signature would still verify under their imported version.

What stops the attack is the reader deciding which versions it trusts, before it calls Key Vault.

## Recommendation 1: accept-list on the reader (all ports, no format change)

Add an option listing the signing-key versions `Unwrap` accepts. Go's behaviour, to be matched:

| Signing-key identifier | Accept-list | Versions accepted |
|---|---|---|
| names a version | empty | that version only |
| names a version | set | that version and the listed ones |
| no version | set | the listed ones only |
| no version | empty | any version (v1 behaviour, unchanged) |

- A file naming any other version is refused before any Key Vault call.
- Each listed version must be 32 hex digits; compare ignoring case.
- Moving the identifier to a new version while old key files are still in use means listing the
  old version until those files are re-wrapped.

The last row is the residual risk: a deployment that configures neither keeps today's exposure.
Each port's guide should tell operators to pin, and to deny `import`, `create` and `rotate` on
the signing key to everything but its administrators.

**Open question:** should a later major version refuse to start when neither a versioned
identifier nor an accept-list is given? That closes the last row and breaks existing
configurations.

## Recommendation 2 (optional): v2 envelope

What it buys:

- The signing-key version can no longer be altered without breaking the signature. Today that
  only causes a failed verify, so this is hygiene.
- An envelope is bound to the vault and both key names. Today a file made for one wrapping key
  already fails to unwrap under another, and the context separates applications, so this is
  defence in depth for deployments that share a signing key and set no context.

What it costs: every port must read v2 before any port writes it, and writers need the signing
version before they sign (see below).

### Layout

The bytes are the same as v1 except the format version is `2`. No field is added, so an
envelope is the same size and still fits `MaxWrappedKeyBytes` (512) with a 3072-bit RSA key.

### Signed data

```
domain2 || lp(context) || lp(vault) || lp(wrapName) || lp(signName) || bytes[0 : 39+n]
```

- `domain2` is `"HkdfGuard-AzureKeyVault-wrap-v2\0"`.
- `lp(x)` is a 2-byte big-endian length followed by the UTF-8 bytes of `x`.
- `vault` is the vault host name from the wrapping-key identifier, lower-cased (ASCII), with no
  scheme, port or path: `myvault.vault.azure.net`.
- `wrapName` and `signName` are the key names, lower-cased (ASCII). Key Vault key names are
  case-insensitive.
- `bytes[0 : 39+n]` is everything before the signature, so it now includes the signing-key
  version.
- If the two keys are in different vaults, `vault` is the wrapping key's. **Open question:**
  whether to add `lp(signVault)` as well; it only matters if ports allow two vaults.

### Writing v2

The signing-key version is inside the signed bytes, so the writer must know it before it signs.
Key Vault's `sign` reports the version only in its response. Options, in order of preference:

1. **Versioned identifier.** If the signing-key identifier names a version, use it.
2. **Learn it once.** Otherwise call `sign` once with no version over
   `SHA-256("HkdfGuard-AzureKeyVault-version-probe-v2\0")`, read the version from the response's
   key identifier, cache it, and sign every envelope with that explicit version. The probe
   signature is discarded. This needs no `get` permission, which the wrapper never asks for.
   Refresh the cached version when an explicit-version `sign` fails because the version was
   disabled.

### Reading v2

1. Parse; accept format version `1` or `2`.
2. Apply the accept-list from recommendation 1 to the recorded signing-key version.
3. Build the signed data for that format version and verify under the recorded version.
4. Unwrap under the recorded wrapping-key version.

## Migration

| Step | Readers | Writers |
|---|---|---|
| 1 | every port reads v1 and v2 | all write v1 |
| 2 | unchanged | opt in to v2 per deployment, once every reader of its key files is at step 1 |
| 3 | optional setting to refuse v1 | v2 by default |

- Key files are not converted in place. Re-wrap by unwrapping with the old file and wrapping
  again, which needs `unwrapKey`, `wrapKey` and `sign`, so it belongs to the pipeline that makes
  key files.
- A reader that has not reached step 1 fails on a v2 file with "format version 2; only version 1
  is supported". Nothing is silently accepted or misread.
- The ports need a shared v2 test vector: fixed key names, a fixed context, and the expected
  signed-data bytes.

## Relation to DEK binding (M8)

A separate review finding is that wrapped DEKs in all four cloud wrappers are bound only to the
KEK unless the caller sets a context, and never to the key-ring version. That was left as is for
now. If it is taken up later, a v2 Azure envelope is the natural place to add `lp(serviceName)`
and the key-ring version to the signed data, and the two changes should ship as one format
revision rather than two.
