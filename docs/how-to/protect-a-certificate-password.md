# Protect a certificate's password

A PKCS#12 or PEM certificate file's private key is protected by a password, and the password
must not sit beside it in plain text. `hkdfguard protect` wraps the password under the service's
KEK, bound to a secret name, into a file only the native library reads back.
`native.SecretSource` reads it from there and hands it to `options/certificate`'s loader.

This replaces the `systemdcredentials` module, which has been removed. It is **Linux only**: on
macOS keep the certificate in the keychain (`certificate.Options.MacOS`), and on Windows in the
certificate store (`certificate.Options.Windows`). Neither needs a password, so neither platform's
native library has `hkdfguard protect`, and `native.NewSecretSource` fails there with an error
matching `hkdfguard.ErrUnsupported`.

## Before you start

- The native HkdfGuard library and `hkdfguard` tool, 0.9.4 or later, on the host.
- A KEK for the service: `sudo hkdfguard provision -sn com.company.orders`.
- An account that may run `protect`: under the production security model, root or a member of
  `hkdfguard-deployers`.
- The `native` and `options/certificate` modules in the application, built with
  `CGO_ENABLED=1` (the native library is loaded through cgo on Linux).

## 1. Choose a secret name

The secret name is bound into the wrapped password, and the application must give the same one
to read it. It is 1 to 64 characters, each a lowercase ASCII letter, a digit, `.`, `_` or `-`
(`native.IsValidSecretName`): `tls-pfx-password`, for example.

Uppercase is refused. The native library binds the exact name, so `native.NewSecretSource` refuses
an uppercase name rather than lowercase it. If your configuration's `PasswordSecretName` has
uppercase letters, rename the secret. Lookups ignore ASCII case, so a `PasswordSecretName` of
`TLS-PFX-Password` still finds `tls-pfx-password`.

## 2. Protect the password

Write the file into the service's folder beneath a key file root, as you would a key file:

```sh
printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
    -sid tls-pfx-password --secret-stdin \
    -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
```

- The password is 1 to 256 bytes. It is read as it is, with one trailing newline ignored. Add
  `--base64`, and pipe in base64, for a password that ends in a newline. `native.SecretSource`
  reads passwords as text: one that isn't UTF-8 is refused when it is read.
- `-g orders` lets the application's group read the file. Without it, only its owner can.
- `protect` writes the file only beneath a `[key_files] root` (by default `/etc/hkdfguard/keys`
  and `/var/lib/hkdfguard/keys`), and the library refuses to read one anywhere else, with status
  -40. To keep it elsewhere, list its folder in the policy's `[key_files] roots`.

> **Security:** never put the password in a command-line argument, and don't keep it in a shell
> variable longer than the one command. The example's `$PFX_PASSWORD` stands for wherever your
> deployment gets it from; pipe it in from there directly if you can.

`hkdfguard protect --stdout`, which prints the wrapped password for you to store, isn't supported
by `native.SecretSource`: only a file gets the library's ownership and trust checks.

## 3. Read it in the application

```go
import (
	"crypto/tls"

	"github.com/runsecure/hkdfguard-go/native"
	"github.com/runsecure/hkdfguard-go/options/certificate"
)

passwords, err := native.NewSecretSource("com.company.orders", map[string]string{
	"tls-pfx-password": "/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret",
})
if err != nil { ... }

loader := certificate.NewLoader(passwords, certificate.LoaderOptions{})
cert, err := loader.LoadContext(ctx, &certificate.Options{
	File: &certificate.FileOptions{
		Path:               "/etc/ssl/orders/orders.pfx",
		PasswordSecretName: "tls-pfx-password",
	},
}, "tls")
if err != nil { ... }
defer cert.Close()
tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert.TLSCertificate()}}
```

`native.NewSecretSource` checks the service name, each secret name, and that each path is
absolute, and fails with an error matching `fs.ErrInvalid` (or `hkdfguard.ErrInvalidServiceName`)
otherwise. It fails with `hkdfguard.ErrUnsupported` if the installed library can't read protected
secrets (older than 0.9.4, or not Linux), and with the loader's errors (`native.ErrNotInstalled`,
`native.ErrUntrusted`) if the library can't be loaded. It never reads the files itself, and copies
the map.

Each lookup reads the file through the native library and unwraps the password again, into a
buffer that is zeroed once it has been copied out; the certificate loader wipes its own copy as
soon as the key is read. Nothing is cached, so a password protected again is picked up at the next
load. A name not in the map reads as missing, which the loader reports as
`certificate.ErrPasswordNotFound`.

The certificate file itself isn't a key file, and the native library doesn't read it: the loader
reads it through `securefile.ReadTrustedFile`, and refuses it (an error matching
`securefile.ErrUntrusted` and `fs.ErrPermission`) unless only administrators, or the principals
`certificate.LoaderOptions.FileTrust` adds, could have written or replaced it. Keep it in a folder
only root or a deployer can write to, and trust that deployer:

```go
loader := certificate.NewLoader(passwords, certificate.LoaderOptions{
	FileTrust: securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{UnixGroupIDs: []uint32{deployersGID}}),
})
```

A PKCS#12 file or PEM private key that other accounts can read is refused too. Name the group the
service reads it through (as in `root:app 0640`):

```go
FileTrust: securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{
	UnixGroupIDs:             []uint32{deployersGID},
	SecretReaderUnixGroupIDs: []uint32{appGID},
}),
```

The service's own account may always read; on Windows, list any group it
reads through in `SecretReaderWindowsPrincipals`. `AllowSharedSecrets` accepts a file others can read, but only one
a password protects: use it only with a long random password, as they can try passwords against it.

The password must also be stretched with at least 2,000 iterations, which every current tool writes.

## If something goes wrong

| You see | Cause | Fix |
|---|---|---|
| `*native.Error`: wrong service or secret name, or the file was altered (status `-11`) | The service or secret name isn't the one given to `protect`, or the file changed | Use the names from `protect`, or protect the password again |
| `fs.ErrPermission`, status `-40` | The file isn't beneath a `[key_files]` root | Move it beneath one, or list its folder in the policy |
| `fs.ErrPermission`, status `-39` or `-33` | Another account could replace the file, or the application's account can't read it | Protect it again with `-g` and the application's group, in a folder only root or a deployer can write |
| `fs.ErrNotExist`, status `-32` | No file at that path | Check the path in the map |
| `hkdfguard.ErrInvalidKeyFile`, status `-35` | The file was written by an hkdfguard build before 0.9.4's payload change | Protect the password again |
| `fs.ErrInvalid` naming the secret name | The name has uppercase letters or other characters the rule refuses | Rename the secret, then protect it again under the new name |
| `hkdfguard.ErrUnsupported` | Not Linux, or the installed library is older than 0.9.4 | On macOS and Windows use the keychain or certificate store; on Linux install 0.9.4 or later |
