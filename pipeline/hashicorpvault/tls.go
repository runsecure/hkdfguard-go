package hashicorpvault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/hashicorp/vault/api"

	"github.com/runsecure/hkdfguard-go/internal/vaulttls"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// TLSOptions are where ConfigureTLS reads a Vault client's CA certificates and client certificate
// from. An empty CA setting (none of CACert, CACertPEM and CAPath) is read from VAULT_CACERT,
// VAULT_CACERT_BYTES and VAULT_CAPATH, and an empty client setting (neither ClientCert nor
// ClientKey) from VAULT_CLIENT_CERT and VAULT_CLIENT_KEY, as api.DefaultConfig reads them. With no CA,
// the system's roots verify Vault's certificate; with no client certificate, none is sent.
type TLSOptions struct {
	// CACert is a PEM file of the CA certificates that verify Vault's certificate. It takes
	// precedence over CACertPEM and CAPath.
	CACert string

	// CACertPEM is PEM CA certificates held in memory; no file is read. It takes precedence over
	// CAPath. It - and VAULT_CACERT_BYTES, which fills it when no CA setting is given - is trusted
	// as given: there is no file for FileTrust to check, and whoever sets it already controls the
	// process's code or environment.
	CACertPEM []byte

	// CAPath is a folder of PEM CA certificate files, every file in it and its subfolders read.
	CAPath string

	// ClientCert and ClientKey are the PEM files of a client certificate and its private key, for
	// Vault's TLS certificate auth method; both or neither.
	ClientCert, ClientKey string

	// FileTrust is who, besides the operating system's administrators, may have written these files
	// and the folders above them: each is refused unless only they could have written or replaced
	// it (securefile.ReadTrustedFile). The zero value is securefile.AdministratorsOnly(). Add the
	// account that deploys them, never the one the service runs as. With its RequirePrivateSecrets
	// set, ClientKey is also refused if anyone but those, the service's account and the secret
	// reader groups may read it.
	FileTrust securefile.KeyFileTrust
}

// ConfigureTLS loads the TLS settings options names - each file through securefile.ReadTrustedFile,
// at most 1 MiB - and gives config's transport a copy of its TLS configuration with them in place
// of whatever it held, keeping the rest (server name, and a minimum version of TLS 1.2 or higher;
// a lower one, or none, is raised to TLS 1.2). Call it on the api.Config
// before api.NewClient, after api.DefaultConfig and anything else that sets TLS, and while nothing
// else uses config: New refuses a client whose CA pool or client certificate didn't come from it,
// since api.DefaultConfig and api.Config.ConfigureTLS read those files without asking who could have
// written them - and whoever could write a CA certificate the client trusts could intercept the
// token, and every secret read.
//
//	config := api.DefaultConfig() // VAULT_ADDR, VAULT_CACERT, ... from the environment
//	if err := hashicorpvault.ConfigureTLS(ctx, config, hashicorpvault.TLSOptions{FileTrust: deployers}); err != nil { ... }
//	client, err := api.NewClient(config)
//
// The client key's bytes are zeroed once parsed; the parsed key is held by the client as a Go
// value, beyond reach. It fails with ErrInvalidArgument for a nil config, a transport that isn't a
// *http.Transport, a client certificate without its key or one that doesn't match it, or a file
// holding no PEM certificate; with the listing's error for a CA folder that can't be listed; and with
// securefile's *securefile.KeyFileError for a file that is
// missing (fs.ErrNotExist), in a location that isn't trusted (securefile.ErrUntrusted and
// fs.ErrPermission), or too large (securefile.ErrTooLarge).
func ConfigureTLS(ctx context.Context, config *api.Config, options TLSOptions) error {
	if config == nil {
		return invalidArgument("a Vault client configuration is required (an *api.Config).")
	}
	if config.HttpClient == nil {
		config.HttpClient = api.DefaultConfig().HttpClient
	}
	transport, ok := config.HttpClient.Transport.(*http.Transport)
	if !ok {
		return invalidArgument("the Vault client's transport is a %T, not an *http.Transport, so its TLS settings can't be set.", config.HttpClient.Transport)
	}
	settings := vaulttls.Settings{
		CACert: options.CACert, CACertPEM: options.CACertPEM, CAPath: options.CAPath,
		ClientCert: options.ClientCert, ClientKey: options.ClientKey,
	}.WithEnvironment(os.Getenv)
	read := func(path string) ([]byte, error) {
		return securefile.ReadTrustedFile(ctx, path, options.FileTrust, vaulttls.MaxFileBytes)
	}
	// The private key as a secret, so FileTrust's RequirePrivateSecrets holds it to who may read it.
	// The copy is the caller's, which zeroes it once parsed.
	readKey := func(path string) ([]byte, error) {
		return securefile.ParseTrustedFile(ctx, path, options.FileTrust, vaulttls.MaxFileBytes, func(contents []byte) ([]byte, error) {
			return append([]byte(nil), contents...), nil
		})
	}
	err := vaulttls.Install(transport, settings, read, readKey)
	if errors.Is(err, vaulttls.ErrInvalid) {
		return fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	return err // nil, or securefile's error for a file it refused, or the CA folder's listing error
}
