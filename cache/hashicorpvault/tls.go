package hashicorpvault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/hashicorp/vault/api"

	"github.com/runsecure/hkdfguard-go/internal/vaultcheck"
	"github.com/runsecure/hkdfguard-go/internal/vaulttls"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// TLSOptions are where ConfigureTLS reads a Vault client's CA certificates and client certificate
// from. An empty client setting (neither ClientCert nor ClientKey) is read from VAULT_CLIENT_CERT
// and VAULT_CLIENT_KEY, as api.DefaultConfig reads them; an empty CA setting (none of CACert,
// CACertPEM and CAPath) from the environment only when AllowEnvironmentCA is set. With no CA, the
// system's roots verify Vault's certificate; with no client certificate, none is sent.
type TLSOptions struct {
	// CACert is a PEM file of the CA certificates that verify Vault's certificate. It takes
	// precedence over CACertPEM and CAPath.
	CACert string

	// CACertPEM is PEM CA certificates held in memory; no file is read. It takes precedence over
	// CAPath. It - and VAULT_CACERT_BYTES, which fills it when AllowEnvironmentCA lets it - is
	// trusted as given: there is no file for FileTrust to check.
	CACertPEM []byte

	// CAPath is a folder of PEM CA certificate files, every file in it and its subfolders read.
	CAPath string

	// AllowEnvironmentCA lets the environment choose which CAs verify Vault's certificate, when none of
	// the settings above does: VAULT_CACERT, VAULT_CACERT_BYTES or VAULT_CAPATH, or, with none of
	// those, SSL_CERT_FILE and SSL_CERT_DIR, which replace the system's roots. Whoever sets one could
	// intercept the token, and every secret read, so by default ConfigureTLS refuses to go on while one
	// is set and no CA setting is given. Their use is logged to Logger.
	AllowEnvironmentCA bool

	// Logger receives a warning (event 4, CertificateAuthoritiesFromEnvironment) naming the variable when AllowEnvironmentCA lets one choose the CAs;
	// slog.Default() when nil.
	Logger *slog.Logger

	// ClientCert and ClientKey are the PEM files of a client certificate and its private key, for
	// Vault's TLS certificate auth method; both or neither.
	ClientCert, ClientKey string

	// FileTrust is who, besides the operating system's administrators, may have written these files
	// and the folders above them: each is refused unless only they could have written or replaced
	// it (securefile.ReadTrustedFile). The zero value is securefile.AdministratorsOnly(). Add the
	// account that deploys them, never the one the service runs as. ClientKey is
	// also refused if anyone but those, the service's account and the secret reader groups may read
	// it, whatever AllowSharedSecrets says: no password protects it.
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
//	config := api.DefaultConfig() // VAULT_ADDR, ... from the environment
//	if err := hashicorpvault.ConfigureTLS(ctx, config, hashicorpvault.TLSOptions{FileTrust: deployers}); err != nil { ... }
//	client, err := api.NewClient(config)
//
// It also limits how much of an error answer's body the client reads, to 64 KiB, through
// config.CheckRetry, which otherwise decides as it did.
//
// The client key's bytes are zeroed once parsed; the parsed key is held by the client as a Go
// value, beyond reach. It fails with ErrInvalidArgument for a nil config, a transport that isn't a
// *http.Transport, a client certificate without its key or one that doesn't match it, a file
// holding no PEM certificate, or a CA the environment chooses without AllowEnvironmentCA; with the
// listing's error for a CA folder that can't be listed; and with securefile's
// *securefile.KeyFileError for a file that is missing (fs.ErrNotExist), in a location that isn't
// trusted (securefile.ErrUntrusted and fs.ErrPermission), or too large (securefile.ErrTooLarge).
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
		AllowEnvironmentRoots: options.AllowEnvironmentCA,
	}
	if variable := settings.EnvironmentCA(os.Getenv); variable != "" {
		if !options.AllowEnvironmentCA {
			return invalidArgument("%s is set, which would choose the CA that verifies Vault's certificate: whoever set it could intercept the token. Unset it, name the CA in TLSOptions, or set TLSOptions.AllowEnvironmentCA.", variable)
		}
		vaulttls.LogEnvironmentCA(ctx, options.Logger, variable)
	}
	settings = settings.WithEnvironment(os.Getenv)
	read := func(path string) ([]byte, error) {
		return securefile.ReadTrustedFile(ctx, path, options.FileTrust, vaulttls.MaxFileBytes)
	}
	// The private key as a secret, unencrypted, so it is held to who may read it.
	// The copy is the caller's, which zeroes it once parsed.
	readKey := func(path string) ([]byte, error) {
		return securefile.ParseTrustedFile(ctx, path, options.FileTrust.WithoutSharedSecrets(), vaulttls.MaxFileBytes, func(contents []byte) ([]byte, error) {
			return append([]byte(nil), contents...), nil
		})
	}
	if err := vaulttls.Install(transport, settings, read, readKey); errors.Is(err, vaulttls.ErrInvalid) {
		return fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	} else if err != nil {
		return err // securefile's error for a file it refused, or the CA folder's listing error
	}
	limitErrorBodies(config)
	return nil
}

// limitErrorBodies makes config's CheckRetry, which the client calls with each answer before it reads an
// error's body, limit that body first.
func limitErrorBodies(config *api.Config) {
	checkRetry := config.CheckRetry
	if checkRetry == nil {
		checkRetry = api.DefaultRetryPolicy
	}
	config.CheckRetry = func(ctx context.Context, response *http.Response, err error) (bool, error) {
		vaultcheck.LimitErrorBody(response)
		return checkRetry(ctx, response, err)
	}
}
