package azurekeyvault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/internal/answercheck"
	"github.com/runsecure/hkdfguard-go/internal/errorbody"
)

// MaxSecretNameLength is the longest name Key Vault accepts for a secret.
const MaxSecretNameLength = 127

// ErrInvalidArgument reports an argument New refuses: a vault URL that isn't an https vault
// address alone, no credential or key ring, or client options that log response bodies or turn off
// challenge resource verification.
var ErrInvalidArgument = errors.New("azurekeyvault: invalid argument")

// ErrInvalidResponse reports a Get Secret response for a secret other than the one asked for.
// Nothing from it is cached.
var ErrInvalidResponse = errors.New("azurekeyvault: invalid Key Vault response")

// Options are a cache's optional settings; the zero value gives its Key Vault client the SDK's
// defaults and logs nothing.
type Options struct {
	// ClientOptions configure the cache's Key Vault client - retries, transport, the API version;
	// nil is the SDK's defaults. They are copied by New, which adds
	// its own policy to the copy only: the caller's value, and any other client built from it, is
	// left as it was. Options that log response bodies (Logging.IncludeBody) are refused, since they
	// would log every secret's value, and so is DisableChallengeResourceVerification, which would
	// send the bearer token to whatever a server's challenge names.
	ClientOptions *azsecrets.ClientOptions

	// Logger receives a debug record per fetched name while sensitive logging is enabled
	// (diagnostics.Cache), and an error record per failed fetch; see cache.RemoteOptions.
	Logger *slog.Logger

	// MissLifetime is how long a secret or key the store doesn't have is remembered as missing; see
	// cache.RemoteOptions. cache.DefaultMissLifetime (5 seconds) when zero, not at all when negative.
	MissLifetime time.Duration
}

// New returns a cache.RemoteCache over the secrets in the vault at vaultURL
// (https://{vault}.vault.azure.net/), every call authorized by credential - a managed identity,
// say, or azidentity.DefaultAzureCredential, which finds it - and every fetched secret encrypted
// under ring's current key. The ring is the caller's: the cache never closes keys. The first lookup
// of a name that isn't cached yet reads that one secret (its current version) with GetSecret;
// fetching, encryption, caching and telemetry are cache.RemoteCache's. It never lists the vault's
// secrets, so the principal needs only get on secrets (the Key Vault Secrets User role), never list.
// No call is made until a secret is looked up.
//
// Key Vault secret names are 1-127 ASCII letters, digits and hyphens, compared ignoring case, so
// "Db-Password" and "DB-PASSWORD" are one entry and one secret. Any other name (a configuration
// path such as "ConnectionStrings:Admin", say) is reported missing without a call - and is never
// spliced into a request URL.
//
// A secret whose value is a JSON object, such as {"username":"app","password":"..."}, is cached
// whole under its name and each member under "name#key" - "Db-Login#password" - all from one call
// (see cache.RemoteCache). Keys are matched exactly, though secret names aren't.
//
// A secret that doesn't exist (Key Vault's own 404, whose error code is SecretNotFound; any other
// 404, a proxy's or a gateway's, is a failure) or whose value is empty is reported missing. Any other failure
// is returned as the Azure SDK's error: an *azcore.ResponseError for a refusal (access denied, a
// disabled secret), or the credential's or transport's error (no token, the vault unreachable). A
// response body that isn't one a Get Secret answers with fails with cache.ErrInvalidSecretData,
// and isn't retried. A response whose id names another secret - Key Vault's names ignore case, so
// one differing in case only is the same - fails with ErrInvalidResponse, and nothing from it is
// cached.
//
// The secret never becomes a Go string. The cache makes its own azsecrets.Client, with a pipeline
// policy that stops azcore buffering the Get Secret response, reads the body off the network into a
// buffer of its own, takes the value out of it as bytes (cache.CaptureJSONBody), and hands the SDK
// the body with the value blanked; every buffer here that held the value is zeroed once it is
// encrypted. What can't be zeroed is below the pipeline: the HTTP stack's own buffers (TLS
// decryption, the connection's read buffer, and gzip's when the transport decompresses a response).
//
// The client's transport - Options.ClientOptions.Transport, or one configured as azcore's default -
// is wrapped so that no error response's body is read past 64 KiB: azcore reads an error body
// whole, and quotes it in its *azcore.ResponseError. azcore sets no overall deadline on a call by
// default, so give each call a context with one, or set ClientOptions.Retry.TryTimeout. A response
// must come from the vault asked: its id must be an https URL on vaultURL's host.
//
// It fails with ErrInvalidArgument when vaultURL isn't an https URL or holds a path, query, fragment
// or credentials, credential or ring is nil, or options.ClientOptions log response bodies or set
// DisableChallengeResourceVerification; or with the SDK's error when it refuses the client
// options.
func New(vaultURL string, credential azcore.TokenCredential, ring hkdfguard.KeyRing, options Options) (*cache.RemoteCache, error) {
	vaultHost, reason := answercheck.KeyVaultHost(vaultURL)
	if reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrInvalidArgument, reason)
	}
	if credential == nil {
		return nil, fmt.Errorf("%w: a credential is required (an azcore.TokenCredential, from azidentity for example)", ErrInvalidArgument)
	}
	if ring == nil {
		return nil, fmt.Errorf("%w: a key ring is required", ErrInvalidArgument)
	}

	var clientOptions azsecrets.ClientOptions
	if options.ClientOptions != nil {
		clientOptions = *options.ClientOptions
	}
	if clientOptions.Logging.IncludeBody {
		return nil, fmt.Errorf("%w: logging response bodies would log every secret's value; turn Logging.IncludeBody off for this client", ErrInvalidArgument)
	}
	// With it, the credential's bearer token goes to whatever resource the server's challenge names,
	// not only to Key Vault: a hostile address would receive it.
	if clientOptions.DisableChallengeResourceVerification {
		return nil, fmt.Errorf("%w: DisableChallengeResourceVerification would send the bearer token to whatever the server's challenge names; leave it off", ErrInvalidArgument)
	}
	// Clipped, so the append copies rather than writing into spare capacity of the caller's slice.
	// Last of the per-retry policies: closest to the transport, so every policy the caller added
	// sees the body with the value blanked.
	clientOptions.PerRetryPolicies = append(slices.Clip(clientOptions.PerRetryPolicies), capturePolicy{})
	// Under the transport - the caller's, or one configured as azcore's default - every error
	// body is cut at errorbody.MaxBytes: azcore reads it whole, below any policy, and quotes it.
	var transport errorbody.Doer = clientOptions.Transport
	if clientOptions.Transport == nil {
		transport = errorbody.AzureDefaultClient()
	}
	clientOptions.Transport = errorbody.Transport{Next: transport}
	client, err := azsecrets.NewClient(vaultURL, credential, &clientOptions)
	if err != nil {
		return nil, err
	}
	return cache.NewRemote(ring, secretStore{client: client, vaultHost: vaultHost}, cache.RemoteOptions{
		Matching:     cache.IgnoreASCIICase,
		MissLifetime: options.MissLifetime,
		Logger:       options.Logger,
	})
}

// IsValidSecretName reports whether Key Vault accepts name as a secret name: 1-127 ASCII letters,
// digits and hyphens.
func IsValidSecretName(name string) bool {
	if name == "" || len(name) > MaxSecretNameLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// secretStore reads one secret by name from one vault, for a cache.RemoteCache.
type secretStore struct {
	client *azsecrets.Client

	// vaultHost is the vault's host, as answercheck.KeyVaultHost gives it: every answer's id must
	// be on it.
	vaultHost string
}

// isSecretNotFound reports whether err is Key Vault saying itself that the secret doesn't exist. Any
// other 404 - a proxy's page, a gateway's error, a wrong host - says nothing about the secret.
func isSecretNotFound(err *azcore.ResponseError) bool {
	return err.StatusCode == http.StatusNotFound && err.ErrorCode == "SecretNotFound"
}

func (secretStore) IsValidName(name string) bool { return IsValidSecretName(name) }

// Fetch reads the secret's current version. The value reaches sink through capturePolicy; what
// GetSecret returns holds it blanked, so it isn't read here.
func (s secretStore) Fetch(ctx context.Context, name string, sink *cache.SecretSink) error {
	response, err := s.client.GetSecret(context.WithValue(ctx, sinkKey{}, sink), name, "", nil)
	var responseErr *azcore.ResponseError
	var captureErr *captureError
	switch {
	case errors.As(err, &responseErr) && isSecretNotFound(responseErr):
		return nil // missing: nothing handed over
	case errors.As(err, &captureErr):
		return captureErr.err
	case err != nil:
		return err
	}
	// The value is already in the sink; failing here discards it, since a fetch's values are kept
	// only once it returns.
	if reason := answercheck.KeyVault(s.vaultHost, name, (*string)(response.ID)); reason != "" {
		return fmt.Errorf("%w: %s", ErrInvalidResponse, reason)
	}
	return nil
}

var _ policy.Policy = capturePolicy{}
