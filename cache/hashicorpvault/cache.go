package hashicorpvault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/internal/printable"
	"github.com/runsecure/hkdfguard-go/internal/vaultcheck"
)

// MaxSecretNameLength is the longest secret path looked up.
const MaxSecretNameLength = 512

const (
	defaultMountPath = "secret"
	defaultKey       = "value"
)

// KVVersion is the version of a KV secrets engine, which decides its read path and response shape.
type KVVersion int

const (
	// V1 is KV version 1: one unversioned set of keys per path, read at {mount}/{path}.
	V1 KVVersion = 1

	// V2 is KV version 2: versioned secrets, read at {mount}/data/{path}; the latest version is
	// read. The zero KVVersion means V2.
	V2 KVVersion = 2
)

// Options are which KV secrets engine New's cache reads, and what it accepts of the client; the
// zero value reads KV version 2 at "secret", reading the key "value" for a name without one.
//
// Everything about reaching Vault - its address, TLS, the namespace, the token and how it is
// obtained and renewed, the timeout and the retries - is the *api.Client's, configured by the
// application: see the package documentation.
type Options struct {
	// MountPath is where the KV secrets engine is mounted, e.g. "secret" (used when empty) or
	// "kv/team-a".
	MountPath string

	// KVVersion is the engine's version: V2 (used when zero) or V1.
	KVVersion KVVersion

	// DefaultKey is the key read from a secret looked up without one: "myapp/db" reads this key of
	// the secret at myapp/db, while "myapp/db#password" reads its password key. "value" when empty.
	DefaultKey string

	// AllowRedirects accepts a client that follows redirects, sending the Vault token along to every
	// redirect target. Set it only when every address a redirect could lead to may see the token.
	// Default false: New refuses a client that would follow one (see New). From a plain-http loopback
	// address, a redirect may lead to an https address on any host, but to a plain-http one only on
	// loopback.
	AllowRedirects bool

	// RequireHTTPS refuses a client whose address is plain http even on loopback, where any local
	// account can listen on the port while the Vault Agent is down and be sent the token. A Unix socket
	// is still accepted. Default false.
	RequireHTTPS bool

	// AllowReservedMountSegments accepts sys, auth or identity as a segment of MountPath after the first,
	// and anywhere in a KV version 1 secret's path, for an engine that really is mounted at, or holds
	// secrets under, such a path. They are otherwise refused: after a namespace they are Vault's own APIs,
	// and a read there would be made with the client's token. Default false.
	AllowReservedMountSegments bool

	// Logger receives a debug record per fetched secret path while sensitive logging is enabled
	// (diagnostics.Cache), and an error record per failed read; nil logs nothing.
	Logger *slog.Logger

	// MissLifetime is how long a secret or key the store doesn't have is remembered as missing; see
	// cache.RemoteOptions. cache.DefaultMissLifetime (5 seconds) when zero, not at all when negative.
	MissLifetime time.Duration
}

// secretStore is the cache.SecretStore over one KV engine, reached through the application's
// client.
type secretStore struct {
	client     *api.Client
	readPrefix string   // the engine's read path, before the secret's path: "secret/data/"
	dataPath   []string // the member names leading to the secret's keys in a response

	// envelopePath leads to the object every success response from Vault has: the data, or for KV
	// version 2 the secret's metadata. A body without it ({}, {"data":null}, a proxy's own JSON) is
	// no secret, not one without keys, so a collection doesn't fall through to its next source.
	envelopePath []string

	// refuseReserved is set where a secret's path directly follows the mount path (KV version 1), so one
	// holding sys, auth or identity could reach Vault's own API.
	refuseReserved bool

	// redirects is Options.AllowRedirects.
	redirects bool
}

// New returns a cache.RemoteCache over the secrets in one HashiCorp Vault KV secrets engine - the Go
// port of the .NET HashiCorpVaultSecretCache. The first lookup of a name that isn't cached yet reads
// that one secret (GET on its path through client.Logical().ReadRawWithContext; for KV version 2,
// its latest version); fetching, encryption, caching and telemetry are the RemoteCache's. It never
// lists secrets, so the token's policy needs only read on the paths it reads, never list.
//
// A name is a secret's path within the engine, with the key to read after '#': "myapp/db#password"
// reads the password key of the secret at myapp/db, and "myapp/db" reads its Options.DefaultKey.
// One read caches every key the secret holds, so the first lookup of any of them reads the secret
// once and the rest are already cached. A string is cached as its UTF-8 bytes; a number, true or
// false as its JSON text; a null, object or array value isn't cached. Paths are matched exactly, as
// Vault matches them, and so are keys (cache.Exact). A path that isn't one - see IsValidSecretName;
// the configuration path "ConnectionStrings:Admin", say - is reported missing without a call. A KV
// version 1 path with the segment sys, auth or identity fails with an *Error matching
// ErrInvalidArgument, also without a call, unless Options.AllowReservedMountSegments is set: the engine
// may well hold it, and a Collection told it is missing would answer with a later source's value.
//
// A secret that doesn't exist (404 with no errors, as Vault answers), whose latest version is
// deleted or destroyed, or that has no such key, or whose value there is empty or isn't cached, is
// reported missing. A 200 without the object Vault always answers with - data, and for KV version 2
// data.metadata - is an error (cache.ErrInvalidSecretData). Any other answer - 403 for a token that is invalid or not allowed to read the
// path, a 404 naming an error such as a mount that doesn't exist, 503 while sealed, a redirect that
// isn't followed - and a read that couldn't be made, is returned as an *Error (ErrVault) carrying
// Vault's status and errors. Retries, the timeout and the token are the client's: a fetch is one
// ReadRawWithContext, which the client retries and times out as it is configured to, under the
// lookup's context.
//
// The secret never becomes a string: the raw response's body is read off the network into a buffer
// of the cache's own, and each value is unescaped into another and encrypted from there
// (cache.CaptureJSONKeysRequiring); every buffer that held it is zeroed. Error answers, which hold no secret,
// are parsed by the client, which would read an error's body whole: New limits it to 64 KiB, through
// the client's CheckRetry, for every request the client makes. Bound how long a lookup takes with
// api.Config.Timeout (VAULT_CLIENT_TIMEOUT) or the lookup's context. A 404 means
// the secret is missing only when its body is Vault's own answer for that - an empty error list, or
// a deleted KV version 2 secret's metadata; any other 404, a gateway's or another service's, fails
// the lookup. What can't be zeroed is below the client: Go's HTTP stack's own buffers
// (TLS decryption, socket reads), and the token, which the client holds as a Go string.
//
// New refuses, with ErrInvalidArgument, a nil client or ring; a client whose address isn't https,
// or http on a loopback address (or a Unix socket), or that holds credentials, a query or a
// fragment; a plain-http client whose transport would send its requests, token included, through a
// proxy (VAULT_PROXY_ADDR, VAULT_HTTP_PROXY); any plain-http client when Options.RequireHTTPS is
// set; a client that doesn't verify Vault's certificate, accepts a TLS version below 1.2 (an
// explicit MinVersion), or whose CA pool or client certificate ConfigureTLS didn't load; and,
// unless Options.AllowRedirects is set, a client that would follow a redirect - one whose
// api.Config left DisableRedirects false, or whose HttpClient's CheckRedirect is nil or lets a
// redirect through - since the redirect would carry X-Vault-Token wherever it points. It also
// refuses a mount path that isn't a Vault path, or holds sys, auth or identity (see
// Options.AllowReservedMountSegments), a default key that isn't a key, and a KV version that isn't
// one. The ring and the client are the caller's: the cache never closes keys, and changes nothing
// of the client but its CheckRetry, which still decides as it did. The client is checked once, here:
// don't change it - its address, transport, TLS configuration or CheckRetry - once New has returned.
func New(client *api.Client, ring hkdfguard.KeyRing, options Options) (*cache.RemoteCache, error) {
	if client == nil {
		return nil, invalidArgument("a Vault client is required (an *api.Client).")
	}
	if ring == nil {
		return nil, invalidArgument("a key ring is required.")
	}
	mountPath := options.MountPath
	if mountPath == "" {
		mountPath = defaultMountPath
	}
	httpClient := func() *http.Client { return client.CloneConfig().HttpClient }
	if reason := vaultcheck.Check(client.Address(), client, httpClient, vaultcheck.Allowed{
		Redirects: options.AllowRedirects, ReservedMountSegments: options.AllowReservedMountSegments, HTTPSOnly: options.RequireHTTPS,
	}, mountPath); reason != "" {
		return nil, invalidArgument("%s", reason)
	}
	key := options.DefaultKey
	if key == "" {
		key = defaultKey
	}
	if !cache.IsValidKey(key) {
		return nil, invalidArgument("the default key '%s' isn't a key: 1-%d printable ASCII characters other than space, '!' and '#'.", key, cache.MaxKeyLength)
	}

	store := &secretStore{client: client, redirects: options.AllowRedirects}
	switch options.KVVersion {
	case 0, V2:
		store.readPrefix, store.dataPath, store.envelopePath = mountPath+"/data/", []string{"data", "data"}, []string{"data", "metadata"}
	case V1:
		store.readPrefix, store.dataPath, store.envelopePath = mountPath+"/", []string{"data"}, []string{"data"}
		store.refuseReserved = !options.AllowReservedMountSegments
	default:
		return nil, invalidArgument("the KV version must be V1 or V2, not %d.", options.KVVersion)
	}
	secrets, err := cache.NewRemote(ring, store, cache.RemoteOptions{Matching: cache.Exact, DefaultKey: key, MissLifetime: options.MissLifetime, Logger: options.Logger})
	if err != nil {
		return nil, err
	}
	// Last, so a client New refuses is left as it was.
	client.SetCheckRetry(vaultcheck.LimitErrorBodies(client.CheckRetry(), api.DefaultRetryPolicy))
	return secrets, nil
}

// IsValidSecretName reports whether name is a secret's path: '/'-separated segments of ASCII
// letters, digits, '-', '_' and '.', no segment "." or "..", at most MaxSecretNameLength
// characters. A key to read follows it in a lookup, after '#' (see cache.IsValidKey).
func IsValidSecretName(name string) bool {
	return name != "" && len(name) <= MaxSecretNameLength && vaultcheck.IsValidPath(name)
}

// IsValidName implements cache.SecretStore.
func (s *secretStore) IsValidName(name string) bool {
	return IsValidSecretName(name)
}

// Fetch implements cache.SecretStore: one read of the secret at name, through the client.
func (s *secretStore) Fetch(ctx context.Context, name string, sink *cache.SecretSink) error {
	if s.refuseReserved && vaultcheck.HasReservedSegment(name) {
		// A failure, not a missing secret (see New).
		return &Error{Path: name, Message: fmt.Sprintf("the path '%s' has a segment that is Vault's own API (sys, auth or identity), which it calls if the mount path before it is a namespace; set Options.AllowReservedMountSegments if the mount path really is a secrets engine.", name), Err: ErrInvalidArgument}
	}
	// ReadRawWithContext, never Read: Read decodes the body into strings, which can't be zeroed.
	// The raw response's body for a 2xx answer is the network body itself.
	guarded, notLoopback, cancel := vaultcheck.GuardLoopback(ctx, s.client.Address(), s.redirects)
	defer cancel()
	response, err := s.client.Logical().ReadRawWithContext(guarded, s.readPrefix+name)
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if reason := notLoopback(); reason != nil {
		return &Error{Path: name, Message: fmt.Sprintf("couldn't read '%s' from Vault: %v", name, reason), Err: reason}
	}
	if err != nil {
		var refused *api.ResponseError
		if !errors.As(err, &refused) {
			return &Error{Path: name, Message: fmt.Sprintf("couldn't read '%s' from Vault: %s", name, printable.Text(err.Error())), Err: err}
		}

		// Nothing at the path: Vault answers 404 with an empty error list - or, for a KV version 2
		// secret whose latest version is deleted or destroyed, with its metadata and none. A 404
		// naming an error (no such mount), or whose body isn't in either of Vault's shapes (a proxy's
		// page, a gateway's or another service's JSON), is a failure. The client leaves the body it
		// read for the error in response.Body.
		if refused.StatusCode == http.StatusNotFound && !refused.RawError && len(refused.Errors) == 0 &&
			isMissingSecret(response) {
			return nil
		}
		var listed []string
		if !refused.RawError {
			// Otherwise Errors is the raw body, which may be anything: not quoted.
			listed = refused.Errors
		}
		return vaultError(name, refused.StatusCode, listed, err)
	}
	if response == nil || response.Body == nil {
		return &Error{Path: name, Message: fmt.Sprintf("Vault returned no response reading '%s'.", name)}
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		// The client returns a redirect it didn't follow as an answer, not an error.
		return vaultError(name, response.StatusCode, nil, nil)
	}
	if err := cache.CaptureJSONKeysRequiring(response.Body, sink, s.dataPath, s.envelopePath); err != nil {
		return fmt.Errorf("hashicorpvault: reading '%s': %w", name, err)
	}
	return nil
}

// isMissingSecret reports whether a 404 response's body is Vault's answer for nothing at the path
// (see vaultcheck.IsMissingSecretBody).
func isMissingSecret(response *api.Response) bool {
	if response == nil || response.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, vaultcheck.MaxErrorBody))
	return err == nil && vaultcheck.IsMissingSecretBody(body)
}

func vaultError(path string, status int, listed []string, cause error) *Error {
	detail := ""
	if len(listed) > 0 {
		detail = ": " + vaultcheck.ErrorText(listed)
	}
	return &Error{
		Path:       path,
		StatusCode: status,
		Errors:     listed,
		Message:    fmt.Sprintf("Vault refused to read '%s': %d %s%s", path, status, http.StatusText(status), detail),
		Err:        cause,
	}
}
