package googlesecretmanager

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
	httptransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/internal/gsmcheck"
	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// MaxSecretNameLength is the longest ID Secret Manager accepts for a secret.
const MaxSecretNameLength = gsmcheck.MaxSecretNameLength

// secretClient is what the cache needs of a Secret Manager client: the one call it makes. New makes
// a *secretmanager.Client; tests pass a double.
type secretClient interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest,
		opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
}

var _ secretClient = (*secretmanager.Client)(nil)

// Options are the cache's optional settings; the zero value makes a gRPC client with Application
// Default Credentials, and logs nothing.
type Options struct {
	// ClientOptions configure the Secret Manager client New makes - credentials
	// (option.WithCredentialsFile, option.WithTokenSource, ...), endpoint, quota project, gRPC
	// connection settings - as for secretmanager.NewClient. Any logger among them
	// (option.WithLogger) is replaced by one that discards everything: the client's debug log
	// writes every response in full, secret payloads included.
	ClientOptions []option.ClientOption

	// REST makes the client speak REST (secretmanager.NewRESTClient) rather than gRPC. Prefer gRPC:
	// a REST response is a JSON body the client decodes out of the cache's reach, while over gRPC the
	// buffer the response arrived in is zeroed.
	REST bool

	// Logger receives a debug record per fetched secret's name (never a value) while sensitive
	// logging is enabled (diagnostics.Cache), and an error record per failed fetch; see
	// cache.RemoteOptions. It is the cache's logger, never given to the client.
	Logger *slog.Logger

	// MissLifetime is how long a secret or key the store doesn't have is remembered as missing; see
	// cache.RemoteOptions. cache.DefaultMissLifetime (5 seconds) when zero, not at all when negative.
	MissLifetime time.Duration
}

// newClient makes the Secret Manager client New uses: gRPC unless rest, with
// options, and a logger that discards everything last, so it replaces any the options give - and the
// GOOGLE_SDK_GO_LOGGING_LEVEL default, which the SDK consults only when it is given no logger.
func newClient(ctx context.Context, rest bool, options []option.ClientOption) (*secretmanager.Client, error) {
	options = append(slices.Clone(options), option.WithLogger(slog.New(slog.DiscardHandler)))
	if rest {
		return newRESTClient(ctx, options)
	}
	return secretmanager.NewClient(ctx, options...)
}

// newRESTClient is secretmanager.NewRESTClient with every answer limited in size (see
// gsmcheck.LimitResponses), which no option of the SDK's does. So the HTTP client is made here, as
// NewRESTClient makes it - its default options first, which it doesn't export - and given to
// NewRESTClient with the endpoint alone: the other options are already in it, and some are refused
// beside option.WithHTTPClient. An HTTP client among options is copied, not changed.
func newRESTClient(ctx context.Context, options []option.ClientOption) (*secretmanager.Client, error) {
	httpClient, endpoint, err := httptransport.NewClient(ctx, append([]option.ClientOption{
		internaloption.WithDefaultEndpoint("https://secretmanager.googleapis.com"),
		internaloption.WithDefaultEndpointTemplate("https://secretmanager.UNIVERSE_DOMAIN"),
		internaloption.WithDefaultMTLSEndpoint("https://secretmanager.mtls.googleapis.com"),
		internaloption.WithDefaultUniverseDomain("googleapis.com"),
		internaloption.WithDefaultAudience("https://secretmanager.googleapis.com/"),
		internaloption.WithDefaultScopes(secretmanager.DefaultAuthScopes()...),
		internaloption.EnableNewAuthLibrary(),
	}, options...)...)
	if err != nil {
		return nil, err
	}
	return secretmanager.NewRESTClient(ctx, option.WithEndpoint(endpoint),
		option.WithHTTPClient(gsmcheck.LimitResponses(httpClient)), option.WithLogger(slog.New(slog.DiscardHandler)))
}

// New returns a cache.RemoteCache over the secrets in one Google Cloud project's Secret Manager,
// every call made through a Secret Manager client of its own, configured by options.ClientOptions:
//
//	secrets, err := googlesecretmanager.New(ctx, "my-project", ring, googlesecretmanager.Options{}) // Application Default Credentials
//	if err != nil { ... }
//	defer secrets.Close() // closes the client
//
// The first lookup of a name that isn't cached yet reads that one secret's latest version
// (projects/{project}/secrets/{name}/versions/latest) with AccessSecretVersion; fetching,
// encryption, caching and telemetry are cache.RemoteCache's. The cache never lists secrets or
// versions, so the principal needs only secretmanager.versions.access on the secrets it reads (the
// Secret Manager Secret Accessor role), never secretmanager.secrets.list.
//
// Names are matched exactly, as Secret Manager matches secret IDs: "Db-Password" and "db-password"
// are two secrets and two entries. A name Secret Manager can't hold - anything but 1-255 ASCII
// letters, digits, hyphens and underscores (see IsValidSecretName), such as the configuration path
// "ConnectionStrings:Admin" - is reported missing without a call, so the cache can sit last in a
// cache.Collection behind sources with other naming rules.
//
// A payload holding a JSON object, such as {"username":"app","password":"..."}, is cached whole
// under the secret's ID and each member under "id#key" - "Db-Login#password" - all from one call
// (see cache.SecretSink.SetBytesWithJSONKeys); any other payload, text or binary, is cached as its
// bytes.
//
// A secret that doesn't exist, or has no versions (NOT_FOUND), or whose payload is empty is
// reported missing - Decrypt returns 0 - and is looked up again next time. Any other failure
// (permission denied, a disabled or destroyed latest version, Google unreachable, no credentials)
// is returned with the client's error wrapped, so errors.As reaches its *apierror.APIError and
// status.Code reads its gRPC status; when the lookup's context has ended it also matches the
// context's error. A response naming a different secret, or whose payload doesn't match the
// CRC32C Google returns with it, is refused with ErrInvalidResponse. Nothing a failed fetch read is
// cached. A cached value isn't refreshed: a new secret version is picked up by a new cache.
//
// The secret never becomes a string. Its payload arrives as protobuf bytes, which the cache
// encrypts and then zeroes, refused or not. Over gRPC, the cache also has the call decode the
// response with a codec that zeroes the buffer gRPC received the message into once it has been
// decoded (proto.Unmarshal copies the payload out first), which gRPC would otherwise return to its
// buffer pool, or leave to the garbage collector, still holding the secret. What can't be zeroed is
// below the codec: the connection's read buffer and TLS's decryption buffers. Over REST the
// response is a JSON body the client reads into a []byte of its own and decodes from base64, out of
// the cache's reach; prefer gRPC (Options.REST false, the default).
//
// The cache makes its own client so that nothing logs a response: the client's debug log - on with
// GOOGLE_SDK_GO_LOGGING_LEVEL=debug, or with a logger given to it - writes every response in full,
// secret payloads included, and a client the application made could have either. New gives the
// client a logger that discards everything, after Options.ClientOptions, so that it replaces any
// logger they give and the environment variable is never consulted. The client retries UNAVAILABLE
// and RESOURCE_EXHAUSTED for up to 60 seconds by default. Close the cache (cache.RemoteCache.Close)
// to close the client. The ring is the caller's: the cache never closes keys. New makes no call
// to Secret Manager.
//
// It fails with ErrInvalidArgument when ring is nil, or projectID isn't a project number, a
// project ID (lowercase ASCII letters, digits and hyphens, starting with a letter and not ending
// with a hyphen) or a legacy domain-scoped ID such as "example.com:my-project" - it is spliced into
// every resource name, so nothing that could change the path is allowed; and with the SDK's error when it can't make the
// client (no Application Default Credentials, say).
func New(ctx context.Context, projectID string, ring hkdfguard.KeyRing, options Options) (*cache.RemoteCache, error) {
	if ring == nil {
		return nil, invalidArgument("a key ring is required.")
	}
	if !gsmcheck.IsProjectID(projectID) {
		return nil, invalidArgument("'%s' isn't a Google Cloud project ID or number.", projectID)
	}
	client, err := newClient(ctx, options.REST, options.ClientOptions)
	if err != nil {
		return nil, err
	}
	c, err := newCacheWithClient(client, projectID, ring, options)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return c, nil
}

// newCacheWithClient is New over client, which the cache closes when it is closed if client is an io.Closer.
func newCacheWithClient(client secretClient, projectID string, ring hkdfguard.KeyRing, options Options) (*cache.RemoteCache, error) {
	if client == nil {
		return nil, invalidArgument("a Secret Manager client is required.")
	}
	if ring == nil {
		return nil, invalidArgument("a key ring is required.")
	}
	if !gsmcheck.IsProjectID(projectID) {
		return nil, invalidArgument("'%s' isn't a Google Cloud project ID or number.", projectID)
	}
	return cache.NewRemote(ring, &secretStore{
		client:    client,
		projectID: projectID,
		callOptions: []gax.CallOption{gax.WithGRPCOptions(
			grpc.ForceCodecV2(receiveBufferScrubber{}), grpc.MaxCallRecvMsgSize(gsmcheck.MaxResponseBytes))},
	}, cache.RemoteOptions{Matching: cache.Exact, MissLifetime: options.MissLifetime, Logger: options.Logger})
}

// IsValidSecretName reports whether Secret Manager accepts name as a secret ID: 1-255 ASCII letters,
// digits, hyphens and underscores.
func IsValidSecretName(name string) bool { return gsmcheck.IsValidSecretName(name) }

// secretStore is the cache.SecretStore the RemoteCache fetches through.
type secretStore struct {
	client    secretClient
	projectID string

	// callOptions go with every call: over gRPC, the codec that zeroes the receive buffer.
	callOptions []gax.CallOption
}

func (s *secretStore) IsValidName(name string) bool { return IsValidSecretName(name) }

// Close closes the client, which New made.
func (s *secretStore) Close() error {
	if closer, ok := s.client.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// Fetch reads the latest version of the secret name, checks the response, and hands its payload to
// sink - zeroing the payload either way.
func (s *secretStore) Fetch(ctx context.Context, name string, sink *cache.SecretSink) error {
	response, err := s.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: "projects/" + s.projectID + "/secrets/" + name + "/versions/latest",
	}, s.callOptions...)
	if err != nil {
		if status.Code(err) == codes.NotFound && ctx.Err() == nil {
			return nil
		}
		return gsmcheck.Failed(ctx, name, err)
	}

	// The bytes the client decoded the payload into, which nothing else holds: zeroed whatever
	// happens - here for a refused response, which never reaches the sink, and by the sink, which
	// zeroes what it is given.
	payload := response.GetPayload().GetData()
	defer hkdfguard.Wipe(payload)
	if err := checkResponse(response, name, payload); err != nil {
		return err
	}
	// A payload holding a JSON object is cached whole and by key; an empty one is none.
	return sink.SetBytesWithJSONKeys(payload)
}

// checkResponse requires the response to be a version of the secret asked for, and its payload to
// come with a checksum it matches (see gsmcheck.Response).
func checkResponse(response *secretmanagerpb.AccessSecretVersionResponse, name string, payload []byte) error {
	var checksum *int64
	if p := response.GetPayload(); p != nil {
		checksum = p.DataCrc32C
	}
	if reason := gsmcheck.Response(name, response.GetName(), checksum, payload); reason != "" {
		return printable.Errorf(ErrInvalidResponse, "%s", reason)
	}
	return nil
}
