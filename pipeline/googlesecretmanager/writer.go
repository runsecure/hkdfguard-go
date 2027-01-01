package googlesecretmanager

import (
	"context"
	"io"
	"log/slog"
	"slices"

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
	"github.com/runsecure/hkdfguard-go/internal/gsmcheck"
	"github.com/runsecure/hkdfguard-go/internal/printable"
	"github.com/runsecure/hkdfguard-go/pipeline"
)

// MaxSecretNameLength is the longest ID Secret Manager accepts for a secret.
const MaxSecretNameLength = gsmcheck.MaxSecretNameLength

// secretClient is what the writer needs of a Secret Manager client: the one call it makes. New
// makes a *secretmanager.Client; tests pass a double.
type secretClient interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest,
		opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
}

var _ secretClient = (*secretmanager.Client)(nil)

// Options are the writer's optional settings; the zero value makes a gRPC client with Application
// Default Credentials.
type Options struct {
	// ClientOptions configure the Secret Manager client New makes - credentials
	// (option.WithCredentialsFile, option.WithTokenSource, ...), endpoint, quota project, gRPC
	// connection settings - as for secretmanager.NewClient. Any logger among them
	// (option.WithLogger) is replaced by one that discards everything: the client's debug log
	// writes every response in full, secret payloads included.
	ClientOptions []option.ClientOption

	// REST makes the client speak REST (secretmanager.NewRESTClient) rather than gRPC. Prefer gRPC:
	// a REST response is a JSON body the client decodes out of the writer's reach, while over gRPC
	// the buffer the response arrived in is zeroed.
	REST bool

	// AllowPartial lets the secrets a pull found be written when it found no value for some of the
	// others; see pipeline.Options.
	AllowPartial bool
}

// newClient makes the Secret Manager client New uses: gRPC unless rest, with options, and a logger
// that discards everything last, so it replaces any the options give - and the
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

// New returns a *pipeline.Writer pulling secretNames from one Google Cloud project's Secret Manager
// through a Secret Manager client of its own, configured by options.ClientOptions, every value
// encrypted by protector - the Go port of the .NET GoogleSecretManagerSecretPipelineWriter:
//
//	writer, err := googlesecretmanager.New(ctx, "my-project", protector,
//		[]string{"db-login#password", "api-key"}, googlesecretmanager.Options{}) // Application Default Credentials: Workload Identity on GKE
//	if err != nil { ... }
//	defer writer.Close() // closes the client
//
// Each secret's latest version (projects/{project}/secrets/{id}/versions/latest) is read once with
// AccessSecretVersion, so the principal needs only secretmanager.versions.access (the Secret Manager
// Secret Accessor role), never a list permission; naming, encrypting, keeping and writing are the
// pipeline.Writer's.
//
// A secret name is a Secret Manager secret ID - 1-255 ASCII letters, digits, hyphens and
// underscores - optionally with a key after '#': "api-key" reads the latest version's whole
// payload, and "db-login#password" the password member of a payload holding a JSON object (written
// as api-key and db-login__password). A member's string is read as its text; a number, true or
// false as its JSON text. A payload that isn't UTF-8 text fails the pull with
// pipeline.ErrInvalidSecretData: the protector encrypts text.
//
// A secret that doesn't exist, or has no versions (NOT_FOUND), or whose payload is empty is
// reported missing (pipeline.ErrSecretNotFound). A response naming a different secret, or whose
// payload doesn't match the CRC32C Google returns with it, is refused with ErrInvalidResponse. Any
// other failure (permission denied, a disabled or destroyed latest version, Google unreachable, no
// credentials) is returned with the client's error wrapped, so errors.As reaches its
// *apierror.APIError and status.Code reads its gRPC status; when the pull's context has ended it
// also matches the context's error.
//
// The secret never becomes a string. Its payload arrives as protobuf bytes, which the writer
// encrypts straight from the response and then zeroes, refused or not. Over gRPC, the writer also
// has the call decode the response with a codec that zeroes the buffer gRPC received the message
// into once it has been decoded, which gRPC would otherwise return to its buffer pool still holding
// the secret. What can't be zeroed is below the codec: the connection's read buffer and TLS's
// decryption buffers. Over REST the response is a JSON body the client decodes out of the writer's
// reach; prefer gRPC (Options.REST false, the default).
//
// The writer makes its own client so that nothing logs a response: the client's debug log - on
// with GOOGLE_SDK_GO_LOGGING_LEVEL=debug, or with a logger given to it - writes every response in
// full, secret payloads included, and a client the application made could have either. New gives
// the client a logger that discards everything, after Options.ClientOptions, so that it replaces any
// logger they give and the environment variable is never consulted. Close the writer
// (pipeline.Writer.Close) to close the client. The protector is the caller's: the writer never
// closes it. New makes no call to Secret Manager.
//
// It fails with ErrInvalidArgument when projectID isn't a project number, a project ID
// (lowercase ASCII letters, digits and hyphens, starting with a letter and not ending with a
// hyphen) or a legacy domain-scoped ID such as "example.com:my-project" - it is spliced into every
// resource name, so nothing that could change the path is allowed; matching pipeline.ErrInvalidArgument too, when pipeline.New refuses
// the protector or secretNames: no protector, no names, an ID Secret Manager can't hold (see
// IsValidSecretName) with a key after '#' if any, one whose file name cache/filepersecret can't
// read, or two with the same file name in any case; and with the SDK's error when it can't make the
// client (no Application Default Credentials, say). The arguments are checked before the client is
// made.
func New(ctx context.Context, projectID string, protector hkdfguard.PipelineValueEncryptor, secretNames []string, options Options) (*pipeline.Writer, error) {
	if !gsmcheck.IsProjectID(projectID) {
		return nil, invalidArgument("'%s' isn't a Google Cloud project ID or number.", projectID)
	}
	// pipeline.New's checks of the protector and the names, before a client is made.
	if _, err := pipeline.New(protector, secretNames, &secretStore{projectID: projectID}, pipeline.Options{}); err != nil {
		return nil, &argumentError{err: err}
	}
	client, err := newClient(ctx, options.REST, options.ClientOptions)
	if err != nil {
		return nil, err
	}
	writer, err := newWriterWithClient(client, projectID, protector, secretNames, options.AllowPartial)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return writer, nil
}

// newWriterWithClient is New over client, which the writer closes when it is closed if client is an
// io.Closer.
func newWriterWithClient(client secretClient, projectID string, protector hkdfguard.PipelineValueEncryptor, secretNames []string, allowPartial bool) (*pipeline.Writer, error) {
	if client == nil {
		return nil, invalidArgument("a Secret Manager client is required.")
	}
	if !gsmcheck.IsProjectID(projectID) {
		return nil, invalidArgument("'%s' isn't a Google Cloud project ID or number.", projectID)
	}
	writer, err := pipeline.New(protector, secretNames, &secretStore{
		client:    client,
		projectID: projectID,
		callOptions: []gax.CallOption{gax.WithGRPCOptions(
			grpc.ForceCodecV2(receiveBufferScrubber{}), grpc.MaxCallRecvMsgSize(gsmcheck.MaxResponseBytes))},
	}, pipeline.Options{AllowPartial: allowPartial})
	if err != nil {
		return nil, &argumentError{err: err}
	}
	return writer, nil
}

// IsValidSecretName reports whether Secret Manager accepts name as a secret ID: 1-255 ASCII letters,
// digits, hyphens and underscores.
func IsValidSecretName(name string) bool { return gsmcheck.IsValidSecretName(name) }

// secretStore is the pipeline.SecretStore the Writer reads through.
type secretStore struct {
	client    secretClient
	projectID string

	// callOptions go with every call: over gRPC, the codec that zeroes the receive buffer.
	callOptions []gax.CallOption
}

func (s *secretStore) IsValidName(name string) bool { return IsValidSecretName(name) }

// Close closes the client, when it is an io.Closer (the *secretmanager.Client New makes).
func (s *secretStore) Close() error {
	if closer, ok := s.client.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// ReadSecret reads the latest version of the secret name, checks the response, and encrypts its
// payload - zeroing the payload either way.
func (s *secretStore) ReadSecret(ctx context.Context, name string, secret *pipeline.Secret) error {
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
	// happens.
	payload := response.GetPayload().GetData()
	defer hkdfguard.Wipe(payload)
	if err := checkResponse(response, name, payload); err != nil {
		return err
	}
	// A payload holding a JSON object is read whole and by key; an empty one is none.
	return secret.ProtectSecret(ctx, payload)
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
