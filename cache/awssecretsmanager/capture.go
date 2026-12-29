package awssecretsmanager

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/internal/awscheck"
	"github.com/runsecure/hkdfguard-go/internal/loopback"
)

// captureMiddlewareID is the capture middleware's ID in the Deserialize step.
const captureMiddlewareID = "HkdfGuardSecretCapture"

// captureMiddleware takes one GetSecretValue's secret out of the raw response body before the SDK
// parses it, handing it to sink. It belongs to one fetch - the sink is captured here, never shared -
// and runs on the goroutine that called GetSecretValue, as the sink requires: smithy's handlers are
// synchronous.
type captureMiddleware struct {
	sink *cache.SecretSink
	ran  bool   // a 2xx body was read: the output holds nothing the SDK could have parsed
	end  func() // releases a plain-http attempt's context; nil until there is one
}

// apply is the per-call optFn: it turns response-body logging off, refuses an HTTPClient that doesn't
// verify certificates - here as well as in New, for a Client New can't see into - and adds the middleware at the
// innermost end of the Deserialize step. The SDK applies APIOptions after its own middleware, and
// this optFn after the client's options - the application's APIOptions included - so Add(After)
// puts it after every other Deserialize middleware: next is the HTTP client itself, and the
// RequestResponseLogger, the interceptors and OperationDeserializer all see the redacted body.
func (m *captureMiddleware) apply(o *secretsmanager.Options) {
	o.ClientLogMode &^= aws.LogResponseWithBody
	httpClient := o.HTTPClient
	o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
		if reason := awscheck.HTTPClient(httpClient); reason != "" {
			return fmt.Errorf("%w: %s", ErrInvalidArgument, reason)
		}
		return stack.Deserialize.Add(m, middleware.After)
	})
}

// finish releases what the last attempt held; call it once GetSecretValue has returned.
func (m *captureMiddleware) finish() {
	if m.end != nil {
		m.end()
	}
}

func (*captureMiddleware) ID() string { return captureMiddlewareID }

func (m *captureMiddleware) HandleDeserialize(ctx context.Context, in middleware.DeserializeInput, next middleware.DeserializeHandler) (
	out middleware.DeserializeOutput, metadata middleware.Metadata, err error,
) {
	// Checked on the request itself, whatever chose its endpoint: BaseEndpoint, AWS_ENDPOINT_URL, a
	// profile, or a resolver.
	notLoopback := func() error { return nil }
	if request, ok := in.Request.(*smithyhttp.Request); ok && request.URL != nil {
		if reason := awscheck.Endpoint(request.URL); reason != "" {
			return out, metadata, fmt.Errorf("%w: %s", ErrInvalidArgument, reason)
		}
		if request.URL.Scheme == "http" {
			// Ended by finish, not here: the SDK reads an error answer's body after this returns.
			ctx, notLoopback, m.end = loopback.Guard(ctx)
		}
	}
	out, metadata, err = next.HandleDeserialize(ctx, in)
	if reason := notLoopback(); reason != nil {
		return out, metadata, fmt.Errorf("%w: %w", ErrInvalidArgument, reason)
	}
	if err != nil {
		return out, metadata, err
	}
	response, ok := out.RawResponse.(*smithyhttp.Response)
	if !ok || response.Response == nil || response.Body == nil || response.StatusCode < 200 || response.StatusCode > 299 {
		return out, metadata, err // an error answer: the SDK reads its code, which holds no secret
	}

	m.ran = true
	redacted, captureErr := cache.CaptureJSONBody(response.Body, m.sink, nil, "SecretString", "SecretBinary")
	_ = response.Body.Close()
	if captureErr != nil {
		response.Body = http.NoBody
		response.ContentLength = 0
		return out, metadata, captureErr
	}
	response.Body = io.NopCloser(bytes.NewReader(redacted))
	response.ContentLength = int64(len(redacted))
	return out, metadata, nil
}
