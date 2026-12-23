// Package errorbody caps what an SDK reads of an HTTP error response's body. The Azure SDK reads
// the body of every response of status 400 or more whole, into memory, below any policy a client
// can add, and quotes it in its *azcore.ResponseError; a server, or anything between it and the
// process, could make that body as large as it liked. The Azure Key Vault modules put Transport
// under their clients so that no error body is read past MaxBytes. It needs only the standard
// library, so no module takes a dependency for it.
package errorbody

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"
)

// MaxBytes is the most of an error response's body that is read; the rest is dropped, so an SDK
// sees the body cut there. Key Vault's own error bodies are a few hundred bytes.
const MaxBytes = 64 * 1024

// Doer is an HTTP transport as azcore's policy.Transporter is: an *http.Client is one.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Transport is a Doer that sends each request through Next and cuts the body of any response whose
// status isn't 2xx at MaxBytes. A 2xx body - the secret - passes untouched: the module reads it
// itself, with its own limit.
type Transport struct {
	Next Doer
}

// Do implements Doer.
func (t Transport) Do(req *http.Request) (*http.Response, error) {
	resp, err := t.Next.Do(req)
	if resp != nil && resp.Body != nil && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		resp.Body = &limitedBody{Reader: io.LimitReader(resp.Body, MaxBytes), closer: resp.Body}
		if resp.ContentLength > MaxBytes {
			resp.ContentLength = -1
		}
	}
	return resp, err
}

// limitedBody reads at most MaxBytes of a body, and closes the whole of it.
type limitedBody struct {
	io.Reader
	closer io.Closer
}

func (b *limitedBody) Close() error { return b.closer.Close() }

// AzureDefaultClient is a new *http.Client configured as azcore's default one, which a client
// without ClientOptions.Transport uses (github.com/Azure/azure-sdk-for-go/sdk/internal/transport,
// as of azcore 1.24): the Azure modules wrap it in Transport when the caller gives no transport,
// since azcore's own can't be reached from here.
func AzureDefaultClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:    tls.VersionTLS12,
			Renegotiation: tls.RenegotiateFreelyAsClient,
		},
		HTTP2: &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 5 * time.Second},
	}}
}
