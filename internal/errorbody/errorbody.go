// Package errorbody decides what an SDK sees of an HTTP error response's body. The Azure SDK reads
// the body of every response of status 400 or more whole, into memory, below any policy a client
// can add, and quotes it in its *azcore.ResponseError, which is logged; a server, or anything
// between it and the process, could make that body as large as it liked, or have it hold the secret
// itself. The Azure Key Vault modules put Transport under their clients so that no error body is
// read past MaxBytes, and only one that is Key Vault's own error reaches the SDK. It needs only the
// standard library, so no module takes a dependency for it.
package errorbody

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// MaxBytes is the longest body taken for Key Vault's own error, whose bodies are a few hundred
// bytes; no more than one byte past it is read.
const MaxBytes = 64 * 1024

// Doer is an HTTP transport as azcore's policy.Transporter is: an *http.Client is one.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Transport is a Doer that sends each request through Next. Of a response whose status isn't 2xx it
// passes on Key Vault's own error body - a JSON object holding a single "error" object, of at most
// MaxBytes - as it came, for its code and message, and replaces any other with an error naming only
// the status (code ResponseWithheld). A 2xx body - the secret - passes untouched: the module reads
// it itself, with its own limit.
type Transport struct {
	Next Doer
}

// Do implements Doer.
func (t Transport) Do(req *http.Request) (*http.Response, error) {
	resp, err := t.Next.Do(req)
	if resp != nil && resp.Body != nil && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		// A body cut short by a read error isn't whole JSON, so it is withheld; the status still stands.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
		_ = resp.Body.Close()
		if len(body) > MaxBytes || !isKeyVaultError(body) {
			clear(body) // it could hold the secret
			body = withheld(resp.StatusCode)
			if resp.Header == nil {
				resp.Header = http.Header{}
			}
			resp.Header.Set("Content-Type", "application/json")
			resp.Header.Del("Content-Encoding")
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		if resp.Header.Get("Content-Length") != "" {
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	return resp, err
}

func withheld(status int) []byte {
	return fmt.Appendf(nil, `{"error":{"code":"ResponseWithheld","message":"HkdfGuard withheld the body of this %d response to a secret request: it wasn't a Key Vault error, and could hold the secret."}}`, status)
}

// isKeyVaultError reports whether body is exactly {"error":{...}}: Key Vault's error shape.
func isKeyVaultError(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	if token, err := decoder.Token(); err != nil || token != "error" {
		return false
	}
	var value json.RawMessage
	if err := decoder.Decode(&value); err != nil || value[0] != '{' {
		return false
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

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

// Limit is a Transport over next, or over AzureDefaultClient when next is nil.
func Limit(next Doer) Transport {
	if next == nil {
		next = AzureDefaultClient()
	}
	return Transport{Next: next}
}
