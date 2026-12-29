// Package awscheck holds the rules the AWS Secrets Manager modules - cache/awssecretsmanager and
// pipeline/awssecretsmanager - apply to a client: secrets reach it in answers only TLS protects. It
// needs only the standard library, so neither module takes a dependency for it. Each function returns
// why it refuses, or "" when it accepts.
package awscheck

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/runsecure/hkdfguard-go/internal/loopback"
)

// Endpoint returns why requests to endpoint are refused: it isn't https, or plain http to loopback (a
// local emulator, or a proxy on this host). The message leaves out anything but its scheme and host.
func Endpoint(endpoint *url.URL) string {
	switch {
	case endpoint == nil || endpoint.Scheme == "https":
		return ""
	case endpoint.Scheme == "http" && loopback.IsHost(endpoint.Hostname()):
		return ""
	}
	shown := url.URL{Scheme: endpoint.Scheme, Host: endpoint.Host}
	return fmt.Sprintf("the Secrets Manager endpoint '%s' isn't https, so every secret would cross the network in the clear. Use https; plain http is accepted only for a loopback address.", shown.String())
}

// BaseEndpoint is Endpoint for a client's BaseEndpoint setting, nil when it has none.
func BaseEndpoint(endpoint *string) string {
	if endpoint == nil {
		return ""
	}
	parsed, err := url.Parse(*endpoint)
	if err != nil {
		return "the Secrets Manager client's BaseEndpoint isn't a URL."
	}
	return Endpoint(parsed)
}

// HTTPClient returns why a client's HTTPClient is refused: its transport doesn't verify the server's
// certificate. Only an *http.Client over an *http.Transport, and the SDK's own BuildableClient, can be
// read; another type can't be seen into, and is accepted.
func HTTPClient(client any) string {
	var transport *http.Transport
	switch c := client.(type) {
	case *http.Client:
		if c != nil {
			transport, _ = c.Transport.(*http.Transport)
		}
	case interface{ GetTransport() *http.Transport }:
		transport = c.GetTransport()
	}
	if transport == nil || transport.TLSClientConfig == nil || !transport.TLSClientConfig.InsecureSkipVerify {
		return ""
	}
	return "the Secrets Manager client doesn't verify the server's TLS certificate (InsecureSkipVerify), so anyone on the network path could read every secret, or answer with their own. Give its transport the CA that issued the certificate (RootCAs, or AWS_CA_BUNDLE) instead."
}
