package vaultcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type wrappingTransport struct{ inner http.RoundTripper }

func (w wrappingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return w.inner.RoundTrip(r)
}

type fakeConfig struct{ SRVLookup bool }

type fakeClient struct{ config *fakeConfig }

func TestSRVLookup_RefusesOnlyALookupThatWouldChooseTheHost(t *testing.T) {
	on, off := &fakeClient{&fakeConfig{true}}, &fakeClient{&fakeConfig{false}}
	for name, tc := range map[string]struct {
		address string
		client  any
		refused bool
	}{
		"looked up":              {"https://vault.example.com", on, true},
		"a port":                 {"https://vault.example.com:8200", on, false},
		"off":                    {"https://vault.example.com", off, false},
		"a client it can't read": {"https://vault.example.com", struct{}{}, false},
		"no client":              {"https://vault.example.com", nil, false},
	} {
		reason := SRVLookup(tc.address, tc.client)
		if (reason != "") != tc.refused {
			t.Errorf("%s: %q", name, reason)
		}
		if tc.refused && !strings.Contains(reason, "VAULT_SRV_LOOKUP") {
			t.Errorf("%s: the reason doesn't say how to fix it: %q", name, reason)
		}
	}
	if Check("https://vault.example.com", on, func() *http.Client { return nil }, true, "secret") == "" {
		t.Error("Check accepted a client that looks its host up")
	}
}

func TestTLSVerification_RefusesOnlyATransportThatSkipsIt(t *testing.T) {
	skips := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	for name, tc := range map[string]struct {
		client  *http.Client
		refused bool
	}{
		"skips verification":        {&http.Client{Transport: skips}, true},
		"verifies":                  {&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}, false},
		"no TLS configuration":      {&http.Client{Transport: &http.Transport{}}, false},
		"default transport":         {&http.Client{}, false},
		"no client":                 {nil, false},
		"a wrapper it can't see in": {&http.Client{Transport: wrappingTransport{skips}}, false},
	} {
		reason := TLSVerification(tc.client)
		if (reason != "") != tc.refused {
			t.Errorf("%s: %q", name, reason)
		}
		if tc.refused && !strings.Contains(reason, "VAULT_SKIP_VERIFY") {
			t.Errorf("%s: the reason doesn't say how to fix it: %q", name, reason)
		}
	}
}

// A transport whose TLS configuration sets a minimum below TLS 1.2 is refused, saying how to fix it;
// an unset minimum (Go's default) or TLS 1.2 or higher is accepted.
func TestTLSVerification_RefusesAMinimumVersionBelowTLS12(t *testing.T) {
	for version, refused := range map[uint16]bool{
		0: false, tls.VersionTLS10: true, tls.VersionTLS11: true, tls.VersionTLS12: false, tls.VersionTLS13: false,
	} {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: version}}}
		reason := TLSVerification(client)
		if (reason != "") != refused {
			t.Errorf("MinVersion %s: %q", tls.VersionName(version), reason)
		}
		if refused && !strings.Contains(reason, "tls.VersionTLS12") {
			t.Errorf("MinVersion %s: the reason doesn't say how to fix it: %q", tls.VersionName(version), reason)
		}
	}
}

func TestAddress_NeverQuotesCredentials_QueriesOrFragments(t *testing.T) {
	for _, address := range []string{
		"https://user:hunter2@vault.example.com:8200",
		"https://vault.example.com:8200/?token=hunter2",
		"https://vault.example.com:8200/#hunter2",
		"http://user:hunter2@vault.example.com:8200",
		"::hunter2::not a url",
		"vault.example.com/hunter2",
	} {
		reason := Address(address)
		if reason == "" || strings.Contains(reason, "hunter2") {
			t.Errorf("Address(%q) = %q", address, reason)
		}
	}
	if reason := Address("http://vault.example.com:8200/v1"); !strings.Contains(reason, "'http://vault.example.com:8200/v1'") {
		t.Errorf("an address with nothing to hide is named: %q", reason)
	}
}

func TestAddress_TakesLocalhostOverHTTP_OnlyWhenItResolvesToLoopbackAlone(t *testing.T) {
	answers := map[string][]net.IPAddr{
		"loopback only": {{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}},
		"one elsewhere": {{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("203.0.113.7")}},
		"elsewhere":     {{IP: net.ParseIP("203.0.113.7")}},
		"nothing":       nil,
	}
	previous := lookupHost
	t.Cleanup(func() { lookupHost = previous })

	for name, answer := range answers {
		lookupHost = func(context.Context, string) ([]net.IPAddr, error) { return answer, nil }
		accepted := Address("http://localhost:8200") == ""
		if accepted != (name == "loopback only") {
			t.Errorf("%s: accepted = %v", name, accepted)
		}
	}

	lookupHost = func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("no resolver") }
	if Address("http://localhost:8200") == "" {
		t.Error("a failed lookup was accepted")
	}
	// An IP address is never resolved, and https is never resolved at all.
	if Address("http://127.0.0.1:8200") != "" || Address("http://[::1]:8200") != "" || Address("https://localhost:8200") != "" {
		t.Error("a loopback IP or https was refused")
	}
	if Address("http://loopback:8200") == "" || Address("http://localhost.example.com:8200") == "" {
		t.Error("another name was taken as loopback")
	}
}

type fakeAddressConfig struct{ Address string }

type fakeAddressClient struct{ config *fakeAddressConfig }

// A plain-http client is refused when its transport would send requests through a proxy, which
// carries the token off the host (review finding M1); https, a Unix socket, and no proxy are not.
func TestProxy_RefusesAPlainHTTPClientThatWouldUseAProxy(t *testing.T) {
	proxyURL, _ := url.Parse("http://user:pass@proxy.corp.example:3128")
	via := func(p func(*http.Request) (*url.URL, error)) *http.Client {
		return &http.Client{Transport: &http.Transport{Proxy: p}}
	}
	tcp := &fakeAddressClient{&fakeAddressConfig{"http://127.0.0.1:8200"}}
	unix := &fakeAddressClient{&fakeAddressConfig{"unix:///run/vault/agent.sock"}}
	for name, tc := range map[string]struct {
		address    string
		client     any
		httpClient *http.Client
		refused    string
	}{
		"a proxy for loopback http":    {"http://127.0.0.1:8200", tcp, via(http.ProxyURL(proxyURL)), "proxy.corp.example:3128"},
		"a Proxy function that fails":  {"http://127.0.0.1:8200", tcp, via(func(*http.Request) (*url.URL, error) { return nil, errors.New("no") }), "failed"},
		"a Proxy function that panics": {"http://127.0.0.1:8200", tcp, via(func(*http.Request) (*url.URL, error) { panic("no") }), "panicked"},
		"no proxy for this host":       {"http://127.0.0.1:8200", tcp, via(func(*http.Request) (*url.URL, error) { return nil, nil }), ""},
		"no Proxy function":            {"http://127.0.0.1:8200", tcp, &http.Client{Transport: &http.Transport{}}, ""},
		"https":                        {"https://vault.example.com:8200", tcp, via(http.ProxyURL(proxyURL)), ""},
		"a Unix socket":                {"http://localhost", unix, via(http.ProxyURL(proxyURL)), ""},
		"another RoundTripper":         {"http://127.0.0.1:8200", tcp, &http.Client{Transport: roundTripper{}}, ""},
	} {
		reason := Proxy(tc.address, tc.client, tc.httpClient)
		if tc.refused == "" && reason != "" {
			t.Errorf("%s: refused: %s", name, reason)
		}
		if tc.refused != "" && !strings.Contains(reason, tc.refused) {
			t.Errorf("%s: %q; want a refusal naming %q", name, reason, tc.refused)
		}
		if strings.Contains(reason, "pass") {
			t.Errorf("%s: the proxy's credentials are quoted: %s", name, reason)
		}
	}
}

type roundTripper struct{}

func (roundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func TestIsMissingSecretBody_AcceptsOnlyVaultsTwoShapes(t *testing.T) {
	for body, want := range map[string]bool{
		`{"errors":[]}`: true,
		`{"request_id":"1","data":{"data":null,"metadata":{"version":2,"destroyed":true}}}`: true,
		` {"errors": [ ] } `: true,

		``:                                 false,
		`{}`:                               false,
		`null`:                             false,
		`[]`:                               false,
		`{"errors":null}`:                  false,
		`{"errors":["permission denied"]}`: false,
		`{"errors":{}}`:                    false,
		`{"ERRORS":[]}`:                    false,
		`{"message":"no route matched"}`:   false,
		`{"data":null}`:                    false,
		`{"data":{"data":null}}`:           false,
		`{"data":{"metadata":null}}`:       false,
		`{"data":{"metadata":[]}}`:         false,
		`{"errors":[]} trailing`:           false,
		`<html>Not Found</html>`:           false,
	} {
		if got := IsMissingSecretBody([]byte(body)); got != want {
			t.Errorf("%q: %v; want %v", body, got, want)
		}
	}
}
