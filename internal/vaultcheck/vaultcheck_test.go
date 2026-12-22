package vaultcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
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
