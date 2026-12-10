package vaultcheck

import (
	"crypto/tls"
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
