package awscheck

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
)

func TestBaseEndpoint_TakesPlainHTTPOnlyOnLoopback(t *testing.T) {
	for endpoint, refused := range map[string]bool{
		"https://secretsmanager.us-east-1.amazonaws.com": false,
		"http://127.0.0.1:4566":                          false,
		"http://[::1]:4566":                              false,
		"http://secretsmanager.us-east-1.amazonaws.com":  true,
		"http://10.0.0.1:4566":                           true,
		"http://localhost.example.com":                   true,
		"ftp://127.0.0.1":                                true,
		"::not a url":                                    true,
	} {
		if reason := BaseEndpoint(&endpoint); (reason != "") != refused {
			t.Errorf("%s: %q", endpoint, reason)
		}
	}
	if BaseEndpoint(nil) != "" {
		t.Error("no endpoint was refused")
	}
	secret := "http://user:hunter2@example.com/hunter2?hunter2"
	if reason := BaseEndpoint(&secret); strings.Contains(reason, "hunter2") || !strings.Contains(reason, "example.com") {
		t.Errorf("the reason quotes more than the host: %q", reason)
	}
}

type buildable struct{ transport *http.Transport }

func (b buildable) GetTransport() *http.Transport { return b.transport }

func TestHTTPClient_RefusesOnlyATransportThatSkipsVerification(t *testing.T) {
	skips := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	for name, tc := range map[string]struct {
		client  any
		refused bool
	}{
		"skips":               {&http.Client{Transport: skips}, true},
		"the SDK's own skips": {buildable{skips}, true},
		"verifies":            {&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}, false},
		"the SDK's own":       {buildable{&http.Transport{}}, false},
		"default transport":   {&http.Client{}, false},
		"none":                {nil, false},
		"no client":           {(*http.Client)(nil), false},
	} {
		if reason := HTTPClient(tc.client); (reason != "") != tc.refused {
			t.Errorf("%s: %q", name, reason)
		}
	}
}
