package errorbody

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTransport_CutsAnErrorBody_AndLeavesASuccessfulOneWhole(t *testing.T) {
	large := strings.Repeat("x", 3*MaxBytes)
	for status, want := range map[int]int{
		http.StatusOK:                  len(large),
		http.StatusNotFound:            MaxBytes,
		http.StatusUnauthorized:        MaxBytes,
		http.StatusInternalServerError: MaxBytes,
		http.StatusMovedPermanently:    MaxBytes,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, large)
		}))
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		request, _ := http.NewRequest(http.MethodGet, server.URL, nil)
		resp, err := Transport{Next: client}.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || len(body) != want {
			t.Errorf("%d: read %d bytes, %v; want %d", status, len(body), err, want)
		}
		if status != http.StatusOK && resp.ContentLength > MaxBytes {
			t.Errorf("%d: content length %d", status, resp.ContentLength)
		}
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
		server.Close()
	}
}

func TestAzureDefaultClient_RequiresTLS12(t *testing.T) {
	transport := AzureDefaultClient().Transport.(*http.Transport)
	if transport.TLSClientConfig.MinVersion < 0x0303 || transport.Proxy == nil {
		t.Errorf("%+v", transport)
	}
}
