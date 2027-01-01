package errorbody

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func answer(t *testing.T, status int, body string) (*http.Response, string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	resp, err := Transport{Next: client}.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	read, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(read)
}

func TestTransport_LeavesASuccessfulBody_AndKeyVaultsOwnError(t *testing.T) {
	for _, test := range []struct {
		status int
		body   string
	}{
		{http.StatusOK, strings.Repeat("x", 3*MaxBytes)},
		{http.StatusForbidden, `{"error":{"code":"Forbidden","message":"no","innererror":{"code":"AccessDenied"}}}`},
		{http.StatusNotFound, " {\"error\" : {\"code\":\"SecretNotFound\"} }\n"},
	} {
		if resp, got := answer(t, test.status, test.body); got != test.body || resp.StatusCode != test.status {
			t.Errorf("%d: got %d bytes, status %d", test.status, len(got), resp.StatusCode)
		}
	}
}

func TestTransport_WithholdsAnyOtherErrorBody(t *testing.T) {
	for name, body := range map[string]string{
		"a value":            `{"value":"S3CRET"}`,
		"a value beside it":  `{"error":{"code":"Forbidden"},"value":"S3CRET"}`,
		"a value before it":  `{"value":"S3CRET","error":{"code":"Forbidden"}}`,
		"text":               "S3CRET",
		"an error string":    `{"error":"S3CRET"}`,
		"another case":       `{"Error":{"code":"S3CRET"}}`,
		"something after it": `{"error":{}} S3CRET`,
		"cut short":          `{"error":{"code":"S3CRET"}`,
		"nothing":            "",
		"too long":           `{"error":{"message":"S3CRET` + strings.Repeat("x", 3*MaxBytes) + `"}}`,
	} {
		for _, status := range []int{http.StatusMovedPermanently, http.StatusForbidden, http.StatusBadGateway} {
			resp, got := answer(t, status, body)
			if strings.Contains(got, "S3CRET") || !strings.Contains(got, `"code":"ResponseWithheld"`) || !isKeyVaultError([]byte(got)) {
				t.Errorf("%s, %d: got %.200s", name, status, got)
			}
			if resp.StatusCode != status || resp.ContentLength != int64(len(got)) {
				t.Errorf("%s, %d: status %d, content length %d", name, status, resp.StatusCode, resp.ContentLength)
			}
		}
	}
}

func TestAzureDefaultClient_RequiresTLS12(t *testing.T) {
	transport := AzureDefaultClient().Transport.(*http.Transport)
	if transport.TLSClientConfig.MinVersion < 0x0303 || transport.Proxy == nil {
		t.Errorf("%+v", transport)
	}
}
