package gsmcheck

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

func TestResponse_RequiresTheChecksumOfAPayload(t *testing.T) {
	const name, version = "item", "projects/1/secrets/item/versions/3"
	payload := []byte("value")
	right, wrong := CRC32C(payload), CRC32C(payload)^1
	for label, tc := range map[string]struct {
		responseName string
		checksum     *int64
		payload      []byte
		refusal      string
	}{
		"matches":                   {version, &right, payload, ""},
		"doesn't match":             {version, &wrong, payload, "doesn't match its CRC32C"},
		"no checksum":               {version, nil, payload, "without its CRC32C"},
		"no payload, no checksum":   {version, nil, nil, ""},
		"another secret's response": {"projects/1/secrets/other/versions/3", &right, payload, "with a version of another secret"},
		"not a version":             {"projects/1/secrets/other", &right, payload, "isn't a secret version's"},
	} {
		reason := Response(name, tc.responseName, tc.checksum, tc.payload)
		if (tc.refusal == "") != (reason == "") || !strings.Contains(reason, tc.refusal) {
			t.Errorf("%s: %q; want %q", label, reason, tc.refusal)
		}
		if strings.Contains(reason, "other") && !strings.Contains(reason, "another") {
			t.Errorf("%s: the reason quotes the answer: %q", label, reason)
		}
	}
}

func TestIsProjectID_IsGooglesRule_NotAPathPiece(t *testing.T) {
	for id, want := range map[string]bool{
		"my-project": true, "123456789012": true, "example.com:my-project": true, "p": true,
		"": false, ".": false, "..": false, "example.com:..": false, ":": false, "a..b": false, "My-Project": false,
		"-project": false, "project-": false, "1project": false, "a/b": false, "a b": false, "my.project": false, "p\n": false,
	} {
		if got := IsProjectID(id); got != want {
			t.Errorf("IsProjectID(%q) = %v", id, got)
		}
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLimitResponses_RefusesALongAnswer_AndCutsALongError(t *testing.T) {
	for _, tc := range []struct {
		status, length, want int
		err                  error
	}{
		{200, 0, 0, nil},
		{200, MaxResponseBytes, MaxResponseBytes, nil},
		{200, MaxResponseBytes + 1, MaxResponseBytes, ErrResponseTooLarge},
		{403, MaxErrorBytes, MaxErrorBytes, nil},
		{403, MaxResponseBytes + 1, MaxErrorBytes, nil},
	} {
		for name, wrap := range map[string]func(io.Reader) io.Reader{
			"whole": func(r io.Reader) io.Reader { return r }, "by halves": iotest.HalfReader, "with its end": iotest.DataErrReader,
		} {
			client := &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(wrap(strings.NewReader(strings.Repeat("x", tc.length))))}, nil
			})}
			response, err := LimitResponses(client).Get("http://example.invalid/")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			if len(body) != tc.want || !errors.Is(err, tc.err) {
				t.Errorf("%d of %d bytes, %s: read %d, %v", tc.status, tc.length, name, len(body), err)
			}
			if _, again := response.Body.Read(make([]byte, 1)); tc.err != nil && !errors.Is(again, tc.err) {
				t.Errorf("read again after a refusal: %v", again)
			}
		}
	}
}

func TestLimitResponses_LeavesTheClientItIsGivenAsItWas(t *testing.T) {
	client := &http.Client{}
	if limited := LimitResponses(client); limited == client || client.Transport != nil || limited.Transport.(limitedTransport).base != http.DefaultTransport {
		t.Error("the client was changed, or its default transport isn't used")
	}
	failure := errors.New("unreachable")
	client.Transport = roundTripper(func(*http.Request) (*http.Response, error) { return nil, failure })
	if _, err := LimitResponses(client).Get("http://example.invalid/"); !errors.Is(err, failure) {
		t.Errorf("got %v", err)
	}
}
