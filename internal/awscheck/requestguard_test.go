package awscheck

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/runsecure/hkdfguard-go/internal/loopback"
)

func TestRequestGuard_LeavesAnythingButPlainHTTPAlone(t *testing.T) {
	var guard RequestGuard
	for _, endpoint := range []*url.URL{nil, {Scheme: "https", Host: "example.com"}} {
		ctx, reason := guard.Begin(t.Context(), endpoint)
		if ctx != t.Context() || reason != "" || guard.Err() != nil {
			t.Errorf("%v: reason %q, err %v", endpoint, reason, guard.Err())
		}
	}
	guard.End()
	if _, reason := guard.Begin(t.Context(), &url.URL{Scheme: "http", Host: "example.com"}); reason == "" {
		t.Error("plain http to another host was accepted")
	}
}

// elsewhere is a connection that reports a remote address off this host.
type elsewhere struct{ net.Conn }

func (elsewhere) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 80} }

func TestRequestGuard_EndsARequestThatLeavesThisHost_AndStartsAfresh(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	get := func(ctx context.Context, leaves bool) {
		transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil && leaves {
				connection = elsewhere{connection}
			}
			return connection, err
		}}
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		if response, err := transport.RoundTrip(request); err == nil {
			_ = response.Body.Close()
		}
	}

	var guard RequestGuard
	first, reason := guard.Begin(t.Context(), endpoint)
	if reason != "" {
		t.Fatal(reason)
	}
	get(first, true)
	if !errors.Is(guard.Err(), loopback.ErrNotLoopback) {
		t.Fatalf("got %v; want ErrNotLoopback", guard.Err())
	}

	second, _ := guard.Begin(t.Context(), endpoint)
	get(second, false)
	if guard.Err() != nil || second.Err() != nil {
		t.Fatalf("a retry on loopback: %v, %v", guard.Err(), second.Err())
	}
	guard.End()
	if second.Err() == nil {
		t.Error("End didn't release the request's context")
	}
}
