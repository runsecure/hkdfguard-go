package loopback

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// elsewhereConn is a connection that says it reaches another host, and keeps what is written to it.
type elsewhereConn struct {
	net.Conn

	mu      sync.Mutex
	written bytes.Buffer
}

func (*elsewhereConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 80}
}

func (c *elsewhereConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written.Write(p[:n])
	return n, err
}

// A name that resolved to loopback when it was checked, and elsewhere when it was connected to, is
// sent nothing.
func TestGuard_ClosesAConnectionToAnotherHost_BeforeAnythingIsWritten(t *testing.T) {
	reached := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer server.Close()
	var elsewhere *elsewhereConn
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		elsewhere = &elsewhereConn{Conn: conn}
		return elsewhere, err
	}}}

	ctx, why, end := Guard(t.Context())
	defer end()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Vault-Token", "token")
	response, err := client.Do(request)
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("the request was answered")
	}
	if !errors.Is(why(), ErrNotLoopback) {
		t.Errorf("why = %v; want ErrNotLoopback", why())
	}
	elsewhere.mu.Lock()
	defer elsewhere.mu.Unlock()
	if elsewhere.written.Len() != 0 || reached {
		t.Errorf("%d bytes were sent", elsewhere.written.Len())
	}
}

func TestGuard_LeavesALoopbackConnectionAlone(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "answer") }))
	defer server.Close()
	ctx, why, end := Guard(t.Context())
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if body, err := io.ReadAll(response.Body); err != nil || string(body) != "answer" {
		t.Errorf("read %q, %v", body, err)
	}
	end()
	if why() != nil {
		t.Errorf("why = %v; want nil", why())
	}
}

// Where redirects are followed, an https address one leads to may be anywhere; a plain-http one may not.
func TestGuardRedirected_AllowsAnotherHostOverTLSOnly(t *testing.T) {
	reached := 0
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ })
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer secure.Close()
	transport := secure.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		return &elsewhereConn{Conn: conn}, err
	}
	for name, tc := range map[string]struct {
		guard func(context.Context) (context.Context, func() error, func())
		url   string
		want  error
	}{
		"https":                    {GuardRedirected, secure.URL, nil},
		"plain http":               {GuardRedirected, plain.URL, ErrNotLoopback},
		"https, without redirects": {Guard, secure.URL, ErrNotLoopback},
	} {
		reached = 0
		ctx, why, end := tc.guard(t.Context())
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := (&http.Client{Transport: transport}).Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		if !errors.Is(why(), tc.want) || (err == nil) != (tc.want == nil) || (reached == 1) != (tc.want == nil) {
			t.Errorf("%s: why = %v, err = %v, reached %d times; want %v", name, why(), err, reached, tc.want)
		}
		end()
	}
}

func TestIsConnection(t *testing.T) {
	for name, tc := range map[string]struct {
		address net.Addr
		want    bool
	}{
		"IPv4 loopback": {&net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, true},
		"IPv6 loopback": {&net.TCPAddr{IP: net.IPv6loopback}, true},
		"Unix socket":   {&net.UnixAddr{Name: "/run/vault.sock"}, true},
		"elsewhere":     {&net.TCPAddr{IP: net.ParseIP("10.0.0.1")}, false},
		"unknown":       {&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, false},
	} {
		if got := isConnection(addressedConn{address: tc.address}); got != tc.want {
			t.Errorf("%s: %v; want %v", name, got, tc.want)
		}
	}
}

type addressedConn struct {
	net.Conn
	address net.Addr
}

func (c addressedConn) RemoteAddr() net.Addr { return c.address }
