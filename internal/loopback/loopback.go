// Package loopback decides whether a plain-http address keeps what is sent to it on this host, and
// closes a connection that turns out not to. It needs only the standard library.
package loopback

import (
	"context"
	"errors"
	"net"
	"net/http/httptrace"
	"strings"
	"time"
)

// ErrNotLoopback is why a request guarded by Guard was ended.
var ErrNotLoopback = errors.New("the connection for a plain-http address isn't to a loopback address, so nothing was sent on it: it would have left this host in the clear")

// resolveTimeout bounds resolving localhost.
const resolveTimeout = 5 * time.Second

// LookupHost resolves a host name; tests replace it.
var LookupHost = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// IsHost reports whether host is a loopback IP address, or localhost resolving to loopback addresses
// only.
func IsHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if !strings.EqualFold(host, "localhost") {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	addresses, err := LookupHost(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			return false
		}
	}
	return true
}

// Guard is ctx for one request to a plain-http address that was accepted as loopback - where localhost
// is resolved once to decide that, and again for each connection. Every connection the request gets is
// closed, before anything is written to it, unless it is to a loopback address or a Unix socket, and
// the request is ended: why then returns ErrNotLoopback, and nil otherwise. Call end once the response
// has been read. It relies on the transport reporting its connections (net/http/httptrace), as
// *http.Transport does.
func Guard(ctx context.Context) (guarded context.Context, why func() error, end func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	guarded = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if !isConnection(info.Conn) {
			// Closed here, before the request is written: ending the context alone would race the write.
			_ = info.Conn.Close()
			cancel(ErrNotLoopback)
		}
	}})
	why = func() error {
		if errors.Is(context.Cause(ctx), ErrNotLoopback) {
			return ErrNotLoopback
		}
		return nil
	}
	return guarded, why, func() { cancel(nil) }
}

func isConnection(connection net.Conn) bool {
	switch remote := connection.RemoteAddr().(type) {
	case *net.TCPAddr:
		return remote.IP.IsLoopback()
	case *net.UnixAddr:
		return true
	}
	return false
}
