// Package vaultcheck holds the checks the HashiCorp Vault secret modules - cache/hashicorpvault and
// pipeline/hashicorpvault - make of the application's Vault client and of the paths they are given.
// It needs only the standard library, so neither module takes a dependency for it: the client is
// read by reflection, and each check returns why it refuses ("" when it accepts), which the module
// wraps in its own ErrInvalidArgument.
package vaultcheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"

	"github.com/runsecure/hkdfguard-go/internal/loopback"
	"github.com/runsecure/hkdfguard-go/internal/printable"
	"github.com/runsecure/hkdfguard-go/internal/vaulttls"
)

// Allowed is what a module's Options let a client and mount path be; the zero value is the default.
type Allowed struct {
	Redirects             bool // a client that follows redirects
	ReservedMountSegments bool // sys, auth and identity after a mount path's first segment, and in KV version 1 paths

	HTTPSOnly bool // refuse plain http even on loopback
}

// Check returns why a module's New refuses the *api.Client client - whose address is address, and
// whose configuration's HttpClient httpClient returns - and the KV engine's mountPath: the first of
// Address, HTTPSOnly (when allowed asks), Proxy, SRVLookup, TLSVerification, TLSFiles,
// vaulttls.CheckEnvironmentRoots (for https, which a client that follows redirects may be sent to from
// any address), Redirects (unless allowed) and MountPath to refuse; "" when none does.
func Check(address string, client any, httpClient func() *http.Client, allowed Allowed, mountPath string) string {
	reason := Address(address)
	if reason == "" && allowed.HTTPSOnly {
		reason = HTTPSOnly(address, client)
	}
	if reason == "" {
		reason = Proxy(address, client, httpClient())
	}
	if reason == "" {
		reason = SRVLookup(address, client)
	}
	if reason == "" {
		reason = TLSVerification(httpClient())
	}
	if reason == "" {
		reason = TLSFiles(httpClient())
	}
	if reason == "" && (!strings.HasPrefix(address, "http://") || allowed.Redirects && Redirects(client, httpClient) != "") {
		reason = vaulttls.CheckEnvironmentRoots(httpClient(), "hashicorpvault.ConfigureTLS", os.Getenv)
	}
	if reason == "" && !allowed.Redirects {
		reason = Redirects(client, httpClient)
	}
	if reason == "" {
		reason = MountPath(mountPath, allowed.ReservedMountSegments)
	}
	return reason
}

// Address returns why a Vault client's address - as api.Client.Address returns it - is refused: it
// would send the token in the clear (http anywhere but loopback), or carries credentials, a query or
// a fragment. A client whose address is a Unix socket (unix://, a local Vault Agent's listener)
// reports it as http://localhost, and is accepted: the token never leaves the host, and the socket's
// file permissions decide who listens on it.
//
// Loopback is a loopback IP address, or localhost when every address it resolves to is loopback: a
// hosts file or resolver that sends localhost elsewhere would otherwise carry the token off the
// host in the clear. The name is resolved again when the client connects, which GuardLoopback checks.
//
// No message quotes the address whole: it can hold credentials (VAULT_ADDR is often set by hand).
// One that can't be parsed isn't quoted at all; any other is named by scheme, host and path alone.
func Address(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "the Vault client's address isn't absolute, e.g. https://vault.example.com:8200 (it isn't quoted here, since it may hold credentials)."
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback.IsHost(u.Hostname())) {
		return fmt.Sprintf("the Vault client's address '%s' must be https; http is allowed only on a loopback address (a local Vault Agent or dev server; localhost only when it resolves to loopback alone), since every request carries a token.", Redact(u))
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Sprintf("the Vault client's address '%s' must not hold credentials, a query or a fragment.", Redact(u))
	}
	return ""
}

// HTTPSOnly returns why a Vault client is refused where plain http isn't allowed even on loopback:
// any local account can listen on a loopback port the Vault Agent isn't holding just then, and be sent
// the token. A Unix-socket client is accepted, as Address says.
func HTTPSOnly(address string, client any) string {
	if u, err := url.Parse(address); err != nil || u.Scheme == "https" || isUnixSocket(client) {
		return ""
	}
	return "the Vault client's address is plain http, and Options.RequireHTTPS is set. Use https, or a Unix socket whose folder only trusted accounts can write."
}

// isUnixSocket reports whether the *api.Client client's address is a Unix socket.
func isUnixSocket(client any) bool {
	field := configField(client, "Address")
	return field.Kind() == reflect.String && strings.HasPrefix(field.String(), "unix://")
}

// GuardLoopback is ctx for one request to address, a Vault client's. When address is plain http - which
// Address allows only on loopback, resolving localhost before the client resolves it again for each
// connection - the request is ended, with nothing sent, if its connection isn't to loopback or a Unix
// socket after all: why then returns the reason, and nil otherwise (see loopback.Guard). With redirects,
// which is Options.AllowRedirects, an https address one leads to may be on any host (see
// loopback.GuardRedirected). Call end once the response has been read.
func GuardLoopback(ctx context.Context, address string, redirects bool) (guarded context.Context, why func() error, end func()) {
	if u, err := url.Parse(address); err == nil && u.Scheme == "https" {
		return ctx, func() error { return nil }, func() {}
	}
	if redirects {
		return loopback.GuardRedirected(ctx)
	}
	return loopback.Guard(ctx)
}

// MaxErrorBody is the most of an error answer's body read: Vault's own are a few hundred bytes, and a
// deleted KV version 2 secret's metadata, with its custom metadata, fits well within it.
const MaxErrorBody = 64 * 1024

// LimitErrorBody cuts the body of response at MaxErrorBody, unless it is a 2xx answer, whose body the
// module reads itself, with its own limit. The client reads an error's body whole, into memory. One
// cut short isn't JSON, so the client reports it as an unknown error, which no module quotes.
func LimitErrorBody(response *http.Response) {
	if response == nil || response.Body == nil || response.StatusCode >= 200 && response.StatusCode <= 299 {
		return
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(response.Body, MaxErrorBody), response.Body}
}

// CheckRetry is the type of api.Config's CheckRetry, which the client calls with each answer before it
// reads an error's body.
type CheckRetry = func(ctx context.Context, response *http.Response, err error) (bool, error)

// LimitErrorBodies is checkRetry - or fallback, when that is nil - with each answer's body limited first
// (see LimitErrorBody). A checkRetry that came from here is returned as it is, so that a client given to
// many caches doesn't gather a layer from each.
func LimitErrorBodies(checkRetry, fallback CheckRetry) CheckRetry {
	if checkRetry == nil {
		checkRetry = fallback
	}
	if limitsErrorBodies(checkRetry) {
		return checkRetry
	}
	return limiting(checkRetry)
}

// limiting is the one place the limiting function is made, so that limitsErrorBodies knows it by its
// code. Inlined, it could be compiled more than once.
//
//go:noinline
func limiting(checkRetry CheckRetry) CheckRetry {
	return func(ctx context.Context, response *http.Response, err error) (bool, error) {
		LimitErrorBody(response)
		return checkRetry(ctx, response, err)
	}
}

func limitsErrorBodies(checkRetry CheckRetry) bool {
	return reflect.ValueOf(checkRetry).Pointer() == reflect.ValueOf(limiting(nil)).Pointer()
}

// maxErrorText is the most characters of a server's own error text put in a message.
const maxErrorText = 1024

// ErrorText is the errors Vault listed in an answer, as a message quotes them: joined, printable, and
// cut to a sensible length.
func ErrorText(listed []string) string {
	trimmed := make([]string, len(listed))
	for i, e := range listed {
		// Vault's errors often end in blank lines ("1 error occurred:\n\t* permission denied\n\n").
		trimmed[i] = strings.TrimSpace(e)
	}
	return printable.Limited(strings.Join(trimmed, "; "), maxErrorText)
}

// Redact is u's scheme, host and path: never its user information, query or fragment.
func Redact(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// Proxy returns why a Vault client is refused for sending its plain-http requests through a proxy.
// Address allows http only on loopback, on the ground that the token never leaves the host; a proxy
// breaks that: the request, X-Vault-Token included, goes to the proxy in the clear, and the proxy's
// answer is taken as the secret. The client's transport sets one from VAULT_PROXY_ADDR or
// VAULT_HTTP_PROXY with http.ProxyURL, which - unlike http.ProxyFromEnvironment - doesn't exempt
// loopback. Its Proxy function is asked for a request to address, and any proxy, or a failure to
// answer (an error or a panic), refuses.
//
// An https address is accepted: a proxy sees only a CONNECT tunnel, and TLS verification is checked
// separately. So is a Unix-socket client (unix://, which the client reports as http://localhost):
// its transport dials the socket whatever proxy is set. Only a *http.Transport can be read - nil
// means http.DefaultTransport; a RoundTripper of another type can't be seen into, and is accepted:
// make sure it sends a loopback address no proxy.
func Proxy(address string, client any, httpClient *http.Client) (reason string) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" {
		return ""
	}
	if isUnixSocket(client) {
		return ""
	}
	var transport http.RoundTripper = http.DefaultTransport
	if httpClient != nil && httpClient.Transport != nil {
		transport = httpClient.Transport
	}
	t, ok := transport.(*http.Transport)
	if !ok || t.Proxy == nil {
		return ""
	}

	refuse := func(proxy string) string {
		return fmt.Sprintf("the Vault client's address '%s' is plain http, and its transport sends it through a proxy%s (as VAULT_PROXY_ADDR, VAULT_HTTP_PROXY or HTTP_PROXY sets), which would carry the Vault token off the host in the clear. Unset the proxy for this client (NO_PROXY, or api.Config.HttpClient's Transport.Proxy), or use https.", Redact(u), proxy)
	}
	defer func() {
		if recover() != nil {
			reason = refuse(" (its Proxy function panicked, so where requests go can't be known)")
		}
	}()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/v1/sys/health"}).String(), nil)
	if err != nil {
		return ""
	}
	proxy, err := t.Proxy(request)
	switch {
	case err != nil:
		return refuse(" (its Proxy function failed, so where requests go can't be known)")
	case proxy != nil:
		return refuse(fmt.Sprintf(" '%s'", Redact(proxy)))
	}
	return ""
}

// SRVLookup returns why the *api.Client client, whose address is address, is refused for choosing
// the host its requests go to from DNS SRV records. With SRVLookup set (VAULT_SRV_LOOKUP) and no
// port in its address, the client sends each request to the first target a _http._tcp SRV record
// for the address's host names, keeping the scheme - and Go verifies the server's certificate
// against that target, not the address. Whoever can answer the DNS query could then name a host of
// their own, with a certificate of its own, and be sent the token. An address with a port is never
// looked up, and is accepted, as is a client this can't read the setting from: one made by a version
// of the client that has none.
func SRVLookup(address string, client any) string {
	u, err := url.Parse(address)
	if err != nil || u.Port() != "" {
		return ""
	}
	if field := configField(client, "SRVLookup"); field.Kind() != reflect.Bool || !field.Bool() {
		return ""
	}
	return fmt.Sprintf("the Vault client looks its host up in DNS SRV records (SRVLookup, as VAULT_SRV_LOOKUP sets), which would send the Vault token to whatever host a DNS answer names for '%s'. Give the address its port, e.g. https://vault.example.com:8200, or turn SRV lookup off.", Redact(u))
}

// TLSVerification returns why a Vault client's HTTP client is refused for not verifying the server's
// certificate, or for accepting a TLS version below vaulttls.MinVersion (an explicit MinVersion
// lower than TLS 1.2; unset is Go's default, which hashicorpvault.ConfigureTLS makes explicit):
// its transport's TLS configuration sets InsecureSkipVerify, as api.DefaultConfig does
// when VAULT_SKIP_VERIFY is set, or api.Config.ConfigureTLS with Insecure. Every request carries the
// token, and a secret or a DEK, so an https address is worth no more than http without it: anyone
// on the path could present any certificate. It is refused even for a loopback address, where it
// only ever reflects a configuration meant for somewhere else.
//
// Only a *http.Transport can be read - nil means http.DefaultTransport. A RoundTripper of another
// type (a tracing or retrying wrapper, say) can't be seen into, and is accepted: verify that its
// inner transport verifies.
func TLSVerification(httpClient *http.Client) string {
	var transport http.RoundTripper = http.DefaultTransport
	if httpClient != nil && httpClient.Transport != nil {
		transport = httpClient.Transport
	}
	t, ok := transport.(*http.Transport)
	if !ok || t.TLSClientConfig == nil {
		return ""
	}
	if t.TLSClientConfig.InsecureSkipVerify {
		return "the Vault client doesn't verify the server's TLS certificate (InsecureSkipVerify, as VAULT_SKIP_VERIFY or api.Config.ConfigureTLS with Insecure sets), so anyone on the network path could receive the token and every secret or DEK. Unset VAULT_SKIP_VERIFY and give the client the CA that issued Vault's certificate (VAULT_CACERT) instead."
	}
	if version := t.TLSClientConfig.MinVersion; version != 0 && version < vaulttls.MinVersion {
		return fmt.Sprintf("the Vault client accepts %s (its TLS MinVersion), below the TLS 1.2 every request - each carrying the token, and a secret or a DEK - needs. Leave MinVersion unset, or set it to tls.VersionTLS12 or higher; hashicorpvault.ConfigureTLS raises it.", tls.VersionName(version))
	}
	return ""
}

// TLSFiles returns why a Vault client's HTTP client is refused for TLS settings - a CA pool or a
// client certificate - that hashicorpvault.ConfigureTLS didn't load (see vaulttls.Check): they were
// read from files no one checked only a trusted account could write.
func TLSFiles(httpClient *http.Client) string {
	return vaulttls.Check(httpClient, "hashicorpvault.ConfigureTLS")
}

// Redirects returns why a Vault client is refused for following a redirect, which would carry
// X-Vault-Token to wherever it points. client is the *api.Client; httpClient is the HttpClient of
// its configuration (client.CloneConfig().HttpClient). The client follows one 301, 302 or 307 itself
// unless its api.Config set DisableRedirects (VAULT_DISABLE_REDIRECTS); and its HttpClient follows
// any number unless its CheckRedirect stops them, as api.DefaultConfig's does
// (http.ErrUseLastResponse). Go's HTTP client drops only Authorization and cookies on a redirect to
// another host, never X-Vault-Token.
func Redirects(client any, httpClient func() *http.Client) string {
	if disables, known := DisablesRedirects(client); !known {
		return "whether the Vault client follows redirects can't be told with this version of github.com/hashicorp/vault/api; set Options.AllowRedirects only if every redirect target may see the token."
	} else if !disables {
		return "the Vault client follows a redirect itself, which would send the Vault token wherever it points. Set DisableRedirects on the api.Config it was made from (or VAULT_DISABLE_REDIRECTS=true), or set Options.AllowRedirects if every redirect target may see the token."
	}
	if followsHTTPRedirects(httpClient()) {
		return "the Vault client's HttpClient follows redirects, which would send the Vault token wherever they point. Make its CheckRedirect return http.ErrUseLastResponse, as api.DefaultConfig's does, or set Options.AllowRedirects if every redirect target may see the token."
	}
	return ""
}

// DisablesRedirects reads the DisableRedirects the *api.Client client was made with. The client has
// no getter for it, and CloneConfig doesn't copy it, so it is read from the client's configuration
// by reflection - read only, and set only before the client is made, so never written while it is
// read. known is false when this version of the client keeps it elsewhere, which the modules treat
// as following redirects.
func DisablesRedirects(client any) (disables, known bool) {
	field := configField(client, "DisableRedirects")
	if field.Kind() != reflect.Bool {
		return false, false
	}
	return field.Bool(), true
}

// configField is the field name of the configuration the *api.Client client was made with, read by
// reflection - read only - or the zero Value when this version of the client has no such field.
func configField(client any, name string) reflect.Value {
	c := reflect.ValueOf(client)
	if c.Kind() != reflect.Pointer || c.IsNil() || c.Elem().Kind() != reflect.Struct {
		return reflect.Value{}
	}
	config := c.Elem().FieldByName("config")
	if config.Kind() != reflect.Pointer || config.IsNil() || config.Elem().Kind() != reflect.Struct {
		return reflect.Value{}
	}
	return config.Elem().FieldByName(name)
}

// followsHTTPRedirects reports whether httpClient would follow a redirect from Vault to another host:
// its CheckRedirect is nil, or lets one through (or panics).
func followsHTTPRedirects(httpClient *http.Client) (follows bool) {
	if httpClient == nil || httpClient.CheckRedirect == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			follows = true
		}
	}()
	from, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://vault.invalid/v1/secret/data/item", nil)
	if err != nil {
		return true
	}
	to, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://redirect.invalid/v1/secret/data/item", nil)
	if err != nil {
		return true
	}
	to.Response = &http.Response{StatusCode: http.StatusTemporaryRedirect, Request: from}
	return httpClient.CheckRedirect(to, []*http.Request{from}) == nil
}

// MountPath returns why mountPath is refused as a KV engine's mount path: it isn't a Vault path (see
// IsValidPath), or one of its segments is sys, auth or identity, ignoring case. Those are Vault's own
// APIs, at the top level and under every namespace - Vault Enterprise and HCP Vault take a namespace as
// a path prefix, so the mount path "admin/sys" is namespace admin's sys API - and never where a KV
// engine is mounted. allowReserved accepts them after the first segment, for an engine that really is
// mounted at a path such as "team/sys".
func MountPath(mountPath string, allowReserved bool) string {
	if IsValidPath(mountPath) {
		first, rest, _ := strings.Cut(mountPath, "/")
		if isReserved(first) {
			return fmt.Sprintf("the mount path '%s' starts with one of Vault's own APIs (sys, auth or identity), which is never where a KV engine is mounted.", mountPath)
		}
		if !allowReserved && HasReservedSegment(rest) {
			return fmt.Sprintf("the mount path '%s' holds sys, auth or identity, which is Vault's own API if what comes before it is a namespace. Set Options.AllowReservedMountSegments if a KV engine really is mounted there.", mountPath)
		}
		return ""
	}
	return fmt.Sprintf("the mount path '%s' isn't a Vault path: '/'-separated segments of ASCII letters, digits, '-', '_' and '.', none \".\" or \"..\".", mountPath)
}

// HasReservedSegment reports whether any of path's segments is sys, auth or identity, ignoring case. A
// KV version 1 path follows the mount path directly, so if that is really a namespace, or a namespace
// and part of the path are, such a path reaches the namespace's own API with the client's token.
func HasReservedSegment(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		if isReserved(segment) {
			return true
		}
	}
	return false
}

// isReserved is for a segment of a valid path, so an ASCII one: lower-casing it ignores ASCII case alone.
func isReserved(segment string) bool {
	switch strings.ToLower(segment) {
	case "sys", "auth", "identity":
		return true
	}
	return false
}

// IsValidPath reports whether path is '/'-separated segments, none empty, "." or "..", of ASCII
// letters, digits, '-', '_' and '.': a path that stays where it's put.
func IsValidPath(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.') {
				return false
			}
		}
	}
	return true
}

// IsMissingSecretBody reports whether body, the body of a 404 answer, is Vault's own answer for
// "nothing at this path": a JSON object with an "errors" array that is empty, or - for a KV version
// 2 secret whose latest version is deleted or destroyed - one with no errors whose "data" object
// holds a "metadata" object. Anything else, such as {}, null, or a gateway's or another service's
// JSON, is not: a 404 from something other than Vault's KV engine must fail the lookup, not report
// the secret missing and let a later source answer. Member names are matched exactly.
func IsMissingSecretBody(body []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || top == nil {
		return false
	}
	if raw, ok := top["errors"]; ok {
		var errs []json.RawMessage
		if json.Unmarshal(raw, &errs) != nil || errs == nil || len(errs) != 0 {
			return false
		}
		return true
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(top["data"], &data) != nil || data == nil {
		return false
	}
	var metadata map[string]json.RawMessage
	return json.Unmarshal(data["metadata"], &metadata) == nil && metadata != nil
}

// IsMissingSecret is IsMissingSecretBody of response, a 404 answer, reading at most MaxErrorBody of it.
func IsMissingSecret(response *http.Response) bool {
	if response == nil || response.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxErrorBody))
	return err == nil && IsMissingSecretBody(body)
}

// RefusedMessage describes Vault's refusal to read the secret at path: its status, and the errors it
// listed, if any.
func RefusedMessage(path string, status int, listed []string) string {
	detail := ""
	if len(listed) > 0 {
		detail = ": " + ErrorText(listed)
	}
	return fmt.Sprintf("Vault refused to read '%s': %d %s%s", path, status, http.StatusText(status), detail)
}
