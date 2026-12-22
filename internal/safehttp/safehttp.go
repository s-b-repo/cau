// Package safehttp builds HTTP clients for operator-named feed and update
// URLs with a redirect policy that cannot be downgraded or walked onto the
// host's own network: at most a bounded number of redirects, never https to
// http, and no literal loopback/private/link-local IP hosts (or localhost)
// unless the operator explicitly opted in. Cross-host https redirects
// (a feed moving hosts, e.g. to GitHub) stay allowed.
package safehttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// DefaultMaxRedirects bounds redirect chains for clients built here.
const DefaultMaxRedirects = 5

// Options configures a Client.
type Options struct {
	// AllowPrivate permits literal loopback/private/link-local IP hosts and
	// localhost. It is an explicit operator opt-in (a flag, never a default):
	// the same URL shape is what an SSRF-shaped redirect aims at.
	AllowPrivate bool
	// MaxRedirects bounds the chain; zero means DefaultMaxRedirects.
	MaxRedirects int
	// Timeout is the whole-request timeout; zero leaves it to the caller.
	Timeout time.Duration
	// Transport is the transport to use; nil means http.DefaultTransport.
	Transport http.RoundTripper
}

func (o Options) maxRedirects() int {
	if o.MaxRedirects > 0 {
		return o.MaxRedirects
	}
	return DefaultMaxRedirects
}

// Non-routable IPv4 special ranges blocked alongside standard library checks:
// RFC 1122 "this network" (0.0.0.0/8), RFC 6598 CGNAT (100.64.0.0/10), and
// RFC 1112 reserved (240.0.0.0/4).
var (
	_, thisNetPrefix, _  = net.ParseCIDR("0.0.0.0/8")
	_, cgnatPrefix, _    = net.ParseCIDR("100.64.0.0/10")
	_, reservedPrefix, _ = net.ParseCIDR("240.0.0.0/4")
)

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
		if thisNetPrefix.Contains(ip) || cgnatPrefix.Contains(ip) || reservedPrefix.Contains(ip) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// safeDialControl blocks connections to non-public IPs right before connect(),
// closing DNS-rebinding and hostname-based SSRF gaps left by URL-only checks.
func safeDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("safehttp: invalid dial address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("safehttp: refusing unparsed dial host %q", host)
	}
	if isBlockedIP(ip) {
		return fmt.Errorf("safehttp: refusing connection to non-public IP %s (pass an explicit allow-private flag to override)", ip)
	}
	return nil
}

func safeTransport(base http.RoundTripper, allowPrivate bool) http.RoundTripper {
	if allowPrivate {
		return base
	}
	var tr *http.Transport
	if base == nil {
		if def, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = def.Clone()
		} else {
			tr = &http.Transport{ForceAttemptHTTP2: true}
		}
	} else if t, ok := base.(*http.Transport); ok {
		tr = t.Clone()
	} else {
		return base
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   safeDialControl,
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}
	return tr
}

// Client returns an http.Client enforcing the redirect policy and, unless
// AllowPrivate is set, dial-time IP validation against non-public targets.
func Client(o Options) *http.Client {
	c := &http.Client{
		Timeout:       o.Timeout,
		Transport:     safeTransport(o.Transport, o.AllowPrivate),
		CheckRedirect: o.checkRedirect,
	}
	return c
}

func (o Options) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > o.maxRedirects() {
		return fmt.Errorf("safehttp: stopping after %d redirects", o.maxRedirects())
	}
	if len(via) == 0 {
		return nil
	}
	prev := via[len(via)-1].URL // audit:ok guarded by len(via) == 0 check directly above
	if prev.Scheme == "https" && req.URL.Scheme == "http" {
		return fmt.Errorf("safehttp: refusing https to http downgrade redirect to %s", req.URL.Redacted())
	}
	return ValidateURL(req.URL, o.AllowPrivate)
}

// ValidateURL refuses a URL this package will not fetch: a non-http(s)
// scheme, or a literal loopback/private/link-local/unspecified/multicast IP
// host (or localhost) without an explicit allow.
func ValidateURL(u *url.URL, allowPrivate bool) error {
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return fmt.Errorf("safehttp: refusing non-http(s) scheme %q", u.Scheme)
	}
	if allowPrivate {
		return nil
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("safehttp: refusing loopback host %s (pass an explicit allow-private flag to override)", host)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil // a DNS name: resolution-time checks are the resolver's business, and a name is how operators name feeds
	}
	if isBlockedIP(ip) {
		return fmt.Errorf("safehttp: refusing non-public IP host %s (pass an explicit allow-private flag to override)", host)
	}
	return nil
}

// ValidateRawURL parses rawurl and validates it with ValidateURL.
func ValidateRawURL(raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("safehttp: parse url: %w", err)
	}
	return ValidateURL(u, allowPrivate)
}
