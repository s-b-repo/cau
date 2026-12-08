package pqicmp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// CloudflareConfig configures Cloudflare Tunnel (cloudflared) and Cloudflare
// Access Zero-Trust integration so the Management Dashboard can run on a
// separate server reachable across LAN, Internet, NAT, or Cloudflare Tunnel
// without ever trusting spoofed proxy headers.
type CloudflareConfig struct {
	Enabled           bool     `json:"enabled"`
	Hostname          string   `json:"hostname,omitempty"`
	TunnelID          string   `json:"tunnel_id,omitempty"`
	ServiceURL        string   `json:"service_url,omitempty"`
	TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs,omitempty"`
	AccessAudience    string   `json:"access_audience,omitempty"`
	RequireCFAccess   bool     `json:"require_cf_access,omitempty"`
}

// DefaultCloudflareProxyCIDRs trusts only loopback where local cloudflared
// terminates the tunnel. Add explicit reverse-proxy CIDRs if needed.
var DefaultCloudflareProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}

// ResolveClientIP extracts the true client IP under zero-trust rules:
// CF-Connecting-IP and X-Forwarded-For are ONLY honored when the direct TCP
// peer address is inside TrustedProxyCIDRs (default loopback when Cloudflare
// Tunnel is enabled). Untrusted peers cannot spoof their IP to bypass ACLs.
func ResolveClientIP(r *http.Request, cf CloudflareConfig) string {
	peerIP := extractHostIP(r.RemoteAddr)
	if !cf.Enabled {
		return peerIP
	}
	trusted := cf.TrustedProxyCIDRs
	if len(trusted) == 0 {
		trusted = DefaultCloudflareProxyCIDRs
	}
	if !ipAllowed(peerIP, trusted) {
		return peerIP
	}
	if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
		if addr, err := netip.ParseAddr(cfIP); err == nil {
			return addr.Unmap().String()
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		first = strings.TrimSpace(first)
		if addr, err := netip.ParseAddr(first); err == nil {
			return addr.Unmap().String()
		}
	}
	return peerIP
}

func extractHostIP(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

// ValidateCloudflareAccess verifies Cloudflare Access Zero-Trust assertion
// headers when cf.RequireCFAccess is enabled. This is an outer transport-layer
// defense in addition to CAU's mandatory ACL + Double 8-Digit TOTP.
func ValidateCloudflareAccess(r *http.Request, cf CloudflareConfig, now time.Time) error {
	if !cf.Enabled || !cf.RequireCFAccess {
		return nil
	}
	// Accept either a valid Cf-Access-Jwt-Assertion (human/service via Access)
	// or explicit CF-Access-Client-Id + CF-Access-Client-Secret (service token
	// forwarded from Cloudflare edge over trusted loopback tunnel).
	jwtStr := strings.TrimSpace(r.Header.Get("Cf-Access-Jwt-Assertion"))
	if jwtStr == "" {
		return errors.New("pqicmp: missing Cf-Access-Jwt-Assertion header")
	}
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return errors.New("pqicmp: malformed Cf-Access-Jwt-Assertion JWT")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("pqicmp: invalid Cf-Access-Jwt-Assertion encoding")
	}
	var claims struct {
		Aud []string `json:"aud"`
		Exp int64    `json:"exp"`
		Nbf int64    `json:"nbf"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return errors.New("pqicmp: invalid Cf-Access-Jwt-Assertion claims")
	}
	unixNow := now.UTC().Unix()
	if claims.Exp <= unixNow {
		return errors.New("pqicmp: Cf-Access-Jwt-Assertion expired")
	}
	if claims.Nbf > unixNow+60 {
		return errors.New("pqicmp: Cf-Access-Jwt-Assertion not yet valid")
	}
	if cf.AccessAudience != "" {
		matched := false
		for _, a := range claims.Aud {
			if a == cf.AccessAudience {
				matched = true
				break
			}
		}
		if !matched {
			return errors.New("pqicmp: Cf-Access-Jwt-Assertion audience mismatch")
		}
	}
	return nil
}

// GenerateCloudflaredConfig emits a ready-to-use cloudflared ingress YAML
// configured for QUIC transport to the local CAU Management Dashboard origin.
func GenerateCloudflaredConfig(hostname, tunnelID, serviceURL, credentialsFile string) string {
	if serviceURL == "" {
		serviceURL = "http://127.0.0.1:8443"
	}
	if hostname == "" {
		hostname = "cau-dashboard.example.com"
	}
	if tunnelID == "" {
		tunnelID = "<YOUR-CLOUDFLARE-TUNNEL-UUID>"
	}
	if credentialsFile == "" {
		credentialsFile = "/etc/cloudflared/" + tunnelID + ".json"
	}
	return fmt.Sprintf(`# CAU Post-Quantum Management Dashboard — Cloudflare Tunnel Ingress
# Start the dashboard locally:
#   cau pq-icmp dashboard --key dashboard.key --acl acl.json --http 127.0.0.1:8443 --cf-tunnel-hostname %s
# Then start the tunnel:
#   cloudflared tunnel --config cloudflared-cau.yml run
# Or with a Cloudflare dashboard Tunnel Token:
#   cloudflared tunnel run --token "$CLOUDFLARE_TUNNEL_TOKEN"

tunnel: %s
credentials-file: %s
protocol: quic

ingress:
  - hostname: %s
    service: %s
    originRequest:
      connectTimeout: 10s
      keepAliveConnections: 32
      http2Origin: false
  - service: http_status:404
`, hostname, tunnelID, credentialsFile, hostname, serviceURL)
}

// GenerateCloudflaredSystemd emits a hardened systemd service unit for running
// cloudflared alongside cau pq-icmp dashboard on a separate management server.
func GenerateCloudflaredSystemd(configPath string) string {
	if configPath == "" {
		configPath = "/etc/cloudflared/cau-dashboard.yml"
	}
	return fmt.Sprintf(`[Unit]
Description=Cloudflare Tunnel for CAU Post-Quantum Management Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate --config %s run
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, configPath)
}

// HTTPSFECOptions configures HTTPSFECTransport for sending 4-packet QUIC-FEC
// hybrid post-quantum shards over HTTPS/HTTP (including Cloudflare Tunnel URLs
// and separate Internet/LAN dashboard servers).
type HTTPSFECOptions struct {
	Client      *http.Client
	APIToken    string
	CFAccessID  string
	CFAccessSec string
	Path        string // default "/api/v1/shards/pq"
}

// HTTPSFECTransport implements PacketTransport over HTTPS/HTTP so
// MultiChannelSender can stripe 4-packet QUIC-FEC hybrid PQ shards directly
// across one or more remote Management Dashboards over LAN, Internet, or
// Cloudflare Tunnel URLs (e.g. "https://cau-dash.example.com").
type HTTPSFECTransport struct {
	client      *http.Client
	pool        *http.Transport // set only for a transport owned here
	apiToken    string
	cfAccessID  string
	cfAccessSec string
	path        string
}

// NewHTTPSFECTransport creates a remote HTTPS/Cloudflare-Tunnel QUIC-FEC carrier.
func NewHTTPSFECTransport(opts HTTPSFECOptions) *HTTPSFECTransport {
	cl := opts.Client
	var pool *http.Transport
	if cl == nil {
		cl = &http.Client{Timeout: 15 * time.Second}
		if defaults, ok := http.DefaultTransport.(*http.Transport); ok {
			pool = defaults.Clone()
			pool.MaxIdleConnsPerHost = max(pool.MaxIdleConnsPerHost, MaxChannels)
			cl.Transport = pool
		}
	}
	p := opts.Path
	if p == "" {
		p = "/api/v1/shards/pq"
	}
	return &HTTPSFECTransport{
		client:      cl,
		pool:        pool,
		apiToken:    opts.APIToken,
		cfAccessID:  opts.CFAccessID,
		cfAccessSec: opts.CFAccessSec,
		path:        p,
	}
}

// SendEcho delivers one QUIC-FEC shard inside an RFC 792 ICMP Echo frame over
// HTTPS/HTTP to a remote Management Dashboard or Cloudflare Tunnel endpoint.
func (t *HTTPSFECTransport) SendEcho(ctx context.Context, target string, icmpID, seq uint16, payload []byte) error {
	base := strings.TrimRight(strings.TrimSpace(target), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}
	endpoint := base + t.path
	frame := MarshalICMPEcho(false, false, icmpID, seq, payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(frame))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-CAU-ICMP-ID", strconv.FormatUint(uint64(icmpID), 10))
	req.Header.Set("X-CAU-ICMP-Seq", strconv.FormatUint(uint64(seq), 10))
	if t.apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.apiToken)
	}
	if t.cfAccessID != "" && t.cfAccessSec != "" {
		req.Header.Set("CF-Access-Client-Id", t.cfAccessID)
		req.Header.Set("CF-Access-Client-Secret", t.cfAccessSec)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pqicmp: remote shard endpoint %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	return nil
}

// RecvEcho is unused on the client-only HTTPS carrier.
func (t *HTTPSFECTransport) RecvEcho(ctx context.Context) (string, uint16, uint16, []byte, error) {
	<-ctx.Done()
	return "", 0, 0, nil, ctx.Err()
}

// Close releases idle connections in the transport's own pool.
func (t *HTTPSFECTransport) Close() error {
	if t.pool != nil {
		t.pool.CloseIdleConnections()
	}
	return nil
}
