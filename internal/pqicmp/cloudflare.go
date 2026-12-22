package pqicmp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/s-b-repo/cau/internal/safehttp"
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
	AccessTeamDomain  string   `json:"access_team_domain,omitempty"`
	AccessJWKSURL     string   `json:"access_jwks_url,omitempty"`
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

// ValidateCloudflareAccess cryptographically verifies Cloudflare Access
// Zero-Trust JWT assertions (RS256/RS384/RS512/ES256) against the configured
// Cloudflare Access JWKS endpoint when cf.RequireCFAccess is enabled. Fails
// closed if no JWKS/team domain is configured or if signature verification fails.
func ValidateCloudflareAccess(r *http.Request, cf CloudflareConfig, now time.Time) error {
	if !cf.Enabled || !cf.RequireCFAccess {
		return nil
	}
	jwksURL := cfJWKSURL(cf)
	if jwksURL == "" {
		return errors.New("pqicmp: RequireCFAccess is enabled but neither AccessTeamDomain nor AccessJWKSURL is configured (fail-closed)")
	}
	if strings.TrimSpace(cf.AccessAudience) == "" {
		return errors.New("pqicmp: RequireCFAccess is enabled but AccessAudience is empty (fail-closed)")
	}
	jwtStr := strings.TrimSpace(r.Header.Get("Cf-Access-Jwt-Assertion"))
	if jwtStr == "" {
		return errors.New("pqicmp: missing Cf-Access-Jwt-Assertion header")
	}
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return errors.New("pqicmp: malformed Cf-Access-Jwt-Assertion JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("pqicmp: invalid Cf-Access-Jwt-Assertion header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return errors.New("pqicmp: invalid Cf-Access-Jwt-Assertion header")
	}
	switch hdr.Alg {
	case "RS256", "RS384", "RS512", "ES256":
	default:
		return fmt.Errorf("pqicmp: unsupported Cf-Access-Jwt-Assertion alg %q", hdr.Alg)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) == 0 {
		return errors.New("pqicmp: invalid Cf-Access-Jwt-Assertion signature encoding")
	}
	key, err := fetchCFJWK(r.Context(), jwksURL, hdr.Kid, now)
	if err != nil {
		return fmt.Errorf("pqicmp: verify Cf-Access-Jwt-Assertion key: %w", err)
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(hdr.Alg, key, signingInput, sigBytes); err != nil {
		return fmt.Errorf("pqicmp: Cf-Access-Jwt-Assertion signature invalid: %w", err)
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

func cfJWKSURL(cf CloudflareConfig) string {
	if u := strings.TrimSpace(cf.AccessJWKSURL); u != "" {
		parsed, err := url.Parse(u)
		if err != nil { // audit:ok invalid JWKS URL fails closed by returning empty string
			return ""
		}
		if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())) {
			return ""
		}
		return u
	}
	dom := strings.TrimSpace(cf.AccessTeamDomain)
	if dom == "" {
		return ""
	}
	dom = strings.TrimSuffix(dom, "/")
	if strings.HasPrefix(dom, "http://") {
		parsed, err := url.Parse(dom)
		if err != nil || !isLoopbackHost(parsed.Hostname()) {
			return ""
		}
	} else if !strings.HasPrefix(dom, "https://") {
		dom = "https://" + dom
	}
	if strings.HasSuffix(dom, "/cdn-cgi/access/certs") {
		return dom
	}
	return dom + "/cdn-cgi/access/certs"
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type jwksCacheEntry struct {
	fetchedAt     time.Time
	lastMissFetch time.Time
	keys          map[string]crypto.PublicKey
	anyKey        crypto.PublicKey
}

const cfJWKSMissCooldown = 30 * time.Second

var (
	cfJWKSMu    sync.Mutex
	cfJWKSCache = map[string]jwksCacheEntry{}
	cfJWKSHTTP  = &http.Client{Timeout: 8 * time.Second}
)

func fetchCFJWK(ctx context.Context, jwksURL, kid string, now time.Time) (crypto.PublicKey, error) {
	cfJWKSMu.Lock()
	ent, ok := cfJWKSCache[jwksURL]
	if ok && now.Sub(ent.fetchedAt) < 15*time.Minute {
		if kid != "" {
			if k, found := ent.keys[kid]; found {
				cfJWKSMu.Unlock()
				return k, nil
			}
			// Cooldown prevents unknown-kid spam from hammering the JWKS endpoint.
			if now.Sub(ent.lastMissFetch) < cfJWKSMissCooldown {
				cfJWKSMu.Unlock()
				return nil, fmt.Errorf("JWKS key id %q not found (refresh on cooldown)", kid)
			}
			ent.lastMissFetch = now
			cfJWKSCache[jwksURL] = ent
		} else if ent.anyKey != nil {
			cfJWKSMu.Unlock()
			return ent.anyKey, nil
		}
	}
	cfJWKSMu.Unlock()

	parsedJWKS, err := url.Parse(jwksURL)
	if err != nil {
		return nil, err
	}
	if parsedJWKS.Scheme != "https" && !(parsedJWKS.Scheme == "http" && isLoopbackHost(parsedJWKS.Hostname())) {
		return nil, errors.New("JWKS endpoint must use https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	client := safehttp.Client(safehttp.Options{
		AllowPrivate: isLoopbackHost(parsedJWKS.Hostname()),
		Timeout:      8 * time.Second,
	})
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	var anyKey crypto.PublicKey
	for _, k := range doc.Keys {
		var pub crypto.PublicKey
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(nb) < 256 || len(eb) == 0 || len(eb) > 8 {
				continue
			}
			var eVal int
			for _, b := range eb {
				eVal = (eVal << 8) | int(b)
			}
			if eVal < 3 {
				continue
			}
			pub = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eVal}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil || len(xb) == 0 || len(yb) == 0 {
				continue
			}
			x := new(big.Int).SetBytes(xb)
			y := new(big.Int).SetBytes(yb)
			curve := elliptic.P256()
			if !curve.IsOnCurve(x, y) {
				continue
			}
			pub = &ecdsa.PublicKey{
				Curve: curve,
				X:     x,
				Y:     y,
			}
		default:
			continue
		}
		if anyKey == nil {
			anyKey = pub
		}
		if k.Kid != "" {
			keys[k.Kid] = pub
		}
	}
	if anyKey == nil {
		return nil, errors.New("no usable signing keys in JWKS")
	}
	cfJWKSMu.Lock()
	cfJWKSCache[jwksURL] = jwksCacheEntry{fetchedAt: now, keys: keys, anyKey: anyKey}
	cfJWKSMu.Unlock()

	if kid != "" {
		if k, found := keys[kid]; found {
			return k, nil
		}
		return nil, fmt.Errorf("JWKS has no key matching kid %q", kid)
	}
	return anyKey, nil
}

func verifyJWTSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS256")
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA256, sum[:], sig)
	case "RS384":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS384")
		}
		sum := sha512.Sum384(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA384, sum[:], sig)
	case "RS512":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS512")
		}
		sum := sha512.Sum512(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA512, sum[:], sig)
	case "ES256":
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ES256")
		}
		if len(sig) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		sum := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ek, sum[:], r, s) {
			return errors.New("ECDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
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
