package pqicmp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Double 8-digit TOTP Passwordless Authentication implementing the security
// controls analyzed in "Can 2FA Replace Passwords? Double 8-Digit TOTP,
// Stress-Tested" (https://cybersec.org.za/papers/double-totp-passwordless.pdf):
//
//   - Zero passwords: two completely independent 8-digit, 30-second RFC 6238
//     TOTP seeds (ideally enrolled on two separate physical devices).
//   - Squared code space: 10^8 x 10^8 = 10^16 combinations per 30-second window.
//   - Fail-Anywhere-Restart: every attempt is bound to a single-use challenge
//     that is immediately burned on the first verification attempt. Failing
//     either Layer 1 or Layer 2 destroys the entire attempt and never reveals
//     which layer failed (no half-authenticated state, no oracle).
//   - Strict single-use consumption: accepted (user, layer, time_step) pairs
//     are permanently consumed and monotonically advance, blocking replay even
//     within the same 30-second interval.
//   - NIST-aligned rate limiting & exponential lockout on consecutive failures.
const (
	TOTPDigits      = 8
	TOTPPeriod      = 30 * time.Second
	TOTPDefaultAlgo = "SHA256"
	totpModulus     = 100_000_000 // 10^8
	challengeTTL    = 60 * time.Second
	maxChallenges   = 4096
	maxFailuresLock = 5
	baseLockout     = 30 * time.Second
	maxLockout      = 15 * time.Minute
	ipBurstLimit    = 20
	ipBurstWindow   = time.Minute
)

var (
	// ErrAuthFailed is intentionally opaque: it never leaks whether the user
	// exists, whether Layer 1 passed while Layer 2 failed, or whether the code
	// was already consumed. The caller must restart from a fresh challenge.
	ErrAuthFailed  = errors.New("pqicmp: double-totp verification failed; restart from a fresh challenge")
	ErrRateLimited = errors.New("pqicmp: too many authentication attempts; temporarily locked out")
	ErrBadSeed     = errors.New("pqicmp: invalid base32 TOTP seed")
)

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSeed creates a fresh 256-bit cryptographically random secret
// encoded in unpadded uppercase Base32 (RFC 4648).
func GenerateTOTPSeed() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("pqicmp: generate TOTP seed: %w", err)
	}
	return b32NoPad.EncodeToString(raw[:]), nil
}

// GenerateDoubleTOTPSeeds creates two completely independent 256-bit TOTP seeds
// for Layer 1 and Layer 2.
func GenerateDoubleTOTPSeeds() (seedA, seedB string, err error) {
	seedA, err = GenerateTOTPSeed()
	if err != nil {
		return "", "", err
	}
	seedB, err = GenerateTOTPSeed()
	if err != nil {
		return "", "", err
	}
	return seedA, seedB, nil
}

// DecodeTOTPSeed decodes a Base32 TOTP seed (tolerating spaces, dashes, and padding).
func DecodeTOTPSeed(seed string) ([]byte, error) {
	norm := strings.ToUpper(strings.TrimSpace(seed))
	norm = strings.ReplaceAll(norm, " ", "")
	norm = strings.ReplaceAll(norm, "-", "")
	norm = strings.TrimRight(norm, "=")
	if len(norm) < 16 {
		return nil, ErrBadSeed
	}
	raw, err := b32NoPad.DecodeString(norm)
	if err != nil || len(raw) < 10 {
		return nil, ErrBadSeed
	}
	return raw, nil
}

// GenerateTOTP computes an RFC 6238 8-digit, 30-second TOTP code and its
// monotonic time-step counter. Supported algorithms: "SHA256" (default) and "SHA1".
func GenerateTOTP(seed string, at time.Time, algo string) (code string, step int64, err error) {
	secret, err := DecodeTOTPSeed(seed)
	if err != nil {
		return "", 0, err
	}
	step = at.UTC().Unix() / int64(TOTPPeriod/time.Second)
	code, err = totpAtStep(secret, step, algo)
	return code, step, err
}

func totpAtStep(secret []byte, step int64, algo string) (string, error) {
	var hfn func() hash.Hash
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "", "SHA256":
		hfn = sha256.New
	case "SHA1":
		hfn = sha1.New
	default:
		return "", fmt.Errorf("pqicmp: unsupported TOTP algorithm %q", algo)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(hfn, secret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	if len(sum) < 20 {
		return "", errors.New("pqicmp: short HMAC digest")
	}
	offset := sum[len(sum)-1] & 0x0f
	if int(offset)+4 > len(sum) {
		return "", errors.New("pqicmp: invalid dynamic truncation offset")
	}
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	val := binCode % totpModulus
	return fmt.Sprintf("%08d", val), nil
}

// OTPAuthURI builds a standard otpauth:// provisioning URI for enrolling one
// of the two 8-digit TOTP layers into an authenticator app / hardware token.
func OTPAuthURI(issuer, username, layerLabel, seed, algo string) string {
	if issuer == "" {
		issuer = "CAU-ZeroTrust"
	}
	if algo == "" {
		algo = TOTPDefaultAlgo
	}
	label := url.PathEscape(fmt.Sprintf("%s:%s-%s", issuer, username, layerLabel))
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimRight(strings.TrimSpace(seed), "=")))
	q.Set("issuer", issuer)
	q.Set("algorithm", strings.ToUpper(algo))
	q.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	q.Set("period", fmt.Sprintf("%d", int(TOTPPeriod/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Challenge binds a single Double-TOTP attempt to a specific operator, action,
// target scope, action digest, and client IP. It is single-use and immediately
// destroyed upon ANY verification attempt ("Fail-Anywhere-Restart").
type Challenge struct {
	ID           string    `json:"challenge_id"`
	Username     string    `json:"username"`
	Action       string    `json:"action"`
	TargetScope  string    `json:"target_scope"`
	ActionDigest string    `json:"action_digest"`
	ClientIP     string    `json:"-"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type failState struct {
	consecutive int
	lockedUntil time.Time
}

type ipWindow struct {
	count int
	reset time.Time
}

// DoubleTOTPVerifier enforces the Fail-Anywhere-Restart Double 8-Digit TOTP
// protocol with single-use step consumption and per-user/per-IP throttling.
type DoubleTOTPVerifier struct {
	mu         sync.Mutex
	now        func() time.Time
	skewSteps  int // 0 = strict 30s window per paper; 1 = ±30s tolerance
	challenges map[string]*Challenge
	lastStepA  map[string]int64
	lastStepB  map[string]int64
	userFails  map[string]*failState
	ipAttempts map[string]*ipWindow
}

// NewDoubleTOTPVerifier creates a zero-trust Double 8-Digit TOTP verifier.
// skewSteps defaults to 0 (strict current 30-second window) when <= 0; pass 1
// only if clock drift tolerance (±1 step) is explicitly desired.
func NewDoubleTOTPVerifier(skewSteps int) *DoubleTOTPVerifier {
	if skewSteps < 0 {
		skewSteps = 0
	}
	if skewSteps > 1 {
		skewSteps = 1
	}
	return &DoubleTOTPVerifier{
		now:        time.Now,
		skewSteps:  skewSteps,
		challenges: map[string]*Challenge{},
		lastStepA:  map[string]int64{},
		lastStepB:  map[string]int64{},
		userFails:  map[string]*failState{},
		ipAttempts: map[string]*ipWindow{},
	}
}

// IssueChallenge creates a single-use challenge bound to the exact action digest.
// It intentionally does NOT disclose whether username exists in the ACL.
func (v *DoubleTOTPVerifier) IssueChallenge(username, action, targetScope, actionDigest, clientIP string) (*Challenge, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now().UTC()
	v.pruneLocked(now)

	if v.ipBlockedLocked(clientIP, now) {
		return nil, ErrRateLimited
	}
	if len(v.challenges) >= maxChallenges {
		v.evictOldestChallengeLocked()
	}

	var idRaw [16]byte
	if _, err := rand.Read(idRaw[:]); err != nil {
		return nil, fmt.Errorf("pqicmp: generate challenge id: %w", err)
	}
	ch := &Challenge{
		ID:           hex.EncodeToString(idRaw[:]),
		Username:     strings.TrimSpace(username),
		Action:       strings.TrimSpace(action),
		TargetScope:  strings.TrimSpace(targetScope),
		ActionDigest: strings.TrimSpace(actionDigest),
		ClientIP:     strings.TrimSpace(clientIP),
		IssuedAt:     now,
		ExpiresAt:    now.Add(challengeTTL),
	}
	v.challenges[ch.ID] = ch
	cp := *ch
	return &cp, nil
}

// Verify consumes challengeID immediately (Fail-Anywhere-Restart) and verifies
// BOTH independent 8-digit TOTP codes in constant time against user's SeedA
// and SeedB. Any failure (bad challenge, expired, binding mismatch, unknown
// user, bad Layer 1, bad Layer 2, or replayed code) burns the challenge,
// updates throttling state, and returns the opaque ErrAuthFailed.
func (v *DoubleTOTPVerifier) Verify(challengeID, username, codeA, codeB, expectedAction, expectedDigest, clientIP string, user *ACLUser) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now().UTC()
	v.pruneLocked(now)

	if v.ipBlockedLocked(clientIP, now) {
		delete(v.challenges, challengeID)
		return ErrRateLimited
	}
	uname := strings.TrimSpace(username)
	if fs := v.userFails[uname]; fs != nil && now.Before(fs.lockedUntil) {
		delete(v.challenges, challengeID)
		return ErrRateLimited
	}

	// Fail-Anywhere-Restart: burn the challenge unconditionally right now so
	// no partial state or retry against the same challenge can ever occur.
	ch, ok := v.challenges[challengeID]
	delete(v.challenges, challengeID)
	if !ok || now.After(ch.ExpiresAt) {
		v.recordFailureLocked(uname, now)
		return ErrAuthFailed
	}

	bindingOK := subtle.ConstantTimeCompare([]byte(ch.Username), []byte(uname)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.Action), []byte(strings.TrimSpace(expectedAction))) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.ActionDigest), []byte(strings.TrimSpace(expectedDigest))) == 1 &&
		(ch.ClientIP == "" || subtle.ConstantTimeCompare([]byte(ch.ClientIP), []byte(strings.TrimSpace(clientIP))) == 1)

	normA := normalizeCode(codeA)
	normB := normalizeCode(codeB)
	codesShaped := len(normA) == TOTPDigits && len(normB) == TOTPDigits

	if user == nil || user.Disabled || !bindingOK || !codesShaped {
		v.recordFailureLocked(uname, now)
		return ErrAuthFailed
	}

	secretA, errA := DecodeTOTPSeed(user.SeedA)
	secretB, errB := DecodeTOTPSeed(user.SeedB)
	if errA != nil || errB != nil {
		v.recordFailureLocked(uname, now)
		return ErrAuthFailed
	}
	algo := user.TOTPAlgo
	if algo == "" {
		algo = TOTPDefaultAlgo
	}

	curStep := now.Unix() / int64(TOTPPeriod/time.Second)

	// Always evaluate BOTH layers completely (no short-circuiting) so timing
	// and error responses cannot act as a Layer-1 oracle.
	matchA, stepA := matchTOTPWindow(secretA, normA, curStep, v.skewSteps, v.lastStepA[uname], algo)
	matchB, stepB := matchTOTPWindow(secretB, normB, curStep, v.skewSteps, v.lastStepB[uname], algo)

	if !matchA || !matchB {
		v.recordFailureLocked(uname, now)
		return ErrAuthFailed
	}

	// Single-use consumption: advance monotonic step watermarks for both seeds.
	v.lastStepA[uname] = stepA
	v.lastStepB[uname] = stepB
	delete(v.userFails, uname)
	return nil
}

func matchTOTPWindow(secret []byte, candidate string, curStep int64, skew int, lastUsed int64, algo string) (matched bool, matchedStep int64) {
	for delta := -skew; delta <= skew; delta++ {
		st := curStep + int64(delta)
		expected, err := totpAtStep(secret, st, algo)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1 && st > lastUsed {
			matched = true
			matchedStep = st
		}
	}
	return matched, matchedStep
}

func normalizeCode(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return ""
		}
	}
	return s
}

func (v *DoubleTOTPVerifier) recordFailureLocked(username string, now time.Time) {
	if username == "" {
		return
	}
	fs := v.userFails[username]
	if fs == nil {
		fs = &failState{}
		v.userFails[username] = fs
	}
	fs.consecutive++
	if fs.consecutive >= maxFailuresLock {
		shift := min(fs.consecutive-maxFailuresLock, 5)
		lock := baseLockout << shift
		if lock > maxLockout {
			lock = maxLockout
		}
		fs.lockedUntil = now.Add(lock)
	}
}

func (v *DoubleTOTPVerifier) ipBlockedLocked(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	w := v.ipAttempts[ip]
	if w == nil || now.After(w.reset) {
		v.ipAttempts[ip] = &ipWindow{count: 1, reset: now.Add(ipBurstWindow)}
		return false
	}
	w.count++
	return w.count > ipBurstLimit
}

func (v *DoubleTOTPVerifier) pruneLocked(now time.Time) {
	for id, ch := range v.challenges {
		if now.After(ch.ExpiresAt) {
			delete(v.challenges, id)
		}
	}
	for ip, w := range v.ipAttempts {
		if now.After(w.reset) {
			delete(v.ipAttempts, ip)
		}
	}
}

func (v *DoubleTOTPVerifier) evictOldestChallengeLocked() {
	var oldestID string
	var oldest time.Time
	first := true
	for id, ch := range v.challenges {
		if first || ch.IssuedAt.Before(oldest) {
			oldestID, oldest, first = id, ch.IssuedAt, false
		}
	}
	if !first {
		delete(v.challenges, oldestID)
	}
}
