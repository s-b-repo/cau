package pqicmp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (d *Dashboard) consumeEnrollTokenLocked(rawToken string, now time.Time) (bool, string) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return false, ""
	}
	gotHash := hashSecretHex(rawToken)
	if d.bootstrapHash != "" && secureSecretMatch(gotHash, d.bootstrapHash) {
		return true, ""
	}
	for i := range d.enrollTokens {
		t := &d.enrollTokens[i]
		if t.Revoked || now.After(t.ExpiresAt) {
			continue
		}
		if t.MaxUses > 0 && t.Uses >= t.MaxUses {
			continue
		}
		if secureSecretMatch(gotHash, t.TokenHash) {
			t.Uses++
			return true, t.Group
		}
	}
	return false, ""
}

func (d *Dashboard) handleCancelCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		CommandID   string `json:"command_id"`
		Reason      string `json:"reason"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.CommandID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "command_id is required"})
		return
	}
	digest := ComputeActionDigest("command:cancel", nil, req.CommandID, req.Reason)
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, "command:cancel", digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, "command:cancel", nil, req.CommandID, req.ChallengeID, "deny", err.Error())
		status := http.StatusUnauthorized
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	d.mu.Lock()
	var target *SeriousCommand
	for _, c := range d.commands {
		if c.CommandID == req.CommandID {
			target = c
			break
		}
	}
	if target == nil {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "command not found"})
		return
	}
	if _, err := d.acl.Authorize(user.Username, target.Action, target.Targets, clientIP, time.Now().UTC()); err != nil {
		d.mu.Unlock()
		d.audit.Record(user.Username, clientIP, "command:cancel", target.Targets, target.CommandID, req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if target.Status == "completed" || target.Status == "cancelled" {
		cp := *target
		d.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "command already " + cp.Status, "command": cp})
		return
	}
	prevStatus := target.Status
	target.Status = "cancelled"
	if serr := d.saveStateLocked(); serr != nil {
		target.Status = prevStatus
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	cp := *target
	d.mu.Unlock()

	d.audit.Record(user.Username, clientIP, "command:cancel", cp.Targets, cp.CommandID, req.ChallengeID, "allow", strings.TrimSpace(req.Reason))
	writeJSON(w, http.StatusOK, cp)
}

func (d *Dashboard) handleAgentSetStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		AgentID     string `json:"agent_id"`
		Status      string `json:"status"` // active, suspended, isolated
		Reason      string `json:"reason"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.AgentID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent_id and status are required"})
		return
	}
	newStatus := strings.ToLower(strings.TrimSpace(req.Status))
	if newStatus != "active" && newStatus != "suspended" && newStatus != "isolated" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be active, suspended, or isolated"})
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "agent:set-status"
	}
	digest := ComputeActionDigest(PermACLManage, []string{req.AgentID}, newStatus, reason)
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
		return
	}
	if _, err := d.acl.Authorize(req.Username, PermACLManage, []string{req.AgentID}, clientIP, time.Now().UTC()); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	d.mu.Lock()
	ag, ok := d.agents[req.AgentID]
	if !ok {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
		return
	}
	prevStatus := ag.Status
	ag.Status = newStatus
	if serr := d.saveStateLocked(); serr != nil {
		ag.Status = prevStatus
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	cp := *ag
	d.mu.Unlock()

	d.audit.Record(user.Username, clientIP, PermACLManage, []string{req.AgentID}, "", req.ChallengeID, "allow", "agent status -> "+newStatus+" ("+reason+")")
	writeJSON(w, http.StatusOK, cp)
}

func (d *Dashboard) handlePolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		d.withReadAuth(PermAgentsRead, func(w http.ResponseWriter, r *http.Request) {
			d.mu.RLock()
			out := append([]FleetPolicyEntry(nil), d.policies...)
			d.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "policies": out})
		})(w, r)
	case http.MethodPost:
		clientIP := ResolveClientIP(r, d.cf)
		if d.acl == nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
			return
		}
		body := http.MaxBytesReader(w, r.Body, 64<<10)
		defer body.Close()
		var req struct {
			ChallengeID string   `json:"challenge_id"`
			Username    string   `json:"username"`
			TOTP1       string   `json:"totp1"`
			TOTP2       string   `json:"totp2"`
			Kind        string   `json:"kind"` // allow or quarantine
			Targets     []string `json:"targets"`
			Artifact    string   `json:"artifact"`
			Reason      string   `json:"reason"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil || len(req.Targets) == 0 || strings.TrimSpace(req.Artifact) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind, targets, and artifact are required"})
			return
		}
		kind := strings.ToLower(strings.TrimSpace(req.Kind))
		perm := PermCommandMassAllow
		if kind == "quarantine" {
			perm = PermCommandMassQuarantine
		} else if kind != "allow" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be allow or quarantine"})
			return
		}
		digest := ComputeActionDigest(perm, req.Targets, req.Artifact, req.Reason)
		user := d.acl.Lookup(req.Username)
		if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, perm, digest, clientIP, user); err != nil {
			d.audit.Record(req.Username, clientIP, perm, req.Targets, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
			return
		}
		if _, err := d.acl.Authorize(req.Username, perm, req.Targets, clientIP, time.Now().UTC()); err != nil {
			d.audit.Record(req.Username, clientIP, perm, req.Targets, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		polID, err := randomHexID(8)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate policy id"})
			return
		}
		entry := FleetPolicyEntry{
			ID:        "pol-" + polID,
			Kind:      kind,
			Targets:   append([]string(nil), req.Targets...),
			Artifact:  strings.TrimSpace(req.Artifact),
			Reason:    strings.TrimSpace(req.Reason),
			CreatedBy: user.Username,
			CreatedAt: time.Now().UTC(),
		}
		d.mu.Lock()
		d.policies = append(d.policies, entry)
		if serr := d.saveStateLocked(); serr != nil {
			d.policies = d.policies[:len(d.policies)-1] // audit:ok rollback of append on line above
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
			return
		}
		d.mu.Unlock()
		d.audit.Record(user.Username, clientIP, perm, req.Targets, entry.ID, req.ChallengeID, "allow", "added fleet policy ("+kind+"): "+entry.Artifact)
		writeJSON(w, http.StatusCreated, entry)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		PolicyID    string `json:"policy_id"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.PolicyID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy_id is required"})
		return
	}
	digest := ComputeActionDigest(PermACLManage, []string{req.PolicyID}, "delete-policy", "policy:delete")
	user := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, user); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.PolicyID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
		return
	}
	if _, err := d.acl.Authorize(req.Username, PermACLManage, nil, clientIP, time.Now().UTC()); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.PolicyID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	d.mu.Lock()
	idx := -1
	for i, p := range d.policies {
		if p.ID == req.PolicyID {
			idx = i
			break
		}
	}
	if idx < 0 {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	prevPolicies := append([]FleetPolicyEntry(nil), d.policies...)
	d.policies = append(d.policies[:idx], d.policies[idx+1:]...)
	if serr := d.saveStateLocked(); serr != nil {
		d.policies = prevPolicies
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	d.mu.Unlock()
	d.audit.Record(user.Username, clientIP, PermACLManage, []string{req.PolicyID}, req.PolicyID, req.ChallengeID, "allow", "deleted fleet policy")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "policy_id": req.PolicyID})
}

func (d *Dashboard) handleEnrollTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		d.withReadAuth(PermACLManage, func(w http.ResponseWriter, r *http.Request) {
			d.mu.RLock()
			out := make([]EnrollToken, len(d.enrollTokens))
			for i, t := range d.enrollTokens {
				t.TokenHash = t.TokenHash[:min(16, len(t.TokenHash))] + "..."
				out[i] = t
			}
			d.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"require_enroll_token": d.requireEnroll,
				"tokens":               out,
			})
		})(w, r)
	case http.MethodPost:
		clientIP := ResolveClientIP(r, d.cf)
		if d.acl == nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
			return
		}
		body := http.MaxBytesReader(w, r.Body, 64<<10)
		defer body.Close()
		var req struct {
			ChallengeID string `json:"challenge_id"`
			Username    string `json:"username"`
			TOTP1       string `json:"totp1"`
			TOTP2       string `json:"totp2"`
			Group       string `json:"group"`
			MaxUses     int    `json:"max_uses"`
			TTLMinutes  int    `json:"ttl_minutes"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
			return
		}
		grp := strings.TrimSpace(req.Group)
		if grp == "" {
			grp = "default"
		}
		ttlMin := req.TTLMinutes
		if ttlMin <= 0 {
			ttlMin = 60
		}
		if ttlMin > 43200 { // 30 days max
			ttlMin = 43200
		}
		maxUses := max(0, req.MaxUses)
		digest := ComputeActionDigest(PermACLManage, []string{grp}, "create-enroll-token", fmt.Sprintf("enroll:create|max_uses=%d|ttl=%d", maxUses, ttlMin))
		admin := d.acl.Lookup(req.Username)
		if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, admin); err != nil {
			d.audit.Record(req.Username, clientIP, PermACLManage, []string{grp}, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
			return
		}
		if _, err := d.acl.Authorize(req.Username, PermACLManage, nil, clientIP, time.Now().UTC()); err != nil {
			d.audit.Record(req.Username, clientIP, PermACLManage, []string{grp}, "", req.ChallengeID, "deny", err.Error())
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		idRaw, err := randomHexID(8)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate token id"})
			return
		}
		secretRaw, err := randomHexID(32)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "generate enrollment secret"})
			return
		}
		fullToken := "cau_enroll_" + secretRaw
		now := time.Now().UTC()
		rec := EnrollToken{
			ID:        "enr-" + idRaw,
			TokenHash: hashSecretHex(fullToken),
			Group:     grp,
			MaxUses:   maxUses,
			ExpiresAt: now.Add(time.Duration(ttlMin) * time.Minute),
			CreatedBy: admin.Username,
			CreatedAt: now,
		}
		d.mu.Lock()
		prevReqEnroll := d.requireEnroll
		d.requireEnroll = true
		d.enrollTokens = append(d.enrollTokens, rec)
		if serr := d.saveStateLocked(); serr != nil {
			d.requireEnroll = prevReqEnroll
			d.enrollTokens = d.enrollTokens[:len(d.enrollTokens)-1] // audit:ok rollback of append on line above
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
			return
		}
		d.mu.Unlock()
		d.audit.Record(admin.Username, clientIP, PermACLManage, []string{grp}, rec.ID, req.ChallengeID, "allow", "created zero-trust agent enrollment token")
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":         rec.ID,
			"token":      fullToken, // shown ONCE to authorizing admin
			"group":      rec.Group,
			"max_uses":   rec.MaxUses,
			"expires_at": rec.ExpiresAt,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handleRevokeEnrollToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientIP := ResolveClientIP(r, d.cf)
	if d.acl == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "zero-trust ACL policy required"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	defer body.Close()
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Username    string `json:"username"`
		TOTP1       string `json:"totp1"`
		TOTP2       string `json:"totp2"`
		TokenID     string `json:"token_id"`
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil || strings.TrimSpace(req.TokenID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token_id is required"})
		return
	}
	digest := ComputeActionDigest(PermACLManage, []string{req.TokenID}, "revoke-enroll-token", "enroll:revoke")
	admin := d.acl.Lookup(req.Username)
	if err := d.totp.Verify(req.ChallengeID, req.Username, req.TOTP1, req.TOTP2, PermACLManage, digest, clientIP, admin); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.TokenID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, totpErrStatus(err), map[string]string{"error": err.Error()})
		return
	}
	if _, err := d.acl.Authorize(req.Username, PermACLManage, nil, clientIP, time.Now().UTC()); err != nil {
		d.audit.Record(req.Username, clientIP, PermACLManage, []string{req.TokenID}, "", req.ChallengeID, "deny", err.Error())
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	d.mu.Lock()
	tokIdx := -1
	for i := range d.enrollTokens {
		if d.enrollTokens[i].ID == req.TokenID {
			tokIdx = i
			break
		}
	}
	if tokIdx < 0 {
		d.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "enrollment token not found"})
		return
	}
	prevRev := d.enrollTokens[tokIdx].Revoked
	d.enrollTokens[tokIdx].Revoked = true
	if serr := d.saveStateLocked(); serr != nil {
		d.enrollTokens[tokIdx].Revoked = prevRev
		d.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist state failed"})
		return
	}
	d.mu.Unlock()
	d.audit.Record(admin.Username, clientIP, PermACLManage, []string{req.TokenID}, req.TokenID, req.ChallengeID, "allow", "revoked enrollment token")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "token_id": req.TokenID})
}
