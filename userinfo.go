package oidc

import (
	"net/http"
	"strings"
)

func (p *Provider) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}
	auth := r.Header.Get("Authorization")
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="userinfo"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	raw := strings.TrimSpace(auth[7:])
	now := p.nowTime()
	digest := digestString(raw)

	p.mu.Lock()
	rec, ok := p.state.AccessTokens[digest]
	if !ok {
		p.mu.Unlock()
		p.logEvent(Event{Name: "unknown_token", TokenPrefix: digestPrefix(digest)})
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	fam, famOK := p.state.Families[rec.FamilyID]
	// Copy what we need so the lock is not held while encoding.
	scope := rec.Scope
	expired := !now.Before(rec.ExpiresAt)
	revoked := !famOK || fam.Revoked
	var subject, name string
	if famOK {
		subject, name = fam.Subject, fam.Name
	}
	p.mu.Unlock()

	if !ok || expired || revoked {
		p.logEvent(Event{Name: "invalid_access_token", FamilyID: rec.FamilyID, Generation: rec.Generation, TokenPrefix: digestPrefix(digest)})
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	claims := map[string]any{"sub": subject}
	if containsScope(scope, "profile") {
		claims["name"] = name
	}
	writeJSON(w, http.StatusOK, claims)
}
