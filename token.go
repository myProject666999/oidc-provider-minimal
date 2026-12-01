package oidc

import (
	"crypto/subtle"
	"net/http"
	"time"
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
}

func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid request")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		p.handleCodeExchange(w, r)
	case "refresh_token":
		p.handleRefresh(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant type")
	}
}

func (p *Provider) handleCodeExchange(w http.ResponseWriter, r *http.Request) {
	code := r.PostForm.Get("code")
	clientID := r.PostForm.Get("client_id")
	redirectURI := r.PostForm.Get("redirect_uri")
	verifier := r.PostForm.Get("code_verifier")
	if code == "" || clientID == "" || redirectURI == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid request")
		return
	}
	digest := digestString(code)
	now := p.nowTime()

	p.mu.Lock()
	defer p.mu.Unlock()

	rec, ok := p.state.Codes[digest]
	if !ok {
		p.logEvent(Event{Name: "unknown_code", ClientID: clientID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if rec.Consumed {
		// The code was already exchanged. Any family it produced is revoked,
		// including tokens handed to a concurrent request that just won the
		// race.
		next := p.state.clone()
		p.revokeFamily(next, rec.FamilyID)
		if err := p.commit(next); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
			return
		}
		p.logEvent(Event{Name: "reuse_detected", ClientID: rec.ClientID, FamilyID: rec.FamilyID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if rec.Invalidated {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if !now.Before(rec.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if subtle.ConstantTimeCompare([]byte(clientID), []byte(rec.ClientID)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if subtle.ConstantTimeCompare([]byte(redirectURI), []byte(rec.RedirectURI)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if !verifyPKCE(rec.Challenge, verifier) {
		// A failed verification burns the code: it is recorded before the
		// error is returned so a second attempt with the correct verifier
		// cannot succeed.
		next := p.state.clone()
		next.Codes[digest].Invalidated = true
		if err := p.commit(next); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
			return
		}
		p.logEvent(Event{Name: "pkce_failed", ClientID: rec.ClientID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}

	familyID, err := newFamilyID()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
		return
	}
	fam := &family{
		ID:        familyID,
		ClientID:  rec.ClientID,
		Subject:   rec.Subject,
		Name:      rec.Name,
		AuthTime:  rec.AuthTime,
		CreatedAt: now,
		Scope:     rec.Scope,
	}
	gen := p.newGeneration(fam, 0, rec.Scope, rec.Nonce, now)
	fam.Gens = append(fam.Gens, gen)
	fam.Scope = gen.Scope

	next := p.state.clone()
	next.Families[familyID] = fam
	next.Codes[digest].Consumed = true
	next.Codes[digest].ConsumedAt = now
	next.Codes[digest].FamilyID = familyID
	next.AccessTokens[gen.AccessDigest] = &accessRec{
		FamilyID:   familyID,
		Generation: 0,
		Scope:      gen.Scope,
		ExpiresAt:  gen.AccessExpiresAt,
	}
	next.RefreshTokens[gen.RefreshDigest] = refreshRef{FamilyID: familyID, Generation: 0}
	if err := p.commit(next); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
		return
	}
	p.logEvent(Event{Name: "issued", ClientID: fam.ClientID, FamilyID: familyID, Generation: 0, TokenPrefix: digestPrefix(gen.AccessDigest)})
	p.writeTokenResponse(w, fam, gen, http.StatusOK)
}

// newGeneration derives and records one refresh/access generation. Tokens are
// deterministic HMAC outputs of (family id, generation), so they can be
// re-rendered identically after a restart without storing plaintext.
// Access-token lifetime is normally five minutes, but it never outlives the
// family's absolute deadline: a rotation moments before day 30 yields tokens
// that expire at day 30, not five minutes later.
func (p *Provider) newGeneration(fam *family, n int, scope, nonce string, now time.Time) *generation {
	refresh := p.refreshTokenString(fam.ID, n)
	access := p.accessTokenString(fam.ID, n)

	deadline := fam.CreatedAt.Add(FamilyMaxTTL)
	accessExp := now.Add(AccessTokenTTL)
	if accessExp.After(deadline) {
		accessExp = deadline
	}
	expiresIn := int(accessExp.Sub(now) / time.Second)
	if expiresIn < 0 {
		expiresIn = 0
	}
	return &generation{
		N:               n,
		RefreshDigest:   digestString(refresh),
		AccessDigest:    digestString(access),
		Scope:           scope,
		Nonce:           nonce,
		IssuedAt:        now,
		AccessExpiresAt: accessExp,
		IDTokenIat:      now,
		IDTokenExp:      accessExp,
		ExpiresIn:       expiresIn,
	}
}

func (p *Provider) writeTokenResponse(w http.ResponseWriter, fam *family, gen *generation, status int) {
	access := p.accessTokenString(fam.ID, gen.N)
	refresh := p.refreshTokenString(fam.ID, gen.N)
	resp := tokenResponse{
		AccessToken:  access,
		TokenType:    "Bearer",
		ExpiresIn:    gen.ExpiresIn,
		RefreshToken: refresh,
		Scope:        gen.Scope,
	}
	// An ID token is only meaningful for an OpenID request. A refresh that
	// narrowed the scope all the way past openid gets plain OAuth tokens.
	if containsScope(gen.Scope, "openid") {
		claims := map[string]any{
			"iss":       p.issuer,
			"sub":       fam.Subject,
			"aud":       fam.ClientID,
			"exp":       gen.IDTokenExp.Unix(),
			"iat":       gen.IDTokenIat.Unix(),
			"auth_time": fam.AuthTime.Unix(),
			"at_hash":   AtHash(access),
		}
		if gen.Nonce != "" {
			claims["nonce"] = gen.Nonce
		}
		idToken, err := p.idToken(claims)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
			return
		}
		resp.IDToken = idToken
	}
	writeJSON(w, status, resp)
}

// revokeFamily marks a family dead. Every access and refresh token that
// belongs to it stops working immediately; the summaries stay in state until
// cleanup.
func (p *Provider) revokeFamily(next *state, familyID string) {
	f, ok := next.Families[familyID]
	if !ok || f.Revoked {
		return
	}
	f.Revoked = true
	f.RevokedAt = p.nowTime()
}

func (p *Provider) handleRefresh(w http.ResponseWriter, r *http.Request) {
	raw := r.PostForm.Get("refresh_token")
	if raw == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid request")
		return
	}
	requestedScope := r.PostForm.Get("scope")
	now := p.nowTime()
	digest := digestString(raw)

	p.mu.Lock()
	defer p.mu.Unlock()

	ref, ok := p.state.RefreshTokens[digest]
	if !ok {
		p.logEvent(Event{Name: "unknown_token", TokenPrefix: digestPrefix(digest)})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	fam, ok := p.state.Families[ref.FamilyID]
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	if fam.Revoked {
		p.logEvent(Event{Name: "revoked_token", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: ref.Generation, TokenPrefix: digestPrefix(digest)})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	gen := findGeneration(fam, ref.Generation)
	if gen == nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}
	// Absolute family lifetime.
	if !now.Before(fam.CreatedAt.Add(FamilyMaxTTL)) {
		p.logEvent(Event{Name: "expired_token", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: gen.N, TokenPrefix: digestPrefix(digest)})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}

	if gen.Used {
		// A used token is either a permitted replay of the very response the
		// client failed to receive, or evidence of theft. This branch runs
		// before the idle check: the grace window is measured from first use,
		// and a used token must never be quiet-downgraded to "expired", which
		// would leave the family alive instead of revoking it.
		successor := findGeneration(fam, gen.N+1)
		withinGrace := !now.After(gen.UsedAt.Add(ReplayGrace))
		if successor != nil && !successor.Used && withinGrace {
			p.logEvent(Event{Name: "replayed", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: gen.N, TokenPrefix: digestPrefix(digest)})
			p.writeTokenResponse(w, fam, successor, http.StatusOK)
			return
		}
		next := p.state.clone()
		p.revokeFamily(next, fam.ID)
		if err := p.commit(next); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
			return
		}
		p.logEvent(Event{Name: "reuse_detected", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: gen.N, TokenPrefix: digestPrefix(digest)})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}

	// Idle lifetime applies only to an unused, live generation.
	if !now.Before(gen.IssuedAt.Add(RefreshIdleTTL)) {
		p.logEvent(Event{Name: "expired_token", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: gen.N, TokenPrefix: digestPrefix(digest)})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}

	// This is the live token. Only the latest generation may rotate.
	if gen.N != len(fam.Gens)-1 {
		// Not possible while every generation is created together with its
		// predecessor's Used flag; treat defensively as reuse.
		next := p.state.clone()
		p.revokeFamily(next, fam.ID)
		if err := p.commit(next); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
			return
		}
		p.logEvent(Event{Name: "reuse_detected", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: gen.N})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid grant")
		return
	}

	// Resolve the scope for the new generation. A refresh may narrow it; it
	// may never widen it.
	scope := gen.Scope
	if requestedScope != "" {
		fields, ok := normalizeScope(requestedScope)
		if !ok || !scopeAllowed(joinScope(fields), gen.Scope) {
			p.logEvent(Event{Name: "invalid_scope", ClientID: fam.ClientID, FamilyID: fam.ID, Generation: gen.N})
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "invalid scope")
			return
		}
		scope = joinScope(fields)
	}

	nextGen := p.newGeneration(fam, gen.N+1, scope, "", now)
	next := p.state.clone()
	nf := next.Families[fam.ID]
	old := findGeneration(nf, gen.N)
	old.Used = true
	old.UsedAt = now
	nf.Gens = append(nf.Gens, nextGen)
	nf.Scope = nextGen.Scope
	next.AccessTokens[nextGen.AccessDigest] = &accessRec{
		FamilyID:   nf.ID,
		Generation: nextGen.N,
		Scope:      nextGen.Scope,
		ExpiresAt:  nextGen.AccessExpiresAt,
	}
	next.RefreshTokens[nextGen.RefreshDigest] = refreshRef{FamilyID: nf.ID, Generation: nextGen.N}
	// Persist before responding. If this fails the in-memory state is
	// untouched, the old token remains usable, and no new token was ever
	// released.
	if err := p.commit(next); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "server error")
		return
	}
	p.logEvent(Event{Name: "rotated", ClientID: nf.ClientID, FamilyID: nf.ID, Generation: nextGen.N, TokenPrefix: digestPrefix(nextGen.AccessDigest)})
	p.writeTokenResponse(w, nf, nextGen, http.StatusOK)
}

func findGeneration(f *family, n int) *generation {
	for _, g := range f.Gens {
		if g.N == n {
			return g
		}
	}
	return nil
}
