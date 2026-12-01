package oidc

import (
	"net/http"
	"net/url"
)

// Handler routes the five endpoints. It is safe for concurrent use.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.handleDiscovery)
	mux.HandleFunc("/jwks", p.handleJWKS)
	mux.HandleFunc("/authorize", p.handleAuthorize)
	mux.HandleFunc("/token", p.handleToken)
	mux.HandleFunc("/userinfo", p.handleUserinfo)
	return mux
}

// ServeHTTP routes directly, so a Provider itself is a usable http.Handler.
func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.Handler().ServeHTTP(w, r)
}

func (p *Provider) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, p.discovery())
}

func (p *Provider) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, p.jwks())
}

// authorizeError is the subset of the authorize request that determines where
// an error is delivered.
type authorizeError struct {
	redirectURI string
	state       string
	code        string
	desc        string
}

// validateAuthorize performs every check that runs before any state is
// touched. redirectable reports whether an error may be sent to redirect_uri;
// it is (and must be) false whenever client_id or redirect_uri itself failed
// validation.
func (p *Provider) validateAuthorize(r *http.Request) (params map[string]string, user User, ae *authorizeError, redirectable bool, status int) {
	q := r.URL.Query()
	params = map[string]string{
		"client_id":             q.Get("client_id"),
		"redirect_uri":          q.Get("redirect_uri"),
		"response_type":         q.Get("response_type"),
		"scope":                 q.Get("scope"),
		"state":                 q.Get("state"),
		"nonce":                 q.Get("nonce"),
		"code_challenge":        q.Get("code_challenge"),
		"code_challenge_method": q.Get("code_challenge_method"),
	}
	// Unknown client_id or a redirect_uri that is not registered verbatim
	// must never redirect: doing so would deliver an error (and the state
	// value) to an unvalidated destination.
	registered, ok := p.clients[params["client_id"]]
	if !ok {
		return params, user, &authorizeError{code: "invalid_request", desc: "unknown client"}, false, http.StatusBadRequest
	}
	if !registered[params["redirect_uri"]] {
		return params, user, &authorizeError{code: "invalid_request", desc: "invalid redirect_uri"}, false, http.StatusBadRequest
	}
	ae = &authorizeError{redirectURI: params["redirect_uri"], state: params["state"]}

	if params["response_type"] != "code" {
		ae.code = "unsupported_response_type"
		ae.desc = "response_type must be code"
		return params, user, ae, true, http.StatusFound
	}
	scopes, ok := normalizeScope(params["scope"])
	if !ok || len(scopes) == 0 {
		ae.code = "invalid_scope"
		ae.desc = "unsupported scope"
		return params, user, ae, true, http.StatusFound
	}
	// openid is required: without it an ID token cannot be issued.
	if !containsScope(joinScope(scopes), "openid") {
		ae.code = "invalid_scope"
		ae.desc = "openid scope required"
		return params, user, ae, true, http.StatusFound
	}
	challenge := params["code_challenge"]
	if challenge == "" {
		ae.code = "invalid_request"
		ae.desc = "PKCE required"
		return params, user, ae, true, http.StatusFound
	}
	if params["code_challenge_method"] != "S256" {
		ae.code = "invalid_request"
		ae.desc = "code_challenge_method must be S256"
		return params, user, ae, true, http.StatusFound
	}
	if !validChallengeShape(challenge) {
		ae.code = "invalid_request"
		ae.desc = "malformed code_challenge"
		return params, user, ae, true, http.StatusFound
	}
	// nonce is optional in OIDC; when absent the ID token omits it.

	user, err := p.auth(r)
	if err != nil {
		ae.code = "access_denied"
		ae.desc = "authentication denied"
		return params, user, ae, true, http.StatusFound
	}
	if user.Subject == "" {
		ae.code = "access_denied"
		ae.desc = "authentication denied"
		return params, user, ae, true, http.StatusFound
	}
	if user.AuthTime.IsZero() {
		user.AuthTime = p.nowTime()
	}
	return params, user, nil, true, 0
}

func (p *Provider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		// Fold the POST body into the query so one code path serves both.
		q := r.URL.Query()
		for k, vs := range r.PostForm {
			for _, v := range vs {
				q.Set(k, v)
			}
		}
		r2 := r.Clone(r.Context())
		r2.URL.RawQuery = q.Encode()
		r = r2
	}
	params, user, ae, redirectable, status := p.validateAuthorize(r)
	if ae != nil {
		if !redirectable {
			writeJSON(w, status, map[string]string{"error": ae.code, "error_description": ae.desc})
			return
		}
		p.redirectAuthorizeError(w, ae)
		return
	}

	code, err := randomToken("ac_")
	if err != nil {
		p.redirectAuthorizeError(w, &authorizeError{redirectURI: params["redirect_uri"], state: params["state"], code: "server_error", desc: "server error"})
		return
	}
	digest := digestString(code)
	now := p.nowTime()
	rec := &codeRecord{
		ClientID:    params["client_id"],
		RedirectURI: params["redirect_uri"],
		Challenge:   params["code_challenge"],
		Nonce:       params["nonce"],
		Scope:       joinScope(mustScopes(params["scope"])),
		Subject:     user.Subject,
		Name:        user.Name,
		AuthTime:    user.AuthTime,
		ExpiresAt:   now.Add(CodeTTL),
	}

	p.mu.Lock()
	next := p.state.clone()
	next.Codes[digest] = rec
	err = p.commit(next)
	p.mu.Unlock()
	if err != nil {
		p.redirectAuthorizeError(w, &authorizeError{redirectURI: params["redirect_uri"], state: params["state"], code: "server_error", desc: "server error"})
		return
	}
	loc := appendQuery(params["redirect_uri"], map[string]string{"code": code, "state": params["state"]})
	w.Header().Set("Location", loc)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusFound)
}

func (p *Provider) redirectAuthorizeError(w http.ResponseWriter, ae *authorizeError) {
	loc := appendQuery(ae.redirectURI, map[string]string{"error": ae.code, "error_description": ae.desc, "state": ae.state})
	w.Header().Set("Location", loc)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusFound)
}

func appendQuery(base string, values map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, v := range values {
		// An absent state parameter must stay absent; OAuth echoes it only when
		// the client supplied it.
		if v == "" {
			continue
		}
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func mustScopes(raw string) []string {
	s, _ := normalizeScope(raw)
	return s
}
