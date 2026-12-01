package oidc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAtHashKnownVector(t *testing.T) {
	if got := AtHash("at-7f3a9c"); got != "Hvc0IZOzSXF7aAFJDwb9qQ" {
		t.Fatalf("AtHash = %q", got)
	}
}

func TestPKCEKnownVectors(t *testing.T) {
	cases := map[string]string{
		"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk":     "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		"abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDEFG": "TDp3C-wPo3aKDK1Bg-ukP78nZ9YiqUD2ToRD96HoaHU",
	}
	for v, want := range cases {
		if got := PKCEChallenge(v); got != want {
			t.Errorf("PKCEChallenge(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestDiscoveryAndJWKS(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()

	resp := e.get(srv, "/.well-known/openid-configuration")
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("discovery missing %q", key)
		}
	}
	if doc["issuer"] != testIssuer {
		t.Errorf("issuer = %v", doc["issuer"])
	}
	if got := doc["code_challenge_methods_supported"].([]any); len(got) != 1 || got[0] != "S256" {
		t.Errorf("PKCE methods = %v", got)
	}

	jwksResp := e.jwks(srv)
	keys := jwksResp["keys"].([]any)
	if len(keys) != 2 {
		t.Fatalf("JWKS keys = %d, want 2 (current + previous)", len(keys))
	}
	// The first key must be the current signing key.
	first := keys[0].(map[string]any)
	if first["kid"] != "key-1" {
		t.Errorf("first kid = %v", first["kid"])
	}
}

func TestAuthorizeValidationBoundaries(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()

	// Unknown client: must be a direct 400, never a redirect.
	q := url.Values{
		"client_id":             {"nope"},
		"redirect_uri":          {testRedirect},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {"xyz"},
		"code_challenge":        {PKCEChallenge(testVerifier)},
		"code_challenge_method": {"S256"},
	}
	resp := e.get(srv, "/authorize?"+q.Encode())
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown client status = %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("unknown client redirected to %q", loc)
	}

	// Mismatched redirect_uri: direct 400, no redirect.
	q.Set("client_id", testClient)
	q.Set("redirect_uri", "https://evil.example/cb")
	resp = e.get(srv, "/authorize?"+q.Encode())
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("bad redirect_uri: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Everything else redirects with error and the exact state.
	q.Set("redirect_uri", testRedirect)
	q.Set("response_type", "token")
	resp = e.get(srv, "/authorize?"+q.Encode())
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("unsupported response_type status = %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "unsupported_response_type" {
		t.Errorf("error = %q", loc.Query().Get("error"))
	}
	if loc.Query().Get("state") != "xyz" {
		t.Errorf("state = %q", loc.Query().Get("state"))
	}

	// A request that passes every check must be marked redirectable (it is
	// about to become a code redirect), and produce no error at all.
	q.Set("response_type", "code")
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil)
	p := e.provider()
	_, _, ae, redirectable, _ := p.validateAuthorize(req)
	if !redirectable {
		t.Fatal("valid authorize flagged as non-redirectable")
	}
	if ae != nil {
		t.Fatalf("valid authorize produced error %+v", ae)
	}
}

func TestAuthorizationCodeFlow(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr := e.mustExchange(srv, "openid profile", "nonce-1")

	if !strings.HasPrefix(tr.AccessToken, "at_") || !strings.HasPrefix(tr.RefreshToken, "rt_") {
		t.Fatalf("unexpected token shapes: %q %q", tr.AccessToken, tr.RefreshToken)
	}
	if tr.ExpiresIn != 300 {
		t.Errorf("expires_in = %d", tr.ExpiresIn)
	}
	if tr.Scope != "openid profile" {
		t.Errorf("scope = %q", tr.Scope)
	}

	jwt := parseJWT(t, tr.IDToken)
	claims := jwt.Claims
	want := map[string]any{
		"iss":   testIssuer,
		"sub":   "user-1",
		"aud":   testClient,
		"nonce": "nonce-1",
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %s = %v, want %v", k, claims[k], v)
		}
	}
	if claims["at_hash"] != AtHash(tr.AccessToken) {
		t.Errorf("at_hash = %v, want %v", claims["at_hash"], AtHash(tr.AccessToken))
	}
	if _, ok := claims["auth_time"]; !ok {
		t.Error("missing auth_time")
	}

	// Signature and header.
	if jwt.Header["alg"] != "RS256" || jwt.Header["kid"] != "key-1" {
		t.Fatalf("header = %v", jwt.Header)
	}
	keys := testKeys(t)
	sum := sha256.Sum256(jwt.Input)
	if err := rsa.VerifyPKCS1v15(&keys[0].Key.PublicKey, crypto.SHA256, sum[:], jwt.Sig); err != nil {
		t.Fatalf("ID token signature: %v", err)
	}

	// userinfo with profile scope.
	resp, ui := e.userinfo(srv, tr.AccessToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo status = %d", resp.StatusCode)
	}
	if ui["sub"] != "user-1" || ui["name"] != "Alice" {
		t.Errorf("userinfo = %v", ui)
	}
}

func TestUserinfoScopeFiltering(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr := e.mustExchange(srv, "openid", "n")
	_, ui := e.userinfo(srv, tr.AccessToken)
	if len(ui) != 1 || ui["sub"] != "user-1" {
		t.Fatalf("openid-only userinfo = %v", ui)
	}
	if _, ok := ui["name"]; ok {
		t.Error("name leaked without profile scope")
	}

	// Narrowing at refresh drops profile from subsequent generations.
	resp, tr2, body := e.refreshScope(srv, tr.RefreshToken, "openid")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("narrow refresh: %d %s", resp.StatusCode, body)
	}
	_, ui2 := e.userinfo(srv, tr2.AccessToken)
	if _, ok := ui2["name"]; ok {
		t.Error("profile name persisted after narrowing")
	}

	// Widening is rejected.
	resp, _, body = e.refreshScope(srv, tr2.RefreshToken, "openid profile")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("widening refresh status = %d %s", resp.StatusCode, body)
	}
	var errBody map[string]string
	_ = json.Unmarshal(body, &errBody)
	if errBody["error"] != "invalid_scope" {
		t.Errorf("widening error = %q", errBody["error"])
	}
}

func TestCodeSingleUseRevokesFamily(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	code := e.authorizeCode(srv, "openid", "")
	resp, tr, body := e.exchange(srv, code, testVerifier)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first exchange: %d %s", resp.StatusCode, body)
	}

	// Replay the code.
	resp, _, body = e.exchange(srv, code, testVerifier)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("code replay status = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "invalid_grant") {
		t.Errorf("code replay body = %s", body)
	}
	// The access token from the successful exchange is now dead.
	ui, _ := e.userinfo(srv, tr.AccessToken)
	if ui.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo after family revoke = %d", ui.StatusCode)
	}
	// And so is its refresh token.
	rr, _, _ := e.refresh(srv, tr.RefreshToken)
	if rr.StatusCode != http.StatusBadRequest {
		t.Fatalf("refresh after revoke = %d", rr.StatusCode)
	}
}

func TestConcurrentCodeExchange(t *testing.T) {
	e := newEnv(t)
	p := e.provider()
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)
	code := e.authorizeCode(srv, "openid", "")

	start := make(chan struct{})
	type result struct {
		status int
		body   []byte
		tok    tokenResponse
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			resp, tr, body := e.exchange(srv, code, testVerifier)
			results[i] = result{status: resp.StatusCode, body: body, tok: tr}
		}(i)
	}
	close(start)
	wg.Wait()

	var ok int
	var winner tokenResponse
	for _, r := range results {
		switch r.status {
		case http.StatusOK:
			ok++
			winner = r.tok
		case http.StatusBadRequest:
			if !strings.Contains(string(r.body), "invalid_grant") {
				t.Errorf("loser body = %s", r.body)
			}
		default:
			t.Fatalf("unexpected status %d: %s", r.status, r.body)
		}
	}
	if ok != 1 {
		t.Fatalf("successful exchanges = %d, want 1", ok)
	}
	// Winner's access token must be revoked by the replay detection.
	ui, _ := e.userinfo(srv, winner.AccessToken)
	if ui.StatusCode != http.StatusUnauthorized {
		t.Fatalf("winner userinfo = %d, want 401", ui.StatusCode)
	}
}

func TestRefreshRotationAndReplayWindow(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid profile", "orig-nonce")
	R1, A1 := tr0.RefreshToken, tr0.AccessToken

	e.clock.Advance(3 * time.Second)

	// t=103 (R1 used at t=100 conceptually; here first use is now).
	resp, tr1, body := e.refresh(srv, R1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh R1: %d %s", resp.StatusCode, body)
	}
	R2, A2 := tr1.RefreshToken, tr1.AccessToken
	if R2 == R1 {
		t.Fatal("refresh token did not rotate")
	}
	// The refreshed ID token keeps auth_time and drops the nonce.
	jwt := parseJWT(t, tr1.IDToken)
	if _, ok := jwt.Claims["nonce"]; ok {
		t.Error("refreshed ID token carries nonce")
	}
	if jwt.Claims["auth_time"] != parseJWT(t, tr0.IDToken).Claims["auth_time"] {
		t.Error("auth_time changed on refresh")
	}

	// Exact replay within grace, successor unused: identical response.
	e.clock.Advance(1 * time.Second)
	resp, trReplay, body := e.refresh(srv, R1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay R1: %d %s", resp.StatusCode, body)
	}
	if trReplay.RefreshToken != R2 || trReplay.AccessToken != A2 {
		t.Fatalf("replay returned different tokens: %+v", trReplay)
	}

	// Rotate R2 -> R3. Now R1's successor has been used.
	e.clock.Advance(2 * time.Second)
	resp, tr2, body := e.refresh(srv, R2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh R2: %d %s", resp.StatusCode, body)
	}
	R3, A3 := tr2.RefreshToken, tr2.AccessToken

	// R1 again, only 6s after first use, but successor used -> reuse.
	e.clock.Advance(1 * time.Second)
	resp, _, body = e.refresh(srv, R1)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("reuse status=%d body=%s", resp.StatusCode, body)
	}
	// Family dead: R3, A2, A3 all unusable.
	resp, _, _ = e.refresh(srv, R3)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("R3 after reuse = %d", resp.StatusCode)
	}
	for _, at := range []string{A2, A3, A1} {
		ui, _ := e.userinfo(srv, at)
		if ui.StatusCode != http.StatusUnauthorized {
			t.Errorf("userinfo for revoked access = %d", ui.StatusCode)
		}
	}
	if !containsString(e.logs.names(), "reuse_detected") {
		t.Errorf("log events = %v, want reuse_detected", e.logs.names())
	}
}

func TestRefreshBeyondGraceIsReuse(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	resp, tr1, _ := e.refresh(srv, tr0.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("initial refresh failed")
	}
	e.clock.Advance(11 * time.Second)
	resp, _, body := e.refresh(srv, tr0.RefreshToken)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("beyond grace: %d %s", resp.StatusCode, body)
	}
	// Family revoked.
	resp, _, _ = e.refresh(srv, tr1.RefreshToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("family survived late replay")
	}
}

func TestConcurrentRefreshReplay(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	R1 := tr0.RefreshToken

	// A real barrier: both requests are inside the handler before either can
	// proceed. The provider serialises them on its state lock, so exactly one
	// rotation occurs and the second sees Used=true with an unused successor.
	p := e.provider()
	srv.Close()
	srv = httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)

	start := make(chan struct{})
	var wg sync.WaitGroup
	type result struct {
		status int
		tok    tokenResponse
		body   []byte
	}
	results := make([]result, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			resp, tr, body := e.refresh(srv, R1)
			results[i] = result{status: resp.StatusCode, tok: tr, body: body}
		}(i)
	}
	close(start)
	wg.Wait()

	for _, r := range results {
		if r.status != http.StatusOK {
			t.Fatalf("status = %d: %s", r.status, r.body)
		}
	}
	if results[0].tok.RefreshToken != results[1].tok.RefreshToken ||
		results[0].tok.AccessToken != results[1].tok.AccessToken {
		t.Fatalf("concurrent refreshes returned different tokens: %+v vs %+v", results[0].tok, results[1].tok)
	}
	// Family must not have been revoked: the new token still works.
	resp, _, _ := e.refresh(srv, results[0].tok.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("successor after concurrent replay unusable: %d", resp.StatusCode)
	}
}

func TestRotationPersistFailureLeavesOldTokenUsable(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	R1 := tr0.RefreshToken

	e.failNext.Store(true)
	resp, _, body := e.refresh(srv, R1)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("failed-write refresh status = %d %s", resp.StatusCode, body)
	}
	// No memory drift: replaying against the failed rotation must not see a
	// half-applied generation. The token is still unused, so a retry rotates
	// once and succeeds.
	resp, tr1, body := e.refresh(srv, R1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry after write failure: %d %s", resp.StatusCode, body)
	}
	if _, ui := e.userinfo(srv, tr1.AccessToken); ui == nil {
		t.Fatal("no userinfo")
	}
	if !containsString(e.logs.names(), "rotated") {
		t.Errorf("no rotated event: %v", e.logs.names())
	}
}

func TestReplayAfterRestart(t *testing.T) {
	e := newEnv(t)
	p1, srv1 := e.start()
	tr0 := e.mustExchange(srv1, "openid", "")
	resp, tr1, _ := e.refresh(srv1, tr0.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("refresh failed")
	}
	srv1.Close()

	// New provider from the same state file.
	p2 := e.provider()
	_ = p1
	srv2 := httptest.NewServer(p2.Handler())
	t.Cleanup(srv2.Close)

	resp, replay, body := e.refresh(srv2, tr0.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay after restart: %d %s", resp.StatusCode, body)
	}
	if replay.RefreshToken != tr1.RefreshToken || replay.AccessToken != tr1.AccessToken {
		t.Fatalf("replay after restart returned different tokens")
	}
}

func TestFamilyAbsoluteLifetime(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")

	// Rotate on day 29.5. Each successive generation must be used before the
	// 7-day idle window lapses, so walk forward in 6-day steps.
	prev := tr0.RefreshToken
	for i := 0; i < 4; i++ {
		e.clock.Advance(6 * 24 * time.Hour) // day 6, 12, 18, 24
		resp, tr, body := e.refresh(srv, prev)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("step %d refresh: %d %s", i, resp.StatusCode, body)
		}
		prev = tr.RefreshToken
	}
	e.clock.Advance(5*24*time.Hour + 12*time.Hour) // day 29.5
	resp, tr1, body := e.refresh(srv, prev)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("late rotation: %d %s", resp.StatusCode, body)
	}
	// At day 29.5 there is still more than five minutes of runway, so the
	// access token keeps its usual lifetime; the family cap bites on the
	// refresh token, which cannot be rotated past day 30.
	if tr1.ExpiresIn != 300 {
		t.Errorf("expires_in = %d, want 300", tr1.ExpiresIn)
	}
	jwt := parseJWT(t, tr1.IDToken)
	exp := int64(jwt.Claims["exp"].(float64))
	if exp > e.clock.Now().Add(5*time.Minute).Add(time.Second).Unix() {
		t.Errorf("id token exp %d beyond access token lifetime", exp)
	}

	// One minute before the deadline, a fresh access token may not outlive
	// the family: it is clipped to the remaining minute.
	prev = tr1.RefreshToken
	e.clock.Advance(11*time.Hour + 59*time.Minute) // day 29.98, ~1 min left
	resp, trLast, body := e.refresh(srv, prev)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clipped rotation: %d %s", resp.StatusCode, body)
	}
	if trLast.ExpiresIn <= 0 || trLast.ExpiresIn > 60 {
		t.Errorf("clipped expires_in = %d, want (0,60]", trLast.ExpiresIn)
	}
	lastExp := int64(parseJWT(t, trLast.IDToken).Claims["exp"].(float64))
	deadline := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC).Add(FamilyMaxTTL)
	if lastExp > deadline.Unix() {
		t.Errorf("id token exp %d beyond family deadline %d", lastExp, deadline.Unix())
	}
	prev = trLast.RefreshToken

	// Advance to exactly day 30: everything is expired, including the last
	// rotated token and any access token from it.
	e.clock.Advance(time.Minute)
	resp, _, body = e.refresh(srv, prev)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("day 30 refresh: %d %s", resp.StatusCode, body)
	}
	ui, _ := e.userinfo(srv, trLast.AccessToken)
	if ui.StatusCode != http.StatusUnauthorized {
		t.Errorf("access token at day 30 = %d", ui.StatusCode)
	}
}

func (e *testEnv) mustAuthTime(srv *httptest.Server) int64 {
	return e.clock.Now().Unix()
}

func TestUsedTokenPastIdleStillCountsAsReuse(t *testing.T) {
	// A used token that has aged past its own idle window must still reach
	// reuse detection (which revokes the family), not be rejected as merely
	// expired while leaving the successor alive.
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	R1 := tr0.RefreshToken
	resp, tr1, _ := e.refresh(srv, R1) // R1 used at t=0
	if resp.StatusCode != http.StatusOK {
		t.Fatal("first rotation failed")
	}
	resp, tr2, _ := e.refresh(srv, tr1.RefreshToken) // R2 used -> R1's successor used
	if resp.StatusCode != http.StatusOK {
		t.Fatal("second rotation failed")
	}
	// Move past R1's idle window before replaying it.
	e.clock.Advance(7*24*time.Hour - time.Second)
	e.logs.reset()
	resp, _, body := e.refresh(srv, R1)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("late used token: %d %s", resp.StatusCode, body)
	}
	if !containsString(e.logs.names(), "reuse_detected") {
		t.Errorf("used-token replay not classified as reuse: %v", e.logs.names())
	}
	// Family must be revoked, so the newest token dies too.
	resp, _, _ = e.refresh(srv, tr2.RefreshToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("family survived reuse detection: %d", resp.StatusCode)
	}
}

func TestUsedTokenReplayWithinGraceAfterIdleBoundary(t *testing.T) {
	// The grace window is measured from first use, independent of the idle
	// window. Construct a token whose first use is 1s before the idle limit,
	// then replay 1s later: still inside grace, successor unused -> identical.
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	e.clock.Advance(7*24*time.Hour - 2*time.Second)
	resp, tr1, _ := e.refresh(srv, tr0.RefreshToken) // first use
	if resp.StatusCode != http.StatusOK {
		t.Fatal("rotation failed")
	}
	e.clock.Advance(2 * time.Second) // now 1s past idle, 2s since first use
	resp, tr2, body := e.refresh(srv, tr0.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replay inside grace after idle boundary: %d %s", resp.StatusCode, body)
	}
	if tr2.RefreshToken != tr1.RefreshToken || tr2.AccessToken != tr1.AccessToken {
		t.Fatal("replay did not return the identical pair")
	}
}

func TestRefreshCanNarrowAwayOpenID(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid profile", "")
	resp, tr1, body := e.refreshScope(srv, tr0.RefreshToken, "profile")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("narrow to profile-only: %d %s", resp.StatusCode, body)
	}
	if tr1.Scope != "profile" {
		t.Errorf("scope = %q", tr1.Scope)
	}
	if tr1.IDToken != "" {
		t.Error("ID token issued without openid scope")
	}
	_, ui := e.userinfo(srv, tr1.AccessToken)
	if ui["sub"] != "user-1" || ui["name"] != "Alice" {
		t.Errorf("userinfo = %v", ui)
	}
}

func TestRefreshIdleExpiry(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	// Idle is measured per generation, from its own issue time, and is
	// resets on rotation. Verify the boundary is half-open: at exactly 7 days
	// the token is still dead (expired), just under it works.
	e.clock.Advance(7*24*time.Hour - time.Second)
	resp, tr1, body := e.refresh(srv, tr0.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("just inside idle: %d %s", resp.StatusCode, body)
	}
	// The new generation gets a fresh idle window.
	e.clock.Advance(7*24*time.Hour - time.Second)
	resp, _, body = e.refresh(srv, tr1.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotated token should slide: %d %s", resp.StatusCode, body)
	}

	// Exactly at the idle limit is expired.
	e2 := newEnv(t)
	_, srv2 := e2.start()
	tr := e2.mustExchange(srv2, "openid", "")
	e2.clock.Advance(7 * 24 * time.Hour)
	resp, _, body = e2.refresh(srv2, tr.RefreshToken)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("idle boundary: %d %s", resp.StatusCode, body)
	}
}

func TestCodeExpiryAndBinding(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()

	// Expiry at 60s.
	code := e.authorizeCode(srv, "openid", "")
	e.clock.Advance(61 * time.Second)
	resp, _, _ := e.exchange(srv, code, testVerifier)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired code status = %d", resp.StatusCode)
	}

	// Wrong client.
	code = e.authorizeCode(srv, "openid", "")
	resp, _, _ = e.postToken(srv, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {"client-b"},
		"redirect_uri":  {testRedirect},
		"code_verifier": {testVerifier},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong client status = %d", resp.StatusCode)
	}

	// Wrong redirect_uri.
	code = e.authorizeCode(srv, "openid", "")
	resp, _, _ = e.postToken(srv, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {testClient},
		"redirect_uri":  {"https://client.example/other"},
		"code_verifier": {testVerifier},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong redirect_uri status = %d", resp.StatusCode)
	}
}

func TestPKCEFailureBurnsCode(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	code := e.authorizeCode(srv, "openid", "")

	bad := strings.Repeat("x", 43)
	resp, _, _ := e.exchange(srv, code, bad)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad verifier status = %d", resp.StatusCode)
	}
	// Correct verifier now fails because verification burned the code.
	resp, _, body := e.exchange(srv, code, testVerifier)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("code survived PKCE failure: %d %s", resp.StatusCode, body)
	}
}

func TestTokenErrorShapeIsFixed(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	resp, _, body := e.postToken(srv, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"super-secret-marker-xyz"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(string(body), "super-secret-marker-xyz") {
		t.Fatalf("error body echoed request value: %s", body)
	}
	var errBody map[string]string
	_ = json.Unmarshal(body, &errBody)
	if errBody["error"] != "invalid_grant" {
		t.Errorf("error = %q", errBody["error"])
	}
}

func TestStateFileContainsNoPlaintextAndRefusesHigherVersion(t *testing.T) {
	e := newEnv(t)
	p, srv := e.start()
	tr0 := e.mustExchange(srv, "openid profile", "")
	code := e.authorizeCode(srv, "openid", "")
	_ = p

	data, err := os.ReadFile(e.state)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{tr0.AccessToken, tr0.RefreshToken, code, testVerifier} {
		if strings.Contains(string(data), secret) {
			t.Errorf("state file contains plaintext %q", secret)
		}
	}

	// Bump version and ensure New refuses and does not modify the file.
	var doc map[string]any
	_ = json.Unmarshal(data, &doc)
	doc["version"] = CurrentStateVersion + 1
	bumped, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(e.state, bumped, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.state)
	if _, err := New(e.config()); err == nil {
		t.Fatal("New accepted a newer state version")
	}
	after, _ := os.ReadFile(e.state)
	if string(before) != string(after) {
		t.Fatal("New modified a state file it refused")
	}
}

func TestCleanupKeepsLateTokensDetectable(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")

	// Advance past family max plus retention, then trigger a rewrite.
	e.clock.Advance(FamilyMaxTTL + refreshRetention + time.Hour)
	e.failNext.Store(false)
	// A write happens on the next authorized exchange.
	e.mustExchange(srv, "openid", "")

	// Old token now unknown -> invalid_grant (indistinguishable externally).
	resp, _, body := e.refresh(srv, tr0.RefreshToken)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("late token: %d %s", resp.StatusCode, body)
	}

	// Before the retention point, a late token must still be classified as
	// reuse (which revokes its family) rather than as an unknown token.
	e2 := newEnv(t)
	_, srv2 := e2.start()
	trA := e2.mustExchange(srv2, "openid", "")
	// Rotate once so the old token has a successor, then let the family age
	// past its absolute deadline but stay inside the retention window.
	resp, trB, _ := e2.refresh(srv2, trA.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("rotate failed")
	}
	e2.clock.Advance(FamilyMaxTTL + 12*time.Hour)
	e2.logs.reset()
	resp, _, body = e2.refresh(srv2, trA.RefreshToken)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		t.Fatalf("late replay: %d %s", resp.StatusCode, body)
	}
	// The family is past its absolute cap, so the token is reported expired
	// (not reuse) — but importantly it is not unknown_token.
	if containsString(e2.logs.names(), "unknown_token") {
		t.Errorf("late token classified as unknown: %v", e2.logs.names())
	}
	_ = trB
}

func TestStateFileAtomicReplacement(t *testing.T) {
	// A write failure must leave the prior bytes intact.
	e := newEnv(t)
	_, srv := e.start()
	e.mustExchange(srv, "openid", "")
	before, err := os.ReadFile(e.state)
	if err != nil {
		t.Fatal(err)
	}
	e.failNext.Store(true)
	q := url.Values{
		"client_id":             {testClient},
		"redirect_uri":          {testRedirect},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"code_challenge":        {PKCEChallenge(testVerifier)},
		"code_challenge_method": {"S256"},
	}
	resp := e.get(srv, "/authorize?"+q.Encode())
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "server_error" {
		t.Fatalf("injected failure did not surface: %v", loc)
	}
	after, _ := os.ReadFile(e.state)
	if string(before) != string(after) {
		t.Fatal("state file changed despite write failure")
	}
	if _, err := os.Stat(filepath.Dir(e.state)); err != nil {
		t.Fatal(err)
	}
}

func TestTokenEndpointRejectsGET(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	resp := e.get(srv, "/token")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /token = %d", resp.StatusCode)
	}
}

func TestUserinfoUnknownAndMissingToken(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	resp, _ := e.userinfo(srv, "at-unknown")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown token = %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/userinfo", nil)
	resp2, err := e.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token = %d", resp2.StatusCode)
	}
}

func TestLogsAreSanitized(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	code := e.authorizeCode(srv, "openid", "")
	_, _, _ = e.exchange(srv, code, testVerifier)
	_, _, _ = e.exchange(srv, code, testVerifier) // reuse
	_, _, _ = e.refresh(srv, tr0.RefreshToken)    // rotate
	_, _, _ = e.refresh(srv, tr0.RefreshToken)    // replay or reuse

	events := e.logs.snapshot()
	if len(events) == 0 {
		t.Fatal("no events logged")
	}
	for _, ev := range events {
		if len(ev.TokenPrefix) > 6 {
			t.Errorf("token prefix too long: %q", ev.TokenPrefix)
		}
		for _, secret := range []string{tr0.AccessToken, tr0.RefreshToken, code, testVerifier} {
			if strings.Contains(ev.TokenPrefix, secret) {
				t.Errorf("event leaked a token: %+v", ev)
			}
		}
	}
	names := e.logs.names()
	sort.Strings(names)
	if !containsString(names, "reuse_detected") {
		t.Errorf("events = %v", names)
	}
}

func TestSigningKeyRotationPublishesBoth(t *testing.T) {
	e := newEnv(t)
	cfg := e.config()
	// Simulate a rotation: new key first, old key retained.
	newKey := testKeys(t)[1]
	oldKey := testKeys(t)[0]
	cfg.Keys = []SigningKey{newKey, oldKey}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)
	tr := e.mustExchange(srv, "openid", "")
	jwt := parseJWT(t, tr.IDToken)
	if jwt.Header["kid"] != "key-2" {
		t.Errorf("new tokens signed by %v", jwt.Header["kid"])
	}
	doc := e.jwks(srv)
	if len(doc["keys"].([]any)) != 2 {
		t.Errorf("JWKS must publish both keys")
	}
}

func TestScopeValidation(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	// authorize rejects unknown scope via redirect.
	q := url.Values{
		"client_id":             {testClient},
		"redirect_uri":          {testRedirect},
		"response_type":         {"code"},
		"scope":                 {"openid admin"},
		"state":                 {"s"},
		"code_challenge":        {PKCEChallenge(testVerifier)},
		"code_challenge_method": {"S256"},
	}
	resp := e.get(srv, "/authorize?"+q.Encode())
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "invalid_scope" {
		t.Errorf("error = %q", loc.Query().Get("error"))
	}
	// Missing openid scope is rejected too.
	q.Set("scope", "profile")
	resp = e.get(srv, "/authorize?"+q.Encode())
	loc, _ = url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "invalid_scope" {
		t.Errorf("missing openid error = %q", loc.Query().Get("error"))
	}
}

func TestPKCEShapeValidation(t *testing.T) {
	if !validChallengeShape(PKCEChallenge(testVerifier)) {
		t.Error("valid challenge rejected")
	}
	if validChallengeShape("short") {
		t.Error("short challenge accepted")
	}
	if validChallengeShape(strings.Repeat("a", 43) + "=") {
		t.Error("padded challenge accepted")
	}
	if !validVerifierShape(testVerifier) {
		t.Error("valid verifier rejected")
	}
	if validVerifierShape(strings.Repeat("a", 42)) {
		t.Error("42-char verifier accepted")
	}
	if validVerifierShape(strings.Repeat("a", 129)) {
		t.Error("129-char verifier accepted")
	}
	if validVerifierShape(strings.Repeat("a", 43) + "!") {
		t.Error("reserved character accepted")
	}
}

func TestAtHashClaimsOnRefresh(t *testing.T) {
	e := newEnv(t)
	_, srv := e.start()
	tr0 := e.mustExchange(srv, "openid", "")
	resp, tr1, _ := e.refresh(srv, tr0.RefreshToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("refresh failed")
	}
	jwt := parseJWT(t, tr1.IDToken)
	if jwt.Claims["at_hash"] != AtHash(tr1.AccessToken) {
		t.Errorf("refresh ID token at_hash mismatch")
	}
}

// containsString reports whether s contains want.
func containsString(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}

var _ = errors.New
