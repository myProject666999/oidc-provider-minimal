package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testClock is a manually advanced wall clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type logSink struct {
	mu     sync.Mutex
	events []Event
}

func (l *logSink) Log(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *logSink) snapshot() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event(nil), l.events...)
}

func (l *logSink) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = nil
}

func (l *logSink) names() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.events))
	for i, e := range l.events {
		out[i] = e.Name
	}
	return out
}

const (
	testIssuer   = "https://idp.example"
	testClient   = "client-a"
	testRedirect = "https://client.example/cb"
	testVerifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDEFG"
)

var (
	keysOnce sync.Once
	keysSet  []SigningKey
	keysErr  error
)

func testKeys(t *testing.T) []SigningKey {
	t.Helper()
	keysOnce.Do(func() {
		for i := 0; i < 2; i++ {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				keysErr = err
				return
			}
			keysSet = append(keysSet, SigningKey{Kid: fmt.Sprintf("key-%d", i+1), Key: k})
		}
	})
	if keysErr != nil {
		t.Fatalf("generate keys: %v", keysErr)
	}
	return keysSet
}

type testEnv struct {
	t        *testing.T
	clock    *testClock
	dir      string
	state    string
	logs     *logSink
	failNext atomic.Bool
	hc       *http.Client
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	return &testEnv{
		t:     t,
		clock: newTestClock(),
		dir:   t.TempDir(),
		state: t.TempDir() + "/state.json",
		logs:  &logSink{},
		hc: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (e *testEnv) config() Config {
	return Config{
		Issuer:    testIssuer,
		StateFile: e.state,
		Keys:      testKeys(e.t),
		Clients: []Client{
			{ID: testClient, RedirectURIs: []string{testRedirect}},
			{ID: "client-b", RedirectURIs: []string{"https://b.example/cb"}},
		},
		Auth: func(*http.Request) (User, error) {
			return User{Subject: "user-1", Name: "Alice"}, nil
		},
		Now:         e.clock.Now,
		TokenSecret: []byte("test-token-secret"),
		Logger:      e.logs.Log,
		WriteStateFile: func(path string, data []byte) error {
			if e.failNext.Swap(false) {
				return fmt.Errorf("injected write failure")
			}
			return AtomicWriteFile(path, data)
		},
	}
}

func (e *testEnv) provider() *Provider {
	e.t.Helper()
	p, err := New(e.config())
	if err != nil {
		e.t.Fatalf("New: %v", err)
	}
	return p
}

func (e *testEnv) start() (*Provider, *httptest.Server) {
	e.t.Helper()
	p := e.provider()
	srv := httptest.NewServer(p.Handler())
	e.t.Cleanup(srv.Close)
	return p, srv
}

func (e *testEnv) get(srv *httptest.Server, path string) *http.Response {
	e.t.Helper()
	resp, err := e.hc.Get(srv.URL + path)
	if err != nil {
		e.t.Fatalf("GET %s: %v", path, err)
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (e *testEnv) postToken(srv *httptest.Server, vals url.Values) (*http.Response, tokenResponse, []byte) {
	e.t.Helper()
	resp, err := e.hc.PostForm(srv.URL+"/token", vals)
	if err != nil {
		e.t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	var tr tokenResponse
	if len(body) > 0 && body[0] == '{' {
		_ = json.Unmarshal(body, &tr)
	}
	return resp, tr, body
}

// authorizeCode runs an authorize request and returns the code from the
// redirect. It fails the test on anything but a code redirect.
func (e *testEnv) authorizeCode(srv *httptest.Server, scope, nonce string) string {
	e.t.Helper()
	return e.authorizeCodeWith(srv, testClient, testRedirect, scope, nonce, testVerifier, "st-123")
}

func (e *testEnv) authorizeCodeWith(srv *httptest.Server, clientID, redirect, scope, nonce, verifier, state string) string {
	e.t.Helper()
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {scope},
		"state":                 {state},
		"code_challenge":        {PKCEChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	resp := e.get(srv, "/authorize?"+q.Encode())
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		e.t.Fatalf("authorize status = %d, want 302; body=%s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatalf("parse Location: %v", err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		e.t.Fatalf("no code in redirect: %s", resp.Header.Get("Location"))
	}
	return code
}

func (e *testEnv) exchange(srv *httptest.Server, code, verifier string) (*http.Response, tokenResponse, []byte) {
	e.t.Helper()
	return e.postToken(srv, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {testClient},
		"redirect_uri":  {testRedirect},
		"code_verifier": {verifier},
	})
}

func (e *testEnv) refresh(srv *httptest.Server, token string) (*http.Response, tokenResponse, []byte) {
	e.t.Helper()
	return e.postToken(srv, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token},
	})
}

func (e *testEnv) refreshScope(srv *httptest.Server, token, scope string) (*http.Response, tokenResponse, []byte) {
	e.t.Helper()
	return e.postToken(srv, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token},
		"scope":         {scope},
	})
}

func (e *testEnv) userinfo(srv *httptest.Server, access string) (*http.Response, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := e.hc.Do(req)
	if err != nil {
		e.t.Fatalf("userinfo: %v", err)
	}
	defer resp.Body.Close()
	var claims map[string]any
	body, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(body, &claims)
	return resp, claims
}

// mustExchange runs a full authorize+exchange and returns the token response.
func (e *testEnv) mustExchange(srv *httptest.Server, scope, nonce string) tokenResponse {
	e.t.Helper()
	code := e.authorizeCode(srv, scope, nonce)
	resp, tr, body := e.exchange(srv, code, testVerifier)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("exchange status = %d, body=%s", resp.StatusCode, body)
	}
	return tr
}

// --- JWT helpers ---------------------------------------------------------

type jwtParts struct {
	Header map[string]any
	Claims map[string]any
	Input  []byte
	Sig    []byte
}

func parseJWT(t *testing.T, token string) jwtParts {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts", len(parts))
	}
	dec := base64.RawURLEncoding
	h, err := dec.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	c, err := dec.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	sig, err := dec.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(h, &header); err != nil {
		t.Fatalf("header JSON: %v", err)
	}
	if err := json.Unmarshal(c, &claims); err != nil {
		t.Fatalf("claims JSON: %v", err)
	}
	return jwtParts{Header: header, Claims: claims, Input: []byte(parts[0] + "." + parts[1]), Sig: sig}
}

func (e *testEnv) jwks(srv *httptest.Server) map[string]any {
	e.t.Helper()
	resp := e.get(srv, "/jwks")
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		e.t.Fatalf("decode JWKS: %v", err)
	}
	return doc
}
