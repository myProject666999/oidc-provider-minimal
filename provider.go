package oidc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Protocol constants. They are variables so the test-suite (and only the
// test-suite) can shorten them; production callers should leave them alone.
var (
	// AccessTokenTTL is the lifetime of an access token.
	AccessTokenTTL = 5 * time.Minute
	// CodeTTL is the lifetime of an authorization code.
	CodeTTL = 60 * time.Second
	// RefreshIdleTTL expires a refresh token that has not been used for this
	// long. Rotation resets it, so it slides with activity.
	RefreshIdleTTL = 7 * 24 * time.Hour
	// FamilyMaxTTL is the absolute lifetime of a refresh-token family, counted
	// from the moment the authorization code was exchanged. Rotation never
	// extends it.
	FamilyMaxTTL = 30 * 24 * time.Hour
	// ReplayGrace is how long after a refresh token is first used an identical
	// presentation is treated as a retry rather than as theft.
	ReplayGrace = 10 * time.Second
)

// SigningKey is an RS256 key published in JWKS. Config.Keys[0] is the key
// used for new ID tokens; any further entries are previous keys, published
// until the last ID token they signed has expired.
type SigningKey struct {
	Kid string
	Key *rsa.PrivateKey
}

// Client is a statically registered public client. Redirect URIs are matched
// verbatim.
type Client struct {
	ID           string
	RedirectURIs []string
}

// User is the authenticated principal handed to the provider by the caller's
// authentication callback. Name is profile data, returned by userinfo when
// the access token carries the profile scope.
type User struct {
	Subject  string
	Name     string
	AuthTime time.Time
}

// Authenticator resolves the current user from an authorize request. A
// non-nil error denies the request.
type Authenticator func(r *http.Request) (User, error)

// Event is the only structured information the provider logs. It deliberately
// has no field capable of carrying an authorization code, a verifier, or a raw
// token; TokenPrefix is a digest prefix of at most six characters.
type Event struct {
	Name        string // rotated, replayed, reuse_detected, unknown_token, ...
	ClientID    string
	FamilyID    string
	Generation  int
	TokenPrefix string
}

// LogFunc receives events. It must be safe for concurrent use; the provider
// calls it while holding its state lock, so it should not call back into the
// provider.
type LogFunc func(Event)

// Config configures a Provider.
type Config struct {
	// Issuer is an absolute URL without a trailing slash, e.g.
	// "https://idp.example". Endpoint URLs are derived from it.
	Issuer string
	// StateFile is the versioned JSON state path. It is created on first
	// successful write.
	StateFile string
	// Keys are RS256 signing keys, current first.
	Keys []SigningKey
	// Clients are the registered public clients.
	Clients []Client
	// Auth resolves the current user on the authorize endpoint. Required.
	Auth Authenticator
	// Now is the clock. Defaults to time.Now.
	Now func() time.Time
	// TokenSecret seeds the HMAC derivation of access and refresh token
	// strings. It must stay stable across restarts, otherwise replay after a
	// restart returns different strings. Required.
	TokenSecret []byte
	// Logger receives sanitized events. Optional.
	Logger LogFunc
	// WriteStateFile replaces the state file atomically. It is called with the
	// fully rendered JSON; the provider only updates its in-memory state after
	// it returns nil. Defaults to AtomicWriteFile. Tests inject failures here.
	WriteStateFile func(path string, data []byte) error
}

// Provider is an http.Handler serving discovery, JWKS, authorize, token and
// userinfo.
type Provider struct {
	issuer    string
	statePath string
	clients   map[string]map[string]bool
	auth      Authenticator
	now       func() time.Time
	log       LogFunc
	write     func(string, []byte) error

	mu         sync.Mutex
	state      *state
	current    string
	keys       map[string]*rsa.PrivateKey
	keyOrder   []string
	refreshKey []byte
	accessKey  []byte
}

// New loads (or initialises) state and returns a Provider.
func New(cfg Config) (*Provider, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("oidc: issuer is required")
	}
	if strings.HasSuffix(cfg.Issuer, "/") {
		return nil, errors.New("oidc: issuer must not end with a slash")
	}
	if cfg.StateFile == "" {
		return nil, errors.New("oidc: state file is required")
	}
	if len(cfg.Keys) == 0 {
		return nil, errors.New("oidc: at least one signing key is required")
	}
	if cfg.Auth == nil {
		return nil, errors.New("oidc: authenticator is required")
	}
	if len(cfg.TokenSecret) == 0 {
		return nil, errors.New("oidc: token secret is required")
	}
	p := &Provider{
		issuer:    cfg.Issuer,
		statePath: cfg.StateFile,
		clients:   map[string]map[string]bool{},
		auth:      cfg.Auth,
		now:       cfg.Now,
		log:       cfg.Logger,
		write:     cfg.WriteStateFile,
		current:   cfg.Keys[0].Kid,
		keys:      map[string]*rsa.PrivateKey{},
	}
	if p.now == nil {
		p.now = time.Now
	}
	if p.write == nil {
		p.write = AtomicWriteFile
	}
	for _, c := range cfg.Clients {
		if c.ID == "" {
			return nil, errors.New("oidc: client id must not be empty")
		}
		set := map[string]bool{}
		for _, u := range c.RedirectURIs {
			set[u] = true
		}
		p.clients[c.ID] = set
	}
	for i, k := range cfg.Keys {
		if k.Kid == "" || k.Key == nil {
			return nil, fmt.Errorf("oidc: signing key %d is incomplete", i)
		}
		if _, dup := p.keys[k.Kid]; dup {
			return nil, fmt.Errorf("oidc: duplicate signing key id %q", k.Kid)
		}
		p.keys[k.Kid] = k.Key
		p.keyOrder = append(p.keyOrder, k.Kid)
	}
	p.refreshKey = hmacSum(cfg.TokenSecret, "oidc refresh token v1")
	p.accessKey = hmacSum(cfg.TokenSecret, "oidc access token v1")

	st, err := loadState(cfg.StateFile)
	if err != nil {
		return nil, err
	}
	p.state = st
	return p, nil
}

func hmacSum(secret []byte, label string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func (p *Provider) nowTime() time.Time { return p.now() }

func (p *Provider) logEvent(e Event) {
	if p.log != nil {
		p.log(e)
	}
}

// commit persists a candidate state and only then publishes it in memory.
func (p *Provider) commit(next *state) error {
	cleanup(next, p.nowTime())
	data, err := marshalState(next)
	if err != nil {
		return err
	}
	if err := p.write(p.statePath, data); err != nil {
		return err
	}
	p.state = next
	return nil
}

// randomToken returns 32 random bytes encoded as unpadded base64url.
func randomToken(prefix string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// refreshTokenString derives the refresh token for a family generation.
func (p *Provider) refreshTokenString(familyID string, gen int) string {
	return "rt_" + base64.RawURLEncoding.EncodeToString(
		hmacSum(p.refreshKey, fmt.Sprintf("%s\x00%d", familyID, gen)))
}

// accessTokenString derives the access token for a family generation.
func (p *Provider) accessTokenString(familyID string, gen int) string {
	return "at_" + base64.RawURLEncoding.EncodeToString(
		hmacSum(p.accessKey, fmt.Sprintf("%s\x00%d", familyID, gen)))
}

// validScope normalises a scope string to a sorted, deduplicated list.
func normalizeScope(scope string) ([]string, bool) {
	fields := strings.Fields(scope)
	seen := map[string]bool{}
	var out []string
	for _, f := range fields {
		if f == "openid" || f == "profile" {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
			continue
		}
		return nil, false
	}
	sort.Strings(out)
	return out, true
}

func containsScope(scope, want string) bool {
	for _, f := range strings.Fields(scope) {
		if f == want {
			return true
		}
	}
	return false
}

func scopeSubset(requested, granted string) bool {
	for _, f := range strings.Fields(requested) {
		if !containsScope(granted, f) {
			return false
		}
	}
	return true
}

func joinScope(fields []string) string { return strings.Join(fields, " ") }

// scopeAllowed reports whether a requested scope is a permitted narrowing of
// the granted scope. Any non-empty subset is allowed; only adding a scope the
// grant never included is invalid_scope.
func scopeAllowed(requested, granted string) bool {
	if requested == "" {
		return false
	}
	return scopeSubset(requested, granted)
}
