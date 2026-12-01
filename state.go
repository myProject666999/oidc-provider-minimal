package oidc

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// CurrentStateVersion is the on-disk schema version understood by this
// package. A state file carrying a greater version is never opened: New
// refuses to start and leaves the file untouched.
const CurrentStateVersion = 1

// refreshRetention is how long token summaries are kept after a family's
// absolute lifetime ends, and how long an unused code summary is kept past
// expiry. Keeping them means a late token or code is classified (expired or
// reuse) rather than silently reported as unknown. It is a variable so the
// test-suite can shorten the wait.
var refreshRetention = 24 * time.Hour

type state struct {
	Version      int                    `json:"version"`
	Families     map[string]*family     `json:"families"`
	Codes        map[string]*codeRecord `json:"codes"`
	AccessTokens map[string]*accessRec  `json:"access_tokens"`
	// RefreshTokens indexes the digest of every refresh token ever issued so
	// that a token can be resolved to its family and generation in O(1).
	RefreshTokens map[string]refreshRef `json:"refresh_tokens"`
}

type family struct {
	ID        string        `json:"id"`
	ClientID  string        `json:"client_id"`
	Subject   string        `json:"sub"`
	Name      string        `json:"name"`
	AuthTime  time.Time     `json:"auth_time"`
	CreatedAt time.Time     `json:"created_at"`
	Scope     string        `json:"scope"`
	Revoked   bool          `json:"revoked"`
	RevokedAt time.Time     `json:"revoked_at,omitempty"`
	Gens      []*generation `json:"generations"`
}

type generation struct {
	N               int       `json:"n"`
	RefreshDigest   string    `json:"refresh_digest"`
	AccessDigest    string    `json:"access_digest"`
	Scope           string    `json:"scope"`
	Nonce           string    `json:"nonce,omitempty"`
	IssuedAt        time.Time `json:"issued_at"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	IDTokenIat      time.Time `json:"id_token_iat"`
	IDTokenExp      time.Time `json:"id_token_exp"`
	ExpiresIn       int       `json:"expires_in"`
	Used            bool      `json:"used"`
	UsedAt          time.Time `json:"used_at,omitempty"`
}

type accessRec struct {
	FamilyID   string    `json:"family_id"`
	Generation int       `json:"generation"`
	Scope      string    `json:"scope"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type refreshRef struct {
	FamilyID   string `json:"family_id"`
	Generation int    `json:"generation"`
}

type codeRecord struct {
	ClientID    string    `json:"client_id"`
	RedirectURI string    `json:"redirect_uri"`
	Challenge   string    `json:"challenge"`
	Nonce       string    `json:"nonce,omitempty"`
	Scope       string    `json:"scope"`
	Subject     string    `json:"sub"`
	Name        string    `json:"name"`
	AuthTime    time.Time `json:"auth_time"`
	ExpiresAt   time.Time `json:"expires_at"`
	// Consumed is set when the code was successfully exchanged. A second
	// presentation of a consumed code revokes the family it created.
	Consumed   bool      `json:"consumed"`
	ConsumedAt time.Time `json:"consumed_at,omitempty"`
	FamilyID   string    `json:"family_id,omitempty"`
	// Invalidated is set when PKCE verification failed; the code is dead but
	// no family exists to revoke.
	Invalidated bool `json:"invalidated"`
}

func newState() *state {
	return &state{
		Version:       CurrentStateVersion,
		Families:      map[string]*family{},
		Codes:         map[string]*codeRecord{},
		AccessTokens:  map[string]*accessRec{},
		RefreshTokens: map[string]refreshRef{},
	}
}

func (s *state) clone() *state {
	n := newState()
	for k, v := range s.Codes {
		c := *v
		n.Codes[k] = &c
	}
	for k, v := range s.AccessTokens {
		a := *v
		n.AccessTokens[k] = &a
	}
	for k, v := range s.RefreshTokens {
		n.RefreshTokens[k] = v
	}
	for k, f := range s.Families {
		nf := *f
		nf.Gens = make([]*generation, len(f.Gens))
		for i, g := range f.Gens {
			ng := *g
			nf.Gens[i] = &ng
		}
		n.Families[k] = &nf
	}
	return n
}

// cleanup drops data that can no longer influence a response. A family and
// all of its token summaries are retained until the family's absolute
// lifetime plus the retention window has passed. That is deliberately much
// longer than the replay grace window, so a rewrite can never change the
// outcome of a token that is still eligible for a replay.
func cleanup(s *state, now time.Time) {
	for id, f := range s.Families {
		// refreshRetention is strictly longer than ReplayGrace, and both are
		// measured from events at or before CreatedAt+FamilyMaxTTL. Removing a
		// family only after that point therefore cannot change how any token
		// still inside its replay window is treated.
		if now.Before(f.CreatedAt.Add(FamilyMaxTTL + refreshRetention)) {
			continue
		}
		for _, g := range f.Gens {
			delete(s.AccessTokens, g.AccessDigest)
			delete(s.RefreshTokens, g.RefreshDigest)
		}
		delete(s.Families, id)
	}
	for digest, c := range s.Codes {
		// A consumed code is kept only while its family needs to be protected:
		// the family's absolute lifetime plus the retention window. A later
		// reappearance of the code is what revokes that family, so dropping the
		// record earlier would turn a detectable reuse into an unknown code and
		// let the family survive. Unconsumed codes are useless once they are
		// well past their own expiry.
		keepUntil := c.ExpiresAt.Add(refreshRetention)
		if c.Consumed {
			if f, ok := s.Families[c.FamilyID]; ok {
				keepUntil = f.CreatedAt.Add(FamilyMaxTTL + refreshRetention)
			}
		}
		if now.Before(keepUntil) {
			continue
		}
		delete(s.Codes, digest)
	}
}

func marshalState(s *state) ([]byte, error) {
	s.Version = CurrentStateVersion
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func digestString(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func digestPrefix(digest string) string {
	if len(digest) > 6 {
		return digest[:6]
	}
	return digest
}

func loadState(path string) (*state, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return newState(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return newState(), nil
	}
	var s state
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	if s.Version > CurrentStateVersion {
		return nil, fmt.Errorf("state version %d is newer than supported version %d", s.Version, CurrentStateVersion)
	}
	if s.Version != CurrentStateVersion {
		return nil, fmt.Errorf("unsupported state version %d", s.Version)
	}
	if s.Families == nil {
		s.Families = map[string]*family{}
	}
	if s.Codes == nil {
		s.Codes = map[string]*codeRecord{}
	}
	if s.AccessTokens == nil {
		s.AccessTokens = map[string]*accessRec{}
	}
	if s.RefreshTokens == nil {
		s.RefreshTokens = map[string]refreshRef{}
	}
	for _, f := range s.Families {
		if f.Gens == nil {
			f.Gens = []*generation{}
		}
	}
	return &s, nil
}

// AtomicWriteFile writes data to a temporary file in the destination
// directory, fsyncs it, and renames it over path. A failure at any step
// leaves an existing path unchanged. It is exported so callers may compose
// their own WriteStateFile hook with the default behavior.
func AtomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".oidc-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	_ = syncDir(dir)
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
