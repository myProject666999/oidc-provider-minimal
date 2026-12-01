# oidc-provider-minimal

A deliberately small OpenID Connect Provider: authorization code + PKCE only,
public clients only, one process, one JSON state file. It is a `net/http`
handler, not a server; callers supply the issuer, the signing keys, a clock,
the client registry, and an authentication callback that returns the current
user. There is no login page, no consent screen, and no session management.

```go
p, err := oidc.New(oidc.Config{
	Issuer:      "https://idp.example",
	StateFile:   "/var/lib/app/oidc-state.json",
	Keys:        []oidc.SigningKey{{Kid: "2026-12", Key: privateKey}},
	TokenSecret: secret,             // seeds token derivation; keep stable
	Clients:     []oidc.Client{{ID: "web", RedirectURIs: []string{"https://app.example/cb"}}},
	Auth: func(r *http.Request) (oidc.User, error) {
		return oidc.User{Subject: "u-123", Name: "Alice"}, nil
	},
	Now:    time.Now,
	Logger: func(e oidc.Event) { slog.Info("oidc", "event", e.Name, "client", e.ClientID) },
})
http.ListenAndServe(":8080", p.Handler())
```

Endpoints: `/.well-known/openid-configuration`, `/jwks`, `/authorize`,
`/token`, `/userinfo`.

## Behaviour

| Rule | Value |
| --- | --- |
| Grant types | `authorization_code`, `refresh_token` |
| PKCE | S256 only; challenge exactly 43 unpadded base64url chars; verifier 43–128 unreserved chars |
| Authorization code | single use, 60 s, bound to `client_id`, `redirect_uri`, challenge, nonce |
| Access token | 5 min, clipped so it never outlives the family's 30-day deadline |
| Refresh token | rotates on every use; 7 days idle |
| Refresh family | absolute 30 days from code exchange; rotation never extends it |
| Replay grace | 10 s after first use, only if the successor is still unused |
| ID token | RS256, `iss sub aud exp iat auth_time nonce`, plus `at_hash` when an access token is issued |
| `at_hash` | left 16 bytes of SHA-256(access token), unpadded base64url |

### Refresh rotation and reuse detection

Each exchange creates a **family**. Every rotation appends a generation; the
family records only digests of the refresh and access token strings.

On a refresh request:

1. Resolve the presented string's digest. Unknown → `invalid_grant` (logged
   `unknown_token`).
2. Family revoked, or family past its 30-day absolute deadline → `invalid_grant`
   (`revoked_token` / `expired_token`). The wire response is identical in all
   cases.
3. Generation already used:
   * within 10 s of first use **and** the successor generation has not been
     used → replay. The successor's response is re-rendered and returned
     verbatim (same access token, refresh token, ID token, `expires_in`).
     Logged `replayed`.
   * otherwise → reuse. The whole family is revoked, the response is
     `invalid_grant`, logged `reuse_detected`.
4. Unused generation past its 7-day idle window → `invalid_grant`
   (`expired_token`). This check comes after the used-token branch
   deliberately: the grace window is measured from first use, so a used token
   must reach replay/reuse detection instead of being quietly downgraded to
   "expired" and leaving its family alive.
5. Unused, latest generation → rotate. The successor is computed, the full
   state is persisted, and only then is the response written. A failed write
   leaves memory untouched and returns `server_error`; the old token still
   works.

The line between "lost response" and "stolen token" is therefore drawn by
*time* (10 s) and *successor state*, not by the token alone. That is the
documented compromise: a thief replaying within 10 s before the legitimate
client rotates is indistinguishable from a lost response, and the legitimate
client will usually rotate promptly, after which the thief's replays are
detected. A 10 s window is a trade between false logouts and theft exposure;
it is a variable and can be tuned.

### Family revocation and code retention

A consumed authorization code is retained for as long as the family it created
still exists. A re-presented code revokes that family, so forgetting the code
early would silently downgrade a detectable code reuse into an unknown-code
error and let the family survive. Unconsumed codes are dropped once they are
well past expiry.

### Scope narrowing

A refresh may request any non-empty subset of the current scope. The new
generation and all later ones carry only the narrower set; requesting a scope
the grant never included (`openid profile` → `openid admin`) is
`invalid_scope`. `openid` does **not** have to remain: narrowing to `profile`
alone is legal and produces a response without an ID token.

### Authorization errors

`client_id` unknown or `redirect_uri` not registered verbatim → HTTP 400 with a
JSON error, **never** a redirect. Every other error (bad response type, scope,
PKCE parameters, authentication denial) is delivered to the registered
`redirect_uri` with `error`, `error_description`, and the client's `state`
exactly as received. `state` is omitted when it was absent.

### Token errors

Only `{"error": "...", "error_description": "..."}` with fixed strings. No
request parameter is ever echoed.

### Userinfo

The access token selects the claims: `openid` alone → `{"sub": ...}`;
`openid profile` → `sub` and `name` (name came from the authentication
callback at authorize time). Revoked, expired, and unknown tokens all yield
HTTP 401 `invalid_token`.

## State file

Versioned JSON (`{"version": 1, ...}`), rewritten atomically: temp file in the
same directory, `fsync`, `rename`, directory `fsync`. The provider refuses to
start on a version **greater** than it understands and leaves the file byte
for byte untouched. Codes and tokens are stored only as SHA-256 digests
(unpadded base64url).

Cleanup runs as part of every rewrite. A family — including its digests — is
kept until `created_at + 30 days + 24 hours`. An unused code is kept until
`expires_at + 24 hours`; a consumed code is kept as long as the family it
created (same cutoff), because its later reappearance is what revokes that
family. The extra 24 hours is deliberate: without it a late old refresh token
would resolve to nothing and be logged as `unknown_token` instead of
`reuse_detected`. Because 24 h is far longer than the 10 s grace window, a
cleanup rewrite can never change the outcome of a token still inside its grace
window.

## Token derivation vs. encrypted replay cache

Replaying within the grace window must return the **same strings**, including
after a restart, so a successor's strings cannot live only in memory. Two
designs were considered.

**Chosen: HMAC derivation.** Access and refresh token strings are
`at_`/`rt_` + base64url(HMAC-SHA256(secret, label || family_id || generation)).
The state file stores only digests. Consequences:

* No token material is persisted, only digests.
* Replay and restart are trivially identical: re-derive from `(family, gen)`.
* A leaked state file alone does not let an attacker forge tokens, because the
  derivation secret is not in it.
* Tokens are deterministic. Knowing the secret and a family id lets one derive
  every generation; the secret must therefore be treated as a key and rotated
  with the same care as signing keys. If the secret changes, tokens issued
  before the change no longer resolve — the secret is part of the state
  contract.

**Alternative: encrypt the last response into the state file.** Tokens stay
random, but the state file gains ciphertext that must be encrypted, versioned,
and garbage-collected alongside the digests, and the key must still be
protected. Its specific failure mode is worth stating precisely: the
requirement is *persist before respond*, so the alternative would encrypt the
successor only after the rotation is committed. If the process is killed after
that commit but before any response is sent — or while the encrypt-then-write
step is still pending — the client retries the old token, and the server has a
successor generation whose plaintext was never durably recorded. It cannot
reproduce the original response, so it must either revoke the family (a
spurious logout) or issue a different pair (contradicting "identical"). The
HMAC scheme has no such window: the successor string is a pure function of
state that was already durably written. That is why derivation is preferred.

## Concurrency

All token and authorize state mutations are serialised by one mutex per
provider; each mutation clones the in-memory state, persists it, and only then
swaps the pointer. Consequently:

* Two simultaneous exchanges of the same code: one wins, the other sees the
  code consumed, revokes the family the winner just created, and returns
  `invalid_grant`. The winner's access token then fails userinfo with 401.
* Two simultaneous refreshes with the same old token: exactly one rotation is
  performed; the second sees the used token with an unused successor and
  returns the identical pair. The family is not revoked.

## Key rotation

`Config.Keys[0]` signs new ID tokens. All configured keys appear in JWKS with
distinct `kid`s, so a previous key stays verifiable. The provider does not time
out old keys itself: the operator removes a retired key only once every ID
token it signed has expired. Publishing and retiring keys is therefore an
explicit deployment step, not hidden state.

## Logging

Events carry `Name`, `ClientID`, `FamilyID`, `Generation`, and a `TokenPrefix`
that is at most the first 6 characters of a digest. They never carry a code,
a verifier, or a raw token. Event names: `issued`, `rotated`, `replayed`,
`reuse_detected`, `unknown_token`, `unknown_code`, `revoked_token`,
`expired_token`, `invalid_scope`, `pkce_failed`, `invalid_access_token`.

## Not implemented

* **Revocation endpoint** (RFC 7009) and **introspection** (RFC 7662).
* **Confidential clients / client secret authentication**. Every client is
  public and authenticates with PKCE alone; `client_id` in the token request
  is checked against the code's binding but is not a secret.
* **Discovery-driven registration**, dynamic client registration, consent,
  logout, front- and back-channel session management.
* **Multiple processes.** The state file is read once at startup; two
  instances sharing one file will diverge. Run one instance per state file.
* **Refresh-token binding to client.** A refresh token is not bound to the
  `client_id` presented at the token endpoint; it is bound to the family, which
  in turn is bound to the client of the original code.
* **RFC 9207 `iss` response parameter** on the authorization response.
* **Retry-safe error classification for persist failures.** A `server_error`
  after a partial deployment issue is not retried automatically; the client
  retries the same refresh token, which remains valid.

## Testing

`go test -race ./...` exercises the flow with `httptest` and the provider's
loopback server, an injectable clock, and an injectable state writer for
fault injection. Concurrent code exchange and concurrent refresh use explicit
start barriers. Restart-replay uses a second provider over the same state file.
