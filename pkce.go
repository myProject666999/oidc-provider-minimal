package oidc

import "crypto/subtle"

// validChallengeShape reports whether a code_challenge is exactly 43
// characters of unpadded base64url, the encoding of a SHA-256 digest.
func validChallengeShape(s string) bool {
	if len(s) != 43 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// validVerifierShape reports whether a code verifier is 43 to 128 characters
// drawn from the RFC 7636 unreserved set (ALPHA / DIGIT / "-" / "." / "_" /
// "~").
func validVerifierShape(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			continue
		}
		return false
	}
	return true
}

// verifyPKCE checks an S256 verifier against the stored challenge. Both the
// shape and the value must match; a mismatch of either kind is fatal to the
// authorization code, which is why verification is always attempted before
// the code is consumed.
func verifyPKCE(challenge, verifier string) bool {
	if !validVerifierShape(verifier) {
		return false
	}
	got := PKCEChallenge(verifier)
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}
