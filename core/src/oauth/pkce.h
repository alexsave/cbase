// pkce.h - PKCE (RFC 7636) for the OAuth authorization server, S256 only (docs/history/OAUTH_PLAN.md
// section 1: "plain" is refused, and the metadata advertises ["S256"]).
//
// The client keeps a code_verifier and sends its code_challenge with the authorization request;
// the token request carries the verifier, and the server hashes it and compares. Everything here
// is pure over C strings: no socket, no store, no clock, no randomness.
#ifndef CB_OAUTH_PKCE_H
#define CB_OAUTH_PKCE_H

#include <stdbool.h>

#define CB_PKCE_VERIFIER_MIN 43
#define CB_PKCE_VERIFIER_MAX 128
#define CB_PKCE_CHALLENGE_LEN 43   // base64url (no padding) of a 32-byte SHA-256

// A code_verifier: 43 to 128 characters, each one of A-Z a-z 0-9 - . _ ~ (RFC 7636 section 4.1).
// false for NULL, shorter, longer, or any other byte.
bool cb_pkce_verifier_valid(const char *s);

// An S256 code_challenge: exactly 43 base64url characters, no padding, and canonical (the
// unused low bits of the last character are zero, so decoding and encoding again gives the
// same text). A "plain" challenge is a verifier, which is 43 characters or more of the same
// alphabet; one that happens to be 43 characters long and canonical is indistinguishable from
// a challenge here, and cb_pkce_check_s256 refuses it for the one reason that matters: its
// hash is not the verifier.
bool cb_pkce_challenge_valid(const char *s);

// Does SHA-256(verifier), base64url without padding, equal the challenge? Constant time over
// two buffers of the same length. false when either input is NULL or invalid (a challenge of
// the wrong length is never compared short).
bool cb_pkce_check_s256(const char *verifier, const char *challenge);

#endif
