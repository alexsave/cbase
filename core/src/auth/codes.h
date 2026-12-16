// codes.h - the one-time codes a person copies by hand: sign-up invites and recovery codes (docs/OAUTH.md
// "Invites, the account cap, recovery codes and the operator's reset").
//
// A code is CB_CODE_CHARS characters of Crockford's base32 (0-9 and the letters but I, L, O and U), 5 bits
// each, so 100 bits drawn from cb_random_bytes: past guessing at any rate a server answers. It is shown in
// groups of five with dashes ("7KQ2M-0XH4D-..."). What a person types back is read forgivingly
// (cb_code_norm): any case, dashes and blanks anywhere, O read as 0 and I or L as 1.
//
// A code is never stored: the store keeps the SHA-256 of a domain, a salt and the normal form (cb_code_hash).
// A fast hash is enough for 100 random bits, and the hash is the row's key, so a code is found by one point
// read and never compared byte by byte in C. The domain keeps an invite's hash from ever being a recovery
// code's; the salt of a recovery code is its account's id, so one account's code is no other's.
#ifndef CB_AUTH_CODES_H
#define CB_AUTH_CODES_H

#include <stddef.h>
#include <stdint.h>

#define CB_CODE_CHARS 20                          // the code's characters, dashes aside
#define CB_CODE_TEXT  (CB_CODE_CHARS + 3 + 1)     // as shown: four groups of five, three dashes, the NUL
#define CB_CODE_HASH  32
#define CB_RECOVERY_CODES 10                      // the codes a set holds

#define CB_CODE_INVITE   "cbase invite 1"
#define CB_CODE_RECOVERY "cbase recovery 1"

// A new code, as shown, into out.
void cb_code_new(char out[CB_CODE_TEXT]);
// The normal form of what a person typed: 0 and out (CB_CODE_CHARS characters and a NUL), or -1 when it is
// not a code (a character outside the alphabet, or a length other than CB_CODE_CHARS once dashes and blanks
// are dropped). `in` may be NULL (-1).
int cb_code_norm(const char *in, char out[CB_CODE_CHARS + 1]);
// The stored form: SHA-256 of domain, a NUL, salt ("" for none), a NUL, and the normal form.
void cb_code_hash(const char *domain, const char *salt, const char norm[CB_CODE_CHARS + 1], uint8_t out[CB_CODE_HASH]);

#endif
