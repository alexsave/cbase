// redirect.h - the redirect URIs of the OAuth authorization server: what a client may register, and
// the exact-match rule at /authorize (docs/history/OAUTH_PLAN.md section 6).
//
// Three questions, kept apart because each has one answer:
//   cb_redirect_parse       is this text an acceptable redirect URI at all (shape only);
//   cb_redirect_registerable may a client register it, given the operator's allow list
//                            (CBASE_OAUTH_REDIRECT_ALLOW), compared on PARSED parts, never as a
//                            string prefix, so "http://localhost.evil.test" and
//                            "http://127.0.0.1@evil.test" are not "http://localhost" or
//                            "http://127.0.0.1";
//   cb_redirect_equal       does the presented URI equal a registered one, byte for byte.
// The text that is stored and later compared is always the client's original string: nothing here
// rewrites a URI, lowercases it or strips a port. Pure over C strings: no socket, no store, no
// clock, no randomness.
#ifndef CB_OAUTH_REDIRECT_H
#define CB_OAUTH_REDIRECT_H

#include <stdbool.h>
#include <stddef.h>

#define CB_REDIRECT_MAX 255   // bytes of a redirect URI

typedef struct {
    char scheme[6];     // "http" or "https" (lowercased: the scheme is case-insensitive)
    char host[256];     // as written, IPv6 with its brackets; compare it case-insensitively
    int  port;          // 1..65535 as written, -1 when the URI names none
    char path[256];     // the path as written, up to a '?', "" when there is none
    bool has_query;
    bool https;
    bool loopback;      // host is localhost, 127.0.0.1 or [::1] (RFC 8252 section 7.3)
} cb_redirect;

// Is `uri` an acceptable redirect URI, and its parts in *out? Refused (false, *out zeroed) are:
//   NULL, empty, or longer than CB_REDIRECT_MAX bytes;
//   a byte outside printable ASCII (controls, blanks, 0x7f, 0x80 and up), a backslash, or one of
//     " < > (a URI never holds them raw);
//   a fragment ('#' anywhere);
//   a scheme other than http or https (any case), or a missing "//";
//   userinfo ('@' in the authority), an empty host, a host with a byte outside letters, digits,
//     '.' and '-' (an IPv6 literal is hex digits, ':' and '.' in brackets), a port that is not
//     1..65535 in plain digits (read with num_parse_i64), or an empty one ("host:");
//   http on any host but localhost, 127.0.0.1 and [::1] (compared in lowercase);
//   a path segment of "." or ".." (written plainly or with %2e), so a path prefix cannot be
//     walked out of.
bool cb_redirect_parse(const char *uri, cb_redirect *out);

// May a client register `uri`? `allow_csv` is CBASE_OAUTH_REDIRECT_ALLOW: absolute URIs separated
// by commas (blanks around an entry are dropped; an entry that does not parse, or carries a query,
// matches nothing). An entry matches when `uri` parses and
//   - the schemes and the hosts agree (case-insensitively), and
//   - for an http loopback entry ("http://localhost", "http://127.0.0.1", "http://[::1]"): any
//     port of `uri` is accepted (RFC 8252 section 7.3), the entry's own port is ignored;
//   - for every other entry: the ports are equal, both explicit or both absent, and
//   - the entry's path is empty or "/" (any path), or `uri`'s path equals it or continues it at a
//     '/' ("/cb" holds "/cb" and "/cb/x", not "/cb2"); one trailing '/' of the entry is ignored.
// false for NULL, an empty list and a `uri` that does not parse.
bool cb_redirect_registerable(const char *uri, const char *allow_csv);

// Does `presented` (the /authorize request's redirect_uri) equal `registered`? Byte for byte, no
// normalisation: a trailing slash, another port, another case, an extra query or another
// percent-encoding is a different URI. false for NULL and for the empty string. Neither is
// secret, so the compare is not constant time.
bool cb_redirect_equal(const char *registered, const char *presented);

// The host of `uri` as written (IPv6 with its brackets, no port), for the consent page: true and
// the text in out, false (out empty) when `uri` does not parse or the host does not fit cap.
bool cb_redirect_host(const char *uri, char *out, size_t cap);

#endif
