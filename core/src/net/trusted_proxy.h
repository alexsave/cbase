// trusted_proxy.h - the proxies whose forwarded-address headers are believed (config.h
// CBASE_TRUSTED_PROXIES), and the client address read from such a header.
//
// A request whose socket peer is in the list came through a proxy the operator runs, so the
// standard Forwarded header (RFC 7239, "for=") or X-Forwarded-For it carries names the client.
// A request from any other peer has that header ignored: the header is a client's to forge.
// rate_limits.c cb_viewer_key is the one caller; everything here is pure (no I/O, no clock).
#ifndef CB_TRUSTED_PROXY_H
#define CB_TRUSTED_PROXY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CB_PROXY_MAX 16   // entries a list holds

typedef struct {
    uint8_t family;       // 4 or 6 (an IPv4-mapped IPv6 entry is stored as the IPv4 it maps)
    uint8_t prefix;       // leading bits compared: 0..32 for 4, 0..128 for 6
    uint8_t addr[16];     // network byte order, the bits past the prefix cleared
} cb_proxy_entry;

typedef struct {
    int            n;
    cb_proxy_entry e[CB_PROXY_MAX];
} cb_proxy_list;

// Parses a comma list of IPv4 and IPv6 addresses and CIDRs ("10.0.0.0/8, 2001:db8::/32, 192.0.2.1")
// into *out. Blanks and tabs around an entry are dropped. An address alone is a host (/32, /128).
// An empty or all-blank text is the empty list (true). false, with a sentence naming the entry in
// err, for: an address inet_pton refuses, a prefix that is not plain digits in range, an empty
// entry, a mapped IPv6 prefix shorter than /96, or more than CB_PROXY_MAX entries. *out is the
// empty list then.
bool cb_proxy_list_parse(const char *s, cb_proxy_list *out, char *err, size_t cap);

// Is `ip_text` (a bare IPv4 or IPv6 address, no port, no brackets) in the list? false for text that
// does not parse and for the empty list.
bool cb_proxy_list_has(const cb_proxy_list *l, const char *ip_text);

// The client address named by a proxy chain, into out as canonical text (inet_ntop's: no port, no
// brackets). `forwarded` is the Forwarded header's value and `xff` X-Forwarded-For's (either may be
// NULL; a repeated header is joined with ", " first). Forwarded is read when any of its elements
// has a for= parameter, else X-Forwarded-For. The chain is walked from the right (the proxy nearest
// to us wrote it, so it is the one entry we believe), skipping entries that are themselves in `l`;
// the first entry not in `l` is the client. Every entry in `l`: the leftmost. An entry that is not
// an address (an obfuscated "_hidden", "unknown", garbage, an unclosed bracket, a port outside
// 1..65535, an unbracketed IPv6 in Forwarded) ends the walk with false, as does a chain of more
// than 64 elements, an empty one, and a cap too small for the address: out is empty then and the
// caller keeps the socket's peer. An IP with no port, or with one, is taken.
bool cb_forwarded_client(const char *forwarded, const char *xff, const cb_proxy_list *l, char *out, size_t cap);

#endif
