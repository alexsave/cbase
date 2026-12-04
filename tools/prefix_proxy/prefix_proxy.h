/* prefix_proxy: what Caddy's handle_path of a prefix does in front of an app, for a test (README.md).
 * Loopback only. One request per connection, one at a time, on a thread of its own. A target of 2048 bytes or more
 * is answered 414 (refused); an upstream that is down or closes without answering, 502. */
#ifndef PREFIX_PROXY_H
#define PREFIX_PROXY_H

#include <stddef.h>

typedef enum {
    PP_STRIPPED,    /* under the prefix: sent upstream with the prefix removed (or any path, for an empty prefix) */
    PP_UNCHANGED,   /* one of the two inserted well-known paths: sent upstream as it is */
    PP_REFUSED      /* anything else: answered 404 by the proxy */
} pp_kind;

typedef struct pp pp;

/* The rule alone: the kind of `target` (path and query) for `prefix`, and for the routed kinds the target the upstream
 * gets, in up[cap] (NUL-terminated; truncated targets are refused). */
pp_kind pp_route(const char *prefix, const char *target, char *up, size_t cap);

/* Binds 127.0.0.1 port 0, listens, and runs on a thread. upstream_port may be 0 and set later. NULL on failure. */
pp *pp_start(const char *prefix, int upstream_port);
int pp_port(const pp *p);
void pp_set_upstream(pp *p, int upstream_port);
/* How many requests were of this kind. */
int pp_count(pp *p, pp_kind kind);
/* The i-th request (arrival order, the first 64 kept): its kind and a copy of its target in out[cap]. false past the end. */
int pp_entry(pp *p, size_t i, pp_kind *kind, char *out, size_t cap);
/* With on set, each request is also printed to stderr as "routed TARGET" or "refused TARGET" (the program does). */
void pp_trace(pp *p, int on);
void pp_stop(pp *p);

#endif
