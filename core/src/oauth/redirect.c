#include "redirect.h"

#include "num_parse.h"

#include <ctype.h>
#include <string.h>
#include <strings.h>

static bool host_char(char c) { return isalnum((unsigned char)c) || c == '.' || c == '-'; }

static bool is_loopback(const char *host) {
    return strcasecmp(host, "localhost") == 0 || strcmp(host, "127.0.0.1") == 0 || strcasecmp(host, "[::1]") == 0;
}

// Is the path segment [s, s+n) "." or ".." (a "." may be written %2e)?
static bool dot_segment(const char *s, size_t n) {
    char t[8];
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (o + 1 >= sizeof t) return false;   // longer than ".." can be
        if (s[i] == '%' && i + 2 < n && s[i + 1] == '2' && (s[i + 2] == 'e' || s[i + 2] == 'E')) {
            t[o++] = '.';
            i += 2;
        } else {
            t[o++] = s[i];
        }
    }
    return (o == 1 && t[0] == '.') || (o == 2 && t[0] == '.' && t[1] == '.');
}

bool cb_redirect_parse(const char *uri, cb_redirect *out) {
    memset(out, 0, sizeof *out);
    out->port = -1;
    if (!uri) return false;
    size_t len = strlen(uri);
    if (len == 0 || len > CB_REDIRECT_MAX) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)uri[i];
        if (c <= 0x20 || c >= 0x7f || c == '\\' || c == '"' || c == '<' || c == '>' || c == '#') return false;
    }
    const char *rest;
    if (strncasecmp(uri, "https://", 8) == 0) {
        out->https = true;
        strcpy(out->scheme, "https");
        rest = uri + 8;
    } else if (strncasecmp(uri, "http://", 7) == 0) {
        strcpy(out->scheme, "http");
        rest = uri + 7;
    } else {
        goto bad;
    }
    size_t alen = strcspn(rest, "/?");
    const char *auth = rest, *after = rest + alen;
    // An empty authority and userinfo ('@') are refused by the host check below: '@' is no host byte.

    const char *hend, *pstart = NULL;   // the host's end, and the port's first digit
    if (auth[0] == '[') {
        const char *close = memchr(auth, ']', alen);
        if (!close || close == auth + 1) goto bad;
        for (const char *p = auth + 1; p < close; p++)
            if (!isxdigit((unsigned char)*p) && *p != ':' && *p != '.') goto bad;
        hend = close + 1;
        if (hend < after) {
            if (*hend != ':') goto bad;
            pstart = hend + 1;
        }
    } else {
        const char *colon = memchr(auth, ':', alen);
        hend = colon ? colon : after;
        if (hend == auth) goto bad;
        for (const char *p = auth; p < hend; p++)
            if (!host_char(*p)) goto bad;
        if (colon) pstart = colon + 1;
    }
    if (pstart) {
        size_t pn = (size_t)(after - pstart);
        int64_t port;
        if (pn > 5 || !num_parse_i64(pstart, pn, 1, 65535, &port)) goto bad;
        out->port = (int)port;
    }
    memcpy(out->host, auth, (size_t)(hend - auth));
    out->host[hend - auth] = 0;
    out->loopback = is_loopback(out->host);
    if (!out->https && !out->loopback) goto bad;

    size_t plen = strcspn(after, "?");
    if (after[plen] == '?') out->has_query = true;
    memcpy(out->path, after, plen);   // at most 255 bytes: the URI is
    out->path[plen] = 0;
    for (const char *s = out->path; *s;) {
        const char *e = strchr(s + 1, '/');
        const char *seg = *s == '/' ? s + 1 : s;
        size_t sn = e ? (size_t)(e - seg) : strlen(seg);
        if (dot_segment(seg, sn)) goto bad;
        if (!e) break;
        s = e;
    }
    return true;
bad:
    memset(out, 0, sizeof *out);
    out->port = -1;
    return false;
}

// Does `path` equal the entry's path, or continue it at a '/'? An entry path of "" or "/" is any path.
static bool path_within(const char *entry, const char *path) {
    size_t en = strlen(entry);
    if (en > 0 && entry[en - 1] == '/') en--;
    if (en == 0) return true;
    if (strncmp(path, entry, en) != 0) return false;
    return path[en] == 0 || path[en] == '/';
}

static bool entry_matches(const cb_redirect *e, const cb_redirect *u) {
    if (strcmp(e->scheme, u->scheme) != 0 || strcasecmp(e->host, u->host) != 0) return false;
    // An http entry is a loopback one (the parse refuses any other): every port is welcome.
    if (e->https && e->port != u->port) return false;
    return path_within(e->path, u->path);
}

bool cb_redirect_registerable(const char *uri, const char *allow_csv) {
    cb_redirect u;
    if (!allow_csv || !cb_redirect_parse(uri, &u)) return false;
    const char *p = allow_csv;
    for (;;) {
        const char *e = strchr(p, ',');
        const char *end = e ? e : p + strlen(p);
        while (p < end && (*p == ' ' || *p == '\t')) p++;
        const char *z = end;
        while (z > p && (z[-1] == ' ' || z[-1] == '\t')) z--;
        char entry[CB_REDIRECT_MAX + 2];
        size_t n = (size_t)(z - p);
        cb_redirect ent;
        if (n > 0 && n < sizeof entry) {
            memcpy(entry, p, n);
            entry[n] = 0;
            if (cb_redirect_parse(entry, &ent) && !ent.has_query && entry_matches(&ent, &u)) return true;
        }
        if (!e) return false;
        p = e + 1;
    }
}

bool cb_redirect_equal(const char *registered, const char *presented) {
    return registered && presented && registered[0] && strcmp(registered, presented) == 0;
}

bool cb_redirect_host(const char *uri, char *out, size_t cap) {
    cb_redirect r;
    if (cap) out[0] = 0;
    if (!cb_redirect_parse(uri, &r) || !cap || strlen(r.host) >= cap) return false;
    memcpy(out, r.host, strlen(r.host) + 1);
    return true;
}
