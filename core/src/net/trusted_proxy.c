#include "trusted_proxy.h"

#include "net/viewer_addr.h"
#include "num_parse.h"
#include "util/str.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define CHAIN_MAX 64
#define ADDR_MAX 63

static bool blank(char c) { return c == ' ' || c == '\t'; }

// An address as 16 bytes and a family: IPv4-mapped IPv6 becomes the IPv4 it maps.
static bool addr_bytes(const char *text, uint8_t *family, uint8_t b[16]) {
    struct in_addr v4;
    struct in6_addr v6;
    memset(b, 0, 16);
    if (inet_pton(AF_INET, text, &v4) == 1) {
        *family = 4;
        memcpy(b, &v4, 4);
        return true;
    }
    if (inet_pton(AF_INET6, text, &v6) != 1) return false;
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (memcmp(v6.s6_addr, mapped, 12) == 0) {
        *family = 4;
        memcpy(b, v6.s6_addr + 12, 4);
    } else {
        *family = 6;
        memcpy(b, v6.s6_addr, 16);
    }
    return true;
}

// Do the first `prefix` bits of a and b agree?
static bool bits_equal(const uint8_t *a, const uint8_t *b, int prefix) {
    int whole = prefix / 8, rest = prefix % 8;
    if (memcmp(a, b, (size_t)whole) != 0) return false;
    if (!rest) return true;
    uint8_t mask = (uint8_t)(0xff << (8 - rest));
    return ((a[whole] ^ b[whole]) & mask) == 0;
}

static void clear_past(uint8_t *a, int prefix) {
    int whole = prefix / 8, rest = prefix % 8;
    if (whole < 16) {
        a[whole] = rest ? (uint8_t)(a[whole] & (uint8_t)(0xff << (8 - rest))) : 0;
        for (int i = whole + 1; i < 16; i++) a[i] = 0;
    }
}

bool cb_proxy_list_parse(const char *s, cb_proxy_list *out, char *err, size_t cap) {
    memset(out, 0, sizeof *out);
    if (cap) err[0] = 0;
    if (!s) return true;
    const char *p = s;
    while (*p && blank(*p)) p++;
    if (!*p) return true;                           // empty or all blank: the empty list
    for (;;) {
        const char *e = strchr(p, ',');
        const char *end = e ? e : p + strlen(p);
        const char *a = p;
        while (a < end && blank(*a)) a++;
        const char *z = end;
        while (z > a && blank(z[-1])) z--;
        size_t n = (size_t)(z - a);
        char entry[80];
        if (n == 0) {
            snprintf(err, cap, "CBASE_TRUSTED_PROXIES has an empty entry (a comma list of IP addresses and CIDRs)");
            goto bad;
        }
        if (n >= sizeof entry) {
            snprintf(err, cap, "CBASE_TRUSTED_PROXIES entry %.20s... is too long to be an address or a CIDR", a);
            goto bad;
        }
        memcpy(entry, a, n);
        entry[n] = 0;
        if (out->n >= CB_PROXY_MAX) {
            snprintf(err, cap, "CBASE_TRUSTED_PROXIES names more than %d proxies (at entry %s)", CB_PROXY_MAX, entry);
            goto bad;
        }
        char *slash = strchr(entry, '/');
        if (slash) *slash = 0;
        cb_proxy_entry *pe = &out->e[out->n];
        uint8_t fam;
        if (!addr_bytes(entry, &fam, pe->addr)) {
            if (slash) *slash = '/';
            snprintf(err, cap, "CBASE_TRUSTED_PROXIES entry %s is not an IPv4 or IPv6 address or CIDR", entry);
            goto bad;
        }
        bool was_v6_text = strchr(entry, ':') != NULL;
        int max = fam == 4 ? 32 : 128;
        int64_t pre = max;
        if (slash) {
            int64_t want_max = was_v6_text ? 128 : 32;   // the prefix as written, against the text's own family
            size_t pn = strlen(slash + 1);
            if (pn == 0 || pn > 3 || !num_parse_i64(slash + 1, pn, 0, want_max, &pre)) {
                *slash = '/';
                snprintf(err, cap, "CBASE_TRUSTED_PROXIES entry %s has a prefix that is not 0..%d", entry, (int)want_max);
                goto bad;
            }
            if (was_v6_text && fam == 4) {                 // ::ffff:a.b.c.d/N is a.b.c.d/(N-96)
                if (pre < 96) {
                    *slash = '/';
                    snprintf(err, cap, "CBASE_TRUSTED_PROXIES entry %s is an IPv4-mapped address with a prefix under /96", entry);
                    goto bad;
                }
                pre -= 96;
            }
        }
        pe->family = fam;
        pe->prefix = (uint8_t)pre;
        clear_past(pe->addr, (int)pre);
        out->n++;
        if (!e) break;
        p = e + 1;
    }
    return true;
bad:
    memset(out, 0, sizeof *out);
    return false;
}

bool cb_proxy_list_has(const cb_proxy_list *l, const char *ip_text) {
    if (!l || l->n <= 0 || !ip_text) return false;
    uint8_t fam, b[16];
    if (!addr_bytes(ip_text, &fam, b)) return false;
    for (int i = 0; i < l->n && i < CB_PROXY_MAX; i++)
        if (l->e[i].family == fam && bits_equal(l->e[i].addr, b, l->e[i].prefix)) return true;
    return false;
}

// ---- the chain ---------------------------------------------------------------------------

typedef struct {
    const char *v;      // the entry's text (not NUL-terminated)
    size_t      n;
    bool        v6_bracket_only;   // Forwarded: an IPv6 address must be bracketed
} link_t;

static void trim(const char **a, const char **z) {
    while (*a < *z && blank(**a)) (*a)++;
    while (*z > *a && blank((*z)[-1])) (*z)--;
}

// One entry's text to a canonical bare address. XFF takes a bare IPv6 too; Forwarded needs its brackets.
static bool link_addr(const link_t *k, char *out, size_t cap) {
    const char *a = k->v, *z = k->v + k->n;
    trim(&a, &z);
    size_t n = (size_t)(z - a);
    if (n == 0 || n > ADDR_MAX) return false;
    char t[ADDR_MAX + 1], ip[ADDR_MAX + 1];
    memcpy(t, a, n);
    t[n] = 0;
    struct in_addr v4;
    struct in6_addr v6;
    if (t[0] == '[') {                                 // "[v6]" or "[v6]:port"
        char *close = strchr(t, ']');
        if (!close) return false;
        if (close[1] == 0) {
            *close = 0;
            return inet_pton(AF_INET6, t + 1, &v6) == 1 && inet_ntop(AF_INET6, &v6, out, (socklen_t)cap) != NULL;
        }
        return cb_viewer_addr_parse(t, ip, sizeof ip) && cb_strlcpy(out, ip, cap) < cap;
    }
    if (inet_pton(AF_INET, t, &v4) == 1) return inet_ntop(AF_INET, &v4, out, (socklen_t)cap) != NULL;
    if (strchr(t, ':') && inet_pton(AF_INET6, t, &v6) == 1)
        return !k->v6_bracket_only && inet_ntop(AF_INET6, &v6, out, (socklen_t)cap) != NULL;
    if (!cb_viewer_addr_parse(t, ip, sizeof ip)) return false;   // "v4:port", or not an address at all
    if (strchr(ip, ':') && k->v6_bracket_only) return false;     // an unbracketed v6 with a port
    return cb_strlcpy(out, ip, cap) < cap;
}

// Forwarded: its elements' for= values, in order. An element with no for= adds none; a second for=
// in one element makes that element's value empty (refused when reached).
static int forwarded_chain(const char *h, link_t *chain) {
    int n = 0;
    const char *p = h;
    for (;;) {
        // One element, to the next comma outside quotes.
        const char *s = p;
        bool q = false;
        while (*p && (q || *p != ',')) {
            if (*p == '\\' && q && p[1]) p++;
            else if (*p == '"') q = !q;
            p++;
        }
        const char *end = p;
        // Its pairs, to each semicolon outside quotes.
        bool has_for = false, dup = false;
        link_t k = { NULL, 0, true };
        const char *ps = s;
        while (ps <= end) {
            const char *pe = ps;
            bool pq = false;
            while (pe < end && (pq || *pe != ';')) {
                if (*pe == '\\' && pq && pe + 1 < end) pe++;
                else if (*pe == '"') pq = !pq;
                pe++;
            }
            const char *a = ps, *z = pe;
            trim(&a, &z);
            const char *eq = memchr(a, '=', (size_t)(z - a));
            if (eq && (size_t)(eq - a) == 3 && strncasecmp(a, "for", 3) == 0) {
                if (has_for) dup = true;
                has_for = true;
                const char *va = eq + 1, *vz = z;
                trim(&va, &vz);
                if (vz - va >= 2 && *va == '"' && vz[-1] == '"') {   // a quoted-string
                    va++;
                    vz--;
                    if (memchr(va, '\\', (size_t)(vz - va)) || memchr(va, '"', (size_t)(vz - va))) vz = va;   // no escapes in an address
                } else if (memchr(va, '"', (size_t)(vz - va))) {
                    vz = va;
                }
                k.v = va;
                k.n = (size_t)(vz - va);
            }
            ps = pe + 1;
        }
        if (has_for) {
            if (n >= CHAIN_MAX) return -1;
            if (dup) k.n = 0;
            chain[n++] = k;
        }
        if (!*p) break;
        p++;   // the comma
    }
    return n;
}

static int xff_chain(const char *h, link_t *chain) {
    int n = 0;
    const char *p = h;
    for (;;) {
        const char *e = strchr(p, ',');
        const char *end = e ? e : p + strlen(p);
        if (n >= CHAIN_MAX) return -1;
        chain[n++] = (link_t){ p, (size_t)(end - p), false };
        if (!e) break;
        p = e + 1;
    }
    return n;
}

static bool nonblank(const char *s) {
    if (!s) return false;
    while (*s && blank(*s)) s++;
    return *s != 0;
}

bool cb_forwarded_client(const char *forwarded, const char *xff, const cb_proxy_list *l, char *out, size_t cap) {
    if (cap) out[0] = 0;
    if (!cap) return false;
    link_t chain[CHAIN_MAX];
    int n = 0;
    if (nonblank(forwarded)) n = forwarded_chain(forwarded, chain);
    if (n == 0 && nonblank(xff)) n = xff_chain(xff, chain);
    if (n <= 0) return false;
    for (int i = n - 1; i >= 0; i--) {
        char ip[ADDR_MAX + 1];
        if (!link_addr(&chain[i], ip, sizeof ip)) return false;
        if (i == 0 || !cb_proxy_list_has(l, ip)) {
            if (cb_strlcpy(out, ip, cap) >= cap) { out[0] = 0; return false; }
            return true;
        }
    }
    return false;
}
