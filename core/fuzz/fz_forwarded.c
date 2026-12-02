// fz_forwarded.c - cb_proxy_list_parse and cb_forwarded_client (net/trusted_proxy.h) on untrusted
// text: a Forwarded header, an X-Forwarded-For header, and the operator's list.
//
// Input: [cap][list text, NUL, Forwarded text, NUL, X-Forwarded-For text]. The cap is 0 to 70 (the
// output buffer is allocated exactly that size, so a write past it is an ASan report); each text is
// copied to an exact-size C string.
// Invariants: the list parse never overruns, holds at most CB_PROXY_MAX entries and is the empty list
// on a refusal; on a success the answer is NUL-terminated inside the cap, an address in canonical text
// (it parses and prints as itself), with no port and no bracket, and read again as the only entry of an
// X-Forwarded-For it answers itself; on a refusal the output is empty; with the empty list the answer
// is the last for= or the last X-Forwarded-For entry (the right-most one is never skipped).
#include "fz.h"

#include "net/trusted_proxy.h"

#include <arpa/inet.h>

static bool canonical(const char *s) {
    char back[INET6_ADDRSTRLEN];
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s, &v4) == 1) return inet_ntop(AF_INET, &v4, back, sizeof back) && strcmp(back, s) == 0;
    if (inet_pton(AF_INET6, s, &v6) == 1) return inet_ntop(AF_INET6, &v6, back, sizeof back) && strcmp(back, s) == 0;
    return false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    size_t cap = data[0] % 71;
    char *all = fz_cstr(data + 1, size - 1);
    const char *end = all + (size - 1);
    const char *list = all, *fwd = list + strlen(list) + 1, *xff;
    if (fwd > end) fwd = end;
    xff = fwd + strlen(fwd) + 1;
    if (xff > end) xff = end;

    cb_proxy_list l;
    char err[120];
    if (cb_proxy_list_parse(list, &l, err, sizeof err)) {
        FZ_CHECK(l.n >= 0 && l.n <= CB_PROXY_MAX);
    } else {
        FZ_CHECK(l.n == 0);
        FZ_CHECK(memchr(err, 0, sizeof err) != NULL && err[0] != 0);
    }
    cb_proxy_list empty;
    memset(&empty, 0, sizeof empty);

    char *out = malloc(cap ? cap : 1);
    if (!out) abort();
    memset(out, 'x', cap ? cap : 1);
    bool ok = cb_forwarded_client(fwd[0] ? fwd : NULL, xff[0] ? xff : NULL, &l, out, cap);
    if (ok) {
        FZ_CHECK(cap > 0 && memchr(out, 0, cap) != NULL);
        FZ_CHECK(out[0] != 0 && !strchr(out, ']') && !strchr(out, '[') && canonical(out));
        char again[80];
        snprintf(again, sizeof again, "%s", out);
        char back[80];
        FZ_CHECK(cb_forwarded_client(NULL, again, &empty, back, sizeof back));
        FZ_CHECK(strcmp(back, out) == 0);
        (void)cb_proxy_list_has(&l, out);
    } else if (cap) {
        FZ_CHECK(out[0] == 0);
    }
    // Nothing trusted: the right-most entry is the answer, whichever it is, so the same text with the
    // list swapped for the empty one answers the same or refuses.
    char out2[80];
    bool ok2 = cb_forwarded_client(fwd[0] ? fwd : NULL, xff[0] ? xff : NULL, &empty, out2, sizeof out2);
    if (ok2) FZ_CHECK(canonical(out2));
    // A spoofed entry added at the left of X-Forwarded-For changes nothing while nothing is trusted (the
    // right-most entry decides), unless it makes the chain too long (64 entries are read).
    if (!fwd[0] && xff[0]) {
        size_t commas = 0;
        for (const char *c = xff; *c; c++) commas += *c == ',';
        if (commas < 60) {
            size_t n = strlen(xff);
            char *spoofed = malloc(n + 16);
            if (!spoofed) abort();
            snprintf(spoofed, n + 16, "9.9.9.9, %s", xff);
            char out3[80];
            bool ok3 = cb_forwarded_client(NULL, spoofed, &empty, out3, sizeof out3);
            FZ_CHECK(ok3 == ok2);
            if (ok2) FZ_CHECK(strcmp(out2, out3) == 0);
            free(spoofed);
        }
    }
    free(out);
    free(all);
    return 0;
}
