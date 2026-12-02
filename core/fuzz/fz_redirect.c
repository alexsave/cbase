// fz_redirect.c - redirect URIs (oauth/redirect.h) on any text: the parse, the registration allow
// list, the exact match and the display host.
//
// Input: [uri] NUL [second] NUL [allow list], each an exact-size C string (a missing part is "").
// Invariants:
//   parse: an accepted URI is at most 255 bytes of printable ASCII with no '#' or backslash (an '@' only after the host), a
//     scheme of http or https, a non-empty host that is only letters, digits, '.', '-' (or an IPv6
//     literal in brackets), a port of -1 or 1..65535, and http only on localhost, 127.0.0.1 or
//     [::1]; a refusal leaves the struct empty (port -1);
//   registerable(uri, "http://localhost,http://127.0.0.1") is true only for http, a host that is
//     exactly localhost or 127.0.0.1 (any case), and no userinfo, whatever follows;
//   registerable(uri, list) is true only for a URI that parses; a URI that parses, has no query and
//     no comma is registerable under a list that is itself, and never under the same host with another port;
//   equal(a, b) implies strcmp(a, b) == 0 and a non-empty a;
//   host(uri) is the parsed host when true and "" when false.
#include "fz.h"

#include "oauth/redirect.h"

#include <strings.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *all = fz_cstr(data, size);
    const char *end = all + size;
    const char *uri = all, *second = uri + strlen(uri) + 1, *list;
    if (second > end) second = end;
    list = second + strlen(second) + 1;
    if (list > end) list = end;

    cb_redirect r;
    memset(&r, 0xA5, sizeof r);
    if (cb_redirect_parse(uri, &r)) {
        size_t n = strlen(uri);
        FZ_CHECK(n >= 1 && n <= CB_REDIRECT_MAX);
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)uri[i];
            FZ_CHECK(c > 0x20 && c < 0x7f && c != '#' && c != '\\');
        }
        FZ_CHECK(strcmp(r.scheme, "http") == 0 || strcmp(r.scheme, "https") == 0);
        FZ_CHECK(r.https == (strcmp(r.scheme, "https") == 0));
        FZ_CHECK(r.host[0] != 0);
        FZ_CHECK(r.port == -1 || (r.port >= 1 && r.port <= 65535));
        if (r.host[0] == '[') {
            FZ_CHECK(r.host[strlen(r.host) - 1] == ']');
        } else {
            for (const char *p = r.host; *p; p++)
                FZ_CHECK((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || *p == '.' || *p == '-');
        }
        bool lb = strcasecmp(r.host, "localhost") == 0 || strcmp(r.host, "127.0.0.1") == 0 || strcasecmp(r.host, "[::1]") == 0;
        FZ_CHECK(r.loopback == lb);
        FZ_CHECK(r.https || lb);
        FZ_CHECK(r.path[0] == 0 || r.path[0] == '/');
        FZ_CHECK(strchr(r.path, '?') == NULL);
        // no segment of the path is "." or ".." written plainly
        for (const char *s = r.path; *s == '/';) {
            size_t sn = strcspn(s + 1, "/");
            FZ_CHECK(!(sn == 1 && s[1] == '.') && !(sn == 2 && s[1] == '.' && s[2] == '.'));
            s += 1 + sn;
        }
        if (r.https) {   // another port than the URI's own never matches (an absent port is not 443)
            char other[330];
            snprintf(other, sizeof other, "https://%s:%d", r.host, r.port == -1 ? 443 : r.port % 65535 + 1);
            FZ_CHECK(!cb_redirect_registerable(uri, other));
        }
        if (!r.has_query && !strchr(uri, ',')) FZ_CHECK(cb_redirect_registerable(uri, uri));
        char h[260];
        FZ_CHECK(cb_redirect_host(uri, h, sizeof h) && strcmp(h, r.host) == 0);
    } else {
        FZ_CHECK(r.port == -1 && r.host[0] == 0 && r.scheme[0] == 0 && r.path[0] == 0 && !r.https && !r.loopback && !r.has_query);
        char h[8] = "zzzzzzz";
        FZ_CHECK(!cb_redirect_host(uri, h, sizeof h) && h[0] == 0);
        FZ_CHECK(!cb_redirect_registerable(uri, list));
        FZ_CHECK(!cb_redirect_registerable(uri, "http://localhost,http://127.0.0.1,https://a.example"));
    }
    if (cb_redirect_registerable(uri, "http://localhost,http://127.0.0.1")) {
        FZ_CHECK(cb_redirect_parse(uri, &r));
        FZ_CHECK(!r.https && !strchr(r.host, '@'));
        FZ_CHECK(strcasecmp(r.host, "localhost") == 0 || strcmp(r.host, "127.0.0.1") == 0);
    }
    if (cb_redirect_registerable(uri, list)) FZ_CHECK(cb_redirect_parse(uri, &r));
    if (cb_redirect_equal(uri, second)) FZ_CHECK(uri[0] != 0 && strcmp(uri, second) == 0);
    FZ_CHECK(cb_redirect_equal(uri, uri) == (uri[0] != 0));
    free(all);
    return 0;
}
