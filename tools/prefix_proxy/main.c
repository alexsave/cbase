/* prefix_proxy --upstream PORT --prefix /openloops [--port-file FILE]
 * Runs the proxy of prefix_proxy.h until SIGTERM; a line per request goes to stderr (routed PATH or refused PATH). */
#define _POSIX_C_SOURCE 200809L
#include "prefix_proxy.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_term;
static void on_term(int s) { (void)s; g_term = 1; }

static int usage(void) {
    fprintf(stderr, "usage: prefix_proxy --upstream PORT --prefix /openloops [--port-file FILE]\n");
    return 2;
}

int main(int argc, char **argv) {
    const char *prefix = "", *port_file = NULL;
    long upstream = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--upstream") == 0 && i + 1 < argc) {
            char *end;
            upstream = strtol(argv[++i], &end, 10);
            if (*end || upstream < 1 || upstream > 65535) return usage();
        } else if (strcmp(argv[i], "--prefix") == 0 && i + 1 < argc) prefix = argv[++i];
        else if (strcmp(argv[i], "--port-file") == 0 && i + 1 < argc) port_file = argv[++i];
        else return usage();
    }
    if (!upstream || (prefix[0] && (prefix[0] != '/' || prefix[strlen(prefix) - 1] == '/'))) return usage();
    struct sigaction sa = { .sa_handler = on_term };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    pp *p = pp_start(prefix, (int)upstream);
    if (!p) { fprintf(stderr, "prefix_proxy: cannot listen on loopback\n"); return 1; }
    pp_trace(p, 1);
    if (port_file) {
        /* Written whole and renamed, so a reader never sees half of it. */
        char tmp[1024];
        snprintf(tmp, sizeof tmp, "%s.tmp", port_file);
        FILE *f = fopen(tmp, "w");
        if (!f || fprintf(f, "%d\n", pp_port(p)) < 0 || fclose(f) != 0 || rename(tmp, port_file) != 0) {
            fprintf(stderr, "prefix_proxy: cannot write %s: %s\n", port_file, strerror(errno));
            pp_stop(p);
            return 1;
        }
    }
    while (!g_term) pause();
    pp_stop(p);
    return 0;
}
