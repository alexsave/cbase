// unit_temp_gate.c - the scratch-space gate: a test's temporary paths have one owner, tp_tempdir (lib_proc.h).
//
// tp_tempdir makes a directory under $TMPDIR and removes it when the process that made it exits, failed checks
// included (unit_tempdir.c proves it). A test that made its own (mkdtemp, a "/tmp/..._%d" name) removed it by hand
// at its end, or forgot to: openloops' tests left 33,000 cbase-test-* directories (11 GB) and unit_backup 76
// /tmp/unit_backup_<pid> ones on us-east-3 in a day of gate runs. So this test reads every C source of the test
// trees whose units link core/test/lib_*.c (cbase.mk's CB_TEST_ROOTS: core/test and each provider's test, and the
// example's) and fails, naming file and line, on a temporary path made anywhere but lib_proc.c: a call of mkdtemp,
// mkstemp, mkstemps, mkostemp, tmpfile, tmpnam or tempnam, a read of TMPDIR (getenv("TMPDIR"), or $TMPDIR in a
// script's literal), or a string literal naming /tmp. Passing TMPDIR on (setenv after clearing the environment) is
// not a path and is not refused.
// tools/*/test is built by tools/lib_tests.mk, which does not link lib_proc.c, and is not read.
// Comments and #include lines are skipped (lib_cscan.h's scanner); this file, which plants the banned names, is not
// read. It runs from any directory (lib_tree.h).
#include "t.h"
#include "lib_cscan.h"
#include "lib_tree.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static const char HOME[] = "core/test/lib_proc.c";
static const char SELF[] = "core/test/unit_temp_gate.c";

static const char *const CALLS[] = { "mkdtemp", "mkstemp", "mkstemps", "mkostemp", "mkostemps", "tmpfile", "tmpnam",
                                     "tempnam" };

static int  g_files, g_violations;
static bool g_quiet;   // planted text: counted, not printed

static void violation(const char *path, int line, const char *s, size_t n) {
    g_violations++;
    if (!g_quiet)
        fprintf(stderr, "temp gate: %s:%d: %.*s (a test's scratch space: tp_tempdir, core/test/lib_proc.h)\n", path,
                line, (int)n, s);
}

static bool ident_char(char c) { return isalnum((unsigned char)c) || c == '_'; }

// "/tmp" as a path: followed by '/', the literal's end, or a format's '%'. Not "/tmpl" or "x/tmp_dir".
static bool names_tmp(const char *s, size_t n) {
    for (size_t i = 0; i + 4 <= n; i++) {
        if (memcmp(s + i, "/tmp", 4) != 0) continue;
        if (i > 0 && (ident_char(s[i - 1]) || s[i - 1] == '.')) continue;
        if (i + 4 == n || s[i + 4] == '/' || s[i + 4] == '%') return true;
    }
    return false;
}

// A shell's read of TMPDIR inside a literal: $TMPDIR or ${TMPDIR.
static bool reads_tmpdir(const char *s, size_t n) {
    for (size_t i = 0; i + 7 <= n; i++) {
        size_t at = s[i] != '$' ? 0 : s[i + 1] == '{' ? i + 2 : i + 1;
        if (at && at + 6 <= n && memcmp(s + at, "TMPDIR", 6) == 0 && (at + 6 == n || !ident_char(s[at + 6]))) return true;
    }
    return false;
}

// getenv("TMPDIR"): the tokens getenv, '(', the literal. 0 outside one, 1 after getenv, 2 after its '('.
static int g_getenv;

static void on_tok(const cscan_tok *t, void *ctx) {
    const char *path = ctx;
    if (strcmp(path, HOME) == 0) return;
    int was = g_getenv;
    g_getenv = t->kind == CSCAN_IDENT && t->n == 6 && memcmp(t->s, "getenv", 6) == 0 ? 1
               : was == 1 && t->kind == CSCAN_PUNCT && t->s[0] == '(' ? 2 : 0;
    if (was == 2 && t->kind == CSCAN_STRING && t->n == 6 && memcmp(t->s, "TMPDIR", 6) == 0) {
        violation(path, t->line, "getenv(\"TMPDIR\")", 16);
        return;
    }
    if (t->kind == CSCAN_IDENT) {
        for (size_t i = 0; i < sizeof CALLS / sizeof CALLS[0]; i++)
            if (strlen(CALLS[i]) == t->n && memcmp(CALLS[i], t->s, t->n) == 0) violation(path, t->line, t->s, t->n);
    } else if (t->kind == CSCAN_STRING) {
        if (names_tmp(t->s, t->n) || reads_tmpdir(t->s, t->n)) violation(path, t->line, t->s, t->n);
    }
}

static void scan_text(const char *path, const char *s, size_t n) {
    g_getenv = 0;
    cscan_lex(s, n, on_tok, (void *)path);
}

static void on_file(const char *name, const char *text, size_t n, void *ctx) {
    (void)ctx;
    g_files++;
    scan_text(name, text, n);
}
static void on_unreadable(const char *name, void *ctx) {
    (void)ctx;
    violation(name, 0, "(cannot be read)", 16);
}
static bool is_self(const char *name, void *ctx) {
    (void)ctx;
    return strcmp(name, SELF) == 0;
}

static const char *const SKIP_DIRS[] = { "build", "node_modules", NULL };
static const cscan_walker WALK = { .skip_dirs = SKIP_DIRS, .skip = is_self, .file = on_file, .unreadable = on_unreadable };

static void scan_dir(const char *rel) {
    char p[TT_PATH_MAX];
    cscan_walk(&WALK, tt_path(p, sizeof p, rel), rel);
}

// Every provider's test directory, as cbase.mk's CB_TEST_ROOTS names them.
static void scan_provider_tests(void) {
    static const char *const PROVIDERS[] = { "local", "aws" };
    for (size_t i = 0; i < sizeof PROVIDERS / sizeof PROVIDERS[0]; i++) {
        char rel[TT_PATH_MAX];
        snprintf(rel, sizeof rel, "providers/%s/test", PROVIDERS[i]);
        scan_dir(rel);
    }
}

static void every_temporary_path_has_one_owner(void) {
    struct stat st;
    char p[TT_PATH_MAX];
    T_CHECK(stat(tt_path(p, sizeof p, HOME), &st) == 0);   // CBASE_ROOT is cbase, or nothing is scanned
    T_CHECK(stat(tt_path(p, sizeof p, SELF), &st) == 0);
    scan_dir("core/test");
    scan_provider_tests();
    scan_dir("example/test");
    scan_dir("example/mcp_todo/test");
    T_CHECK(g_files >= 100);   // a gate that read nothing proves nothing
    T_EQ_INT(g_violations, 0);
}

static int planted(const char *path, const char *text) {
    int before = g_violations;
    g_quiet = true;
    scan_text(path, text, strlen(text));
    g_quiet = false;
    int found = g_violations - before;
    g_violations = before;
    return found;
}

static void the_scanner_sees_each_kind(void) {
    T_EQ_INT(planted("(planted)", "if (!mkdtemp(g_dir)) return 1;\n"), 1);
    T_EQ_INT(planted("(planted)", "int fd = mkstemp(p); FILE *f = tmpfile();\n"), 2);
    T_EQ_INT(planted("(planted)", "snprintf(p, sizeof p, \"/tmp/unit_ck_%d.db\", (int)getpid());\n"), 1);
    T_EQ_INT(planted("(planted)", "snprintf(p, sizeof p, \"%s/x\", t ? t : \"/tmp\");\n"), 1);
    T_EQ_INT(planted("(planted)", "const char *t = getenv(\"TMPDIR\");\n"), 1);
    T_EQ_INT(planted("(planted)", "run(\"f=\\\"$TMPDIR/x\\\"; g=${TMPDIR}/y\");\n"), 1);
    T_EQ_INT(planted("(planted)", "if (tmp) setenv(\"TMPDIR\", tmp_env, 1); const char *h = getenv(\"HOME\");\n"), 0);
    T_EQ_INT(planted("(planted)", "sh(\"rm -rf /tmp/%s\", name);\n"), 1);
    // lib_proc.c is the home: it may.
    T_EQ_INT(planted(HOME, "const char *base = getenv(\"TMPDIR\"); if (!mkdtemp(out)) return -1;\n"), 0);
    // Not a temporary path: comments, includes, other literals and names.
    T_EQ_INT(planted("(planted)", "// mkdtemp(\"/tmp/x\") in a comment\n/* TMPDIR */\n"), 0);
    T_EQ_INT(planted("(planted)", "#include <stdlib.h>\nint mkdtemp_count = 0; tp_tempdir(d, sizeof d);\n"), 0);
    T_EQ_INT(planted("(planted)", "const char *a = \"/tmpl\", *b = \"x/tmp_dir\", *c = \"$MY_TMPDIRS\", *d = \"a.tmp\";\n"), 0);
}

int main(void) {
    T_RUN(the_scanner_sees_each_kind);
    T_RUN(every_temporary_path_has_one_owner);
    return T_DONE();
}
