// smoke_offsite_s3.c - the S3 off-site hook (providers/aws/offsite/offsite_s3.c), end to end against the fake S3.
//
//   build/test/smoke_offsite_s3 build/test/fake_aws build/cbase-offsite-s3
//
// The fake (tools/cbase.d/test/fake_aws.c) is started on loopback with --secret and --data, and the real hook
// binary is run as a child (lib_proc.h) with a scrubbed environment: only AWS_ENDPOINT_URL_S3 at the fake, and
// what a case adds. Its config file and the daily it puts are in a temporary directory. Each case runs the
// hook once and checks its exit status and its output:
//   - the put lands: exit 0, the object under <prefix>daily/2026-12-04.sqlite read back from the fake holds the
//     file's bytes exactly, and stderr holds the "put s3://" line;
//   - a config whose secret differs from the fake's: exit 1, the fake refused the signature, nothing is stored;
//   - wrong AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment with a right config: still stored;
//   - a config at mode 0644, a missing key, an unknown key, a duplicate key, a bad prefix: exit 1, the line
//     number named where there is one, and nothing stored;
//   - OFFSITE_S3_CONF unset, and relative: exit 1;
//   - FILE missing, and FILE not named for a date: exit 1;
//   - no argument and two arguments: exit 2;
//   - in every case, neither the secret nor the access key id appears in the child's stdout or stderr.
#include "t.h"

#include "lib_proc.h"
#include "aws/s3_blob.h"
#include "util/blob.h"
#include "util/err.h"
#include "util/log.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

#define SECRET    "smoke-dummy-secret-key-0123456789"
#define OTHER_SEC "another-secret-another-secret-0123"
#define KEY_ID    "AKIACBASEFAKE0000000"
#define WRONG_ID  "AKIAWRONGWRONGWRONG00"
#define BUCKET    "smokebkt"
#define PREFIX    "offsite/openloops/"
#define OBJECT    PREFIX "daily/2026-12-04.sqlite"   // the key
#define DAILY_LEN 100000

static const char *g_fake_bin, *g_hook_bin;
static tp_child g_fake;
static int g_port;
static char g_dir[256];
static char g_conf[320], g_daily[320];
static char g_endpoint[64];
static unsigned char g_bytes[DAILY_LEN];

static void rm_dir(const char *d) {
    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", d);
    if (system(cmd) != 0) fprintf(stderr, "could not remove %s\n", d);
}

static bool start_fake(void) {
    char portf[300], logf[300], data[300];
    snprintf(portf, sizeof portf, "%s/port", g_dir);
    snprintf(logf, sizeof logf, "%s/log", g_dir);
    snprintf(data, sizeof data, "%s/data", g_dir);
    char *argv[] = { (char *)g_fake_bin, "--port-file", portf, "--log", logf, "--bucket", BUCKET ":us-west-1", "--secret", SECRET,
                     "--verify-sigv4", "1", "--data", data, NULL };
    if (tp_start(&g_fake, argv, (char *[]){ NULL }) != 0) return false;
    for (int i = 0; i < 200; i++) {
        FILE *f = fopen(portf, "r");
        if (f) {
            int p = 0;
            if (fscanf(f, "%d", &p) == 1 && p > 0) g_port = p;
            fclose(f);
            if (g_port) return true;
        }
        usleep(25000);
    }
    return false;
}

// The object under `key` read back through the blob's own get (signed with the fake's secret: the fake checks
// every call, --verify-sigv4), into `out`. CB_OK, or what get answered. The credentials are in this process's
// environment only for the call, so the hook children never inherit them.
static int read_object(const char *key, const char *out) {
    setenv("AWS_ACCESS_KEY_ID", KEY_ID, 1);
    setenv("AWS_SECRET_ACCESS_KEY", SECRET, 1);
    setenv("AWS_REGION", "us-west-1", 1);
    cb_blob b;
    memset(&b, 0, sizeof b);
    int rc = cb_blob_open_s3(BUCKET, "us-west-1", &b);
    if (rc == CB_OK) {
        rc = b.get(b.ud, key, out);
        b.close(b.ud);
    }
    unsetenv("AWS_ACCESS_KEY_ID");
    unsetenv("AWS_SECRET_ACCESS_KEY");
    unsetenv("AWS_REGION");
    return rc;
}

// Whether the fake holds the object under `key` with exactly the daily's bytes.
static bool object_is_the_daily(const char *key) {
    char got[400];
    snprintf(got, sizeof got, "%s/readback", g_dir);
    unlink(got);
    if (read_object(key, got) != CB_OK) return false;
    FILE *f = fopen(got, "rb");
    static unsigned char buf[DAILY_LEN + 1];
    size_t n = f ? fread(buf, 1, sizeof buf, f) : 0;
    if (f) fclose(f);
    return n == DAILY_LEN && memcmp(buf, g_bytes, DAILY_LEN) == 0;
}

static void write_file(const char *path, const void *data, size_t n, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(data, 1, n, f) != n) fprintf(stderr, "cannot write %s\n", path);
    if (f) fclose(f);
    chmod(path, mode);
}

// The config text: line 1 a comment, line 2 a section, lines 3..7 the five keys in order (`omit` names one to
// leave out), then `extra` (whole lines). `prefix` and `secret` are what the case varies.
static void conf_text(char *out, size_t cap, const char *secret, const char *prefix, const char *omit, const char *extra) {
    const char *keys[] = { "aws_access_key_id", "aws_secret_access_key", "region", "bucket", "prefix" };
    const char *vals[] = { KEY_ID, secret, "us-west-1", BUCKET, prefix };
    size_t n = (size_t)snprintf(out, cap, "# the hook's config\n[offsite]\n");
    for (int i = 0; i < 5; i++) {
        if (omit && strcmp(omit, keys[i]) == 0) continue;
        n += (size_t)snprintf(out + n, cap - n, "%s = %s\n", keys[i], vals[i]);
    }
    snprintf(out + n, cap - n, "%s", extra);
}

static void put_conf(const char *text, mode_t mode) { write_file(g_conf, text, strlen(text), mode); }

static void good_conf(void) {
    char t[1024];
    conf_text(t, sizeof t, SECRET, PREFIX, NULL, "");
    put_conf(t, 0600);
}

typedef struct {
    int  status;
    char out[2048];
    char err[8192];
} result;

// Runs the hook with `args` (NULL-terminated, after argv[0]) and the environment `env` (NAME=value, NULL-
// terminated) over the scrubbed base. Every line of both streams is kept; the secret and the key id must be
// in neither.
static void run_hook(const char *const *args, char *const *env, result *r) {
    memset(r, 0, sizeof *r);
    char *argv[8] = { (char *)g_hook_bin };
    int n = 1;
    for (int i = 0; args[i]; i++) argv[n++] = (char *)args[i];
    argv[n] = NULL;
    tp_child c;
    T_EQ_INT(tp_start_out(&c, argv, env), 0);
    size_t used = 0;
    ssize_t k;
    while (used < sizeof r->out - 1 && (k = read(c.out_fd, r->out + used, sizeof r->out - 1 - used)) > 0) used += (size_t)k;
    close(c.out_fd);
    char line[1024];
    size_t e = 0;
    while (tp_wait_line(&c, "", 10000, line, sizeof line) == 0 && e < sizeof r->err - 1)
        e += (size_t)snprintf(r->err + e, sizeof r->err - e, "%s\n", line);
    r->status = tp_stop(&c, 0, 10000);
    T_CHECK(strstr(r->out, SECRET) == NULL && strstr(r->out, OTHER_SEC) == NULL);
    T_CHECK(strstr(r->out, KEY_ID) == NULL);
    T_CHECK(strstr(r->err, SECRET) == NULL && strstr(r->err, OTHER_SEC) == NULL);
    T_CHECK(strstr(r->err, KEY_ID) == NULL);
}

// The usual run: the config and the daily by their paths.
static void run_with(char *const *extra_env, result *r) {
    char conf_env[400];
    snprintf(conf_env, sizeof conf_env, "OFFSITE_S3_CONF=%s", g_conf);
    char *env[8] = { conf_env };
    int n = 1;
    for (int i = 0; extra_env && extra_env[i]; i++) env[n++] = extra_env[i];
    env[n] = NULL;
    const char *args[] = { g_daily, NULL };
    run_hook(args, env, r);
}

// Runs the hook as serve would, and reports a case that went wrong with its output.
static void expect(const result *r, int status, const char *what) {
    if (r->status != status) fprintf(stderr, "  case [%s]: exit %d, stderr: %s\n", what, r->status, r->err);
}

static void the_put_lands_with_the_files_bytes(void) {
    good_conf();
    result r;
    run_with(NULL, &r);
    expect(&r, 0, "put");
    T_EQ_INT(r.status, 0);
    T_CHECK(object_is_the_daily(OBJECT));
    T_CHECK(strstr(r.err, "put s3://" BUCKET "/" PREFIX "daily/2026-12-04.sqlite (100000 bytes)") != NULL);
}

static void a_secret_the_fake_does_not_know_is_refused(void) {
    char t[1024];
    conf_text(t, sizeof t, OTHER_SEC, PREFIX, NULL, "");
    put_conf(t, 0600);
    // A fresh object name: nothing stored by the earlier case may answer for this one.
    char gone[320];
    snprintf(gone, sizeof gone, "%s/gone", g_dir);
    mkdir(gone, 0700);
    char daily[360];
    snprintf(daily, sizeof daily, "%s/2026-12-05", gone);
    write_file(daily, "x", 1, 0600);
    char conf_env[400];
    snprintf(conf_env, sizeof conf_env, "OFFSITE_S3_CONF=%s", g_conf);
    char *env[] = { conf_env, NULL };
    const char *args[] = { daily, NULL };
    result r;
    run_hook(args, env, &r);
    expect(&r, 1, "wrong secret");
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "status 403") != NULL);   // the blob layer's line: the fake answered 403 (SignatureDoesNotMatch)
    T_CHECK(strstr(r.err, "put s3://" BUCKET "/" PREFIX "daily/2026-12-05.sqlite failed") != NULL);
    char got[400];
    snprintf(got, sizeof got, "%s/none", g_dir);
    T_EQ_INT(read_object(PREFIX "daily/2026-12-05.sqlite", got), CB_E_NOT_FOUND);   // nothing was stored
}

static void the_configs_credentials_win_over_the_environments(void) {
    good_conf();
    // Another daily, so the object of the first case cannot answer for this one.
    char daily[360];
    snprintf(daily, sizeof daily, "%s/2026-12-07", g_dir);
    write_file(daily, g_bytes, DAILY_LEN, 0600);
    char conf_env[400];
    snprintf(conf_env, sizeof conf_env, "OFFSITE_S3_CONF=%s", g_conf);
    char *env[] = { conf_env, "AWS_ACCESS_KEY_ID=" WRONG_ID, "AWS_SECRET_ACCESS_KEY=" OTHER_SEC, "AWS_SESSION_TOKEN=tok", NULL };
    const char *args[] = { daily, NULL };
    result r;
    run_hook(args, env, &r);
    expect(&r, 0, "config wins");
    T_EQ_INT(r.status, 0);
    T_CHECK(strstr(r.err, "put s3://") != NULL);
    T_CHECK(object_is_the_daily(PREFIX "daily/2026-12-07.sqlite"));
}

static void a_config_others_can_read_is_refused(void) {
    char t[1024];
    conf_text(t, sizeof t, SECRET, PREFIX, NULL, "");
    put_conf(t, 0644);
    result r;
    run_with(NULL, &r);
    expect(&r, 1, "mode 0644");
    T_EQ_INT(r.status, 1);
    char want[400];
    snprintf(want, sizeof want, "chmod 600 %s", g_conf);
    T_CHECK(strstr(r.err, want) != NULL);
    put_conf(t, 0640);   // group bits count too
    run_with(NULL, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "chmod 600") != NULL);
}

static void a_config_that_does_not_hold_is_refused_with_its_line(void) {
    char t[1024];
    result r;
    conf_text(t, sizeof t, SECRET, PREFIX, "region", "");
    put_conf(t, 0600);
    run_with(NULL, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "missing key region") != NULL);

    conf_text(t, sizeof t, SECRET, PREFIX, NULL, "colour = red\n");
    put_conf(t, 0600);
    run_with(NULL, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "conf:8: unknown key") != NULL);

    conf_text(t, sizeof t, SECRET, PREFIX, NULL, "region = us-east-1\n");
    put_conf(t, 0600);
    run_with(NULL, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "conf:8: duplicate key region") != NULL);

    conf_text(t, sizeof t, SECRET, PREFIX, NULL, "this line has no equals sign\n");
    put_conf(t, 0600);
    run_with(NULL, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "conf:8: expected key = value") != NULL);
}

static void a_prefix_that_climbs_or_does_not_end_in_a_slash_is_refused(void) {
    static const char *const BAD[] = { "/x/", "x", "a/../", "../", "a/./b/", "." "/", "", NULL };
    for (int i = 0; BAD[i]; i++) {
        char t[1024];
        conf_text(t, sizeof t, SECRET, BAD[i], NULL, "");
        put_conf(t, 0600);
        result r;
        run_with(NULL, &r);
        if (r.status != 1) fprintf(stderr, "  prefix [%s]: exit %d\n", BAD[i], r.status);
        T_EQ_INT(r.status, 1);
        T_CHECK(strstr(r.err, "conf:7:") != NULL);
    }
}

static void the_config_path_must_be_absolute(void) {
    result r;
    const char *args[] = { g_daily, NULL };
    char *none[] = { NULL };
    run_hook(args, none, &r);   // OFFSITE_S3_CONF unset
    expect(&r, 1, "conf unset");
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "OFFSITE_S3_CONF") != NULL);
    char *rel[] = { "OFFSITE_S3_CONF=conf", NULL };
    run_hook(args, rel, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "OFFSITE_S3_CONF") != NULL);
    char *empty[] = { "OFFSITE_S3_CONF=", NULL };
    run_hook(args, empty, &r);
    T_EQ_INT(r.status, 1);
}

static void the_file_must_be_a_daily(void) {
    good_conf();
    char conf_env[400];
    snprintf(conf_env, sizeof conf_env, "OFFSITE_S3_CONF=%s", g_conf);
    char *env[] = { conf_env, NULL };
    result r;
    char path[400];
    snprintf(path, sizeof path, "%s/2026-12-06", g_dir);   // absent
    const char *missing[] = { path, NULL };
    run_hook(missing, env, &r);
    expect(&r, 1, "file missing");
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "not a regular file") != NULL);

    snprintf(path, sizeof path, "%s/2026-12-08", g_dir);   // a directory with a date's name
    mkdir(path, 0700);
    const char *dir_arg[] = { path, NULL };
    run_hook(dir_arg, env, &r);
    T_EQ_INT(r.status, 1);
    T_CHECK(strstr(r.err, "not a regular file") != NULL);

    static const char *const NAMES[] = { "latest.sqlite", "2026-13-04", "2026-12-32", "2026-12-4", "2026-12-04.sqlite", NULL };
    for (int i = 0; NAMES[i]; i++) {
        snprintf(path, sizeof path, "%s/%s", g_dir, NAMES[i]);
        write_file(path, "x", 1, 0600);
        const char *args[] = { path, NULL };
        run_hook(args, env, &r);
        if (r.status != 1) fprintf(stderr, "  name [%s]: exit %d\n", NAMES[i], r.status);
        T_EQ_INT(r.status, 1);
        T_CHECK(strstr(r.err, "not named YYYY-MM-DD") != NULL);
    }
}

static void the_argument_count_is_one(void) {
    good_conf();
    char conf_env[400];
    snprintf(conf_env, sizeof conf_env, "OFFSITE_S3_CONF=%s", g_conf);
    char *env[] = { conf_env, NULL };
    result r;
    const char *none[] = { NULL };
    run_hook(none, env, &r);
    expect(&r, 2, "no argument");
    T_EQ_INT(r.status, 2);
    T_CHECK(strstr(r.err, "usage") != NULL);
    const char *two[] = { g_daily, g_daily, NULL };
    run_hook(two, env, &r);
    T_EQ_INT(r.status, 2);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: smoke_offsite_s3 build/test/fake_aws build/cbase-offsite-s3\n");
        return 2;
    }
    g_fake_bin = argv[1];
    g_hook_bin = argv[2];
    cb_log_init(CB_LOG_WARN, 0);
    signal(SIGPIPE, SIG_IGN);
    // The hook runs with serve's environment minus the withheld names; this test's own is scrubbed to match, so
    // a developer's real AWS_* never reaches the fake or the hook.
    static char *empty_env[] = { NULL };
    const char *tmp = getenv("TMPDIR");
    static char tmp_env[300];
    if (tmp) snprintf(tmp_env, sizeof tmp_env, "%s", tmp);
    environ = empty_env;
    if (tmp) setenv("TMPDIR", tmp_env, 1);
    T_EQ_INT(tp_tempdir(g_dir, sizeof g_dir), 0);
    char data[300];
    snprintf(data, sizeof data, "%s/data", g_dir);
    T_EQ_INT(mkdir(data, 0700), 0);
    for (int i = 0; i < DAILY_LEN; i++) g_bytes[i] = (unsigned char)(i * 31 + 7);
    snprintf(g_conf, sizeof g_conf, "%s/conf", g_dir);
    snprintf(g_daily, sizeof g_daily, "%s/2026-12-04", g_dir);
    write_file(g_daily, g_bytes, DAILY_LEN, 0600);
    if (start_fake()) {
        snprintf(g_endpoint, sizeof g_endpoint, "AWS_ENDPOINT_URL_S3=http://127.0.0.1:%d", g_port);
        putenv(g_endpoint);   // the children inherit it
        T_RUN(the_put_lands_with_the_files_bytes);
        T_RUN(a_secret_the_fake_does_not_know_is_refused);
        T_RUN(the_configs_credentials_win_over_the_environments);
        T_RUN(a_config_others_can_read_is_refused);
        T_RUN(a_config_that_does_not_hold_is_refused_with_its_line);
        T_RUN(a_prefix_that_climbs_or_does_not_end_in_a_slash_is_refused);
        T_RUN(the_config_path_must_be_absolute);
        T_RUN(the_file_must_be_a_daily);
        T_RUN(the_argument_count_is_one);
        tp_stop(&g_fake, SIGTERM, 3000);
    } else {
        T_CHECK(!"the fake started");
    }
    rm_dir(g_dir);
    return T_DONE();
}
