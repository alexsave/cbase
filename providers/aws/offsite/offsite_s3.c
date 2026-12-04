// offsite_s3.c - cbase-offsite-s3: the off-site hook that puts a daily backup into S3.
//
//   cbase-offsite-s3 FILE          (run by serve as CBASE_BACKUP_HOOK=/abs/path/cbase-offsite-s3)
//
// FILE is the daily copy serve just made: a regular file named YYYY-MM-DD. It is stored at
// <prefix>daily/YYYY-MM-DD.sqlite in the bucket, through cbase's own S3 client (cb_blob_open_s3, SigV4).
// This program is the one adapter for that destination: another destination is another hook named by
// CBASE_BACKUP_HOOK, and nothing S3-specific lives in the backup code.
//
// THE CONFIG: the file named by OFFSITE_S3_CONF (an absolute path; the name neither starts with CBASE_ nor
// ends with a withheld suffix, so it reaches the hook from serve's environment). It is a regular file owned
// by the running user with no group or other permission bits (chmod 600), since it holds a secret.
// Lines: blank and "#" lines and "[section]" lines are ignored, every other line is "key = value" with
// these keys, each exactly once: aws_access_key_id, aws_secret_access_key, region, bucket, prefix.
// The prefix ends with "/", does not start with one and has no "." or ".." segment.
//
// THE CREDENTIALS are the config's: they replace whatever AWS_* the environment had (the hook's environment
// has no AWS_SECRET_ACCESS_KEY or AWS_SESSION_TOKEN anyway, and a stray AWS_ACCESS_KEY_ID must not win).
// The access key id and the secret are never written to any output, and the secret is wiped from the
// buffers this program owns before it exits.
//
// Exit: 0 stored, 1 refused or failed (one line on stderr says why), 2 a wrong argument count.
#include "aws/s3_blob.h"
#include "num_parse.h"
#include "util/blob.h"
#include "util/err.h"
#include "util/log.h"

#include <ctype.h>
#include <openssl/crypto.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LINE_MAX_BYTES 512
#define VAL_MAX        256
#define PREFIX_MAX     200   // the blob layer refuses a key that does not fit its path buffer; this leaves room

enum { K_ID, K_SECRET, K_REGION, K_BUCKET, K_PREFIX, K_COUNT };
static const char *const KEY_NAME[K_COUNT] = { "aws_access_key_id", "aws_secret_access_key", "region", "bucket", "prefix" };

typedef struct {
    char val[K_COUNT][VAL_MAX];
    bool set[K_COUNT];
} conf;

static int fail(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
// One line on stderr, and the exit status for a refusal. A value of the two aws_ keys is never passed to it.
static int fail(const char *fmt, ...) {
    char msg[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    fprintf(stderr, "offsite-s3: %s\n", msg);
    return 1;
}

static char *trim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) s[--n] = 0;
    return s;
}

static bool bucket_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 3 || n > 63) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return false;
    }
    return true;
}

static bool region_ok(const char *s) {
    size_t n = strlen(s);
    if (n == 0) return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '-') return false;
    return true;
}

// A prefix is a folder path inside the bucket: it never climbs ("..") and never begins at the root.
static bool prefix_ok(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > PREFIX_MAX || s[0] == '/' || s[n - 1] != '/') return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] > 0x7e) return false;
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] != '/') continue;
        size_t len = i - start;
        if ((len == 1 && s[start] == '.') || (len == 2 && s[start] == '.' && s[start + 1] == '.')) return false;
        start = i + 1;
    }
    return true;
}

// Reads the config. 0, or 1 after printing why (never a value of the two aws_ keys).
static int conf_read(const char *path, conf *c) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fail("cannot open the config %s", path);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return fail("the config %s is not a regular file", path);
    }
    if (st.st_uid != geteuid()) {
        close(fd);
        return fail("the config %s is not owned by the user running this hook", path);
    }
    if ((st.st_mode & 077) != 0) {
        close(fd);
        return fail("the config %s holds a secret and must not be readable by group or other: chmod 600 %s", path, path);
    }
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return fail("cannot read the config %s", path);
    }
    char line[LINE_MAX_BYTES];
    int lineno = 0, rc = 0;
    while (rc == 0 && fgets(line, sizeof line, f)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(f)) {
            rc = fail("%s:%d: line too long", path, lineno);
            break;
        }
        char *s = trim(line);
        if (*s == 0 || *s == '#') continue;
        size_t n = strlen(s);
        if (s[0] == '[' && s[n - 1] == ']') continue;
        char *eq = strchr(s, '=');
        if (!eq) {
            rc = fail("%s:%d: expected key = value", path, lineno);
            break;
        }
        *eq = 0;
        char *key = trim(s), *val = trim(eq + 1);
        int k = -1;
        for (int i = 0; i < K_COUNT; i++)
            if (strcmp(key, KEY_NAME[i]) == 0) k = i;
        if (k < 0) {
            rc = fail("%s:%d: unknown key", path, lineno);
        } else if (c->set[k]) {
            rc = fail("%s:%d: duplicate key %s", path, lineno, KEY_NAME[k]);
        } else if (*val == 0 || strlen(val) >= VAL_MAX) {
            rc = fail("%s:%d: the value of %s is empty or too long", path, lineno, KEY_NAME[k]);
        } else if (k == K_BUCKET && !bucket_ok(val)) {
            rc = fail("%s:%d: bucket is not a bucket name", path, lineno);
        } else if (k == K_REGION && !region_ok(val)) {
            rc = fail("%s:%d: region is not a region name", path, lineno);
        } else if (k == K_PREFIX && !prefix_ok(val)) {
            rc = fail("%s:%d: prefix must end with / and hold no leading /, no . or .. segment and only printable characters", path, lineno);
        } else {
            memcpy(c->val[k], val, strlen(val) + 1);
            c->set[k] = true;
        }
    }
    fclose(f);
    if (rc == 0)
        for (int i = 0; i < K_COUNT; i++)
            if (!c->set[i]) return fail("%s: missing key %s", path, KEY_NAME[i]);
    return rc;
}

// The last path component must be YYYY-MM-DD, the name serve gives a daily.
static bool daily_name_ok(const char *name) {
    if (strlen(name) != 10 || name[4] != '-' || name[7] != '-') return false;
    int64_t y, m, d;
    return num_parse_i64(name, 4, 0, 9999, &y) && num_parse_i64(name + 5, 2, 1, 12, &m) && num_parse_i64(name + 8, 2, 1, 31, &d);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: cbase-offsite-s3 FILE\n");
        return 2;
    }
    cb_log_init(CB_LOG_WARN, 0);
    const char *file = argv[1];
    const char *conf_path = getenv("OFFSITE_S3_CONF");
    if (!conf_path || conf_path[0] != '/') return fail("OFFSITE_S3_CONF must name the config file by an absolute path");
    static conf c;   // static: it holds the secret, and is wiped below
    int rc = conf_read(conf_path, &c);
    if (rc != 0) goto done;

    const char *base = strrchr(file, '/');
    base = base ? base + 1 : file;
    struct stat st;
    if (stat(file, &st) != 0 || !S_ISREG(st.st_mode)) {
        rc = fail("%s is not a regular file", file);
        goto done;
    }
    if (!daily_name_ok(base)) {
        rc = fail("%s is not named YYYY-MM-DD", file);
        goto done;
    }

    char key[VAL_MAX + 32];   // a prefix below VAL_MAX bytes, "daily/", the 10-byte date and ".sqlite"
    snprintf(key, sizeof key, "%sdaily/%.10s.sqlite", c.val[K_PREFIX], base);
    setenv("AWS_ACCESS_KEY_ID", c.val[K_ID], 1);
    setenv("AWS_SECRET_ACCESS_KEY", c.val[K_SECRET], 1);
    setenv("AWS_REGION", c.val[K_REGION], 1);
    unsetenv("AWS_SESSION_TOKEN");

    cb_blob blob;
    memset(&blob, 0, sizeof blob);
    int r = cb_blob_open_s3(c.val[K_BUCKET], c.val[K_REGION], &blob);
    if (r == CB_OK) {
        r = blob.put(blob.ud, key, file);
        if (blob.close) blob.close(blob.ud);
    }
    if (r != CB_OK) {
        rc = fail("put s3://%s/%s failed: %s", c.val[K_BUCKET], key, cb_strerror(r));
        goto done;
    }
    fprintf(stderr, "offsite-s3: put s3://%s/%s (%lld bytes)\n", c.val[K_BUCKET], key, (long long)st.st_size);
done:
    unsetenv("AWS_SECRET_ACCESS_KEY");
    OPENSSL_cleanse(&c, sizeof c);
    return rc;
}
