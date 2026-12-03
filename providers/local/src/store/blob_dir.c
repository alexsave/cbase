// blob_dir.c - see blob_dir.h.
#include "store/blob_dir.h"

#include "util/err.h"
#include "util/log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MOD "backup"
#define ROOT_MAX 600

typedef struct {
    char root[ROOT_MAX];
} dir_ud;

int (*cb_blob_dir_rename)(const char *from, const char *to) = NULL;

// A key is relative, and every segment of it names something: no empty segment, no "." or "..".
static bool key_ok(const char *key) {
    if (!key || !*key) return false;   // a leading "/" is an empty first segment, refused below
    for (const char *s = key; *s;) {
        const char *e = strchr(s, '/');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        if (n == 0 || (n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return false;
        if (!e) break;
        s = e + 1;
        if (!*s) return false;   // a trailing "/"
    }
    return true;
}

int cb_blob_dir_key_path(const char *root, const char *key, char *out, size_t cap) {
    if (!key_ok(key)) return CB_E_INVALID;
    const int n = snprintf(out, cap, "%s/%s", root, key);
    return n > 0 && (size_t)n < cap ? CB_OK : CB_E_INVALID;
}

// fsync of the directory that holds `path`: what is created or renamed in it is durable only once it is.
static void sync_parent(const char *path) {
    char d[ROOT_MAX + 300];
    snprintf(d, sizeof d, "%s", path);
    char *s = strrchr(d, '/');
    if (!s) return;
    *s = 0;
    const int fd = open(d, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return;
    (void)fsync(fd);
    close(fd);
}

// The directories above `path` below `root`, owner only; each one made is fsynced into its parent.
static int make_parents(const char *root, char *path) {
    for (char *s = path + strlen(root) + 1; (s = strchr(s, '/')); s++) {
        *s = 0;
        const int rc = mkdir(path, 0700);
        const int err = errno;
        if (rc == 0) sync_parent(path);   // the new directory's entry, in the one above it
        *s = '/';
        if (rc != 0 && err != EEXIST) return CB_E_IO;
    }
    return CB_OK;
}

static bool write_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        p += w;
        n -= (size_t)w;
    }
    return true;
}

// Copies the open `in` to the open `out`.
static bool copy_fd(int in, int out) {
    char buf[65536];
    for (;;) {
        ssize_t r = read(in, buf, sizeof buf);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return false;
        if (r == 0) return true;
        if (!write_all(out, buf, (size_t)r)) return false;
    }
}

static int dir_put(void *ud, const char *key, const char *src) {
    const dir_ud *u = ud;
    char path[ROOT_MAX + 300], tmp[ROOT_MAX + 320];
    int rc = cb_blob_dir_key_path(u->root, key, path, sizeof path);
    if (rc != CB_OK) return rc;
    if ((rc = make_parents(u->root, path)) != CB_OK) return rc;
    snprintf(tmp, sizeof tmp, "%s.cbtmp", path);
    const int in = open(src, O_RDONLY);
    if (in < 0) return CB_E_IO;
    const int out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (out < 0) {
        close(in);
        return CB_E_IO;
    }
    bool ok = copy_fd(in, out) && fsync(out) == 0;
    close(in);
    ok = close(out) == 0 && ok;
    if (ok && (cb_blob_dir_rename ? cb_blob_dir_rename : rename)(tmp, path) != 0) ok = false;
    if (!ok) {
        (void)unlink(tmp);
        return CB_E_IO;
    }
    sync_parent(path);   // the rename is durable only once the directory is
    return CB_OK;
}

static int dir_get(void *ud, const char *key, const char *dst) {
    const dir_ud *u = ud;
    char path[ROOT_MAX + 300];
    int rc = cb_blob_dir_key_path(u->root, key, path, sizeof path);
    if (rc != CB_OK) return rc;
    const int in = open(path, O_RDONLY);
    if (in < 0) return errno == ENOENT || errno == ENOTDIR ? CB_E_NOT_FOUND : CB_E_IO;
    const int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    bool ok = out >= 0 && copy_fd(in, out);
    close(in);
    if (out >= 0) ok = close(out) == 0 && ok;
    if (!ok) {
        (void)unlink(dst);
        return CB_E_IO;
    }
    return CB_OK;
}

static int dir_del(void *ud, const char *key) {
    const dir_ud *u = ud;
    char path[ROOT_MAX + 300];
    int rc = cb_blob_dir_key_path(u->root, key, path, sizeof path);
    if (rc != CB_OK) return rc;
    if (unlink(path) != 0 && errno != ENOENT && errno != ENOTDIR) return CB_E_IO;
    return CB_OK;
}

static void dir_close(void *ud) { free(ud); }

int cb_blob_dir_open(const char *dir, const char *db_path, cb_blob *out) {
    if (!dir || !*dir || strlen(dir) >= ROOT_MAX) {
        CB_ERROR(MOD, "the backup directory is empty or too long (at most %d characters)", ROOT_MAX - 1);
        return CB_E_INVALID;
    }
    struct stat st;
    if (stat(dir, &st) != 0) {
        const int err = errno;   // the log's own calls may change it
        CB_ERROR(MOD, "the backup directory %s cannot be read (%s): create it with: mkdir -m 700 %s", dir, strerror(err), dir);
        return err == ENOENT ? CB_E_NOT_FOUND : CB_E_INVALID;
    }
    if (!S_ISDIR(st.st_mode)) {
        CB_ERROR(MOD, "the backup directory %s is not a directory", dir);
        return CB_E_INVALID;
    }
    if (st.st_uid != geteuid()) {
        CB_ERROR(MOD, "the backup directory %s is owned by another user than the one serving: run: chown $(id -un) %s", dir, dir);
        return CB_E_INVALID;
    }
    if (st.st_mode & (S_IWGRP | S_IWOTH)) {
        CB_ERROR(MOD, "the backup directory %s is writable by its group or by others: run: chmod go-w %s", dir, dir);
        return CB_E_INVALID;
    }
    char dbdir[ROOT_MAX + 300];
    snprintf(dbdir, sizeof dbdir, "%s", db_path && *db_path ? db_path : ".");
    char *slash = strrchr(dbdir, '/');
    if (!slash) snprintf(dbdir, sizeof dbdir, ".");
    else if (slash == dbdir) dbdir[1] = 0;
    else *slash = 0;
    struct stat dbst;
    if (stat(dbdir, &dbst) == 0 && dbst.st_dev == st.st_dev && dbst.st_ino == st.st_ino) {
        CB_ERROR(MOD, "the backup directory %s is the database's own directory: a backup there is not a second copy; name another directory", dir);
        return CB_E_INVALID;
    }
    dir_ud *u = calloc(1, sizeof *u);
    if (!u) return CB_E_NOMEM;
    snprintf(u->root, sizeof u->root, "%s", dir);
    for (size_t n = strlen(u->root); n > 1 && u->root[n - 1] == '/'; n--) u->root[n - 1] = 0;
    *out = (cb_blob){ .put = dir_put, .get = dir_get, .del = dir_del, .close = dir_close, .ud = u };
    return CB_OK;
}
