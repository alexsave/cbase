// blob_dir.h - a cb_blob in a local directory: one file per key, replaced atomically.
//
// A put writes a temporary file beside the target, fsyncs it, renames it over the target and fsyncs the
// directory, so a crash at any point leaves either the old object or the new one, never half of one.
// A key's "/" separates directories under the root (created as needed, owner only); a key with an
// empty segment, "." or "..", a leading "/" or a NUL is refused, so no key leaves the root.
#ifndef CB_BLOB_DIR_H
#define CB_BLOB_DIR_H

#include "util/blob.h"

#include <stddef.h>

// Opens the place `dir`. Refused (CB_E_INVALID or CB_E_NOT_FOUND, the log says what to run) unless it exists,
// is a directory, is owned by the user this process runs as, is not writable by group or others, and is not
// the directory of `db_path` (a backup in the database's own directory is not a second copy).
int cb_blob_dir_open(const char *dir, const char *db_path, cb_blob *out);

// The path of `key` under `root` (what the put writes, and what an off-site hook is handed), or CB_E_INVALID
// for a key that is not allowed or does not fit.
int cb_blob_dir_key_path(const char *root, const char *key, char *out, size_t cap);

// The rename a put ends with: rename(2), replaceable by a test to fail it (a crash between the write and
// the rename). Never set in a server.
extern int (*cb_blob_dir_rename)(const char *from, const char *to);

#endif
