// backup.h - the database file kept in a cb_blob: restored at start if it is missing, uploaded when it changed.
//
// RPO is the interval (60 s by default). One object, replaced each time; the bucket's versioning keeps the history.
#ifndef CB_BACKUP_H
#define CB_BACKUP_H

#include "cbase/backup.h"
#include "ctx.h"
#include "config.h"
#include "util/blob.h"

// If `db_path` does not exist, fetches `key` into place and checks it opens and passes PRAGMA integrity_check.
// CB_OK when the file is in place, or there was nothing stored (an empty start, logged). A failed download
// or a file that fails its check is an error and leaves no file at `db_path`: an empty database would be
// uploaded over the last good backup.
int cb_backup_restore(const cb_blob *blob, const char *key, const char *db_path);

// A consistent copy of the database at `db_path` in a new file `dest` (VACUUM INTO, on its own connection,
// so the server's writers are not held).
int cb_backup_copy(const char *db_path, const char *dest);

// Every `interval_ms` on ctx's loop: when the store changed since the last upload, a job copies and
// uploads (never on the loop thread). A running backup makes the tick skip; a failure is logged and the
// next tick tries again. Returns the state, freed with cb_backup_stop.
typedef struct cb_backup cb_backup;
cb_backup *cb_backup_start(cb_ctx *ctx, const cb_blob *blob, const char *key, int64_t interval_ms);
void cb_backup_stop(cb_backup *b);
// One tick: skipped when a backup is running, else the job is queued on the job pool.
void cb_backup_tick(cb_backup *b);
// The job's body, on the calling thread (the tests call it): 0 when the store has not changed since the last
// upload (nothing is sent), 1 when a copy was uploaded, else a negative CB_E_* (the next call retries).
int cb_backup_once(cb_backup *b);
// Backups that finished, and that failed; for the tests and the log.
void cb_backup_counts(const cb_backup *b, long *ok, long *failed);

// DAILIES, THE HOOK, THE CHECK-IN. Set once after cb_backup_start, before the first tick; strings are copied.
//   keep_days  0: no dailies. Else once per UTC day the first successful backup is also kept under
//              "<key>.daily/<YYYY-MM-DD>", and dailies from keep_days days back and older are deleted
//              (the blob's del; a place without one keeps them, said once in the log).
//              Only a day after the last daily gets one (a clock stepped back writes none), the sweep is
//              skipped when the day is more than two days past the last daily (a clock that jumped), and the
//              last daily, the hook's last run and the day the hook still owes are read here, at configure,
//              from "<db>.backup-daily" (backup.c says its lines) and, for a directory place, from today's
//              file, so a restart keeps no second daily and its status is the history's from the start.
//   dir        the directory place's root (the hook is handed the copy's path under it), NULL for a bucket
//              (the hook is handed the key).
//   hook       an executable run after each daily copy (backup_hook.h), timeout hook_timeout_s. The day is
//              owed in the marker before the run; a run that failed, or that a crash cut short, is tried
//              again on later ticks (5 minutes, doubled, at most 2 hours, six runs in all), then given up.
//   ping_url   an https URL: POSTed after a daily copy (and its hook) succeeded, "<url>/fail" after a failure.
//   now_ms     the clock (NULL: the platform's); a test sets its own.
typedef struct {
    int keep_days;
    const char *dir;
    const char *hook;
    int hook_timeout_s;
    const char *ping_url;
    int64_t (*now_ms)(void *ud);
    void *now_ud;
} cb_backup_opts;
void cb_backup_configure(cb_backup *b, const cb_backup_opts *o);

// WHAT THE LAST BACKUPS DID, for the console, the app (cbase/backup.h, which holds the struct) and the log (one
// INFO line per backup says the same). Sets out->running.
void cb_backup_get_status(const cb_backup *b, cb_backup_status *out);
// The provider's backup_status (cbase/provider.h): the status of the backup serve started last, running false
// when serve started none.
void cb_backup_serving_status(cb_backup_status *out);
// The backup serve started last, or NULL: what cb_backup_serving_status reads (the tests drive it).
cb_backup *cb_backup_serving(void);

// THE COPY BEFORE AN UPGRADE, sent once (store.h cb_store_local_pre_upgrade_path): when it exists beside
// db_path and "<copy>.sent" does not, it is put under "<key>.pre-schema<N>" and the marker written. 1 sent,
// 0 nothing to send, or the put's CB_E_* (the next start tries again). The server never deletes the copy.
int cb_backup_push_pre_upgrade(const cb_blob *blob, const char *key, const char *db_path);

// The serve hooks of the local provider: restore before boot, the timer after listen, from the environment
// (CBASE_BACKUP_BUCKET or CBASE_BACKUP_DIR, CBASE_BACKUP_REGION, CBASE_BACKUP_KEY, CBASE_BACKUP_INTERVAL_S,
// CBASE_BACKUP_KEEP_DAYS, CBASE_BACKUP_HOOK, CBASE_BACKUP_HOOK_TIMEOUT_S, CBASE_BACKUP_PING_URL). Neither
// bucket nor directory: nothing. Both, or a setting that does not parse: refused, the log says why.
int cb_backup_serve_prepare(const cb_config *cfg);
void cb_backup_serve_start(cb_ctx *ctx);

#endif
