// cbase/backup.h - what the server's own backup last did, read-only, for the app and the console.
//
// The provider that runs the backup owns the numbers (cbase/provider.h backup_status; serve's is
// providers/local/src/store/backup.c, set by CBASE_BACKUP_DIR or CBASE_BACKUP_BUCKET). An app reads them
// with cb_backup_read_status, from any thread, as often as it likes: the read takes one short lock and
// writes nothing.
#ifndef CBASE_BACKUP_H
#define CBASE_BACKUP_H

#include <stdbool.h>
#include <stdint.h>

typedef struct cb_ctx cb_ctx;   // ctx.h

// Times are ms since the epoch, 0 for never.
typedef struct {
    bool    running;              // this process backs its database up; false: every other field is 0
    int64_t last_ok_ms;           // the last backup that finished
    int64_t last_daily_ms;        // the last daily copy kept
    int64_t last_fail_ms;         // the last failure of the backup, or of the off-site step
    char    last_fail_reason[128];   // "" when there has been none
    int64_t last_hook_ms;         // the off-site hook's last run (CBASE_BACKUP_HOOK), 0 when it has not run
    bool    last_hook_ok;         // that run exited 0
    int     last_hook_exit;       // its exit status, -1 when it timed out or did not start
    // The times of the last daily and the hook's last run survive a restart (the local provider keeps them beside
    // the database); the counts below are this process's own, since it started.
    long    ok, failed;           // backups that finished, and that failed
    long    dailies;              // daily copies kept
    long    offsite_ok, offsite_failed;   // the hook's runs that exited 0, and that did not
} cb_backup_status;

// The status of the backup this process runs, into *out. Always CB_OK: a provider that runs none (one
// whose store keeps its own point-in-time copies), or serve with no backup place set, reads as
// running false and zeros.
int cb_backup_read_status(const cb_ctx *ctx, cb_backup_status *out);

#endif
