// backup_hook.h - the off-site hook: an executable run after each daily copy.
//
// Run by core/src/spawn.h (cb_spawn_wait, the one owner of running a child): an argv of its own (never a
// shell), its own process group killed whole when it exits and on the timeout (SIGTERM, then SIGKILL after
// the grace), every other descriptor closed, the environment this process has minus the withheld names
// (cb_hook_env_withheld). Its stderr is read, the last lines kept for the log.
#ifndef CB_BACKUP_HOOK_H
#define CB_BACKUP_HOOK_H

#include <stdbool.h>

typedef struct cb_spawner cb_spawner;

typedef struct {
    int  status;         // the exit status, or -1 when it did not exit (killed, or never started)
    bool timed_out;      // it was killed for running past the timeout
    char tail[512];      // the last lines of its stderr, NUL-terminated, "" when it wrote none
} cb_hook_result;

// CB_OK when `exe` (an absolute path) ran and exited 0, else CB_E_IO (a start that failed, a timeout, a
// non-zero exit); `r` says which. `arg` is the hook's one argument. From a pool thread, never the loop's
// (cb_spawn_wait): the backup job is one.
int cb_hook_run(cb_spawner *sp, const char *exe, const char *arg, int timeout_s, cb_hook_result *r);

// Whether the variable `name` (without its value) is left out of the hook's environment: every name that
// starts with CBASE_, and every name that ends with _SECRET, _KEY, _TOKEN or _PASSWORD.
bool cb_hook_env_withheld(const char *name);

#endif
