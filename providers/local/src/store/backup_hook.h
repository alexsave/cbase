// backup_hook.h - the off-site hook: an executable run after each daily copy.
//
// Started with posix_spawn and an argv of its own (never a shell), in its own process group, with the
// environment this process has minus the CBASE_* secrets; stdin and stdout are /dev/null and its stderr is
// read, the last lines kept for the log. A hook that runs past the timeout is killed with its whole group.
#ifndef CB_BACKUP_HOOK_H
#define CB_BACKUP_HOOK_H

#include <stdbool.h>

typedef struct {
    int  status;         // the exit status, or -1 when it did not exit (killed, or never started)
    bool timed_out;      // it was killed for running past the timeout
    char tail[512];      // the last lines of its stderr, NUL-terminated, "" when it wrote none
} cb_hook_result;

// CB_OK when `exe` (an absolute path) ran and exited 0, else CB_E_IO (a start that failed, a timeout, a
// non-zero exit); `r` says which. `arg` is the hook's one argument.
int cb_hook_run(const char *exe, const char *arg, int timeout_s, cb_hook_result *r);

// Whether the variable `name` (without its value) is left out of the hook's environment.
bool cb_hook_env_withheld(const char *name);

#endif
