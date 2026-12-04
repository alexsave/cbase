# fd limit clamp, and shedding at EMFILE

core/src/ingress_process.c: `o.max_conns = (int)(lim - 64);` replaced by `(void)lim;` (no clamp): unit_serve_knobs.c the_cap_is_the_fd_limit went red at the `connection cap 136 (CBASE_MAX_CONNS 16384 is above the fd limit 200 less 64)` strstr (the first "fd limit" line is then the old warning), and at the 137th connection never being closed by the cap.
core/src/net/server.c on_accept: the EMFILE branch back to a plain warn and return (no shed, no rate-limited "out of fds" line): unit_serve_knobs.c out_of_fds_sheds_and_stays_up went red at the wait for the `out of fds` line (the closed-within checks stay green on macOS, whose kernel drops the connection itself at EMFILE; they are the Linux guard against a hang).
core/src/net/server.c accept_failed: the one-a-minute test removed: out_of_fds_sheds_and_stays_up went red at the `== -1` check that no second `out of fds` line follows the first.
