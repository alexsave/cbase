# client/hosts/cdom: every request and the socket resolved against the page's base path (client-base-path)

The cdom adapter sent every request and the socket on the page's origin root, so a page served under a path prefix (Caddy's `handle_path /openloops/*`) had its sign-in answered 404 by the proxy.
It now reads `location.pathname` once at `cbc_cdom_start` (`cd_url_read(CD_URL_PATH)`), keeps its directory as the base, and puts it before every HTTP path and the socket's path.
The tests are the host suite's third run in client/test/unit_host_cdom.c (a page at `/openloops/index.html` behind a fake proxy that requires `/openloops` and strips it, as Caddy does), and three cases of the adapter's own: `the_base_is_the_pages_directory`, `a_pathname_past_cbc_path_max_starts_nothing` and `a_request_past_the_url_room_is_status_0`.

The hypothesis first: the suite with the new tests, run against the adapter before the change, failed with 60 "a request not under the page's base path (the proxy's 404)" and 58 "a socket path not under the page's base path (the proxy's 404)" in the third run, and the cases for "/openloops/", "/openloops/index.html", "/a/b/" and both CBC_PATH_MAX bounds red ("/" and "/openloops" were green, their base being empty).

Each mutant is a row of client/hosts/cdom/mutants.py, applied to cbc_cdom.c with its object and the suite deleted, run with `build/test/unit_host_cdom` on the Mac, and then the file restored from a copy, slept 1.2 s and touched, and the suite seen green.

- cbc_cdom.c env_http: the request sent with `r->path` and not the base before it: "cdom adapter: a request not under the page's base path (the proxy's 404)" (60 times), and "FAIL  cdom: a page at "/openloops/" sends /v1/a as "/openloops/v1/a" ...".
- cbc_cdom.c env_ws_open: the stream path copied without the base: "cdom adapter: a socket path not under the page's base path (the proxy's 404)" (58 times), and `[signs_up_then_says_hello] w->sock[id - 1].path == "/ws"`.
- cbc_cdom.c read_base: the base keeps its last slash (`h->blen = n`): "FAIL  cdom: a page at "/openloops/" sends /v1/a as "/openloops/v1/a" ...", and `[a_retried_borrowed_body_resends_the_same_bytes] r->path == path`.
- cbc_cdom.c cbc_cdom_start: the base never read (`(void)read_base`): "cdom adapter: a request not under the page's base path (the proxy's 404)".
- cbc_cdom.c read_base: a pathname past CBC_PATH_MAX cut to the room and not refused: "FAIL  cdom: a pathname of CBC_PATH_MAX + 1 bytes starts nothing (-1)".
- cbc_cdom.c under_base: the CBC_PATH_MAX bound on the path dropped: "FAIL  cdom: a request path past CBC_PATH_MAX is answered status 0 from a timer, never handed to cdom".
- cbc_cdom.c env_http: a request past the URL room dropped and never answered (`if (!ul) return;`): "FAIL  cdom: a request path past CBC_PATH_MAX is answered status 0 from a timer, never handed to cdom".

The browser end to end, example/minimal/check.sh's run behind tools/prefix_proxy at `/openloops`, needs Chrome, which the Mac this was written on does not have.
Its mutant is the first row above: with it, the page's GET goes to `/api/hello`, the proxy answers 404 ("refused /api/hello" on its stderr), and the page shows "the server did not answer", so e2e.mjs fails with `FAIL: minimal example: the page in Chrome shows "the server did not answer", not "hello from cbase"`.
That run is the laptop's (`MINIMAL_E2E=1 make -C client check-minimal-example`), and is not recorded here as seen.
