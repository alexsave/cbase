# App headers: cb_app.headers and hsts_max_age

Planned mutants, not yet run. The job that wrote the test did not build. Each mutant must turn the named assertion red.

- `core/src/handler.c`: `cb_handle` does not call `app_headers` -> `every_answer_carries_them`, `count(&r, "Content-Security-Policy") == 1`.
- `app_headers` drops the `cb_res_has_header` test -> `a_header_of_the_handler_stays_alone`, `count(...) == 1`.
- `app_headers` sends HSTS without the https test -> `hsts_follows_the_public_origin`, `count(&r, "Strict-Transport-Security") == 0`.
- `app_headers` never sends HSTS -> `every_answer_carries_them`, the `max-age=31536000` check.
- `app_headers` skips the `res->upgrade` test: no unit test reaches it, since an upgrade needs a socket. The openloops e2e covers it (the page opens its socket under the policy).
- The G_BARE path of `cb_handle_slow_full` has no unit test, since a slow refusal needs the serve loop.
