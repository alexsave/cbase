# App headers: cb_app.headers and hsts_max_age

Test: `core/test/unit_app_headers.c`.
Each mutant below was applied to `core/src/handler.c`, built, and run against that test alone.
Each one turned the named assertion red.
The code was then restored.
The unmutated test passes (4 tests, 36 checks).

Mutants that ran:

- `cb_handle` does not call `app_headers`. Red: `every_answer_carries_them`, `count(&r, "Content-Security-Policy") == 1`, and the lines for `X-Content-Type-Options` and `Strict-Transport-Security`.
- `app_headers` drops the `cb_res_has_header` test. Red: `a_header_of_the_handler_stays_alone`, `count(&r, "Content-Security-Policy") == 1`, and `strstr(..., "frame-ancestors") == NULL`.
- `app_headers` sends HSTS without the https test. Red: `hsts_follows_the_public_origin`, `count(&r, "Strict-Transport-Security") == 0` (two lines).
- `app_headers` never sends HSTS. Red: `every_answer_carries_them`, `count(&r, "Strict-Transport-Security") == 1` and the `max-age=31536000` check.

Paths with no unit test:

- The `res->upgrade` test in `app_headers`. An upgrade needs a socket. The openloops e2e covers it, because the page opens its socket under the policy.
- The `G_BARE` path of `cb_handle_slow_full`. A slow refusal needs the serve loop.
