# The passkey browser client on the OAuth pages (U10b, also T05)

Replaces the `oauth_passkeys_setting` and `on_the_pages_offer_a_passkey` records of 2026-12-04-oauth-passkeys.md: the start refusal they held is gone, and a page that offers a passkey now carries two scripts.
Each mutant was applied alone, the named tests were run, and the file was rewritten from its original and touched (the page file regenerated or restored for the client's).
`unit` is `core/test/unit_oauth_passkey.c` (or `unit_config.c`), `e2e` is `example/mcp_todo/test/oauth_browser.mjs` in Chrome (`make -C example/mcp_todo oauth-browser OAUTH_BROWSER=1`).

The policy and the pages (`core/src/oauth/oauth_pages.{h,c}`, `oauth_authorize.c`):
- `oauth_pages.h` `CB_PAGE_CSP_CLIENT_TAIL` without `'wasm-unsafe-eval'` -> unit red: `on_the_pages_offer_a_passkey` `header_value("Content-Security-Policy", got, sizeof got) == want` (the whole header as one string); e2e red: the login page never showed "Sign in with a passkey" (Chrome refused to compile the module).
- `oauth_pages.h` `connect-src data:` to `connect-src 'self'` -> unit red at the same assertion; e2e red: the same, the module's `data:` URL was refused.
- `oauth_pages.c` `script-src ` with `'unsafe-inline'` added -> unit red at the same assertion.
- `oauth_pages.c` `client_script_sources` hashing the `<script>` tag with the text (`a += sizeof OPEN - 1;` removed) -> unit red at the same assertion; e2e red: the page never showed the form (Chrome refused both scripts).
- `oauth_pages.c` `client_script_sources` naming only the first script (a `break` after the first) -> unit red at the same assertion; e2e red: the same.
- `oauth_pages.c` `cb_page_csp_client_for` calling `csp_for` with `false` (the policy without the client) -> unit red: `on_the_pages_offer_a_passkey` `cb_buf_cstr(&b) == CASES[i].ok ? want : CB_PAGE_CSP`.
- `oauth_pages.c` `cb_page_csp_client_for` returning the negation of `csp_for` -> unit red: `on_the_pages_offer_a_passkey` `cb_page_csp_client_for(&b, CASES[i].uri) == CASES[i].ok` (all four cases).
- `oauth_authorize.c` the login page sent with `cb_page_send_to` for a page that offers a passkey -> unit red at the same assertion; e2e red: the same.
- `oauth_authorize.c` the consent page sent with `cb_page_send_client_to` when nothing is offered -> unit red: `off_endpoint_pages_are_as_before` `has_header("Content-Security-Policy", forms ? CSP_TO : CSP)`.
- `oauth_pages.c` `tail_client` leaving the client out of the page -> unit red: `whole_trip_under_a_path_prefix` `has_header("Content-Security-Policy", want)` (a policy that names two scripts the page lacks, held by `check_page_headers`); e2e red: the page never showed the form.
- `config.c` the refusal of `CBASE_OAUTH_PASSKEYS=1` put back -> unit_config red: `oauth_passkeys_setting` `cb_config_from_env(&c, err, sizeof err) == CB_OK`.
- `webauthn.c` the assertion's signature check skipped (`false &&` in front of `cb_wa_signature_ok`) -> unit red: `sign_in_refusals` `sign_in(&fl, &c, handle, &CASES[i].m) == 401`; e2e red: `an altered signature was not refused` (the signature altered on its way to the server reached the consent page). This is T05's proof: the real browser's end to end goes red when the assertion check is broken.
- `tools/repo_gate_test.sh` without the allow-list entry for `core/src/oauth/oauth_client.html` -> red: `core/src/oauth/oauth_client.html:6: names cdom: var cdom=...`.

The client (`client/hosts/cdom/oauth_login/login.c`; each mutant rebuilt into `core/src/oauth/oauth_client.html` with `make -C client gen-oauth-client`, the server rebuilt):
- `cd_prevent_default()` removed from the click handler -> e2e red: `a refused ceremony left the passkey form shown` (the button submitted the empty form).
- the `passkey_signature` field misnamed -> e2e red: `the passkey did not sign in` (the server saw no signature).
- a refused create no longer hiding the form (`give_up` removed on a status that is not DONE) -> e2e red: `a refused ceremony left the passkey form shown`.
- a cancelled prompt treated as a refusal (the `CD_PASSKEY_CANCELLED` return removed) -> e2e red: `a cancelled passkey prompt changed the page` (the form was hidden).
- the created answer written but never submitted -> e2e red: `the consent page after adding a passkey` (the page stayed as it was).
- the passkey form never unhidden at start -> e2e red: `the login page never showed "Sign in with a passkey"`.
- `attr_text` without the NUL after the bytes `cd_get_str` wrote -> e2e red: `the authenticator holds []` (the relying party id was `localhostrg`, the tail of the longer value the buffer held before; this was a real bug of the first version, found by the refused-ceremony leg and fixed before the mutant was recorded).

The page file (`make -C client check-oauth-client`):
- one byte of the embedded module edited by hand in `core/src/oauth/oauth_client.html` -> red: `check-oauth-client: ... is not what hosts/cdom/oauth_login builds at this pin`.

Not covered: the client's 2048-character guard (`fits` and `put`): no authenticator Chrome can simulate answers with a field that long, so no test reaches it; a mutant that drops it survives.

The prefix walk runs behind cbase's own tools/prefix_proxy (replacing a proxy of the harness's own, a third copy of the rule #134 made one).
Mutant: the harness hands the proxy the prefix with one letter added -> `oauth browser prefix` red (the issuer's pages are the proxy's 404), green again once restored.
