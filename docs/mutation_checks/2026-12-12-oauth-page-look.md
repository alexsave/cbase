# A product's own look on the OAuth pages, and who an MCP server says it is

The tests are core/test/unit_oauth_look.c (new), unit_oauth_flow.c, unit_oauth_passkey.c and unit_mcp.c.
Each mutant was made in the tree, its object deleted, the test built and run, and the file restored from a copy and compared byte for byte.
The two goldens (core/test/golden/oauth_login_page.html, oauth_consent_page.html) are now the pages of a product with no look, byte for byte.
`cb_page_csp(out, uri, parts)` is the one policy writer now, so the line about a page with no valid redirect replaces the `cb_page_csp_client_for` lines of 2026-12-04-oauth-passkey-client.md.

- oauth_pages.c: every page gains `img-src` -> `unit_oauth_flow.c` `the_whole_flow`.
- oauth_pages.c: a page with a mark does not gain `img-src 'self'` -> `unit_oauth_look.c` `the_policy_gains_img_src_self_and_nothing_else`.
- oauth_pages.c: a look with no mark still asks for `img-src` -> `unit_oauth_look.c` `the_policy_gains_img_src_self_and_nothing_else`.
- oauth_pages.c: the mark may start with `//` (another host) -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: the mark may hold a `?` -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: the font may hold a `;` -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: a color may be longer than 7 characters -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: the last color is not checked -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: a label may have 10 characters -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: `font_px` may be 21 -> `unit_oauth_look.c` `boot_refuses_a_bad_look`.
- oauth_pages.c: the mark's address loses the public URL -> `unit_oauth_look.c` `the_look_is_on_every_page`.
- oauth_pages.c: a client's name is written with no escape -> `unit_oauth_look.c` `a_hostile_name_stays_in_its_place`.
- oauth_pages.c: a scope with no words is left out -> `unit_oauth_look.c` `another_scope_is_shown`.
- oauth_pages.c: the neutral row is shown beside the product's rows -> `unit_oauth_look.c` `the_look_is_on_every_page`.
- oauth_pages.c: a row's text is written with no escape -> `unit_oauth_look.c` `the_look_is_on_every_page`.
- oauth_pages.c: `cb_page_notice` sends the plain policy with a mark on the page -> `unit_oauth_look.c` `a_notice_is_a_page`.
- oauth_pages.c: a notice's text is written with no escape -> `unit_oauth_look.c` `the_look_is_on_every_page`.
- oauth_pages.c: the typed username is written with no escape -> `unit_oauth_flow.c` `a_refused_sign_in_keeps_the_typed_name`.
- oauth_pages.c: the cursor does not move to the password -> `unit_oauth_flow.c` `a_refused_sign_in_keeps_the_typed_name`.
- oauth_authorize.c: a GET's `username` fills in the field -> `unit_oauth_flow.c` `a_refused_sign_in_keeps_the_typed_name`.
- oauth_authorize.c: the typed username is not given back -> `unit_oauth_flow.c` `login_failures_look_alike`.
- oauth_authorize.c: a wrong password says so when the name is known -> `unit_oauth_flow.c` `login_failures_look_alike`.
- oauth_authorize.c: the login page has no host -> `unit_oauth_flow.c` `the_whole_flow`.
- oauth_pages.c: a client page with no valid redirect still names its scripts -> `unit_oauth_passkey.c` `on_the_pages_offer_a_passkey`.
- mcp.c: an icon that is not square is taken -> `unit_mcp.c` `boot_checks_the_icon`.
- mcp.c: an icon of 10001 bytes is taken -> `unit_mcp.c` `boot_checks_the_icon`.
- mcp.c: an icon of 32 bytes is taken -> `unit_mcp.c` `boot_checks_the_icon`.
- core_json.c: the description is written when it is absent, not when it is there -> `unit_mcp.c` `version_header_body_and_methods`.
- core_json.c: the icon's width is read from the wrong byte -> `unit_mcp.c` `version_header_body_and_methods`.
- boot.c: boot does not call `cb_oauth_look_check` -> `unit_oauth_look.c` `boot_runs_the_check`.
- oauth_pages.c: the neutral button color changed -> `unit_oauth_passkey.c` `off_pages_match_the_golden`.
