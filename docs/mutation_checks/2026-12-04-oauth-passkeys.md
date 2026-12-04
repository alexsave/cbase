# Passkeys on the OAuth login page (U10a; branch oauth-passkeys-5, the records of oauth-passkeys-4 moved here when docs/mutation_checks.md closed)

## Passkeys on the OAuth login page (2026-12-03: oauth-passkeys)

Each mutant was applied alone, the covering test rebuilt and run, the named assertion seen red, the source restored and the test seen green again.
The CBOR reader's test is lib/cbor/cbor_test.c (its test name "cbor: refusals, one of each kind"); the verifier's core/test/unit_webauthn.c; the endpoint's core/test/unit_oauth_passkey.c; the SQL store's providers/local/test/unit_schema13.c.

- lib/cbor/cbor.c: the shortest-form check dropped -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_NOT_SHORTEST) (got 0).
- lib/cbor/cbor.c: the duplicate map key check dropped -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_DUPLICATE) (got 0).
- lib/cbor/cbor.c: tags read as containers (the major type 6 refusal dropped) -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_TAG) (got 0).
- lib/cbor/cbor.c: the float refusal dropped -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_FLOAT) (got CBOR_E_SIMPLE).
- lib/cbor/cbor.c: the indefinite-length refusal dropped -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_INDEFINITE) (got CBOR_E_RESERVED).
- lib/cbor/cbor.c: the depth limit `>=` made `>` -> `cbor: refusals, one of each kind` parse_all(deep, CBOR_DEPTH_MAX + 2) == CBOR_E_DEPTH.
- lib/cbor/cbor.c: text's UTF-8 check dropped -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_UTF8) (got 0).
- lib/cbor/cbor.c: a byte string's length allowed one byte past the end -> `cbor: refusals, one of each kind` rc_ == (CBOR_E_TRUNCATED) for "3 bytes promised, 2 there".
- lib/cbor/cbor.c: the element limit off by one -> `cbor: refusals, one of each kind` parse_all(wide, sizeof wide) == CBOR_E_LIMIT.
- lib/cbor/cbor.c: the item limit doubled -> `cbor: refusals, one of each kind` parse_all(many, at) == CBOR_E_LIMIT.
- lib/cbor/cbor.c: the duplicate map key check dropped -> fz_cbor's invariant `!(k2.len == a.len && memcmp(k2.head, a.head, a.len) == 0)` aborts on core/fuzz/corpus/cbor/seed-duplicate-key (build/asan/fuzz/cbor).
- core/src/auth/webauthn.c: the origin check dropped -> `client_data_refusals` client_check("webauthn.get", cdj) == CB_WA_E_ORIGIN.
- core/src/auth/webauthn.c: the type check dropped -> `client_data_refusals` client_check("webauthn.create", cdj) == CB_WA_E_TYPE.
- core/src/auth/webauthn.c: crossOrigin true taken -> `client_data_refusals` client_check("webauthn.get", cdj) == CB_WA_E_CROSS_ORIGIN.
- core/src/auth/webauthn.c: a topOrigin taken -> `client_data_refusals` client_check("webauthn.get", cdj) == CB_WA_E_TOP_ORIGIN.
- core/src/auth/webauthn.c: the challenge's canonical re-encoding compare dropped -> `client_data_refusals` client_check("webauthn.get", cdj) == CB_WA_E_CHALLENGE (the padded challenge).
- core/src/auth/webauthn.c: the RP ID hash check dropped -> `registration_refusals` reg(&r, &row) == CB_WA_E_RP_ID.
- core/src/auth/webauthn.c: the UP check dropped -> `registration_refusals` reg(&r, &row) == CB_WA_E_UP.
- core/src/auth/webauthn.c: the UV check dropped -> `registration_refusals` reg(&r, &row) == CB_WA_E_UV.
- core/src/auth/webauthn.c: BS without BE taken -> `registration_refusals` reg(&r, &row) == CB_WA_E_BACKUP.
- core/src/auth/webauthn.c: BE no longer held to the credential's -> `assertion_refusals` check(&x, &n) == CB_WA_E_BACKUP.
- core/src/auth/webauthn.c: every COSE algorithm taken (the ES256/EdDSA test dropped) -> `registration_refusals` reg(&rs, &row) == CB_WA_E_ALG (the RS256 key).
- core/src/auth/webauthn.c: a key whose import failed answered as a key -> `registration_refusals` reg(&rs, &row) == CB_WA_E_KEY (y changed: no point of P-256).
- core/src/auth/webauthn.c: the signature verify answered true -> `assertion_refusals` check(&x, &n) == CB_WA_E_SIGNATURE.
- core/src/auth/webauthn.c: the record's algorithm not held to its key's (the key's own used) -> `assertion_refusals` check(&x, &n) == CB_WA_E_SIGNATURE (an ES256 key recorded as -8).
- core/src/auth/webauthn.c: the counter's `<=` made `<` -> `assertion_refusals` check(&x, &n) == CB_WA_E_SIGN_COUNT (an equal counter).
- core/src/auth/webauthn.c: the both-zero exemption dropped -> `assertion_passes` check(&x, &n) == CB_WA_OK (a counter not in use).
- core/src/auth/webauthn.c: bytes after the flags' parts taken -> `auth_data_reader` cb_wa_auth_data_parse(more, n + 1, &d) == CB_WA_E_AUTH_DATA, and fz_webauthn's invariant `at == n` aborts on core/fuzz/corpus/webauthn/seed-trailing-byte.
- core/src/auth/webauthn.c: a credential id of 0 bytes taken -> `auth_data_reader` cb_wa_auth_data_parse(ad, n, &d) == CB_WA_E_CRED_ID.
- core/src/auth/webauthn.c: an attestation object of other than three members taken -> `registration_refusals` reg(&rs, &row) == CB_WA_E_ATT_OBJ (a fourth member).
- core/src/auth/webauthn.c: no attested credential data answered as a key refusal -> `registration_refusals` reg(&r, &row) == CB_WA_E_NO_CREDENTIAL.
- core/src/core_json.c: the client data's duplicate member check dropped -> `client_data_refusals` client_check("webauthn.get", cdj) == CB_WA_E_CLIENT_DATA (origin twice).
- core/src/core_json.c: a crossOrigin that is not a boolean taken -> `client_data_refusals` client_check("webauthn.get", cdj) == CB_WA_E_CLIENT_DATA ("crossOrigin":"no").
- core/src/oauth/oauth_authorize.c: the challenge's binding to the authorization request not checked -> `sign_in_refusals` sign_in(&fl, &c, handle, &cross) == 401.
- core/src/oauth/oauth_authorize.c: the challenge's kind not checked -> `add_refusals` sign_in(&fl, &c, bob_handle, &kind) == 401 (a register challenge used to sign in).
- core/src/oauth/oauth_authorize.c: a register challenge not held to its account -> `add_refusals` add_passkey(&fl, &c, &stolen) == 400.
- core/src/oauth/oauth_authorize.c: the userHandle not compared with the credential's account -> `sign_in_refusals` sign_in(&fl, &c, handle, &other) == 401.
- core/src/oauth/oauth_authorize.c: the counter not stored after a sign-in (passkey_use skipped) -> `add_then_sign_in_with_the_passkey` (int)row.sign_count == (int)c.count.
- core/src/oauth/oauth_authorize.c: step=passkey taken while passkeys are off -> `off_has_no_steps` post("/authorize", f_str(&f)) == 400.
- core/src/oauth/oauth_authorize.c: the login page offers a passkey while they are off -> `off_endpoint_pages_are_as_before` b.len == g_a.len && memcmp(b.p, g_a.body, b.len) == 0.
- core/src/oauth/oauth_authorize.c: a 429 login page issues a ceremony -> `passkey_attempts_are_limited` body_has("Too many attempts") && !body_has("data-passkey").
- core/src/oauth/oauth_authorize.c: the consent page offers a passkey to an account that has one -> `add_then_sign_in_with_the_passkey` body_has("<h1>Allow access?</h1>") && !body_has("data-passkey") && !body_has("<script").
- core/src/oauth/oauth_authorize.c: step=passkey's login form token not checked -> `sign_in_refusals` sign_in(&fl, &c, handle, &wrong_csrf) == 403.
- core/src/oauth/oauth_http.c: the start refusal on a store without passkeys dropped -> `a_store_without_passkeys_refuses_to_start` cb_oauth_routes(&g_ctx) == CB_E_STATE.
- core/src/oauth/oauth_pages.c: the passkey form written without `hidden` -> `on_the_pages_offer_a_passkey` body_has(" hidden>\n").
- core/src/oauth/oauth.c: the RP ID keeps the issuer's port -> `relying_party_of_the_issuer` rp == CASES[i].rp_id.
- core/src/oauth/oauth.c: the origin taken as the issuer spells it (not canonical) -> `relying_party_of_the_issuer` origin == CASES[i].origin.
- config.c: CBASE_OAUTH_PASSKEYS never read as 1 -> `oauth_passkeys_setting` c.oauth_passkeys.
- store_sqlite.c: passkey_use without its compare (any counter matches) -> `passkeys_register_once_count_and_move_by_cas` passkey_use(..., 3, 10, ...) == CB_E_CONFLICT.
- store_sqlite.c: user_delete leaves the account's passkeys -> `passkeys_register_once_count_and_move_by_cas` passkey_get(p.cred_id, ...) == CB_E_NOT_FOUND.
- store_sqlite.c: the challenge sweep removes nothing -> `challenges_are_taken_once_and_expire` scalar("SELECT count(*) FROM passkey_challenges") == 2.
- store_sqlite.c: a taken challenge not removed -> `challenges_are_taken_once_and_expire` passkey_challenge_take(...) == CB_E_NOT_FOUND (the second take).
- store_sqlite.c: a challenge past its time answered -> `challenges_are_taken_once_and_expire` passkey_challenge_take(c.challenge_hash, 5000, &out) == CB_E_NOT_FOUND.

Review fixes (U10 review, same method): each mutant applied alone, the covering test rebuilt, the named assertion seen red, the source restored and the test seen green.
The conformance cases are core/test/conformance/auth.c `ca_passkey_run`, run by providers/local/test/unit_conf_auth_local.c (SQLite) and core/test/unit_conf_passkey_fake.c (the tests' in-RAM store).

- core/src/oauth/oauth_authorize.c: GET /authorize takes no bucket when passkeys are on -> `the_login_page_get_is_limited_and_writes_no_row` ok == 19 and limited == 21.
- core/src/oauth/oauth_authorize.c: a 429 login page offers a ceremony again (the `status != 429` test dropped) -> `the_login_page_get_is_limited_and_writes_no_row` auth_fakestore_challenges(g_ctx.store) == n (a 429 page wrote a row).
- core/test/lib_soft_authn.c: the P-256 key made by OpenSSL's RNG (EVP_PKEY_Q_keygen) instead of the seed's stream -> `soft_authenticator_is_a_function_of_its_seed` memcmp(ka, kb, na) == 0.
- core/test/lib_soft_authn.c: the Ed25519 key made by OpenSSL's RNG instead of the seed's stream -> `soft_authenticator_is_a_function_of_its_seed` memcmp(ka, kb, na) == 0 and n1 == n2 && memcmp(s1, s2, n1) == 0 (the signature differs too).
- core/test/lib_soft_authn.c: ES256 signatures with RFC 6979 nonces need OpenSSL 3.2 (`nonce-type`); this container's and CI's OpenSSL is 3.0.13, so the ES256 signature comparison is skipped there (`sa_deterministic_ecdsa`) and not mutation checked; the EdDSA signature comparison is.
- core/test/lib_auth_fakestore.c: user_delete keeps the account's passkeys -> `passkey_user_delete_removes_them` passkey_get(pa.cred_id, ...) == CB_E_NOT_FOUND, passkey_count == 0 and the credential id free again (core/test/unit_conf_passkey_fake.c).
- core/test/lib_auth_fakestore.c: passkey_use without its compare -> `passkey_counter_is_compare_and_set` passkey_use(..., 3, 9, ...) == CB_E_CONFLICT.
- core/test/lib_auth_fakestore.c: a taken challenge kept (only an expired one removed) -> `passkey_challenge_is_taken_once` the second passkey_challenge_take == CB_E_NOT_FOUND.
- core/test/lib_auth_fakestore.c: a challenge put twice accepted -> `passkey_challenge_is_taken_once` passkey_challenge_put(&c) == CB_E_CONFLICT.
- providers/local/src/store/store_sqlite.c: passkey_use's compare dropped -> `passkey_counter_is_compare_and_set` passkey_use(..., 3, 9, ...) == CB_E_CONFLICT (providers/local/test/unit_conf_auth_local.c).
- providers/local/src/store/store_sqlite.c: user_delete's passkey delete matches no row -> `passkey_user_delete_removes_them` passkey_get(pa.cred_id, ...) == CB_E_NOT_FOUND.
- providers/local/src/store/store_sqlite.c: the challenge sweep removes nothing -> `passkey_challenge_is_taken_once` passkey_challenge_take(s1.challenge_hash, ...) == CB_E_NOT_FOUND (a row past its time, swept by the next put).
- core/src/routes.c: the "no oauth_server" warning dropped -> `boot_warns_where_passkeys_cannot_work` logged(seq, "declares no oauth_server").
- core/src/routes.c: the IP address warning dropped -> `boot_warns_where_passkeys_cannot_work` logged(seq, "CBASE_OAUTH_PASSKEYS=1") == (IPS[i].warn != NULL).
- core/src/routes.c: the warning not conditioned on CBASE_OAUTH_PASSKEYS -> `boot_warns_where_passkeys_cannot_work` !logged(seq, "CBASE_OAUTH_PASSKEYS=1") (passkeys off).
- core/src/oauth/oauth.c: cb_oauth_rp_id_is_address does not know an IPv6 literal -> `boot_warns_where_passkeys_cannot_work` logged(seq, "CBASE_OAUTH_PASSKEYS=1") == (IPS[i].warn != NULL) (the [::1] issuer).
- core/src/oauth/oauth.c: every RP ID with a dot counted as an address -> `boot_warns_where_passkeys_cannot_work` logged(seq, "CBASE_OAUTH_PASSKEYS=1") == (IPS[i].warn != NULL) (api.example and the name that starts like an address).
- core/src/auth/webauthn.c: an assertion's AT flag not refused (the new check removed, the red seen before the code was written) -> `assertion_refusals` check(&x, &n) == CB_WA_E_AUTH_DATA.
- core/src/oauth/oauth.c: the issuer's path kept in the origin (cb_oauth_passkey_rp) -> `whole_trip_under_a_path_prefix` add_passkey(&fl, &c, &ok) == 200 (the client data's origin no longer matches the host's).
- core/src/auth/webauthn.c: cb_wa_signature_ok answers true for any signature -> fz_webauthn mode 4 aborts on `rn == grn && memcmp(r, gr, rn) == 0` (core/fuzz/fz_webauthn.c) on core/fuzz/corpus/webauthn/seed-signature-der, replayed under ASan (build/asan/fuzz/webauthn).

## Passkeys wait for the cdom client (2026-12-03: oauth-passkeys U10a)

The browser's script is gone (Alex: the browser's side is the cdom client, U10b), so `CBASE_OAUTH_PASSKEYS=1` refuses the start and every page keeps #108's policy.
Each mutant was applied alone, the covering test rebuilt and run, the named assertion seen red, the source restored and the test seen green again.

- core/src/config.c: CBASE_OAUTH_PASSKEYS=1 taken (the refusal dropped, the field set from the value) -> `oauth_passkeys_setting` (core/test/unit_config.c) rc == CB_E_INVALID, strstr(err, "passkeys need the cdom client, not built yet").
- core/src/oauth/oauth_pages.c: cb_page_send_to sends CB_PAGE_CSP (the redirect URI left out of form-action) -> `on_the_pages_offer_a_passkey` and `add_then_sign_in_with_the_passkey` has_header("Content-Security-Policy", CSP_TO), and `off_endpoint_pages_are_as_before` has_header("Content-Security-Policy", forms ? CSP_TO : CSP).

## The browser client named neutrally (2026-12-04: oauth-passkeys-5)

repo_gate_test lets only client/hosts/cdom name the UI framework, so the comments, the start refusal and its test say "the browser client".

- core/src/config.c: the refusal's words changed ("passkeys need the client, not built yet") -> `oauth_passkeys_setting` (core/test/unit_config.c:474) strstr(err, words) != NULL.
