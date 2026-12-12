# Mutation checks

This file is closed: it holds the records up to 2026-12-03, and nothing more is added to it (tools/repo_gate_test.sh holds it to its hash).
A new record is a file of its own in docs/mutation_checks/, one per change, so changes made side by side never edit the same lines; docs/mutation_checks/README.md says how.

Every test in cbase was mutation-checked: the code it covers was broken, the named assertion went red, and the code was restored by rewriting it (never `git checkout`) with its objects deleted, because make compares whole seconds.
Each line is: file, mutation, the assertion that failed.
This file collects the six builders' records and the integration's; DESIGN.md says what each module is.
Many entries were written in the monorepo cbase came from, and name files that are not in cbase: the product's own files (`rows_foolish.c`, `bots.c`, `misses.c` and the like), tests that moved with the product, and files since renamed (`json_surface.c` is now `core/src/core_json.c` and `providers/aws/src/aws_json.c`).
Those entries stay as a record of what was checked then, and are history.
Paths that start with `foolish/` are marked `[history: not in cbase]`.

## Store, sql, migrate

- store_sqlite.c: CAS `AND version = ?12` dropped -> `cas_second_writer_loses` game_commit == CB_E_CONFLICT.
- store_sqlite.c: lease acquire ignores a live lease -> `lease_semantics` second acquire == CB_E_CONFLICT.
- store_sqlite.c: renew `AND token` made `OR` -> `lease_semantics` renew with wrong token == CB_E_CONFLICT.
- store_sqlite.c: release frees nothing -> `lease_semantics` acquire after release == CB_OK.
- store_sqlite.c: lease writes last_commit_at -> `lease_semantics` last_commit_at == 10, and the scan window test.
- store_sqlite.c: scan `<` made `<=` -> `games_needing_bots_windows` count == 2.
- store_sqlite.c: scan abandon window dropped -> `games_needing_bots_windows` count and order.
- store_sqlite.c: rating clamp removed -> `ratings_applied_by_commit` rating == 0.
- store_sqlite.c: missing rating row not inserted -> `ratings_applied_by_commit` rating == 1012.
- store_sqlite.c: stale member not deleted -> `membership_follows_commits` is_member == 0.
- store_sqlite.c: member insert without the account check -> `cas_second_writer_loses` commit with a deleted seat == CB_OK.
- store_sqlite.c: COMMIT before seats and ratings -> `cas_second_writer_loses` version == 2 after a failed commit.
- store_sqlite.c: no mutex -> `cas_under_threads` version == wins.
- store_sqlite.c: conn TTL ignored -> `conns_round_trip` conn_get == CB_E_NOT_FOUND.
- store_sqlite.c: refresh_take does not revoke -> `refresh_tokens_rotate` got.revoked.
- store_sqlite.c: admin write guard removed -> `admin_reads` DELETE == CB_E_FORBIDDEN.
- store_sqlite.c: report ACL removed -> `reports_query_shapes` non-player count == 0.
- store_sqlite.c: chat order flipped -> `chat_newest_oldest_first` first message == "three".
- store.c: ladder tier ignored -> `open_applies_schema_and_seeds_bots` last bot == "%Moscow 7".
- dynamo_wire.c: CAS condition dropped -> `commit_transaction` body byte-equal.
- dynamo_wire.c: rating clamp removed -> `commit_transaction` body byte-equal.
- dynamo_wire.c: lease expiry `<` made `>` -> `lease_requests` body byte-equal.
- dynamo_wire.c: throttle classified as failure -> `errors_classified` and `flow_throttle_retry`.
- dynamo_wire.c: base64 decode off by one -> `items_round_trip` state/roster/logs equal.
- dynamo_wire.c: stale member not deleted -> `commit_transaction` body byte-equal.
- dynamo_wire.c: TTL in ms instead of seconds -> `builders_valid_json` expires_at == 7200.
- store_dynamo.c: cancellation reason read at index 1 -> `flow_cas_lost` == CB_E_CONFLICT (and a request past the script).
- store_dynamo.c: paging inverted -> every flow's script assertions.
- store_dynamo.c: scan window `<=` -> `flow_scan_pages` count == 2.
- store_dynamo.c: account check skipped -> `flow_commit_drops_missing_account` body lacks the member.
- store_dynamo.c: chat not reversed -> `flow_chat_order` first == "two".
- store_dynamo.c: admin write guard removed -> `flow_admin_query_guard` == CB_E_FORBIDDEN.
- store_import.c: CSV `""` unescape broken -> `clean_export_imports_everything` chat text.
- store_import.c: table_load result ignored -> `failing_checks` BAD_GAME returns 1.
- store_import.c: export count ignored -> `failing_checks` BAD_COUNT returns 1.
- store_import.c: store count ignored -> `failing_checks` LOST_SEAT returns 1.
- store_import.c: bcrypt cost bound removed -> `bcrypt_shapes` cost 03 refused.
- store_import.c: player_ids split on ',' -> `clean_export_imports_everything` report players.

## Auth

1. bcrypt.c, `$2a$` mapped back to the anti-collision variant: unit_bcrypt.c:40 two_a_is_gos_algorithm.
2. bcrypt.c, verify compares no hash bytes: unit_bcrypt.c:32 `cb_bcrypt_verify("wrong", ...) == 0`.
3. bcrypt.c, parse accepts cost 3: unit_bcrypt.c:57 `!cb_bcrypt_parse(bad[i])`.
4. bcrypt.h, cost 12: unit_bcrypt.c:87 cost_ten_budget (prefix, and the 100 ms budget).
5. jwt.c, alg not checked: unit_jwt.c:140 alg none refused.
6. jwt.c, skew 31 s: unit_jwt.c:113 expired at exp + 31.
7. jwt.c, role not checked: unit_jwt.c:155 service_role refused.
8. jwt.c, last signature character not compared: unit_jwt.c:188.
9. auth.c, reuse does not revoke the session: unit_auth.c:135 `revoked == 3`.
10. auth.c, '%' allowed: unit_auth.c:101.
11. auth.c, email not lowercased: unit_auth.c:52.
12. auth.c, verify with a stale clock: unit_auth.c:201 expired token refused.
13. auth.c, dummy hash unparseable (a fast miss): unit_auth.c:83 the miss takes at least 10 ms.
14. auth.c, same password accepted: unit_auth.c:160.
15. auth_http.c, integer `code` to a 2024 client: unit_auth.c:298.
16. auth_http.c, API version header not echoed: unit_auth.c:299.
17. auth.c, dates end "+00:00" instead of "Z": unit_auth.c:275 jdate.
18. auth_http.c, logout revokes nothing: unit_auth.c:438 the refresh after logout is 400.
19. auth_http.c, signup without the anon-key flag: unit_auth.c:358 401.
20. auth_http.c, session without refresh_token: unit_auth.c:269.

## App

- table_ops.c epoch kept on a closed round: a_stale_intent_is_stale_round `play_until_epoch(gid)`.
- REJECTED commits: an_illegal_action `resp.version == v`.
- MOOT commits: a_finished_game `version_of(gid) == v`.
- No fresh re-check of a cached refusal: a_refusal_from_a_stale_cache `resp.status == TABLE_STATUS_APPLIED`.
- Lost CAS not retried: a_lost_cas `resp.status == TABLE_STATUS_APPLIED`.
- finalize skipped: a_finished_game `reports == 1`.
- table_rate skipped: a_finished_game `ra.games_played == 1`.
- Old log dropped on append: a_finished_game `reports == 1`.
- Empty table not deleted: the_last_seat_leaving `game_get == CB_E_NOT_FOUND`.
- View always spectator: create_answers `r.body == v.view`.
- Deal seed not stored: join_add_bot_and_start `row.has_seed`.
- No broadcast: join_add_bot_and_start `g_fan.broadcast`.
- Joined not detected: join_add_bot_and_start `g_fan.joined == 1`.
- functions_http.c no 415: the_wire_surface `r.status == 415`.
- AUTH as 401: the_wire_surface `r.status == 400`.
- Deal does not wake bots: join_add_bot_and_start `g_kicks - kicks == ...`.
- NO_BOT as REFUSED: join_add_bot_and_start `refusal_why == ASK_WHY_NO_BOT`.
- Wire error not MALFORMED: an_illegal_action `refusal_why == ASK_WHY_MALFORMED`.
- NOT_FOUND as INTERNAL: the_wire_surface `r.status == 400`.
- delete-account takes GET: the_wire_surface `r.status == 405`.
- Redaction name: delete_account_redacts `name_len == strlen("Deleted player")`.
- Leaderboard name kept: delete_account_redacts `rb.username == ""`.
- add-bot ignores seated: add_bot_never_picks_a_seated_bot `refusal_why == ASK_WHY_NO_BOT`.
- bots.c lease never released: the_bot_loop `until == 0`.
- Held lease ignored: a_held_lease_skips_the_drive `cb_bots_drive == CB_OK`.
- No pacing sleep: the_bot_loop hangs (the runner's 60 s timeout); a spin on the fake clock, no assertion.
- Scan ignores staleness, or abandonment: the_scan `cb_bots_scan == 1`.
- One cycle per drive: the_bot_loop `status != PLAYING || pick_move(...) > 0`.

## Realtime and PostgREST

The Phoenix and PostgREST tests below were deleted with the facade in stage 4; the section is the record of what they held.

- `test/unit_phoenix.c` (17 tests): decode in both serializers and 13 refusals, byte-exact writers, vsn parsing, binding ids, the may_join matrix, join echo with ids, refusals with reasons, the 16-topic cap, leave and access_token, another user's join, a vsn 1 connection, the three push payloads byte for byte (and the broadcast against the fake backend's recorded frame), timestamps, publish through a capturing transport, and a join's id appearing in the matching push.
- `test/unit_postgrest.c` (11 tests): the parser on every client query shape and 26 refusals; every table through `cb_handle`.
- `test/unit_rt_apigw.c` (4 tests): the three events against CONN rows, TTL writes, a lost row, garbage, publishes per serializer, 410, expired rows.
- `test/unit_rt_local.c` (4 tests): a real loopback server with the request pool: the upgrade route, joins and publishes from another thread across both serializers, frame order, leave, a chat insert over HTTP reaching a socket, and garbage closing with 1003.
- `test/lib_rt_fakestore.c`: the in-memory store, token check, view rows and API Gateway recorder.

Mutation checks (file, mutation, what failed):

- phoenix.c, gu- check without the uid compare: may_join_matrix (a member joining another member's gu- topic).
- phoenix.c, binding-id separator removed: vsn_and_binding_ids.
- phoenix.c, escape allowed in a ref: decode_refusals.
- phoenix.c, anon-key token treated as a token: join_refusals (reason).
- phoenix.c, phx_close without ref = join_ref: leave_and_access_token.
- phoenix.c, access_token accepts any valid user: leave_and_access_token.
- phoenix.c, topic cap lifted: too_many_channels.
- realtime.c, "*" ids dropped: pv_payloads.
- realtime.c, old_record on INSERT: pv_payloads.
- rt_rows.c, trailing zeros kept: pv_payloads, timestamps_as_postgres_prints_them.
- postgrest.c, chat membership check removed: chat_history_is_members_only.
- postgrest.c, gt refused: parse_client_shapes, leaderboard_and_lobby.
- postgrest.c, 406 only above one row: single_object_and_406 (crashes on the zero-row object, a kill).
- postgrest.c, insert user_id check removed: chat_insert_refusals.
- postgrest.c, apikey-equal bearer not anon: player_views_dashboard_and_resync.
- postgrest.c, spectator_views without game_id allowed: spectator_views.
- postgrest.c, anon reports: reports_are_their_players_only.
- postgrest.c, chat broadcast removed: chat_insert.
- postgrest.c, partial insert written: chat_insert_refusals.
- postgrest.c, text ordering broken: leaderboard_and_lobby.
- postgrest.c, limit ignored: chat_history_is_members_only.
- rt_apigw.c, 410 not deleting: publish_posts_each_subscriber_in_its_serializer.
- rt_apigw.c, TTL refresh never: frames_round_trip_through_the_conn_row.
- rt_apigw.c, a changed row not written: frames_round_trip_through_the_conn_row.
- rt_apigw.c, apikey not checked: connect_and_disconnect.
- rt_apigw.c, expired rows posted: publish_posts_each_subscriber_in_its_serializer.
- rt_apigw.c, lost row always vsn 2: a_lost_row_is_rebuilt_and_garbage_closes.
- rt_local.c, serializer swapped on publish: join_publish_and_isolation.
- rt_local.c, job state not taken back: join_publish_and_isolation.
- rt_local.c, no subprotocol echo: the_upgrade_route.
- rt_local.c, garbage not closed: garbage_closes_the_socket.
- rt_local.c, bad vsn upgraded: the_upgrade_route.
- rt_local.c, publish to every socket: join_publish_and_isolation.

## AWS

- sigv4.c, header sort skipped: unit_sigv4 get-header-value-trim canonical request.
- sigv4.c, path not re-encoded: unit_sigv4 path_double_encoded.
- sigv4.c, query sort skipped: unit_sigv4 get-vanilla-query-order-key-case canonical request.
- sigv4.c, inner blanks not collapsed: unit_sigv4 get-header-value-trim canonical request.
- sigv4.c, signature keyed with kService not kSigning: unit_sigv4 every signature.
- sigv4.c, session token left unsigned: unit_sigv4 post-sts-header-before canonical request.
- sigv4.c, duplicate header names allowed: unit_sigv4 bad_headers_refused.
- sigv4.c, AWS_DEFAULT_REGION fallback removed: unit_sigv4 creds_from_env.
- sigv4.c, X-Amz-Security-Token line not emitted: unit_sigv4 signed_header_lines.
- https.c, Content-Length ignored: unit_https content_length.
- https.c, chunk data dropped: unit_https chunked_body.
- https.c, SSL_set1_host removed: unit_https verified_and_kept_alive (127.0.0.1 accepted).
- https.c, SSL_VERIFY_NONE: unit_https verified_and_kept_alive (untrusted cert accepted).
- https.c, connection never pooled: unit_https accepts == 1.
- https.c, no retry on a dead reused connection: unit_https dead_idle_connection_retried.
- https.c, socket timeouts 10x: unit_https times_out.
- https.c, 100 Continue not skipped: unit_https special_statuses.
- https.c, 204 given a body: unit_https special_statuses.
- https.c, EOF inside the head not an error: unit_https content_length prefix loop.
- https.c, clean EOF on a reused connection not retried (the bug this check found, fixed): unit_https dead_idle_connection_retried "close".
- event.c, cookies joined with ", ": unit_event function_url_request.
- event.c, header names not lowercased: unit_event function_url_binary.
- event.c, base64 body not decoded: unit_event function_url_binary and ws_default_and_disconnect.
- event.c, $connect query not re-encoded: unit_event ws_connect.
- event.c, game id alphabet unchecked: unit_event schedule_and_bot_drive.
- event.c, "aws.events" unrecognised: unit_event schedule_and_bot_drive.
- event.c, octet-stream not forced to base64: unit_event encode_binary.
- event.c, surrogates accepted as UTF-8: unit_event utf8_rule.
- event.c, overlong 3-byte UTF-8 accepted: unit_event utf8_rule.
- event.c, duplicate response headers not merged: unit_event encode_text.
- event.c, Set-Cookie also left in headers: unit_event encode_text.
- event.c, literal spelled "bot-drive": unit_aws_calls lambda_self_invoke body.
- event.c, "scan" literal unrecognised: smoke_lambda req-2 path.
- event.c, text body sent base64: smoke_lambda req-1 isBase64Encoded.
- aws_call.c, path segment not encoded: unit_aws_calls request line.
- aws_call.c, caller headers not signed: unit_aws_calls SignedHeaders and recomputed signature.
- aws_call.c, Host signed without its port: unit_aws_calls recomputed signature.
- apigw_mgmt.c, 410 reported as 200: unit_aws_calls apigw_post_and_delete.
- lambda_invoke.c, non-202 accepted: unit_aws_calls lambda_self_invoke.
- main_lambda.c, HTTP response encoded as a WS one: smoke_lambda req-1 fields.

## Admin and ops

- admin.c `console_on` always true: `unset_token_hides_the_console` GET /admin == 404.
- admin.c gate ignores `const_eq`: `the_token_gates_every_call` "wrong" == 401.
- admin.c `const_eq` drops the length check: the prefix token == 401.
- admin.c any non-empty confirm allows a write: confirm "write" == 403 and `!last_allow_write`.
- admin.c browse passes NULL for the cursor: `last_cursor == "3"`.
- admin.c browse limit uncapped: `last_limit == 500`.
- admin.c logs ignore the level: `entries` length == 2.
- admin.c backup path quote not doubled: `strstr(..., "/q''d/backups/cbase-")`.
- admin.c needing-bots count not incremented: overview `n == 3`.
- admin.c games list keeps a row `game_get` did not find: `games` length == 1.
- admin.c API method not checked: GET query == 405, POST backups under dynamo == 409.

Ops: `cfn-lint 1.57.2` passes on `ops/cbase.yaml` (and fails as expected on a copy with a bad runtime and a misspelled `IndexName`); `bash -n` and `shellcheck` pass on `ops/package.sh`; `actionlint` passes on the workflow; `ops/package.sh` ran end to end on this Mac (2,202,382-byte zip holding one executable `bootstrap`, static aarch64 ELF).
The console was checked by eye in headless Chrome against a mock API, light and dark, at 1280 px and at 390 px (inside an iframe, since headless Chrome will not size a window under 500 px); the header badge now truncates instead of pushing Sign out off a phone screen.

## Integration

- auth.c, grace `<=` made `<`: unit_auth refresh_rotates_and_reuse_revokes, the retry at exactly 10 s gets a pair.
- auth.c, grace check removed: unit_auth, 27 assertions (no retry gets a pair).
- auth.c, `revoked_at > 0` clause removed: equivalent (a zeroed stamp is always outside the window); the clause was deleted.
- auth.c, global logout revokes only the session: unit_auth logout_password_delete, the second device's token still refreshes.
- auth_http.c, default scope local: unit_auth http_user_and_logout, the other device's refresh after a scopeless logout is 400.
- lib_auth_fakestore.c, every take restamps revoked_at: unit_auth, the retry 1 ms past the window is still a pair.
- store_sqlite.c, take always restamps: unit_store refresh_tokens_rotate `revoked_at == 100`.
- store_sqlite.c, session revoke keeps the stamp: unit_store `revoked_at == 0`.
- store_sqlite.c, user revoke by session: unit_store, the user's other sessions stay live.
- store_sqlite.c, admin write guard removed: unit_store admin_reads, DELETE and VACUUM INTO are refused.
- dynamo_wire.c, revoke keeps the stamp, take without if_not_exists, revoked_at not read: unit_dynamo flow_signup_and_tokens and builders_valid_json.
- store_dynamo.c, user revoke queries sessions: unit_dynamo flow_signup_and_tokens script.
- dynamo_wire.c, `games` not mapped to GAME: unit_dynamo flow_admin_query_guard.
- dynamo_wire.h, `DW_GSI1` spelled GSI1; ops/cbase.yaml, gsi1sk a Number; ops/cbase.yaml, the schedule input an object: unit_dynamo the_template_matches_the_wire.
- store_dynamo.c, one signed header, or the port ignored: unit_aws_calls dynamo_through_aws_call; header order is equivalent (SigV4 sorts).
- store_dynamo.c, a path accepted in AWS_ENDPOINT_URL_DYNAMODB: unit_aws_calls `cb_store_open_dynamo == CB_E_INVALID`.
- admin.c, delete skipped: unit_admin user_delete_is_the_delete_account_path, the user still exists.
- admin.c, games browsed as GAME: unit_admin games_list_reads_each_row.
- main_lambda.c, a missing game's drive answered as an error; the scan not dispatched: smoke_lambda req-4 and req-2.
- main_serve.c, no heartbeat timer: smoke game_scenario `now_v > ver` (the bots never resume after the crash).
- fanout.c, no pv- publish: smoke `LB->n_pv > 0`; no spectator cast: smoke `LB->n_cast > 0`.
- bots.c, every drive returns at once: smoke game_scenario `status == GAME_STATUS_GAME_OVER` after the 90 s stall rule (the run stops instead of hanging).
- Makefile, cbase's objects built without `KERNEL_CAPS`: the compile fails at table_ops.c's `_Static_assert(MAX_LOG_PAIRS >= MAX_DECK)`.

## DynamoDB Local (2026-10-13)

- aws_call.c, `http://` leaves tls set: unit_aws_calls url_parse `!tls`, port 80, and dynamo_over_plain_http `user_get == CB_OK`.
- aws_call.c, the amazonaws.com guard removed: unit_aws_calls url_parse, both `CB_E_INVALID` for http:// to AWS, and dynamo_over_plain_http's refused open.
- dynamo_wire.c, an `#`-ending sort key read as exact: unit_dynamo flow_import_count, the `begins_with(#sk, :s)` filter.
- dynamo_wire.c, the array shape of ConsumedCapacity not read: unit_dynamo consumed_capacity_read `== 18.0`.
- store_import.c, the seed never writes: unit_store (dynamo) open_applies_schema_and_seeds_bots, 49 bots and their order.
- store_import.c, DynamoDB's stored count taken as the read count: unit_import (dynamo) failing_checks, the lost seat passes.
- dynamo_wire.c, expires_at written in ms: unit_store (dynamo) conn_ttl_is_seconds, both `1760000000`.
- store_dynamo.c, query_all stops after one page: unit_store (dynamo) big_items_and_pages, 24 replays and the chat; chat_list stops after one page: the 300 and the newest 250.
- bots.c, the game unmarked after its drive instead of before: unit_bots_kick, the kick during a running drive is lost (1 drive, want 2); no dedupe at all (before the fix): 502 drives and 3 queued.
- lib_proc.c, the pump starts reading 12 s late: unit_proc, the 4 MB writer has not exited within 3 s and its last lines never arrive.
## Per-invocation timing line (2026-10-17)

- https.c: a new connection not counted as a dial -> `verified_and_kept_alive` tally.other.dials == 1.
- https.c: every host counted as DynamoDB -> `verified_and_kept_alive` tally.other.calls == 2 (and dials, us).
- main_lambda.c: the timing line logged at DEBUG, so never at the function's INFO -> smoke_lambda `tp_wait_line("inv: http GET /health 200 ms=")` and the scan and drive lines.

## Answer first (2026-10-17)

- fanout.c: cb_fanout_commit publishes at once, window or not -> `the_answer_goes_before_its_pushes` g_nseq == 0 (nothing left before cb_after_run).
- after.c: the queue drained newest first -> `the_answer_goes_before_its_pushes` g_seq[i] == last + 1 (version order) and the kick last.
- after.c: a kick never queued -> `the_answer_goes_before_its_pushes` g_nseq == 0 and the kick last.
- after.c: a failed push after the answer not logged -> `a_push_that_fails_after_the_answer_is_logged` found.

Equivalent, recorded so nobody chases it: dropping the order lock around a drained fan-out survives, because the test (like Lambda) has one committing thread; the lock is kept for the invariant table_ops.c documents. Not unit-tested: main_lambda.c opening the window for an HTTP event (smoke_lambda's events commit nothing); the production timing line's `after` field shows it.

## My games in one batch (2026-10-17)

- store_dynamo.c: batches of 130 keys, not 100 -> `flow_games_batched` g.keys[0] == 100 (and the call count).
- store_dynamo.c: an unprocessed answer sends the whole batch again -> `flow_games_batched` g.keys[1] == 2.
- store_dynamo.c: unprocessed keys never sent again -> `flow_games_batched` the row count, g.calls == 3.
- json_surface.c: logs_packed in the projection -> `games_get_shape` the exact body and strstr(body, "logs_packed") == NULL.
- store.c: cb_store_games_get_each keeps the log -> `game_round_trip` !v.logs (unit_store, also run on DynamoDB Local).

## Independent reads at once (2026-10-17)

- store.c: cb_store_side_start runs the side read in the caller, one after the other -> `independent_reads_run_at_once` g_overlapped == 2 (leaderboard and history).
- store.c: the side thread without the request's store deadline -> `independent_reads_run_at_once` g_side_deadline[1] == deadline.

## Bench (bench/unit_bench.c)

- bench_stats.c: the percentile's `- 1e-9` dropped -> `percentiles_of_one_to_hundred` bs_percentile(v, 100, 7) == 7 (7.000000000000001 rounds up to the 8th).
- bench_stats.c: the rank truncated instead of rounded up -> `percentiles_round_up` s.p50 == 30.
- bench_stats.c: no sort before the summary -> `percentiles_of_one_to_hundred` s.p50 == 50.
- bench_stats.c: max read from the bottom -> `percentiles_of_one_to_hundred` s.max == 100.
- bench_stats.c: the ms rounding `(a + 5) / 10` made `a / 10` -> `report_tables` the whole report (12.35 became 12.34).
- bench_stats.c: the "-0.00" guard dropped -> `report_tables` the push_pv row of -3 us reads 0.00.
- bench_stats.c: the 5 ms share off by ten -> `report_tables` the whole report.
- bench_stats.c: a cpu row with trailing text accepted -> `run_file_round_trip` !bs_run_parse(JUNK).
- bench_stats.c: the cpu table never printed -> `report_tables` the whole report.

## Binary surface (unit_netwire, unit_netclient, unit_v1, unit_stream)

Run by a script that copies each file aside, applies the mutation, refuses one that did not change the file, deletes the object, rebuilds the one test and restores the copy (2026-10-14).

- netwire.c: a body read whole no longer required (trailing bytes taken) -> `requests` refused_everywhere(signin) == 0.
- netwire.c: a u48 written as 5 bytes -> `session` out == want.
- netwire.c: padding allowed mid-text -> `text_form` nw_text_decode("Zg==Zg==") == NW_E_WIRE.
- netwire.c: is_bot past 1 taken -> `lists` nw_list_open(not_bool) == NW_E_WIRE.
- netwire.c: a rating beside "none" taken -> `lists` nw_list_open(none) == NW_E_WIRE.
- netwire.c: a separate blob-length check against the body (a second guard) survived its removal; r_take's own bound refuses the same lengths, so the second guard was deleted, and `make check-asan` (UBSan) then caught `r->at + n` overflowing on a 2^31 - 1 length: the bound is now `n > len - at`, in the reader and the writer.
- netclient.c: refresh due one ms late (`<=` made `<`) -> `requests` q->is_refresh at expiry less NC_REFRESH_EARLY_MS.
- netclient.c: the gate drops only older, not equal, versions -> `gates` the same version again is NC_EV_NONE.
- netclient.c: the retry backoff not doubled -> `stream_order_and_retries` no frame before 1 s after the second refusal.
- netclient.c: a used refresh token leaves the client signed in -> `answers` nc_session_read == ASK_WHY_ACCOUNT then signed_in == 0.
- netclient.c: a resubscription without what is held -> `gates` s.version == 6.
- netclient.c: an id put into a path unchecked -> `requests` nc_req_game("ab/../x") == NULL.
- netclient.c: the reconnect delay not reset by a frame -> `stream_order_and_retries` nc_stream_closed == NC_RETRY_FIRST_MS.
- netclient.c: a subscription sent without its token (NW_WS_SUB) -> `stream_order_and_retries` s1.kind == NW_WS_SUB_AS.
- v1_http.c: no spectator fallback -> `games_views_and_chat` call(b_game) == 200 for a non-member.
- v1_http.c: chat open to non-members -> `games_views_and_chat` the non-member's empty list (nc_list_read == 0), and the post 403.
- v1_http.c: 15 hex digits of the name's digest -> `the_email_is_the_clients_derivation` the address.
- v1_http.c: a taken name answered 400 -> `accounts` status == 409.
- v1_http.c: unplayed humans on the leaderboard -> `bots_board_history_replay` the one human is FAY.
- v1_http.c: the replay not filtered by game -> `bots_board_history_replay` the moves are the asked game's.
- v1_http.c: a chat message not published -> `games_views_and_chat` g_pub.n == 1.
- stream.c: no catch-up -> `protocol` two frames (ACK, VIEW).
- stream.c: seated inverted -> `protocol` one frame when the client holds the version (the spectator view caught up instead).
- stream.c: a token that does not verify keeps the old user -> `protocol` c.user_id == "".
- stream.c: the catch-up ignores `since` -> `protocol` g_out.n == 1.
- stream.c: chat open to non-members -> `protocol` ACK FORBIDDEN.
- rt_apigw.c: the stream's frames posted raw, not base64 -> `apigw` the post decodes as a frame (that test moved to unit_rt_apigw.c in stage 4).
- rt_local.c: the stream's frames sent as text -> `serve_end_to_end` the first event is NC_EV_SEATED.
- realtime.c: a DELETE carries the envelope -> `publishes` g_cap.nw == want_gone.
- realtime.c: the cast's version dropped -> `publishes` g_cap.nw == want_cast.

## Facade deleted (stage 4: unit_rt_apigw, unit_rt_local, unit_net, unit_v1, smoke)

`unit_rt_apigw.c` and `unit_rt_local.c` were rewritten for the stream, `unit_stream.c`'s API Gateway test moved into `unit_rt_apigw.c`, `unit_v1.c` took over unit_auth's "no backend" test, and the game smoke plays over `/v1`.
Each mutant below was applied, the named test went red on the named assertion, and the source was restored (scratchpad runner, perl over the file, the object rebuilt).

- rt_apigw.c: a lost CAS gives up instead of re-running -> `concurrent_frames_of_one_connection_both_stick` n_topics == 2.
- rt_apigw.c: `$connect` takes any query -> `connect_and_disconnect` an empty query is 400.
- rt_apigw.c: an expired row still posted to -> `publish_posts_each_subscriber` n_posts == 2.
- rt_apigw.c: garbage keeps the socket -> `a_lost_row_is_rebuilt_and_garbage_closes` n_deletes == 1.
- rt_apigw.c: the TTL never pushed forward by a frame that changes nothing -> `frames_round_trip_through_the_conn_row` conn_puts == puts0 + 2.
- rt_local.c: pushes and replies sent as text frames -> `subscribe_publish_and_isolation` the first ACK.
- rt_local.c: the upgrade takes any proto -> `the_upgrade_route` 400.
- stream.c: UNSUB of a game leaves the spectators' topic -> `subscribe_publish_and_isolation` the spectator hears nothing after its UNSUB (found surviving first; the spectator UNSUB was added for it).
- stream.c: chat open to non-members -> `subscribe_publish_and_isolation` the second ACK carries a why.
- router.c: the router's refusals as JSON -> `http_basics` content-type text/plain.
- v1_http.c: no store answered 500 -> `without_a_backend` the games list is 503.
- v1_http.c: no auth module answered 500 -> `without_a_backend` the sign-up's status is 503.
- realtime.c: `rt_publish_view` sends nothing -> the game smoke, B heard no views.

## Ported from the TypeScript e2e (stage 4)

The TypeScript server's e2e suite went with it; these unit_app.c tests carry over what it guarded that no C test did. Two seams were added for them: `cb_app_game_uuid` (the UUID a game id is cut from) and `cb_bots_cycle_observer` (what each bot cycle is handed). Each mutant was applied, the named test failed on the named assertion, and the source was restored.

- `a_taken_game_id_is_drawn_again` (create_game_id): a taken id ends create instead of drawing again; CB_TABLE_ID_DRAWS + 3 draws -> `g_draws == CB_TABLE_ID_DRAWS`.
- `a_goods_only_commit_is_broadcast` (good_is_a_move): `goods_changed` dropped from the broadcast rule -> `g_fan.casts > 0 && g_fan.spectator_cast` (the rule itself is gone since: every commit casts).
- `every_commit_is_cast` (table_ops.c, a commit that moves the version and casts nothing): the casts built only when `n_events > 0 || goods_changed || roster_changed` (main before the fix) -> `g_fan.casts == 2` and `g_fan.spectator_cast`, on the quiet goods and the rearranged hands; the casts skipped only for a quiet commit with no log records (a hand rearranged, not a silent good) -> the same two, on the rearrangements alone.
- smoke.c `game_scenario` cast gaps: the same binary as main before the fix -> `cast_gaps(LA) == 0` and `cast_gaps(LC) == 0` (a cast at v7 follows v5, ...).
- `a_bump_wakes_the_bots` (heartbeat_needs_bots): a bump wakes only on a commit -> `g_kicks == kicks + 1`.
- `continue_returns_a_clean_lobby` (waiting_stale_blob, meta): a lobby appends to the log -> `row.logs_len == 0`; a lobby keeps the seed -> `!row.has_seed`.
- `a_stranger_changes_nothing` (security_seat_from_auth, table_server_seat): an unseated bearer acts as seat 0 -> `r.status == 400`.
- `concurrent_moves_lose_and_duplicate_nothing` (adversarial_ts_layer, concurrent_games): a lost CAS reported as stored -> `version_of(gid) == v0 + applied` (a_lost_cas_reloads_and_wins fails on it too).
- `every_view_goes_to_its_own_seat` (security_hidden_info 2p/4p/6p): each seat's pushed envelope cut for the next seat -> `g_hidden_bad == 0`; an uncommitted answer (bump) cut for seat 0 -> `g_hidden_bad == 0`.
- `every_bot_cycle_gets_the_whole_log_and_its_choices_back` (belief_logs_wiring, belief_human_freshness, resilience): half the log handed to the cycle -> `g_cyc.short_log == 0`; the chosen moves not offered back after a lost CAS -> `g_cyc.retries_with_prefs == g_cyc.retries`.
- `bot_moves_wait_for_the_table_to_settle` (web_bot_first_move_pace, web_throwin_vs_bot, win_screen_rating_is_the_games): the kernel's wait ignored -> `g_pace.at[k] >= t_last + wait`.

Equivalent, recorded so nobody chases it: a bot cycle reading the row cache instead of the store survives, because in one process the cache holds the newest commit. Not ported: the casts' per-seat masking (the test checks every envelope against the seat's view, not every cast, which the kernel's own table_cast tests hold).

## A created game's id comes from the create's answer (2026-10-31)

A macos-latest run of `a_goods_only_commit_is_broadcast` saw status 2 (game over) for 7 of its 8 games.
The test helpers took a created game's id from the dashboard's newest game, the fake clock gave every game the same updated_at, and the in-RAM store broke the tie by slot, so after a first game played to its end with no goods-only commit, every create named that finished game.
The helpers now read the id from the create answer's roster trailer (foolish/server/test/lib_created_game.c [history: not in cbase]), and the in-RAM store breaks a tie by game id as the tables do.
Each mutant was applied, the named test failed on the named assertion, and the source was restored.

- Reproduction (not shipped): game 1 of `a_goods_only_commit_is_broadcast` forced to find no goods-only commit, on main -> games 2-8 print game 1's id, `status_of(gid) == GAME_STATUS_PLAYING` x7 and `found > 0`; the same forcing with the fix -> green, game 2 a new id.
- unit_app.c `create_game_by` back to the dashboard's newest game (with that forcing) -> the same 8 in `a_goods_only_commit_is_broadcast`, `strcmp(g1, gid) != 0` in `a_finished_games_replay_is_a_job` (whose `g_now += 60000` this replaced), and `strcmp(ga, gb) != 0` in `a_bot_pause_does_not_hold_the_thread` (which had been driving one game twice).
- lib_created_game.c: the id read one character short -> `create_answers_the_seat_0_envelope` `cb_game_id_ok`, unit_journal `a_move_off_its_board_is_refused` `n > 0`, unit_inline_moves `a_move_on_a_locked_game_waits_on_the_pool` `m.n > 0`, unit_v1 `guessed_game_ids_are_limited` `get_id("/v1/games/", g_theirs) == 200`.
- lib_app_store_mem.c: a tie in `games_of_user` left in slot order -> `the_dashboard_breaks_a_tie_by_game_id` `ids[0] == "aaaaaa"`.
## Edge cache, the bounded leaderboard read, and busy (2026-10-17)

Each mutation rewritten in, its one test binary rebuilt with the touched object deleted, then rewritten back (DESIGN.md "Edge cache").

- v1_http.c: CC_BOARD s-maxage 3600 -> 3601 -> `cache_control_per_route` Cache-Control == "public, max-age=0, s-maxage=3600".
- v1_http.c: h_board answered as a private list -> the same assertion.
- v1_http.c: h_bots reads the caller again -> `bots_board_history_replay` call(b_bots) == 200.
- v1_http.c: public answer without `Access-Control-Allow-Origin: *` -> `cache_control_per_route` ACAO == "*".
- netclient.c: nc_req_bots carries the token again -> `cache_control_per_route` q->auth_len == 0.
- v1_http.c: CB_E_BUSY not mapped -> `a_throttled_read_is_busy_and_retried` board == 503.
- v1_http.c: no Retry-After -> the same test, Retry-After == "1".
- v1_http.c: history reads every rating row again -> `bots_board_history_replay` has_rating and rating == 1600 (the fake's full read fails).
- store.c: CB_STORE_CALL never turns CB_E_DB into CB_E_BUSY -> `a_throttled_read_is_busy_and_retried` board == 503.
- store.c: the busy mark never cleared -> the same test, a plain failure == 500.
- netclient.c: nc_retry_ms retries a POST -> NC_POST == 0; retries a fourth time -> attempt 3 == 0; retries any 503 -> the no-backend 503 == 0.
- ask.c: ASK_WHY_BUSY not a known reason -> `a_throttled_read_is_busy_and_retried` nc_list_read == -ASK_WHY_BUSY.
- store_dynamo.c: a throttle given up on not marked busy -> `flow_throttled_past_the_deadline` == CB_E_BUSY.
- store_sqlite.c: ratings_top without `games_played > 0` -> `users_round_trip` ratings_top == 0; lowest first -> `ratings_applied_by_commit` rows[0] == b; ratings_list without the filter -> `users_round_trip` ratings_list == 0.
- store_dynamo.c: ratings_top does not stop at its limit -> under DynamoDB Local only, `ratings_applied_by_commit` ratings_top(1) == 1 (the fake transport never pages it).
- json_surface.c: the top Query without `begins_with(E#)` -> `query_shapes` body; a rated commit's Update without gsi2sk -> `commit_transaction` body; the rank not inverted -> the same; a sign-up's rating row in the index -> `signup_transaction` body; the reindex without its condition -> `query_shapes` body.
- json_surface.c: Quantity off by one -> `cloudfront_invalidation` body == CF_BODY; `&` not escaped -> the escape assertion.
- cloudfront.c: signed for AWS_REGION instead of us-east-1 -> `cloudfront_invalidation` Authorization names us-east-1/cloudfront; any 2xx accepted -> a 200 == CB_E_IO.
- edge.c: flush does not clear the marks -> `cloudfront_invalidation` pending == 0; the bots path never named -> cb_edge_paths(ALL) == 2.
- table_ops.c: a rated commit not marked -> `a_finished_game_writes_a_report_and_ratings` marks == 1; every commit marked -> the same assertion.
- functions_http.c: an account deleted not marked -> `delete_account_redacts` marks == 1.
- unit_json_gate.c: `xmlns` not seen -> `the_scanner_sees_each_kind` planted namespace == 1; an XML literal planted in cloudfront.c -> `only_json_surface_speaks_json` violations == 0.
- json_surface.c: the reindex rewrites a row already keyed -> `query_shapes` body (and, on DynamoDB Local, `ratings_applied_by_commit` reindex == CB_E_CONFLICT).
- store_sqlite.c: the reindex reports a row as rewritten -> `ratings_applied_by_commit` reindex == CB_E_CONFLICT.
- changeset_replacements.jq: every conditional counted -> `changeset_gate_test.sh` code_only empty; a conditional on a replaced resource's attribute not counted -> mixed == "Other Dep Big".
- netclient.c, the pump and its book (unit_netclient; 33 mutants, all killed): a stale answer taken (`version < top` dropped) -> `a_cast_and_a_stale_answer_end_alike` the two orders' tables; an answer at the top version taken twice -> `a_skipped_version_refetches` stale == 1; at the top over a dashboard view refused -> the same test, table_v == 9; a gapped cast applied -> h.casts == 1; a stale cast applied -> `gates`; a moot refetch sent -> `a_refused_move_catches_up`; a re-ACK or a refusal not refetching -> `accepted_again_refetches`; a join not asking again, a create not subscribing, any ask's answer taken as a board -> `create_and_join_move_the_subscription`; the session event dropped -> `the_session_is_told_once`; an own refetch answered as a ticket, its view not an event -> `a_skipped_version_refetches`; the refetch not delayed, or after an applied move -> `a_refused_move_catches_up`; holds not counted -> `stream_order_and_retries`; two refetches of one game -> `a_skipped_version_refetches`; the book kept, or always dropped, across users, the subscriptions kept -> `another_user_starts_the_book_over`; a held game's dashboard view handed out -> `gates`; the arena ignoring overlap, its cap, its zero case, or read after the slot was let go -> `waiting_intents_keep_their_bytes` and the stale-order test; boards mode off, suppressing views, pinning a create, caught_up ignoring views -> `a_host_of_boards_gets_boards`; a busy read not sent again, a busy write sent again, the busy count not kept -> `a_busy_read_goes_again_a_write_does_not`; a plain SUB sent -> `stream_order_and_retries`.

## The scan kicks only what the kernel says a bot can act on (2026-10-17)

Each mutant built with its source's mtime pushed past the objects (make's same-second trap), run, then restored the same way and run green.

- table.c (kernel): `table_bots_due` answers `table_needs_bots` -> tests.c `bots_due: a human's opening is no bot's move` and `so the row it commits needs no bots`.
- table.c (kernel): TableCommit.needs_bots from `table_needs_bots` -> tests.c `so the row it commits needs no bots`; unit_app `the_scan_never_kicks_a_game_waiting_on_its_human` !row.needs_bots, kicked == 0, and `the_answer_goes_before_its_pushes` kicks.
- table_ops.c: the bump asks `table_needs_bots` -> unit_app `a_bump_wakes_the_bots` g_kicks == kicks, `the_answer_goes_before_its_pushes` kicks.
- bots.c: the drive never calls `bots_idle` -> unit_app `a_drive_that_finds_nothing_takes_the_game_out_of_the_scan` bots_idle == idle0 + 1, !row.needs_bots, the next scan == 0.
- lib_app_store_mem.c: `bots_idle` unfenced -> the same test, bots_idle(v - 1) == CB_E_CONFLICT.
- store_sqlite.c: ST_BOTS_IDLE unfenced -> unit_store `bots_idle_semantics` bots_idle(0) == CB_E_CONFLICT.
- json_surface.c: the commit's marker without row_version -> unit_dynamo `commit_transaction` body; the create's marker without it -> `items_round_trip` row_version present; the idle delete unfenced -> `lease_requests` body.
- main_lambda.c: the timing line without the request id -> smoke_lambda ` rid=req-2` and ` rid=req-4`.
- Equivalent by design: bots.c's `!table_bots_due` exit swapped back to `table_needs_bots` survives, because the `drv.n == 0` exit below it takes the game out of the scan too (a WARN, since the kernel would then disagree with itself).
- E2E red first: smoke `an_idle_human_turn_is_never_kicked` against the old binary failed on nb == 0 and on the scan clock (a heartbeat kick 20 s into the human's turn).
- The realtime write cut (2026-10-17; 21 mutants, all killed, each with its own fresh object and test binary):
  rt_apigw.c: a ping reading the row -> `frames_round_trip_through_the_conn_row` conn_gets == gets0 and `the_last_reply_is_the_route_response` conn_gets == 0; the route response never used -> n_posts == 0; every frame writing the row -> conn_puts == puts0 + 1; an empty, nobody's row kept -> rtf_conn_find == -1; the TTL at two hours flat -> ttl > 7700000; a lost compare-and-set not run again -> `concurrent_frames_of_one_connection_both_stick` n_topics == 2; a 410 on a pong keeping the row -> the posts and row checks.
  stream.c: a batch entry that is a server frame run -> `batches` run_batch == CB_E_INVALID; a reply batch of NW_BATCH_MAX + 1 -> `long_replies_split` g_out.n == 2; a lone reply sent as a batch of one -> out(1).kind == NW_WS_ACK.
  netwire.c: an empty batch read -> `batches` empty == NW_E_WIRE; a batch inside a batch -> nw_batch_add(inner) == NW_E_WIRE; more than NW_BATCH_MAX entries -> encode and decode == NW_E_WIRE.
  json_surface.c: a CONN item stored before 2026-10-17 unread -> `items_round_trip` the old item reads; the version-0 condition swapped -> `builders_valid_json` both ConditionExpressions; an index entry carrying topics -> "topics" absent; the route response body dropped -> `encode_ws`.
  store_sqlite.c: conn_put without its version check -> `conns_round_trip` CB_E_CONFLICT twice.
  store_dynamo.c (DynamoDB Local only): the lost topics' entries not deleted -> `conns_round_trip` conns_by_topic(game-ab12cd) == 1; the gained topics' entries not written -> == 2; the row put unconditionally -> CB_E_CONFLICT twice.

## Defects the coverage work found (2026-10-17)

Each test was red against the unfixed code first; the mutants below re-break each fix and its test goes red again (the source rewritten back after each, its mtime moved past the objects').

- store_sqlite.c: textrow_read counting columns before its arrays exist -> unit_oom crashes in the console's browse (SIGSEGV in textrow_free).
- functions_http.c: a retried delete answering the store's NOT_FOUND -> smoke_matrix "POST /v1/account/delete (again)" and unit_oom's delete sweep (unfailed run 500).
- functions_http.c: create without account_lives -> smoke_matrix `a_token_for_nobody` and the deleted user's create cell.
- realtime.c: live_verify not reading the account -> smoke_matrix: the deleted account's token subscribes again, and a token for nobody subscribes.
- rt_local.c: the deleted user's sockets not closed -> smoke_matrix sE->closed, close code 1008.
- rt_apigw.c: forget not filtering by user -> unit_forget: B1, another user's connection, deleted.
- v1_http.c: a non-member's chat post stored -> smoke_matrix D's POST /v1/chat cell; a replay of a game the caller did not play answered -> the replay cells; failed() answering 404 for every store error -> unit_store_faults "answered 404".
- admin.c: any bearer taken for the admin token -> smoke_matrix's console and bad-identity cells (58 checks).
- view.c (the kernel): seat 0's hand shown to every viewer -> smoke_matrix "is shown to viewer"; evwire.c: deals never masked -> smoke_matrix's casts "shown to viewer".
- stream.c: a FORBIDDEN subscription accepted -> smoke_matrix `stream_frames`.
- oom.h: `the_seam_reaches_cbase` holds the seam itself (a failure delivered to util/str.c, a held block counted, then freed).
- auth.c/jwt.c: a token check whose HMAC could not be computed answered CB_E_AUTH (the code before the fix) -> unit_oom `a_token_check_that_cannot_be_made_is_not_a_bad_token`, red on CI's ubuntu lane (allocations 1-3 of the check: CB_E_AUTH), green after; on macOS OpenSSL's allocations are out of the seam's reach and the sweep fails nothing.
- lib_faultstore.c: its operation count one short -> the static assert stops the build (store.h has an operation lib_faultstore.c does not wrap).

## A kick leaves the move to the drive holding the lease (2026-10-17)

Same method as above (mtime pushed past the objects both ways).

- bots.c: `kick_wanted` never sees a held lease (the old behaviour) -> unit_app `a_kick_leaves_the_move_to_the_drive_holding_the_lease` g_kicks == kicks (three), `a_move_made_while_the_lease_is_held_is_driven` g_kicks == kicks.
- bots.c: no look after the release (the old behaviour) -> `a_move_made_while_the_lease_is_held_is_driven` version moved past the move, !bots_due.
- store_sqlite.c: ST_LEASE_HELD `>` for `>=` -> unit_store `lease_semantics` held at T0 + TTL == 1; held without the game's bot work and lease -> four assertions of the same test.
- json_surface.c: a marker with no lease reads 0, not INT64_MIN -> unit_dynamo `lease_requests` dw_item_lease_until(nolease); the marker's key misspelled -> the GetItem body.
- `cbase serve` never showed the waste (its one bot thread runs a kicked drive after the running one ends), so the reproduction is production's own: game f6b571, 24 "lease held" skips among 34 drive invocations.
## Coverage: every function tested (2026-10-17)

- The client's batching (2026-10-17; netclient.c, 14 mutants, all killed; unit_netclient): a reply batch longer than the event array without the guard -> `subscriptions_batch` got == NC_EVENTS_MAX - 1; batches past NC_BATCH_OUT -> biggest == NC_BATCH_OUT; subscriptions sent one per message -> `stream_order_and_retries` g_batches == batches0 + 1; a lone frame sent as a batch of one -> the next_frame batch-of-two check; the room for the batch's head ignored -> o != NULL at the text's edge; a batch of replies read as one unknown frame -> k == 4; an empty message read as BAD -> nc_stream_in == 0; no wait set on a sent subscription -> next_frame == 0 (it also loops forever, so the tests' loops are bounded); a sent one never asked again -> `an_unanswered_subscription_is_asked_again`; asked again without marking pushes missed -> the refetch; a ref of 0 after the wrap -> zero == 0; nc_stream_due_ms ignoring sent ones -> due == NC_ACK_WAIT_MS.
The tests docs/COVERAGE.md lists, each mutation applied by rewriting the source (its mtime set past the objects', so make cannot skip it), the test run, the source rewritten back.
A mutation that would not compile (an unused variable under -Werror) was replaced by one that does; none is listed as killed that did not run.

- err.c: CB_E_BUSY's name changed -> `every_error_has_its_name`.
- http.c: 426's reason changed -> `every_status_has_its_reason`.
- config.c: the JWT secret's floor 32 made 3 -> `configuration_refusals`.
- json.c: a fraction with no digits accepted -> `json_numbers_and_literals`; any \u after a high surrogate taken as its low half -> `json_strings`; a positive past INT64_MAX accepted -> `json_paths`; `\b` not escaped -> `json_writer_escapes`.
- sigv4.c: a shorter key sorted after a longer one -> `sigv4_query_order`.
- jwt.c: '+' and '/' accepted in a part -> `signed_parts_must_be_base64url` (the standard-alphabet header; padded and empty parts were already refused by the decoder and the JSON check, so a first mutant allowing '=' survived and the case was added).
- str.c: cb_url_decode's room for the NUL dropped -> `url_decode_and_levels`.
- store_dynamo.c (unit_dynamo_ops): an email not found answered CB_E_DB -> `users_by_email_password_touch`; a batch left partly undone not sent again -> `user_delete_cascade`; the offset ignored -> `users_list_pages`; a taken refresh hash not a conflict -> `refresh_put_and_revoke_session`; a delete's fence item and gone swapped -> `game_create_delete`; the games-of-user limit ignored -> `games_of_user_and_membership`; an unplayed row put on the leaderboard -> `bots_and_ratings`; a report query's game filter ignored -> `reports_put_and_query`; a chat put to a gone game not NOT_FOUND -> `chat_put_refusals`; a put that leaves the lost topic's index entry -> `conns_put_get_delete_by_topic` (rewritten for #328's three-write conn_put); the collections callback's stop ignored -> `admin_collections_are_the_families`; a reindex already done counted -> `import_writes`.
- store_import.c: bots seeded over existing ones -> `import_seed_and_reindex`; an extra item counted as stored -> `import_counts_by_scan`.
- admin.c (unit_admin_edges): FORBIDDEN answered 409 -> `store_errors_map_to_statuses`; no store answered 500 -> `no_store_is_503`; browse without c accepted -> `malformed_asks`; '/' left unescaped in CloudWatch's queryDetail -> `lambda_links`; backups oldest first -> `backups_newest_first`; a seat item listed as a game -> `a_game_that_does_not_load`.
- bots.c: Lambda's kick sends nothing -> `lambda_kick_self_invokes`; runtime_api.c: init errors posted to /runtime/error -> `runtime_init_error_posts`; json_surface.c: the DynamoDB host without its region -> `dynamo_host_from_region`, the create answer read from the wrong item -> `bench_fixtures`; netclient.c: nc_row's bots case dropped -> `the_list_reader_by_kind`, nc_due_ms the later of the two -> `when_to_call_again`.
- server.c (unit_server_edges): a stalled request closed without its 408 -> `http_defences`; max_conns ignored -> `one_connection_too_many` (first survived: the seventh connection asked nothing, and the idle sweep closed it anyway; the test now sends a request on it and wants no answer); a continuation with nothing to continue accepted -> `websocket_rules`; the drain closing sockets 1000 -> `drain_closes_sockets`.
- stream.c (unit_stream_policy): the dash before a seat topic's user id not required -> `topic_policy`; a chat UNSUB that keeps its topic -> `unsub_leaves_only_its_topic`; one topic past CB_CONN_TOPICS allowed -> `a_full_connection_refuses_more`.
- after.c (unit_after): the window left open after the drain -> `open_window_waits_and_keeps_order`; a queued fan-out holding the caller's pointers instead of copies -> the same test aborts (a free of the caller's buffers).
- main_lambda.c: the HTTP event's window never opened -> `smoke_lambda_after` push_after > create_resp.
- main_serve.c: any first argument accepted -> `smoke_boot` cbase_refuses; json_surface.c: every init error typed Runtime -> bootstrap_refuses.
- store_dynamo.c: bots_idle's lost condition taken as done -> `bots_idle_deletes_the_marker`.
- config.c (unit_edges): the origin secret listed in the clear and not flagged secret -> `configuration_refusals` (secrets == 3, leaked, wrong_secret); the listing is held by name, not by count, so a new setting does not break it.
- store_dynamo.c: lease_held's last millisecond not counted as held -> `lease_held_reads_the_marker` (the gate named dy_lease_held as never called the day it landed).
- stream.c: a batch's entries not checked for a client's kind -> smoke_matrix `stream_frames` "server frame in a batch" (an ACK inside ran nothing before; now the batch's SUB_AS was answered and the socket stayed).
- rt_apigw.c: route replies taken when CBASE_WS_ROUTE_REPLY says no, and not when it says yes -> smoke_lambda_after: `the_answer_goes_first` (the SUB's ACK never POSTed) and `route_replies_ride_in_the_answer` (no body in the $default answer).
- smoke.c's two deadlines (the transport's 10 s, "the version held 5 s"): each reproduced red by freezing the server with SIGSTOP (11-15 s, mid-game; 12 s, while the idle test waited for the bots), and green after with the same freeze.

## MQTT on IoT Core, stage 1 (2026-10-17: unit_mqtt, unit_stream_mqtt, unit_rt_iot, unit_rt_local, unit_store, unit_ws, smoke_authz)

Run one mutant at a time from a script that deletes the mutated file's objects before and after (make compares whole seconds); equivalent or build-breaking mutants were reworded until they compiled and changed behaviour.

- mqtt.c: a fifth remaining-length byte accepted -> `lengths_and_types` parse(five) == -1.
- mqtt.c: the reader's limit not checked -> `publish_both_ways` parse(out, 5, 4096) == -1 (refused from the length alone).
- mqtt.c: QoS 2 and DUP at QoS 0 accepted -> `publish_both_ways` QoS 2 == -1, dup0 == -1.
- mqtt.c: password without username accepted -> `connect_refused_shapes` parse(pw) == -1.
- mqtt.c: '#' not last accepted -> `client_packets` "u/#/v" == -1 (and the writer's refusal).
- mqtt.c: '+' as part of a level accepted -> `topics` mqtt_topic_ok("+u") == 0.
- mqtt.c: '$' topics matched by a leading wildcard -> `topics` match("#", "$SYS/x").
- mqtt.c: "a/#" not matching "a" -> `topics` match("u/a/#", "u/a").
- mqtt.c: a level matched past its end -> `topics` match.
- mqtt.c: CONNECT's trailing bytes accepted -> `connect_refused_shapes` parse(t) == -1.
- mqtt.c: a 17th filter accepted -> `client_packets` parse(big) == -1.
- mqtt.c: SUBSCRIBE QoS byte's reserved bits accepted -> `client_packets` 0x41 == -1.
- mqtt.c: a SUBACK code of 3 accepted -> `connack_suback_unsuback_pingresp` parse(bad_code) == -1.
- mqtt.c: printable range widened to 0x20 -> `connect_written_and_read` "a b" == -1.
- mqtt.c: the length-byte boundary at 16384 moved -> `publish_both_ways` mqtt_publish_len == written length.
- mqtt.c: a type the side never sends waited for -> `lengths_and_types` parse(first) == -1.
- stream_mqtt.c: "s/" alone allowed -> `subscribe_policy` "s/".
- stream_mqtt.c: the '/' after the user not required -> `subscribe_policy` "u/<A>0/v".
- stream_mqtt.c: client id prefix only -> `connect_policy` "<A>", "<A>-", "<A>x".
- stream_mqtt.c: the policy not asked on SUBSCRIBE -> `a_connection_ends` mixed SUBSCRIBE == CB_E_FORBIDDEN (and `smoke_authz` mqtt subscribe as stranger).
- stream_mqtt.c: no end at the token's expiry -> `a_connection_ends` PINGREQ at expiry == CB_E_AUTH.
- stream_mqtt.c: a second CONNECT taken -> `a_connection_ends` == CB_E_INVALID.
- stream_mqtt.c: PUBLISH taken -> `a_connection_ends` == CB_E_FORBIDDEN.
- stream_mqtt.c: CB_MQTT_SUBS not enforced -> `a_connection_ends` 33rd filter == CB_E_FULL.
- stream_mqtt.c: the same filter twice takes two slots -> `a_connection_lives` n_subs == 2.
- stream_mqtt.c: no 300 s floor -> `connect_policy` expires_s == now + 300.
- stream_mqtt.c: a user id that is not a UUID granted -> `connect_policy` "tok-u+" == CB_E_AUTH.
- stream_mqtt.c: a NUL inside the token passed on -> `connect_policy` "tok-<A>\0junk" == CB_E_AUTH.
- stream_mqtt.c: keep-alive past 1200 s taken -> `a_connection_ends` keep-alive row.
- rt_local.c: an MQTT connection hears every publish -> `mqtt_publishes_reach_their_topics` b hears nothing of U1's.
- rt_local.c: text frames taken on MQTT -> `mqtt_refusals_end_the_connection` "wAA=" closes 1003.
- rt_local.c: a refusal not closing the socket -> `mqtt_refusals_end_the_connection` close 1008.
- rt_local.c: /mqtt without the subprotocol -> `mqtt_upgrade_route` fd == -1.
- rt_local.c: forget skipping MQTT connections -> `mqtt_publishes_reach_their_topics` close 1008 after forget.
- ws.c: the 101 not naming the subprotocol -> `subprotocols` header present.
- ws.c: an offered list not checked for the whole token -> `subprotocols` "mqttv3.1" == CB_E_INVALID.
- rt_iot.c: the origin not checked -> `only_through_the_edge` !ok without and with a wrong header.
- rt_iot.c: a 403 publish counted as delivered -> `pushes_are_publishes` failures == 1.
- rt_iot.c: the whole-game chat target published -> `pushes_are_publishes` n == 4.
- rt_iot.c: the event's client id ignored -> `the_policy` another user's client id !ok.
- rt_iot.c: a fixed lifetime -> `the_policy` disconnectAfterInSeconds == 1800.
- json_surface.c: a password holding a NUL taken -> `decoded_events` token_len == 0.
- json_surface.c: the user id not checked before a policy is written -> `the_encoder_refuses_what_a_policy_cannot_hold`.
- json_surface.c: a '*' allowed in a region -> `the_policy` "us-east-*" == CB_E_INVALID.
- json_surface.c: the origin header matched by case -> `decoded_events` has_origin.
- json_surface.c: the event's token ignored -> `decoded_events` token == "tok-<B>".
- json_surface.c: IoT's leading '?' kept on the query -> `decoded_events` "?token=..." read.
- config.c: CBASE_IOT_ENDPOINT taken with a scheme or path -> `the_endpoint_setting` == CB_E_INVALID.
- store_sqlite.c: game_members not stopping when fn says so -> `membership_follows_commits` count == 1.
- store_dynamo.c: game_members handing out a bot -> `membership_follows_commits` who.n == 2 (DynamoDB Local).
- realtime.c: the account not read on the token check -> `smoke_authz` a deleted account's token connects.
- mqtt.c: a non-minimal remaining length accepted -> `fz_mqtt` replay of `repro-nonminimal-length`, FZ_CHECK w == k.

## MQTT on IoT Core, stage 2: the kernel's client (2026-10-18: unit_netclient)

- netclient.c: spectators' casts taken while seated -> `seat_and_spectator_casts` casts == 1, == 4.
- netclient.c: a spectators' cast applied while the seat is unknown -> `seat_and_spectator_casts` casts == 0.
- netclient.c: a message whose game is not its topic's taken -> `what_is_not_the_brokers` BAD.
- netclient.c: a text frame taken -> `what_is_not_the_brokers` PINGRESP as text is BAD.
- netclient.c: a CONNACK not awaited taken -> `connect_carries_the_token` second CONNACK is BAD.
- netclient.c: CONNECT sent with a token about to expire -> `connect_carries_the_token`, `connect_waits_for_a_fresh_token`.
- netclient.c: every refused CONNECT forces a refresh -> `closed_before_connack_refreshes` no second refresh in the window.
- netclient.c: no catch-up read on SUBACK -> `suback_takes_the_game_whole`, `an_unanswered_subscription_is_asked_again`.
- netclient.c: the keep-alive one tick late -> `stream_order_and_retries` PINGREQ at NC_PING_MS.
- netclient.c: client id from the clock alone -> `connect_carries_the_token` two connections in one millisecond differ.
- netclient.c: "u/<me>/vx" read as the views topic -> `what_is_not_the_brokers` BAD.
- netclient.c: the stream due at once while waiting for a token -> `connect_waits_for_a_fresh_token` due == -1.
- netclient.c: a first session wiping holds made before it -> `holds_made_before_the_session_are_kept` SUBSCRIBE sent.

## MQTT on IoT Core, stage 3: API Gateway removed (2026-10-18)

The entries above for `stream.c`, `rt_apigw.c`, `apigw_mgmt.c`, the connection rows and the stream's AUTH, SUB, SUB_AS, ACK, PONG, CATCHUP and BATCH frames record code that no longer exists.

- rt_local.c: forget closing only the user's first socket -> `unit_rt_local` `mqtt_publishes_reach_their_topics` the second socket ends too.
- realtime.c: a chat sent to an empty member slot -> `unit_stream` `publishes` g_cap.n == 8.
- realtime.c: a chat sent to one more target than its members -> `unit_stream` `publishes` g_cap.n == 6.
- netwire.c: a removed client frame kind (PING) decoded -> `unit_netwire` `frames` every gone kind is NW_E_WIRE.
- store_sqlite.c: schema 3 to 4 keeping the connection tables -> `unit_store` `open_applies_schema_and_seeds_bots` no rt_conn table.
- iot_data.c: AWS_ENDPOINT_URL_IOT_DATA_PLANE ignored -> `unit_aws_calls` `iot_publish` the override answers 200.
- iot_data.c: a plain http:// override taken -> `unit_aws_calls` `iot_publish` CB_E_INVALID.
- config.c: a ":port" in CBASE_IOT_ENDPOINT taken -> `unit_edges` `configuration_refusals`.
- realtime.c: the views topic misnamed -> `smoke_lambda_after` the publish's path is `u/<uid>/v`.
- stream_mqtt.c: any user's topics allowed -> `smoke_matrix` `stream_frames` another user's views closes the socket.

## The bot speedup (2026-10-18: unit_app, unit_edges, unit_config)

`CBASE_BOT_SPEEDUP` (config.h) divides every bot timer for the smoke tests.
Each mutation was applied, its object deleted and the test rebuilt, then restored the same way.

- bots.c: the wait asked at the wall clock, not the board's time -> `bots_pace_at_production_speed_and_at_a_speedup` cb_bots_wait_ms and the first commit's landing time.
- bots.c: the kernel's wait not divided by k -> `bots_pace_at_production_speed_and_at_a_speedup` cb_bots_wait_ms == ceil(wait / k).
- bots.c: the lease acquired for production's 25 s -> `a_drive_takes_its_lease_over_the_speedup` lease_left == 2500.
- bots.c: the lease renewed for production's 25 s -> `bots_pace_at_production_speed_and_at_a_speedup` every cycle's lease_left.
- bots.c: the scan's stale window not divided -> `the_scan_windows_follow_the_speedup` kicked == 1.
- bots.c: the scan's abandon window not divided -> `the_scan_windows_follow_the_speedup` kicked == 0.
- bots.c: the wall ceiling not divided -> `the_wall_ceiling_follows_the_speedup` version unchanged, one rekick.
- bots.c: cb_bots_ms rounding down -> `production_bot_timers` 15 ms over 10 == 2, 1 ms == 1.
- bots.c: the board's time for a row with no creation time -> `the_boards_time` created_at 0 and -5 give now.
- bots.c: the board's time for a creation in the future -> `the_boards_time` now - 50.
- table_ops.c: the commit stamped on the wall clock -> `bots_pace_at_production_speed_and_at_a_speedup` shown_ms == the board's time.
- table_ops.c: the rating commit stamped on the wall clock -> `bots_pace_at_production_speed_and_at_a_speedup` the finished board's shown_ms.
- bots.h: CB_BOT_STALE_MS 5000, CB_BOT_SCAN_EVERY_MS 60000 -> `production_bot_timers` each pinned value.
- config.c: the range 1..1000 or 0..100 -> `unit_edges` `configuration_refusals` 101 and 0 refused.
- config.c: the default 2 -> `unit_config` `lambda_refuses_a_bot_speedup` default 1, and `unit_app`'s production pacing.
- config.c: the value read but not stored -> `unit_edges` `configuration_refusals` bot_speedup == 100.
- boot.c: the Lambda refusal removed, or made `> 20` -> `unit_config` `lambda_refuses_a_bot_speedup` the error names CBASE_BOT_SPEEDUP.

## Numbers from text (2026-10-18: unit_num, unit_num_gate, fz_num and the call sites)

`num_parse_i64` (shared/c/num_parse.h) is the one decimal integer parser; DESIGN.md "Numbers from text".
Each mutation was applied, its object deleted and the test rebuilt, then restored from a copy the same way.
The parser was written as cbase/src/util/num.c and moved, unchanged, into shared/c/num_parse.h (header only) before the PR landed; the mutations below were made on those same lines.

- num_parse.h: leading blanks skipped -> `unit_num` `shapes_refused` " 20" and "\t20" refused; `unit_edges` `configuration_refusals` CBASE_BOT_SPEEDUP " 20".
- num_parse.h: a leading '+' taken -> `unit_num` `shapes_refused` "+20" and "+0"; `unit_edges` CBASE_BOT_SPEEDUP "+20"; `fz_num` m == p from the seed corpus, and from an empty corpus within 60 s.
- num_parse.h: the overflow check removed -> `unit_num` `int64_extremes` INT64_MAX + 1 and INT64_MIN - 1 refused.
- num_parse.h: the overflow check one past (`/ 10 + 1`) -> `fz_num` m == p from the seed corpus (seed-max-plus-one); an empty corpus did not find it in 60 s, which is what the seeds are for.
- num_parse.h: '-' taken when lo >= 0 -> `unit_num` `shapes_refused` "-0" refused in 0..100; `unit_edges` CBASE_LISTEN "h:-0".
- num_parse.h: a non-digit ends the number instead of refusing it -> `unit_num` `shapes_refused` "20 " and "20\n" (13 checks).
- num_parse.h: hi not checked -> `unit_num` `bounds` "101" in 1..100 refused.
- num_parse.h: a refusal writes *out -> `unit_num` `bounds` g_v == 7777.
- num_parse.h: a lone '-' taken -> `unit_num` `shapes_refused` "-" refused, and `with_a_length` "-12" cut to 1 byte.
- num_parse.h: INT64_MIN read as INT64_MIN + 1 -> `unit_num` `int64_extremes` "-9223372036854775808".
- num_parse.h: a `lo > hi` check was removed as equivalent (an empty range refuses every value at the range check); `bounds` keeps "5" in 6..5 refused.
- admin.c: `after` takes a '-' -> `unit_admin` `logs_tail_after_a_seq_at_a_level` after=-1 == 400.
- admin.c: a bad `after` read as 0 (strtoull's answer) -> `unit_admin` after=-1, " 5", "+5" and "5x" == 400.
- admin.c: q_int refuses negatives (no clamp to lo) -> `unit_admin` `browse_pages_by_cursor` limit=-5 gives last_limit == 1.
- store_sqlite.c: a bad cursor read as the first page -> `unit_store` `admin_reads` "3x", " 3", "+3", "x", "3 " and an overflow == CB_E_INVALID.
- aws_call.c: the port read to the end of the string, not to the path -> `unit_aws_calls` `url_parse` "wss://h:8443/a/b//" == CB_OK.
- runtime_api.c: port 0 taken -> `unit_runtime_api` `runtime_api_port` "127.0.0.1:0" == CB_E_INVALID.
- runtime_api.c: a negative deadline taken -> `unit_runtime_api` `deadline_is_digits` " -1" == 0.
- runtime_api.c: a header's trailing blanks kept -> `unit_runtime_api` `deadline_is_digits` " 1791998921003 \t" read.
- store_import.c: a malformed counts.txt line skipped like a missing one (-1 for -2) -> `unit_import` `failing_checks` TEXT_COUNT returns 1 with "users -2" and MISMATCH.
- store_import.c: a malformed cell read as 0, not the column's none -> `unit_import` `failing_checks` TEXT_COUNT last_commit_at == 4000.
- config.c: CBASE_LISTEN's port range from -1 -> `unit_edges` `configuration_refusals` "h:-0" refused.
- json_surface.c: a DynamoDB N only non-negative -> `unit_dynamo` `numbers_are_digits` INT64_MIN read.
- unit_num_gate.c: a strtol, a strtod and an sscanf each planted at the end of src/util/log.c -> `only_num_parse_i64_reads_numbers` violations == 0.

## The IoT authorizer's token, unescaped whole or not at all (2026-10-18)

The fuzz-smoke run on main at 56a9fe87c found `fz_event`'s invariant broken: an IoT authorizer event whose `"token"` unescaped one byte (`r`) and then failed on a lone surrogate left `ev.iot.token` holding `r` with `token_len` 0.
Two fixes, for two vectors, each held by its own test: `cb_json_get_str` leaves `out` empty on any failure (every caller), and `decode_iot_auth` reads `"token"` by `cb_json_unescape` and keeps it only when it is whole and holds no NUL (a `\u0000` would have cut it short, which `cb_json_get_str` cannot see).
The hand-minimised input is `fuzz/corpus/event/crash-40a6db73`.

- json_surface.c: the old token path (`cb_json_get_str` then `strlen`), json.c fixed -> `unit_rt_iot` `decoded_events` the `\u0000` token: token_len == 0 and token == "".
- json.c: no clear on failure, json_surface.c fixed -> `unit_util` `json_reader` s == "" after a too-long value, a lone surrogate and a missing key.
- both reverted -> `unit_rt_iot` the lone-surrogate token == "", and `fz_event` replay of crash-40a6db73 fails its FZ_CHECK.

## The key-capture proof's classes are positional (2026-10-18)

- json_surface.c shape_value: a value whose first character is a digit printed as {n} instead of its template -> `unit_items` `shapes_ignore_what_an_id_looks_like` (the seat's dashboard key `{}#{}` for a game id `ab12cd`; and every all-digit game id's shape differs from it).
- json_surface.c fits: a variable slot refusing a 10- or 15-character value that starts with '0' (the old width rule, narrowed so only the new ids trip it) -> `unit_items` `shapes_ignore_what_an_id_looks_like` (the game ids `0000000000` and `000000000000000` shape differently from `ab12cd`).
- Proof against main: origin/main dcc186a8b's store code with this classifier and golden gives the same 99 shapes, md5 c75fcd08f8a4aa9830aaadd0a39b4559, over two runs.

## A replay's copies hold no names (stage 6, 2026-10-18)

- rows_foolish.c cb_rows_report_put: a player's copy written with the whole replay (report_attrs) -> `unit_store` `replay_copies_hold_no_names` (the PLAYER# copies hold extras, moves, player_ids and gsi1pk).
- rows_foolish.c fat_step: no copy found fat (redaction leaves a legacy copy as it was) -> `unit_store` `replay_copies_hold_no_names` (after report_set_extras the legacy copy still holds extras and moves).

## Held to the coverage floor in stage 6 (2026-10-18)

- store_dynamo.c capture: Query requests not recorded -> `unit_items` `the_capture_records_every_request` (queries == 1, got 0).
- rows_foolish.c cb_rows_rating_reindex: a row with no games given a leaderboard key (`games_played >= 0`) -> `unit_store` `ratings_reindexed` (the unplayed row still holds gsi2pk).
- items.c cb_av_same: two string lists of one length always the same -> `unit_items` `values_compare_by_kind_and_value` (`a1` and `a3` differ in their second string).

## The name gate, the compiler gate and fuzz.mk's bookkeeping (stage 8, 2026-10-18)

The name gate (docs/history/PLATFORM_SPLIT.md 8.4) is `core/test/unit_name_gate.c` over `tools/name_gate/words.txt` (products, providers, foolish's domain words) and the shrinking allowlist `tools/name_gate/allow.txt` (exact counts per file and pattern); `shared_is_shared_validation.test.ts` reads its product list from the same file.
The compiler gate is `make compiler-gate` over one file per side under `<side>/test/gate/`.
One bug found: `fuzz-seeds` copied every target's seeds before refusing a stray seed directory, leaving the tree half-seeded; the refusal now runs first.

- unit_name_gate.c word_char: `_` counted as a word character -> `unit_name_gate` `the_matcher_sees_each_shape` (planted(L_DOMAIN, "cb_rows_bots_replace(s);") == 1).
- unit_name_gate.c match_here: `\b` taken as `before || after` -> `unit_name_gate` `the_matcher_sees_each_shape` (planted(L_DOMAIN, "both robots") == 0).
- unit_name_gate.c scan_tree: providers scanned without L_DOMAIN -> `unit_name_gate` `each_side_names_only_its_own` (stale == 0, got 19).
- core/src/util/random.c: a planted "DynamoDB" comment -> `unit_name_gate` `each_side_names_only_its_own` (new_hits == 0).
- foolish/server/src/app/admin_panels.c [history: not in cbase]: a planted "SQLite" comment -> `unit_name_gate` `each_side_names_only_its_own` (new_hits == 0).
- allow.txt: the app.h /eventbridge/i line deleted -> `unit_name_gate` `each_side_names_only_its_own` (new_hits == 0).
- allow.txt: that count raised from 1 to 2 -> `unit_name_gate` `each_side_names_only_its_own` (stale == 0).
- allow.txt: a line for a file with no hits -> `unit_name_gate` `each_side_names_only_its_own` (stale == 0).
- allow.txt: a pattern not in words.txt -> `unit_name_gate` `each_side_names_only_its_own` (load_allow() == 0).
- shared/c/b32.h: a planted "pick em up" comment -> `shared_is_shared_validation.test.ts` `no file under shared/ names a product` (deepEqual bad, []).
- shared_is_shared_validation.test.ts SKIP_DIR: name_gate dropped -> the same test (bad lists name_gate/allow.txt).
- words.txt: the /pick ?'?em ?up/i line removed -> the same test (PRODUCT.length >= 15).
- Makefile PRODUCT_INC: -Iproviders/aws/src added -> `make compiler-gate` `product_includes_aws.c` (the include across the line got through).
- Makefile side_inc_of: core mapped to ALL_INC -> `make compiler-gate` `core_includes_local.c` and `core_includes_product.c` (got through).
- core/test/gate/core_includes_product.c: the include pointed at a missing header (and, separately, a syntax error) -> `make compiler-gate` (does not compile even with every root on its path).
- Makefile GATE: the "file not found" grep text broken -> `make compiler-gate` (failed, but not on its include across the line).
- fuzz.mk: the duplicate-name `$(error)` replaced by `$(info)` -> `fuzz/test/fuzz_mk_test.sh` ("two roots holding fz_one.c were taken").
- fuzz.mk: providers/aws/fuzz dropped from FUZZ_ROOTS -> `fuzz_mk_test.sh` ("print-fuzz-targets lists [...]").
- fuzz.mk: fz_corpus put under the first root -> `fuzz_mk_test.sh` ("two's seed is not in b/corpus/two").
- fuzz.mk: the refusal's exact-word match loosened to a substring -> `fuzz_mk_test.sh` ("seeds for on (a part of one) were taken").
- fuzz.mk: the refusal moved back after the copy -> `fuzz_mk_test.sh` ("seeds for no target were refused only after corpora were written").

## Queue batch: netclient dead-socket watch and view hint (foolish/c/src/netclient.c [history: not in cbase], unit_netclient.c)

- netclient.c: the dead test `>=` made `>` (and `+ 1`) -> `a_half_open_socket_is_closed_after_the_pong_wait` o != NULL && o->len == 0 at exactly NC_PONG_MS.
- netclient.c: the dead test `NC_PONG_MS - 1` -> the same test, nc_stream_next(t + NC_PONG_MS - 1) == NULL.
- netclient.c: `g_ping_at = 0` dropped from take_packet -> `a_live_socket_is_never_closed` (a len-0 frame after a PINGRESP), and every quiet-pump test.
- netclient.c: `g_ping_at = now_ms` dropped on PINGREQ -> `a_half_open_socket_is_closed_after_the_pong_wait` nc_stream_due_ms(t) == NC_PONG_MS (got 30000).
- netclient.c: g_ping_at + NC_PONG_MS dropped from nc_stream_due_ms -> the same assertion.
- netclient.c: `g_dead = 0` dropped from nc_stream_opened -> `a_half_open_socket_is_closed_after_the_pong_wait` (the reopened socket never SUBSCRIBEs: s.type == MQTT_SUBSCRIBE).
- netclient.c: `g_ping_at = 0` dropped from nc_stream_opened -> SURVIVES, equivalent: the first packet of the new connection (its CONNACK) clears it and the dead test only runs on a live socket. Kept as the connection's explicit start state (the reset in nc_stream_closed was the redundant one and is deleted: opened owns both, and removing the g_dead one is caught above).
- netclient.c: a newer dashboard view of a held game queues no read -> `a_newer_view_of_a_held_game_queues_one_read` path_is(q, "/v1/games/g1").
- netclient.c: that read queued for `now_ms` instead of `now_ms + NC_RECONCILE_MS` -> the same test, nc_next_request(... NC_RECONCILE_MS - 1) == NULL.
- netclient.c: the held game's view applied (the `return` dropped) -> `gates` (feed ... kind == NC_EV_NONE) and the same test h.views == 0.
- netclient.c: `>` made `>=` in the view hint -> SURVIVES, equivalent: own_settle drops a queued read whose min_version is already reached at the end of the same feed.

## Queue batch: history summary on the pointers (rows_foolish.c, unit_dynamo_ops.c)

- rows_foolish.c: the pointer's rank, seat or dur attribute not written -> `history_pointers_carry_the_summary` (the per-attribute counts).
- rows_foolish.c: rank written as `i + 1` instead of cb_report_rank -> the same test, `"seat":{"N":"0"},"rank":{"N":"2"}` (a first draft counted only the ranks, which a permutation passes: the mutant survived until the assertion pinned seat to rank).
- rows_foolish.c: the summary attributes written for a pointer with no summary -> the same test, count of "rank" in the second put == 0.
- rows_foolish.c: the replay batch always projected whole -> the same test, count of "moves" in the projected BatchGetItem == 0.
- rows_foolish.c: a pointer without a summary not marking the replay needed -> the same test, the batch carries "moves" and "player_ids".
- rows_foolish.c: cb_report_query.ref ignoring the replay id / ignoring the game id / matching everything -> `report_ref_matches_the_replay_or_its_game` (ids[0], counts, and a request past the script's end).

## Queue batch: cb_table_snap_summary and the stored pointer (table_ops.c, unit_app.c)

- table_ops.c: the duration rounding `+ 0.5` dropped -> `a_finished_game_writes_a_report_and_ratings` timed.duration_s == want (3.9 s).
- table_ops.c: the no-times duration -1 made 0 -> the same test, m.duration_s == -1.
- table_ops.c: the elimination order not copied / the fool not copied / `has` not set -> the same test (m.elim[i], m.fool, m.has).
- table_ops.c: `x.n_gaps > 0` made `>= 0` -> the same test, a names-only blob must give -1 (got 0).
- rows_foolish.h: cb_report_rank returning `i + 2` -> `history_pointers_carry_the_summary` (seat 0 rank 2 pinned) (unit_app's two-player rank check runs through the mem store's own rank).

## Queue batch: the history rows over a real replay (v1_http.c, table_ops.c, unit_v1.c)

A REAL BUG came out of the first run of these tests: history_fn and cb_table_snap_summary read the STORED extras (the encoded version-2 bytes) with replay_extras_unpack, which reads the decoder's ANSWER blob, so every stored blob was refused: no row ever had names or a duration. Both now read through cb_table_extras_read (replay_extras_decode with the seat and move counts, then unpack), the one reader.

- v1_http.c: the names read through the old replay_extras_unpack -> `history_rows_from_a_real_replay` hr->n_names == 2.
- table_ops.c: the duration read through the old replay_extras_unpack -> the same test (hr->duration_s == 0) and `a_finished_game_writes_a_report_and_ratings` (m.duration_s == 0).
- v1_http.c: no cut for a pointer without a summary -> `history_rows_from_a_real_replay` hr->rank == rank_of_fay.
- v1_http.c: the pre-summary rank not computed from the viewer's seat -> the same assertion.
- v1_http.c: /v1/replay/<id> id length capped at a game id's (path_id) -> `bots_board_history_replay` call(b_replay, s.id) == 200 (found by this test run: a history row's id, a uuid, was a 404).
- v1_http.c: `x.n_names == s->n_players` and `<= MAX_PLAYERS` -> deleted, not mutated: the decode reads exactly n_players names, so both were redundant guards (the mutant survived).
- smoke_matrix.c `account_deletion`: the list's names read through the old unpack -> `history_holds(&A, &name) == 1` (the positive control: the list shows E's name before the delete; after it, no history body names E).
- smoke.c: the history body holds no moves (a row has no moves field: the shape enforces it; the test pins that the first 16 bytes of the replay are not in the body) and a row's id opens the replay (a uuid) as the game id does.

## Queue batch: the store conformance suite (core/test/conformance/store.c, unit_conf_store_local.c, unit_conf_store_dynamo.c)

Cherry-picked from origin/stage8-owed-tests (2bf3960ce with f316ad639's Makefile line); the dynamo runner is on `make check-dynamo` outside the key capture (its keys are the suite's own).
- core/src/store/items.c: `n_cond > CB_ICOND_MAX` unchecked (the old cond[4] read past the array on n_cond 5) -> `four_clauses_all_must_hold` write_once == CB_E_INVALID (got -3).
- store_sqlite.c: cond_holds stops at the third clause -> `four_clauses_all_must_hold` "one failing clause of four refuses".
- store_sqlite.c: a keys-only query answers every attribute -> `query_the_table` it->n == 2 (got 4).
- store_dynamo.c: the batch-get key buffers 400 bytes (a 1024-byte pk dropped) -> `key_limits` b.calls == 1 (DynamoDB Local).
- store_dynamo.c: the key walk's buffers 400 bytes -> `key_limits` k.wanted == 1 (DynamoDB Local).

## Queue batch: jobs, schedules and the job pool (cherry-picked from origin/stage8-owed-tests: unit_jobs.c, unit_job_pool.c, unit_event_literal.c, unit_core.c)

- jobs.c: a job name allowing A-Z / the name max + 1 / an empty key allowed -> `names_and_keys` (name_bad == 0, !cb_job_name_ok(.., MAX + 1), !cb_job_key_ok(s, 0)).
- jobs.c: cb_job_start with no starter answering CB_E_INVALID instead of CB_E_STATE -> `job_start_checks_before_the_starter`.
- jobs.c: an unknown job answering CB_OK / the schedule total not summed -> `job_run_by_name` (== CB_E_NOT_FOUND), `schedule_run_by_name` (== 9).
- config.c: cb_config_scaled_ms rounding down -> `scaled_periods` (== 8572). The `bot_speedup > 0` variant SURVIVES, equivalent: a speedup of 1 divides by 1 either way and 0 is mapped to 1 in both.
- provider_local.c: the pending set never marking / unmarking after the run / no pool answering CB_OK -> `one_waiting_per_job_and_key`, `a_start_while_one_runs_queues_one_more`, `no_pool_is_a_state_error`.
- provider_local.c: no unmark when the pool refuses a submit -> SURVIVES, not reachable: cb_pool_submit refuses only while cb_pool_free is stopping the pool (a race with the caller), so no deterministic test can make it. cb_core_job replaced by cb_job_run in job_run -> SURVIVES, equivalent from outside (only a log line differs: cb_core_job turns a NOT_FOUND into a quiet success).
- jobs.c / aws_json.c: the job key and name caps + 1, the schedule name unchecked, the key unchecked, the closing quote unchecked, cb_event_job_payload unchecked -> `a_job_literal_at_the_edges`, `a_schedule_literal_at_the_edges`, `the_payload_is_what_the_decoder_reads`.
- core.c: a NOT_FOUND job left an error / every error swallowed / 5xx counted from 400 / the origin check dropped / the schedule entry ignoring its name -> `job_with_nothing_to_do_is_done`, `http_counts_requests_and_5xx`, `connect_checks_the_origin_before_the_token`.

## Queue batch: import keeps a session generation (rows_auth.c, unit_store.c import_never_lowers_a_session_generation)

- rows_auth.c: the import not reading the stored profile ("write session_gen 0 again") -> `import_never_lowers_a_session_generation` got.session_gen == 4 (a sign-out's generation lost).
- rows_auth.c: `>=` made `>` -> the same test, got.kept_session == "" (an equal generation must keep the stored kept session).
- rows_auth.c: the kept session not carried / the stored generation always winning / acct_writes not writing session_gen -> the same test (got.kept_session, got.session_gen == 9, got.session_gen == 3).
- sigv4.c: the key hashed from 64 bytes up (`>=`) -> `hmac_long_key_boundaries` sig == want (a 64-byte key is used as is); hashed from 66 up -> the test crashes (a 65-byte key overruns the 64-byte block: killed by the trap).

## Queue batch: the viewer address (net/viewer_addr.c, unit_viewer_addr.c, fz_viewer_addr.c, fz_viewer_key.c)

- viewer_addr.c: the port top 65536 / the port low bound 0 / a port of more than 5 digits allowed / a bracket holding IPv4 / IPv6 refused / the bracket needing no colon after it / the first colon splitting the port / the output not cleared on entry -> `unit_viewer_addr` (what_it_refuses `!ok`, what_it_takes `ok`, `out[0] == 0`).
- viewer_addr.c: three guards DELETED because their mutants survived (each was redundant with the next check): `close == s + 1` (an empty bracket: inet_pton refuses ""), `close + 1 >= s + n` (close[1] is the NUL of the string), `pn == 0` (num_parse refuses an empty port), and the final `out[0] = 0` (the entry clears it).
- viewer_addr.c: the 63-byte cap is unobservable from outside (no valid address is longer than 51 bytes; it only sizes the local buffer): not mutation-checkable.
- fz_viewer_addr: the port top 65536 -> the corpus seed port-65536 aborts (FZ_CHECK port_ok).
- fz_viewer_key: the origin-secret test dropped from cb_viewer_key -> the seed serve-no-secret aborts; X-Forwarded-For read as a fallback -> the seed xff-only aborts. 20 s of libFuzzer on each target found nothing.

## Queue batch: the read share (store_dynamo.c cb_store_dynamo_read_share, unit_dynamo.c flow_bulk_read_share)

- store_dynamo.c: the share not applied to the rate -> `flow_bulk_read_share` fk_n == 1 (the fourth 1-unit read waits 200 ms at 2.5 RCU/s).
- store_dynamo.c: a share past 1 allowed / a share of 0 allowed / allowed outside bulk mode -> the same test's CB_E_INVALID assertions.
- store_dynamo.c: the explicit clamp of the balance to the new rate DELETED, not mutated: its mutant survived because the pacing's own refill caps the balance at the rate before every call.

## Queue batch: cbase-export (foolish/server/migrate/export.c [history: not in cbase], foolish/server/test/unit_export.c [history: not in cbase] on `make check-dynamo`)

A REAL BUG came out of the first run: a file made new by the export is opened with the schema's 49 bots, so the "already holds items" refusal fired on every new file (exit 2 at the first run), and a bot the table did not have would have been left in the file as an EXTRA. A file absent or empty before the run is now cleared of its seed first; a file that held something before is still refused without --into-existing.
The test is a 1051-item table (all five attribute kinds, the index keys, the TTL pair, a 1024-byte pk, a 300 KB item, the schema's bots), run through the real build/cbase-export, every item read back out of the SQLite file and compared attribute by attribute with the table's. The table is made on demand (the export paces itself to a provisioned table's reads, 5 RCU/s here: four minutes for the same run).

- export.c: put without the index attributes -> `the_export_end_to_end` r.code == 0 and the per-item comparison.
- export.c: a value dropped on put (the BOOL attribute) -> the same assertions (the read-back compare reports it: exit 1).
- export.c: the verify pass without the sort -> r.code == 0 and "0 missing, 0 extra" (false MISSING/EXTRA).
- export.c: the verify pass skipping the EXTRA side -> r.code == 1 and "EXTRA in the file:     EXP#EXTRA / X".
- export.c: a non-empty file accepted without --into-existing -> r.code == 2 and "already holds".
- export.c: --rate range (0 to 1000) -> the usage assertions for 0, 101, x and -5 (on a path that does not exist: a first draft used the existing file, whose refusal also exits 2, and the mutant survived).
- export.c: the new file's seed not cleared -> the third export (a bot retired from the table) r.code == 0 and "0 missing, 0 extra".
- export.c: same_in_file always true -> SURVIVES alone: it is observable only with a store that stores wrong, and the put-side mutants above are caught by the per-item comparison and by exit codes before it matters.
- Not tested: a key vanishing between the scan and the read (it needs a delete between two calls inside one process): the code counts it ("keys were gone"), unexercised.

## Metrics registry (2026-10-22, unit_metrics.c, fz_metrics.c)

The registry (metrics.h: an app's static table of named metrics, the fixed-layout report, GET /metrics) over the machinery two apps had each written for themselves, now shared/c's stats/hist.h and proc.h (their mutations are in shared/c/MUTATION_CHECKS.md).
Each line: file, mutation, the assertion that went red. The test binary was deleted along with the object before each build: make 3.81 with `.SECONDARY` does not relink a program whose intermediate object is merely missing, and a first run of this loop reported the previous mutation's result for every one after the first.

- metrics.c: the kind check in `of` dropped -> `registry_updates` cb_metrics_get(m, M_TILES) == 7 (an observe on a counter clobbers it).
- metrics.c: a name may hold upper case -> `registry_refusals` cb_metrics_new(bad_name, 1, &m) == CB_E_INVALID.
- metrics.c: n_platform written as 0 -> `registry_report` h.n_platform == CB_METRICS_N_PLATFORM.
- metrics.c: p99 column filled from p90 -> `registry_report` r->p99 == 96.
- metrics.c: the route registered with no registry -> `metrics_route` r.status == 404.
- metrics.c: a short cap not refused -> `registry_report` cb_metrics_report(m, NULL, 7000, buf, need_app - 1) == 0.
- metrics.c: errors_5xx row written as 0 -> `registry_report` row_at(buf, 1)->total == 5.
- metrics.c (2026-12-02, GET /metrics behind the console's token): the `cb_admin_authorized` line in `h_metrics` deleted -> `metrics_route` metrics_get(&ctx, "Bearer " METRICS_ADMIN, &r) == 404 (no token set), metrics_get(&ctx, NULL, &r) == 401, the wrong-bearer and Basic 401s, and the no-report checks; over the wire, unit_serve_surface.c `metrics_answers_only_the_admin_token` cb_starts_with(..., "HTTP/1.1 401 ") and !strstr(..., "application/octet-stream") for each of the three refused requests.
- fz_metrics.c found two defects before any mutation was tried (both above, both kept as repro seeds): 4 M runs clean after the fixes.

## The client (2026-10-22)

cbase/client/test/mutate.sh runs every mutant in cbase/client/test/mutants.py and fails when one survives; these are its results.
The C mutants run unit_client with the object deleted first; the TS mutants run the shim's node tests against the copy they import.
The fuzz target was checked by hand: a push span one byte long made the corpus replay fail its span check (fz_client.c).

- client.c: jitter: no randomness -> `reconnect_is_decorrelated_jitter`.
- client.c: jitter: no floor -> `reconnect_is_decorrelated_jitter`.
- client.c: READY keeps the last wait -> `reconnect_is_decorrelated_jitter`.
- client.c: ping one ms late -> `ping_then_half_open`.
- client.c: no half-open close -> `ping_then_half_open`.
- client.c: a frame does not clear the probe -> `ping_then_half_open`.
- client.c: refusal backoff does not double -> `sub_refused_backs_off`.
- client.c: unanswered SUB never asked again -> `unanswered_sub_is_asked_again`.
- client.c: holds not counted -> `counted_holds`.
- client.c: no roll -> `a_refresh_rolls_the_socket`.
- client.c: roll ignores socket calls -> `a_roll_waits_for_socket_calls`.
- client.c: roll close backs off -> `a_refresh_rolls_the_socket`.
- client.c: forced refresh not rate-limited -> `a_refused_hello_forces_one_refresh`.
- client.c: a used refresh does not sign out -> `a_dead_refresh_signs_out`.
- client.c: a failed refresh goes again at once -> `a_failing_refresh_backs_off`.
- client.c: calls never ride the socket -> `a_roll_waits_for_socket_calls`.
- client.c: a lost read is not sent again -> `a_socket_loss`.
- client.c: one try more -> `anonymous_reads_go_by_http`.
- client.c: no socket-call timeout -> `an_unanswered_socket_call`.
- client.c: busy waits do not double (HTTP) -> `a_busy_read_goes_again`.
- client.c: no 401 refresh -> `a_401_refreshes_and_goes_once_more`.
- client.c: sign-out keeps the session on a refusal -> `sign_in_then_out`.
- client.c: a session a byte over is taken -> `the_session_blob`.
- client.c: HELLO with a stale token -> `hello_waits_for_the_refresh`.
- client.c: HELLO waits forever -> `hello_unanswered_is_closed`.
- client.c: arena offsets not moved -> `the_arena_keeps_each_call_whole`.
- client.c: due_ms forgets the PING -> `ping_then_half_open`.
- client.c: push span short -> `pushes_and_garbage`.
- client.c: no bearer over HTTP -> `a_401_refreshes_and_goes_once_more`.
- client.c: refresh not first -> `hello_waits_for_the_refresh`.
- client.c: anonymous socket last hold keeps it -> `anonymous_hello_then_sub`.
- client.c: reply span off by one -> `calls_ride_the_socket`.
- client.c: a dead refresh keeps waiting calls -> `a_dead_refresh_signs_out`.
- client.c: second READY accepted -> `pushes_and_garbage`.
- socket.ts: scheme always ws -> `a dropped socket reopens after the jittered wait and holds its rooms again`.
- socket.ts: reopen at once -> `a dropped socket reopens after the jittered wait and holds its rooms again`.
- socket.ts: push bytes cut -> `anonymous: /ws/public, an empty HELLO, the SUB after READY, then pushes`.
- socket.ts: no refusal body handed in -> `an anonymous read goes over HTTP; a busy one goes again; a refusal is a CbError`.
- socket.ts: frames not sent -> `anonymous: /ws/public, an empty HELLO, the SUB after READY, then pushes`.
- socket.ts: no close on -1 -> `anonymous: /ws/public, an empty HELLO, the SUB after READY, then pushes`.

## Sign in with Apple (2026-10-24)

Every test of the platform's sessions and of Sign in with Apple was mutation-checked: the code broken one way at a time, the test run, the code restored.
A mutant counts as killed when a check of the test fails, or the sanitizers stop it; the harness waits a whole second between writes, since make compares seconds, and refuses a run whose binary did not change.
- `core/src/auth/auth_http.c`, `auth_wire.c`, `net/refuse.c` (unit_auth_http, the auth_diff transcript): 25 mutants, all killed; the read bound of a str8 by ASan.
- `core/src/auth/oidc.c` (unit_oidc): 61 mutants, all killed or a compile error of a helper left unused; the checks two tests proved redundant were removed, so each rule has one owner.
- `core/src/auth/auth.c`, the OIDC rules (unit_oidc): 22 mutants, all killed, the races with a store that hides a row.
- `providers/local/src/store/store_sqlite.c`, identities and claims (unit_store): 7, all killed.
- `core/fuzz/fz_auth_wire.c`, `fz_oidc.c`: a decoder that skips the whole-body check, and a claims reader that takes an empty subject, each found by the fuzzer.
- `client/src/client.c`, `cbc_oidc_*` and `cbc_pkce` (unit_client): 25, all killed (one by the arena bound crashing the test).
- `client/ts/socket.ts`, `oidcBegin` and `oidcSignIn` (socket.test.ts): 7, all killed.

## Guessed game ids (2026-10-27)

The id-miss rule (`foolish/server/src/app/misses.h [history: not in cbase]`, `CB_LIMIT_ID_MISS_IP`) and the socket's viewer address, one mutant at a time, each run after a whole second so make rebuilt it; all 23 killed, each by the assertion named.
- rate_limits.c: the rule's burst 30 made 31 -> `id_misses_are_peeked_then_taken` burst == 30; smoke `guessed_ids_are_limited_per_address` the 31st miss == 429.
- rate_limits.c: an allowed peek reports a retry -> `id_misses_are_peeked_then_taken` retry == 0.
- config.c: BUMP_USER and ID_MISS_IP names swapped -> `id_miss_burst_is_a_setting` the name in its kind's slot.
- rate_limits.c: cb_limits_configure skips the last settable rule -> `id_miss_burst_is_a_setting` burst == 3.
- rate_limits.c: cb_limit_hash is the unkeyed FNV-1a again -> `chosen_collisions_do_not_evict` the eight old-colliding keys not all inside the victim's window, and the victim still refused after them (both under the real key and the fixed one); `fixed_key_is_deterministic` the siphash24 construction.
- rate_limits.c: take_or_peek hashes with FNV while cb_limit_hash stays SipHash (two hash functions) -> `chosen_collisions_do_not_evict` victim_still_refused, under both keys.
- rate_limits.c: the kind dropped from the SipHash key -> `fixed_key_is_deterministic` the cb_limit_hash == siphash24(k0 ^ (kind+1), ...) pin, and the different-kinds-differ check.
- siphash.h: the first round's rotation 13 made 14 -> siphash_test every vector (64 of 64).
- siphash.h: the finalization constant 0xff made 0xfe -> siphash_test every vector (64 of 64).
- siphash.h: the length byte shifted 55 instead of 56 -> siphash_test the vectors of length 1 and more (63 of 64).
- misses.c: a miss takes nothing (peeks) -> unit_v1 `guessed_game_ids_are_limited` miss(how, b) == 429; smoke the 31st miss == 429.
- misses.c: a limited address may always look -> unit_v1 a stranger's game == 429; smoke the same.
- v1_http.c view_of: no look before the spectators' read -> a stranger's game == 429.
- v1_http.c view_of: a missing game is free -> miss(how, b) == 429.
- v1_http.c view_of: a spectator's read costs -> spectating a given id 60 times == 200.
- v1_http.c lookup_game: a bad shape is free -> miss(how, b) == 429.
- v1_http.c h_replay: a bad shape is free; a missing replay is free -> miss(how, b) == 429 (each).
- functions_http.c h_meta: a bad shape is free; a missing game is free; a refused join is free; an ask not seated is free -> miss(how, b) == 429 (each).
- functions_http.c h_meta: a limited address may join -> ask_at(ASK_JOIN, a stranger's game) == 429.
- functions_http.c h_action: a bad shape is free; a missing game is free -> miss(how, b) == 429; a move not seated is free -> move_at(a stranger's game) == 429.
- rt_local.c run_req: every REQ's peer "ws" again -> `a_req_is_limited_under_its_sockets_address` body == "127.0.0.1".
- server.c: the upgrade keeps no viewer -> the same; keeps the socket peer instead of the edge's address -> body == "203.0.113.9".
- auth_http.c within(): the wall clock instead of cb_auth_now -> `rate_limited_account_routes` BAD_LOGIN a window/burst later.

## A ratings read answers every acknowledged rated end (2026-10-28: journal.c ratings_settle, unit_journal, smoke)

- journal.c ratings_settle: no flush (the read goes straight to the tables) -> `a_ratings_read_answers_every_acknowledged_rated_end` top_a == the owner's rating (got -1: not on the board yet) and got[i] == owner[i] (got 1000).
- journal.c j_ratings_top: the leaderboard read skips the settle -> the same, top_a == the owner's rating.
- journal.c flusher: a 200 ms sleep before each flush pass (the CI coverage race made certain), without the rule -> smoke `a_rematch_rates_its_own_game` board[g + 1][s] == board[g][s] + stamp[g].delta[s]; with the rule the scenario passes three times in a row.
- table.c: 564f70c40's kernel fix undone (table_continue keeps the stamp, table_stamp judges the board) -> smoke `a_rematch_rates_its_own_game` stamp[g].before[s] == board[g][s] (got 1000, want 995) and stamp[g].delta[s] == want[s].

## An admin's write is backed up (2026-10-28: store_sqlite.c changed, unit_backup)

- store_sqlite.c sq_admin_query: a write statement moves no change count (main before the fix) -> `an_admin_write_is_backed_up` cb_backup_once(b) == 1 after the UPDATE (got 0), g_puts == 2 and the bucket's copy holds n = 7.
- store_sqlite.c sq_admin_query: every statement counts, reads too -> `an_admin_write_is_backed_up` cb_backup_once(b) == 0 after the two SELECTs (got 1).

## HTTP/2 and gRPC (2026-11-08: grpc.c, h2.c, h2_session.c's open gate, the fuzzers, the module checks)

unit_hpack and unit_h2_session were mutation-checked when they were written (81c64811, 712a745e).
These are the records of what came after.

grpc.c, against unit_grpc (52 mutants: 48 killed, 2 that do not compile, 1 equivalent and gone, 1 survivor; then the always-two-piece body cut to one, killed):
- cb_grpc_reply_init: code 0, not -1 -> `echo` fresh.code == -1.
- cb_grpc_timeout: ms < 0 floor, seconds truncated, hours truncated, `<` for `<=` at each unit, no 8-digit hour cap -> `timeout_units` b == cases[i].want.
- cb_grpc_unframe: a 4-byte prefix taken -> `unframe` cut prefix == CB_E_INVALID; only flag bit 0 tested -> the reserved bit == CB_E_INVALID; the length checked against the prefix's bytes too -> cut message == CB_E_INVALID; a second message taken -> two == CB_E_INVALID; the top length byte shifted 16 -> top == CB_E_INVALID; the low byte shifted 9 -> big == CB_OK; *has true on no message -> !has.
- percent-decode: a-f off by one, A-F dropped, `i + 2 <= n` or `i + 1 < n`, i += 1, hi << 3 -> `percent` (the "%4" of a cut length, the decoded strings).
- the trailers-then-headers lookup, either half dropped -> `fail` (trailers-only) and `echo` (trailers).
- the metadata cap off by one, a negative count let through -> `meta` == CB_E_INVALID; the copy of the metadata dropped -> `meta` the server's echo.
- the 4 GB request check dropped -> `raw` (a crash reading 4 GB from ""), the default grpc-timeout lost -> `meta` "|10000m|indexed", te "trailerz" -> `echo` (the session refuses it).
- the request prefix's length bytes (>> 8, >> 16, the low byte) -> `echo` r.code == CB_GRPC_OK (lib_h2_srv checks the prefix); the body sent as one piece -> `echo`.
- max_reply without its 5 prefix bytes -> `not_grpc` the 8-byte echo == CB_OK.
- http_status not set -> `echo`; not-gRPC code 0 -> `not_grpc` r.code == -1.
- the status parse: empty allowed, four digits allowed, either digit bound dropped, code * 16, code not stored -> `raw` and `echo`.
- grpc-message not decoded, its NUL counted -> `fail`, `echo`; bad base64 details taken, details length not set -> `raw`, `fail`.
- a gRPC status on an HTTP error read as messages -> `raw` the 503; OK without a message taken -> `raw`; an error's message handed back -> `raw` !r.has_msg.
- Survives: cb_grpc_reply_free not freeing the details. A leak, which only LeakSanitizer (Linux) sees; macOS has none.
- Equivalent, and gone: the body's piece count `req_len ? 2 : 1` (the session skips an empty piece), now always 2.

h2.c, against unit_h2 (32 mutants: 27 killed, 2 gone with the checks they mutated, 3 argued):
- the retry without "unprocessed" -> `failures` the reset is sent once; without "attempt == 0" -> `failures` /refuse == CB_E_IO; never -> `failures` refuse-once sent twice; unprocessed answered as OK -> `failures` /refuse == CB_E_IO.
- the response not reset before a retry -> `failures` refuse-after-headers r.n_headers == 1.
- no cancel on the deadline -> `failures` (the server's RST_STREAM count, and a crash on the dead call's record).
- the body cap `>=` -> `big_bodies` /big/100 under 100 == CB_OK; no default cap, a 4 MB default -> `echo_both_ways`, `big_bodies`; TOO_BIG not reported -> `big_bodies` r.why.
- why_of: GOAWAY or RESET reported as PROTOCOL -> `failures` /goaway, /reset.
- idle close never, the idle clock never restarted, restarted every turn, no default -> `idle_close` dials, `echo_both_ways` dials == 1.
- the drained connection never exits -> `idle_close` h2srv_closes == 1.
- no host binding -> `refusals` 127.0.0.1 == CB_E_IO; ALPN not required -> `refusals` the http/1.1 server; ALPN offering http/1.1 too -> `echo_both_ways` offer == "\x02h2".
- the connect deadline not clamped to the call's -> `refusals` the silent TLS peer ends within 2.5 s; its why always TLS -> `refusals` r.why == CB_H2_WHY_TIMEOUT; a refused dial reported as a timeout -> `refusals` CB_H2_WHY_CONNECT.
- no close on a closing channel, no wake-up in on_end -> hung (killed at 150 s).
- trailers not counted -> `echo_both_ways` the trailer; conn_fail not idempotent -> `free_under_call` c.why == CB_H2_WHY_CLOSED.
- Gone: the timeout test's "&& !k.done" (a false wait_until never released the lock), the status parse's "vl == 3" (the session passes :status only as three digits).
- Argued: the retry's "left_ms(deadline)" is reached only in a scheduling race (the answer lands as the deadline passes), and then the second attempt ends at once on the passed deadline. get_conn's accepting test is covered by submit's CB_E_STATE fallback by design (the comment there says which vector each covers). That fallback's "attempt--" matters only when a connection runs out of stream ids, which a test cannot reach in reasonable time.

h2_session.c's open gate (may_open), against unit_h2_session and unit_h2:
- got_settings dropped -> `response` no HEADERS before the server's SETTINGS, and unit_h2 `concurrency` h2srv_max_open <= 4.
- the stream limit `<=` -> `concurrency` the HEADERS count.
- Gone: the goaway_recv and goaway_sent tests, which a GOAWAY's draining of the wait list made unreachable.

The fuzzers, against their checked-in corpora (core/fuzz/corpus/hpack, h2_session):
- hpack.c: the encoder writes a never-indexed field as a plain literal, or as a static index -> fz_hpack's round trip (the never-indexed seeds).
- hpack.c: the decoder reports never-indexed as false -> survives fz_hpack (decoder and round trip agree with each other); unit_hpack's field text ("name:! value") is what holds it.
- h2_session.c: recv answers CB_OK on a dead session, fail() does not mark it dead, a waiting stream's on_end called twice -> fz_h2_session's invariants.

The module checks:
- make h2-alacarte: grpc.c calling a provider function -> the link fails; a module object on the forbidden list -> check.sh names the shared symbols.
- make h2-interop: the decoder's dynamic table index off by one, the Huffman flag ignored -> the first echo fails.

## One random source per kind (2026-11-08: oidc.c's nonce, unit_random_gate)

- oidc.c: cb_oidc_seal's nonce drawn with RAND_bytes again, as before the fix -> `every_draw_has_one_owner` violations == 0 (core/src/auth/oidc.c:569: RAND_bytes).
- unit_random_gate.c: a device in a literal not reported -> `the_scanner_sees_each_kind` "/dev/urandom" and "/dev/random" == 1.
- unit_random_gate.c: a name's home ignored, so every RAND_bytes and getentropy is allowed -> `the_scanner_sees_each_kind` planted RAND_bytes == 1, getentropy == 3 in the planted line, RAND_bytes in the client host == 1.

## The release number (2026-11-08: VERSION, ctx.h CB_VERSION, unit_version, ci.yml's version job)

- VERSION: 0.1.2 with CB_VERSION at 0.1.1 -> `cb_version_is_the_version_file` CB_VERSION == v.
- VERSION: "v0.1.1" (the tag's spelling) -> `cb_version_is_the_version_file` shape && dots == 2.
- ci.yml version job's script: TAG=v0.1.0 against VERSION 0.1.1 -> exit 1, "tag v0.1.0, but VERSION says v0.1.1".

## A product's HTTP surface (amgi-http)

unit_serve_surface runs under a real `cbase serve` and compares whole responses byte for byte; unit_http, unit_admin_edges and unit_https cover the rest.

- http.c: a 304 keeps Content-Length -> `answers_any_status_type_body_and_headers` the 304's wire bytes.
- http.c: the 307 reason dropped -> the same test's 307 wire bytes.
- http.c: a header line ended with a bare LF -> every answer's wire bytes.
- http.c: the response body written one byte short -> every answer's wire bytes.
- http.c: the parsed request body one byte short, or one byte late -> `gets_the_raw_body_and_its_type` the echoed body.
- http.c: header lookup case-sensitive -> `reads_request_headers_by_name_in_any_case` the five values.
- http.c: a header value's leading blanks kept -> the same test's token line, and `gets_the_raw_body_and_its_type` (its Content-Type).
- http.h: CB_HTTP_MAX_HEAD at 8192 -> the same test, the 11 KB head refused.
- router.c: cb_router_not_allowed without Allow -> `unknown_path_404_wrong_method_405_with_allow` every 405's wire bytes.
- router.c: HEAD not implied by GET -> `allow_lists` the lists with GET.
- router.c: a method listed twice -> `allow_lists` "/a/new" (PURGE twice).
- router.c: a list not cut at cap -> `allow_lists` the cut at 16 bytes.
- admin.c: the console's 405 without Allow -> `malformed_asks` g_allow == "GET".
- https.c: every plain call on the store's row -> `plain_binary_both_ways_with_its_headers` tally.other.calls == 2.
- https.c: timeout_ms ignored (10 s) -> `plain_timeouts_short_and_long` the 1.5 s bound; capped at 1.6 s -> its 30 s call.
- https.c: the caller's header lines dropped, the body one byte short -> `plain_binary_both_ways_with_its_headers` the request as sent.
- https.c: no connection pooled -> the same test's accepts == 1.
- https.c: no retry on a reused connection the peer closed -> `plain_peer_that_closes` every call.

## Answering with files, and the Host allow-list (amgi-serve, 2026-11-08)

All in example/test/unit_web.c, over a real `cbase serve`.

- server.c: `g_req.stream_ok` left false (the file read whole into memory) -> `streams_large_files_and_head` grew < BIG_SIZE / 2 (macOS, and on Linux in CI: ubuntu, coverage, ASan).
- server.c: no pipelined parse held behind a file body -> `streams_large_files_and_head` read_response == 0 and the big file byte-equal.
- server.c: pread from offset 0 every chunk -> `streams_large_files_and_head` app.wasm and big.bin byte-equal.
- server.c: a file body sent whatever the status -> `streams_large_files_and_head` the request after the 304 answers 200.
- http.c: Content-Length from body.len, not file_len -> `single_page_routes` content-length == "34" and the body.
- http.c: a file answer's Content-Length on a 304 -> `streams_large_files_and_head` content-length == "".
- files.c: ".." allowed as a name -> `refuses_every_way_out` got == status, and `reads_whole_off_serve` cb_path_join == CB_E_INVALID.
- files.c: '/' allowed in a name -> `refuses_every_way_out` (sub%2finner.js) got == status.
- files.c: control bytes allowed (so "%00" too) -> `refuses_every_way_out` got == status, `reads_whole_off_serve` CB_E_INVALID.
- files.c: anything resolved counts as inside the directory -> `refuses_every_way_out` got == status and no "SECRET" in the body.
- files.c: a trailing '/' after a file accepted -> `refuses_every_way_out` (/assets/app.js/) got == status.
- files.c: a directory answered as a file -> `refuses_every_way_out` and `reads_whole_off_serve` cb_send_file(dir) == 404.
- files.c: a HEAD's descriptor kept, so serve sends the file -> `streams_large_files_and_head` the HEAD after it parses.
- files.c: extensions compared with case -> `serves_content_types` LOGO.PNG type, `reads_whole_off_serve` a/b.WASM.
- files.c: the app's table not read first -> `serves_content_types` deck.pack and notes.txt types.
- files.c: Cache-Control never set -> `serves_content_types` cache-control == "no-store".
- files.c: cb_serve_dir's GET/HEAD rule dropped -> `refuses_every_way_out` PUT /any/app.js == 405 with Allow.
- handler.c: the Host refusal never applied -> `holds_requests_to_the_host_list` every 403 and 400.
- router.c: a second Host ignored -> `holds_requests_to_the_host_list` two Hosts == 400.
- router.c: a bare entry at port 80, not the bound port -> `holds_requests_to_the_host_list` the listed hosts == 200.
- router.c: hosts compared with case -> `holds_requests_to_the_host_list` LocalHost:<port> == 200.
- router.c: any port accepted -> `holds_requests_to_the_host_list` 127.0.0.1:<port+1> == 403.
- router.c: a Host with no port read as the bound port -> `holds_requests_to_the_host_list` "127.0.0.1" == 403.
- router.c: no Host let through -> `holds_requests_to_the_host_list` no Host == 400, HTTP/1.0 == 400.
- router.c: '@' allowed in a host -> `holds_requests_to_the_host_list` user@127.0.0.1 == 400.
- boot.c: the list's boot check dropped -> `holds_requests_to_the_host_list` a bad entry starts and is never refused.

## What the HTTP clients send twice (safe-writes)

unit_https, over plain HTTP and TLS: a peer answers a first request on a kept-alive connection, then reads the second and closes (or resets) without answering.
The idle-close check before reuse now carries `plain_peer_that_closes` and `dead_idle_connection_retried` "close": a POST there is no longer resent, so it must never be written into a connection already closed.

- https.c: every method resendable (the old retry restored) -> `writes_are_never_resent` the peer read the POST twice, and it answered CB_OK.
- https.c: CB_HTTP_RETRY_IDEMPOTENT ignored -> `writes_are_never_resent` the vouched-for POST answered CB_E_IO, the peer read it once.
- https.c: no liveness check before reuse -> `plain_peer_that_closes` the bridge POST after an idle close answered CB_E_IO.
- https.c: a read timeout reported as a reset -> `failures_say_which` fail == "timeout" and its why.
- https.c: a refused connect reported as a timeout -> `failures_say_which` fail == "connect", plain and TLS.

## The platform's routes, the app's to declare (safe-writes)

unit_storeless, under a real serve with CBASE_ADMIN_TOKEN set: the "bare" app declares none of them and has its own /ready.

- handler.c: /health registered whatever the app says -> `declares_no_platform_routes` /health == 404.
- handler.c: the console registered whatever the app says -> `declares_no_platform_routes` /admin, /admin/api/overview, /admin/api/x == 404.
- handler.c: /ready registered whatever the app says -> `declares_no_platform_routes` the app's own /ready conflicts, and the boot fails.
- example_app.c: health_route left false -> `serves_with_no_store` /health == 200.

## The account routes, the app's to declare (auth-opt-in)

unit_storeless under a real serve, and smoke_example against build/cbase.

- handler.c: the auth routes registered whatever the app says -> `declares_no_platform_routes` every /v1/auth/* == 404, and `serves_with_no_store` signup == 404.
- boot.c: a storeless app declaring auth_routes not refused -> `refused_in_boot` the "auth routes" case boots, its sentence missing.
- example_app.c: auth_routes left false -> `smoke_example` refresh == 400, signup and signin == 503 (each 404).

## A FIFO is no file (fifo-fix)

unit_web `a_fifo_is_no_file`, over a real serve with its one request worker: a FIFO in the served directory, asked for through cb_serve_dir and through cb_path_join + cb_send_file.

- files.c: open() without O_NONBLOCK (the code before the fix) -> each FIFO request rc == 0 and status == 404 (no answer in 3 s), then the next file's 200 (the one worker held in open()), then stop(SIGTERM) == 0.

## smoke_boot holds for a storeless product (fifo-fix)

smoke_boot built in example/storeless (make storeless-smoke) and in cbase's own build (the example, which keeps a store).

- smoke_boot.c: g_storeless forced false for the storeless app (the smoke before the fix) -> 16 of 29 checks fail: `cbase_refuses` no CBASE_JWT_SECRET, no CBASE_PUBLIC_URL, store sqlite and the busy port, `the_cpu_knob_boots_or_refuses` listening on (twice), `the_startup_line_names_the_port` its line (both rounds).
- smoke_boot.c: store_env passing CBASE_STORE through -> 13 checks fail: every boot refused with "names a store".

## smoke_boot holds for any product's serve defaults (smoke-any-product)

smoke_boot built in example/storeless (make storeless-smoke: storeless, log_level "warn", no platform routes, a Host allow-list, as amgi ships) and in cbase's own build (the example, which keeps a store and declares /health).

- smoke_boot.c: spawn without CBASE_LOG_LEVEL=info (the smoke before the fix) -> `the_cpu_knob_boots_or_refuses` the CPU knob lines and listening on (both boots), `the_startup_line_names_the_port` listening on and its port (both rounds) never said.
- smoke_boot.c: GET /health wanted 200 whatever the app declares (the smoke before the fix) -> `the_startup_line_names_the_port` got 404, want 200, and no "ok cbase" body (both rounds).
- smoke_boot.c: Host "x" sent whatever the allow-list (the smoke before the fix) -> `the_startup_line_names_the_port` got 403 "host not allowed", want 404 "not found" (both rounds).
- smoke_boot.c: probe_host sending a bare entry without the bound port -> the same 403 (a Host with no port is port 80).

## CBASE_ENV_FILE reads an unquoted value's inline comment as Node does (fifo-fix)

- env_file.c: the comment never cut -> `inline_comments` EF_A == "abc", EF_D == "abc" (tab), EF_E == "a b".
- env_file.c: any '#' starts a comment, blank before it or not -> `inline_comments` EF_B == "abc#x" and `values_as_written` EF_E == "a#not-a-comment=b".
- env_file.c: the blanks before the '#' kept -> `inline_comments` EF_A, EF_D and EF_E.
- env_file.c: a tab not a blank -> `inline_comments` EF_D and EF_E, and the tab-only line and tab-after-'=' cases elsewhere.

## The auth rows' contract and the admin console over SQLite (test-debt-security)

The two fixes were first seen red as found: unit_auth_sqlite `a_session_past_its_end_stays_over` and conformance/auth `refresh_is_taken_once` and `refresh_expiry` failed at the test commit, and conformance/auth `import_rules` failed on DynamoDB Local in CI (check-dynamo, run 42534520765) before the import fix.

- store_sqlite.c: the take's TTL stamped on every take (`expires_at = ?3`) -> conformance/auth `refresh_is_taken_once` expires_at == t0 + 10 + SPENT, and `refresh_expiry` take at t0 + SPENT == CB_E_NOT_FOUND (unit_conf_auth_local).
- store_sqlite.c: the take's past-its-time check dropped -> conformance/auth `refresh_expiry` take(old) == CB_E_NOT_FOUND, and unit_auth_sqlite `a_session_past_its_end_stays_over` refresh == 400 with CBW_ACCOUNT_E_BAD_REFRESH and !refresh.
- rows_auth.c: the first take's expiry condition dropped (`n_cond = 2`) -> unit_dynamo_ops `refresh_take_once` the request lacks what the script expects, and the `:c2` value.
- aws_json.c: CB_C_ABSENT_OR_GT spelled `<` -> unit_dynamo_ops `refresh_take_once` the request lacks what the script expects.
- rows_auth.c: the import's EMAIL# put unconditional -> unit_dynamo_ops `users_import` the request lacks what the script expects.
- rows_auth.c: a changed email's old EMAIL# item kept -> unit_dynamo_ops `users_import` the delete of "EMAIL#ann@x.io".
- rows_auth.c: the import's uuid check dropped -> unit_dynamo_ops `users_import` user_import(bad) == CB_E_INVALID, and a request past the script.
- admin.c: const_eq always true -> unit_admin_sqlite `the_gate` "Bearer wrong" == 401 and !says("users"), and `logs_tail_the_consoles_warnings` the one warn entry.
- admin.c: console_on always true -> `the_gate` users == 404 and the page == 404 with no token.
- store_sqlite.c: is_table always yes -> `browse_pages_a_table` c=nope == 400 and the quoted name == 400, and `a_write_needs_the_word_and_a_text_prefix_matches` c=notes == 400.
- store_sqlite.c: bind_blob_value without the uuid bind -> `browse_pages_a_table` id=<uuid text> rows == 1.
- store_sqlite.c: bind_blob_value without the hex bind -> `browse_pages_a_table` id=<32 hex> rows == 1.
- store_sqlite.c: a blob prefix's dashes kept -> `browse_pages_a_table` prefix=0C0D0000-00 rows == 1.
- store_sqlite.c: browse offset ignored -> `browse_pages_a_table` cursor=2 rows == 1, next == "" and an unseen row.
- store_sqlite.c: browse next cursor never set -> `browse_pages_a_table` next == "2".
- store_sqlite.c: a TEXT prefix compared one character longer -> `a_write_needs_the_word_and_a_text_prefix_matches` prefix=ab rows == 2.
- store_sqlite.c: users search ignored -> `users_and_their_delete` search=ben rows == 1.
- admin.c: delete_account skipped -> `users_and_their_delete` g_deleted == 1 and user_get == CB_E_NOT_FOUND.
- admin.c: the collections walk stops after one -> `collections_are_the_tables` n >= 5, users and sessions.
- admin.c: the write word ignored -> `a_write_needs_the_word_and_a_text_prefix_matches` CREATE without it == 403.
- admin.c: the backup's VACUUM INTO sent as a read -> `a_backup_is_a_file_beside_the_database` POST backups == 200 and the copy's account.
- admin.c: the logs level ignored -> `logs_tail_the_consoles_warnings` level=error does not say the warning.

## One C scanner for the source gates (small-debts)

core/test/lib_cscan.c is the lexer and the walk the four source gates share; each mutation was rebuilt and all four gates run.

- lib_cscan.c: `//` comments not skipped -> `unit_random_gate` and `unit_num_gate` `the_scanner_sees_each_kind` (the planted comment == 0), `unit_json_gate` the same test (the planted "code in a comment" == 0) and `only_json_surface_speaks_json` violations == 0.
- lib_cscan.c: `/* */` comments not skipped -> the same three planted assertions.
- lib_cscan.c: string and character literals lexed as code -> `unit_random_gate` the planted "/dev/urandom" == 1 and "rand and random" == 0, `unit_num_gate` "strtol and atoi" == 0, `unit_json_gate` every planted key, macro and XML literal.
- lib_cscan.c: `#include` lines lexed as code -> `unit_random_gate` the planted includes == 0, `unit_json_gate` the planted util/json.h includes == 1.
- lib_cscan.c: the walk enters no directory -> `g_files` floor in all four gates (`unit_name_gate` also stale == 0).

## The server's own peak on macOS too (small-debts)

unit_web `streams_large_files_and_head` measured macOS's growth as the largest child's whole maxrss, which under ASan (its runtime and shadow) came to 27 MB, past the 20 MB bound, so `make check-asan` failed on macOS.
It now reads the server's own peak (proc_pid_rusage, lifetime peak physical footprint) before and after the files, as Linux reads VmHWM: 0.3 MB plain, 1.1 MB under ASan.

- files.c: the file read whole into the body whatever stream_ok says -> `streams_large_files_and_head` grew < BIG_SIZE / 2 (94 MB plain, 233 MB under ASan).

## check-asan replays the fuzz corpus (small-debts)

`make check-asan` now depends on fuzz-replay, so a local run builds every build/asan/fuzz/<target> and runs its corpus once, and CI's asan job no longer runs fuzz-replay as a step of its own.
Cold on this Mac (-j2, CHECK_JOBS=2): 71.2 s before, 78.5 s after (+7.3 s, 24 targets, about 7000 inputs).

- replay_main.c: every replay answering 1 -> `make check-asan` fails with "FUZZ REPLAY FAILED" (rc 2); restored, it passes.

## grandchild_dies_with_group waits for its shell (small-debts)

unit_spawn `grandchild_dies_with_group` killed its shell on a 300 ms timeout started at the spawn, so a slow shell could be killed before it had started its grandchild or written its pid.
The shell now writes `pid $!` and then `ready` on fd 3, and the rig's kill follows the `ready`.

- unit_spawn.c (the race made certain): `sleep 0.5;` before the background job -> the old test red, `grandchild_dies_with_group` gc > 0 and gone(gc); the new test with the same delay green.
- spawn.c: the group kill made a kill of the leader alone (kill_start's SIGTERM and reap's SIGKILL to c->pid) -> `grandchild_dies_with_group` gone(gc), both the killed and the exited halves.

## A deleted object is rebuilt (small-debts)

tools/c_rules.mk declared a bare `.SECONDARY:`, which makes every target secondary: make 3.81 then rebuilt a missing object only when its source was newer than the program, so a deleted object left a stale program in place (found when a restored util/json.c, in the same second as the last link, left build/test/unit_event linked with the mutant).
Every object is an explicit prerequisite of its program, so none is intermediate and the line is not needed; it is gone.

- c_rules.mk: `.SECONDARY:` put back -> tools/c_rules_test.sh `a deleted object is rebuilt and its program relinked` compiled nothing, expected build/obj/host/src/lone.o.

## unit_event's version from CB_VERSION (small-debts)

unit_event `encode_text` built its answer and its expected event from the literal "0.1.0"; both are now built from CB_VERSION (ctx.h).

- unit_event.c: the expected event's version put back to the literal "0.1.0" (the answer CB_VERSION's) -> `encode_text` cb_buf_cstr(&out) red.
- util/json.c: '"' not escaped -> `encode_text` (the version's quotes) and `encode_binary` red.

## unit_oom: allocation failure on cbase's own paths (small-debts)

core/test/unit_oom.c is oom.h's user in cbase: the seam itself, and sweeps over RFC 7541 C.4's three Huffman-coded requests into one HPACK decoder and over a router of 20 routes, each run answering CB_E_NOMEM (never CB_OK with less in it) and leaving nothing allocated.
The HPACK sweep found a bug: a Huffman string decoded into a scratch buffer that could not grow came back short or empty with CB_OK (":authority" with no value, a name lost), and the scratch's mark stayed, so every later Huffman string was empty too.
hpack.c now answers CB_E_NOMEM there, which h2_session.c ends the connection on.

- hpack.c: the scratch's oom not checked (the code before the fix) -> `hpack_decode_fails_whole` allocations 1 and 2: rc CB_OK, want CB_E_NOMEM, fields printed without their names or values.
- hpack.c: a table entry's failed malloc answered CB_OK -> `hpack_decode_fails_whole` rc == CB_E_NOMEM, three runs.
- router.c: cb_router_free not freeing the table -> `router_fails_whole` live == 0.
- str.c: cb_buf_take handing over a buffer that ran out -> `the_seam_reaches_cbase` taken == NULL and the live count.
- oom.h: no allocation ever failed -> `the_seam_reaches_cbase` (four checks) and both sweeps' failed_runs >= 3.

## The spawner's slot release waits out a running handler (small-debts)

cb_spawner_free cleared its SIGCHLD slot and then closed the pipe's write end, so a handler on another thread that had already loaded the fd could write its byte into whatever reused that number.
The handler now counts itself in g_in_handler for its whole run, and release_slot (cb_spawner_free and cb_spawner_new's failure path) clears the slot, waits until no handler runs, and only then is the pipe closed.
unit_spawn `free_waits_for_a_running_handler` holds a handler on a thread of its own (the test's own SIGCHLD handler, which the spawner's chains to) and starts a free beside it.

- spawn.c: release_slot's wait dropped (the code before the fix) -> `free_waits_for_a_running_handler` !g_freed, the free returned while the handler ran.
- spawn.c: the handler not counting itself in -> the same assertion.

## A stop from inside the app's callback stops the host (adapter-stop)

cbc_cdom_stop stopped the adapter's timers and socket by hand, but every answer path of the shared host pumps after it tells the app, so a stop from inside the app's callback was followed by a pump on the stopped handle: a socket opened (and its HELLO sent on open), a tick armed into whatever started next.
The shared host now owns the stop: cbc_host_stop stops its timers, closes its socket and holds the host stopped in the pump (at its top, after each request and after a socket that cannot be made) and in events (the rest of the batch neither saved nor told).
cbc_cdom_stop calls it, and cbc_cdom_start traps inside the app's event callback (cbc_host_in_app, a depth counter) or ready.
unit_host_cdom `a stop inside DONE, SOCKET_FAILED or ready` stops in a call's DONE with a sub made meanwhile, in the first event of a sign-up's batch, in the SOCKET_FAILED of a socket that closed before it opened, in the SOCKET_FAILED a file: page raises inside the pump with a lost read's retry due, and in ready (inside the start, and after the load) after a sub and a call.
Each row is also in client/hosts/cdom/mutants.py.

- cbc_cdom.c: cbc_host_stop not called (the stop as before) -> `a stop cancels every timer` and `a stop inside DONE, SOCKET_FAILED or ready` red.
- cbc_host.c: the pump's stopped guard at its top removed -> `a stop inside DONE, SOCKET_FAILED or ready` red (a socket opened, a call sent after the stop).
- cbc_host.c: the stopped check after ws_open removed -> the same case red (the file: subcase arms the read's retry).
- cbc_host.c: events' stopped guard removed -> the same case red (the sign-up batch tells a second event).
- cbc_host.c: tell's depth count removed -> `a start from inside DONE or ready traps` red.
- cbc_cdom.c: in_ready not checked -> `a start from inside DONE or ready traps` red.
- cbc_host.c: the stopped check after each send_request removed -> survives, by design: it covers send_request's slot-less answer, which the core's bound on the calls out (CBC_HOST_PEND_MAX) keeps from happening.
- Not added: stopped guards in the cbc_host_ws_* reports and cbc_host_http_answered, and clearing fn. The stop drops has_sock, so every socket report already ignores every id, and an HTTP answer only feeds the core, whose events and pump are the two guards; each would be a second fix over the same vector.

## on_late keeps to the start it was armed under (adapter-stop)

on_late, the cdom adapter's 0 ms timer for answers past the slot table, went on while the handle was live but did not check the generation, so a stop and a new start inside one of its answers would have handed the old start's remaining answers to the new one.
It now takes the generation on entry and goes on only while the handle is live and still on it.

- No test: a start inside an answer's callback traps (cbc_cdom_start's depth check, `a start from inside DONE or ready traps`), and on_late's answers reach the app only through that callback, so no deterministic case can move the generation inside on_late.
- cbc_cdom.c: the generation check removed -> survives (the case cannot be made, above); the live half is the stop's, unchanged.

## A host:port past 256 bytes makes no socket (adapter-stop)

cdom's cd_get_str writes at most cap bytes and answers the bytes written, but the test's fake answered the whole string's length, so the adapter's `hn > 256` check (read with cap 256) passed only against the fake: with cdom, a longer host was cut to 256 bytes and a socket opened to it.
The fake now answers min(length, cap) as cdom does, and the adapter reads with cap 257 and refuses 257.
unit_host_cdom `a host:port of 256 bytes ...` opens ws://<host><path> at 256 bytes and no socket (CBC_SOCK_UNSUPPORTED) at 257, 258 and 259.

- cbc_cdom.c: read with cap 256 again -> the case red, and the fake's socket-URL rule broken three times (the host cut short); also a row in client/hosts/cdom/mutants.py.
- cbc_cdom.c: `hn > 257` -> the case red at 257 bytes (two URL rules broken).

## A borrowed body is sent from the caller's own buffer (adapter-stop)

The host suite's borrowed-body cases compared the bytes the world received, which a copy of the body passes too; unit_host_cdom kept the pointer cdom was handed (g_last_body) but never read it.
The world now keeps the pointer each request's body was handed in (w_req.body_at), and big_arrived checks it is the caller's g_big, for every host the suite runs on; the unused g_last_body is gone.

- cbc_cdom.c: env_http copies the body before cd_http_cb -> the three borrowed-body cases red at `r->body_at == g_big` (unit_host_cdom); a row in client/hosts/cdom/mutants.py.
- cbc_host.c: send_request copies a CBC_RQ_REF body -> the same cases red on unit_host_posix; a row in client/test/mutants.py (HOST).

## The framework-name gate's exceptions are anchored at the root (adapter-stop)

tools/repo_gate_test.sh keeps the framework's name to client/hosts/cdom/ and client/test/unit_host_cdom.c, but its planted files never held either path nested under another directory, so dropping the `^` from either exception survived.
It now plants providers/x/client/hosts/cdom/y.c and providers/x/client/test/unit_host_cdom.c, and expects both in `want`.

- repo_gate_test.sh: `-e 'client/hosts/cdom/'` (no `^`) -> `the framework's name over planted files` red, providers/x/client/hosts/cdom/y.c missing.
- repo_gate_test.sh: `-e 'client/test/unit_host_cdom\.c$'` (no `^`) -> the same check red, providers/x/client/test/unit_host_cdom.c missing.

## make serve builds, then execs the serve binary from the run directory (make-serve)

tools/serve_test.sh runs `make -C example serve` as a person runs it, each case a real make and server, and stops everything by PID.
Each mutation was made in tools/serve.sh or cbase.mk, the test run, and the file restored from a copy.

- serve.sh: the `CBASE_ENV_FILE=...; export CBASE_ENV_FILE` lines dropped -> `make serve did not boot on a .env.local holding CBASE_DEV=1` and `make serve still runs on a bad .env.local line` red.
- serve.sh: `exec "$bin" serve` -> `"$bin" serve` -> `make's child is 'sh', not the serve binary` and `a server still answers on <port> after SIGTERM to make's child` red (the orphaned server held the port, so the next case could not bind it either).
- serve.sh: `cd "$dir"` dropped -> `serve runs in '.../example', not APP_SERVE_DIR '.../run dir'` red, and the present and bad env-file cases red (the file was looked for in example/).
- serve.sh: `CBASE_LISTEN="$listen"` (the environment's ignored) -> `CBASE_LISTEN=127.0.0.1:0 did not override the listen default: serve tried PORT=1` red.
- serve.sh: the env file named whether or not it exists -> `make serve with no .env.local did not come up listening (an absent env file must be no error)` red.
- serve.sh: the env file named even when CBASE_ENV_FILE is set -> `with CBASE_ENV_FILE set make serve did not boot on it` red.
- cbase.mk: `APP_SERVE_DIR ?= $(CB)` (cbase's root, not the Makefile's directory) -> `with APP_SERVE_DIR unset serve runs in '<cbase root>', not <cbase root>/example` red.
- cbase.mk: `APP_SERVE_LISTEN ?= 127.0.0.1:$(or $(PORT),3000)` (the old default back) -> `with no PORT and no CBASE_LISTEN serve listens on 3000, not the default 8642` red.
- core/src/config.h: `CB_LISTEN_DEFAULT` `127.0.0.1:8080` (serve's old default; rebuilt) -> `with no PORT and no CBASE_LISTEN serve listens on 8080, not the default 8642` red.
- cbase.mk: `APP_SERVE_LISTEN ?=` (PORT ignored) -> `with PORT=<port> and no CBASE_LISTEN serve listens on 8642, not <port>` red.
- Not a mutant: serve.sh exporting an empty `CBASE_LISTEN` instead of unsetting it, since config.c reads an empty variable as unset.
- cbase.mk: the APP_CFLAGS check made at include time (`ifneq` on APP_CFLAGS and APP_WASM) instead of in CB_CFLAGS -> `APP_CFLAGS with an APP_WASM (set after cbase.mk) stopped the server's build` red.
- cbase.mk: the guard's `$(if $(strip $(APP_WASM)),,no-wasm)` made `no-wasm` (APP_WASM ignored) -> `APP_CFLAGS with an APP_WASM (set after cbase.mk) stopped the server's build` red.
- cbase.mk: `$(cb_app_cflags_guard)` dropped from CB_CFLAGS -> `make with APP_CFLAGS exited 0: the old name was taken silently` red.
- cbase.mk: the APP_LDLIBS `$(error ...)` dropped -> `make with APP_LDLIBS exited 0: the old name was taken silently` red.

## cb_http_query_find says absent, too long or unreadable (starter-friction)

core/test/unit_http.c `query_find_says_which` holds cb_http_query_find, the one query lookup, which tells a handler an absent key from an empty one, a too-long value and an unreadable query.
It replaced cb_http_query_get, which answered false for all three and is deleted; every cbase caller moved to it.
Each mutation was made in core/src/net/http.c, its object deleted a second after the edit, unit_http rebuilt and run, and the file restored from a copy.

- `n >= q->cap` -> `n > q->cap` -> lines 132-133 red: an 8-byte value in cap 8 is not CB_E_FULL, and out is not cleared.
- the unreadable query's CB_E_INVALID -> CB_E_NOT_FOUND -> lines 136, 139 and 144 red (a bad escape in the key's value, one before it, one with the key absent).
- the walk's start `CB_E_NOT_FOUND` -> `0` -> lines 125, 126 and 128 red, and a_whole_request's `cb_http_query_find(&r, "z", ...) == CB_E_NOT_FOUND` at line 45.
- the too-long value's `q->out[0] = 0` dropped -> line 133 red (out still held the last value).
- `cap == 0` answered 0 -> line 134 red.
- the found value's length answered one long (`q->got = (int)n + 1`) -> core/fuzz/fz_query.c's FZ_CHECK at line 28 (the code is one of the four, a length that is out's) fails on replay of core/fuzz/corpus/query.

## How long a dead server takes to be heard, as cbase/client.h says it (starter-friction)

CBC_TRIES, CBC_BUSY_TRIES and CBC_BUSY_FIRST_MS moved from client/src/client.c into cbase/client.h, with the sentence an app reads: with the defaults a read against a server that refuses connections is told lost about 3.5 s after the call.
client/test/unit_client.c `a_dead_server_is_heard_after_the_header_s_time` follows cbc_due_ms from the call to its CBC_EV_DONE and holds both numbers; it runs before anonymous_reads_go_by_http, whose crash under these mutants would otherwise hide it.
Each mutation was made, the client's host objects deleted a second after the edit, unit_client rebuilt and run, and the file restored from a copy.

- client.h: `CBC_TRIES 4` -> `5` -> line 421 `CBC_TRIES == 4` and line 435 `now == 3500` red.
- client.c: backoff_ms does not double -> line 435 `now == 3500` red (and anonymous_reads_go_by_http).
- client.c: a lost HTTP read goes again at once (`k->at = http ? now : 0`) -> lines 429 and 431 red (the next send is due at once).
- client.c (client/test/mutants.py's `one try more`, now on the use, since the define left the file the C mutants rewrite): `k->tries + 1 < CBC_TRIES` -> `k->tries < CBC_TRIES` -> line 434 `sends == CBC_TRIES` and line 435 red.

## The README names the cdom pin host.mk fetches (starter-friction)

client/hosts/cdom/pin_doc_check.sh, run by `make -C client check` and check-host-cdom as check-cdom-pin-doc, holds client/hosts/cdom/README.md's "The pin is [<short>](<cdom>/commit/<sha>)" line to host.mk's CDOM_PIN.
Each mutation was made in a copy-restored README.md or host.mk, and `make -s check-cdom-pin-doc` run.
An earlier draft also compared the pin line's sha on its own; the link loop below already covers that line, so the second compare was redundant and was dropped.

- README.md: the linked commit moved (00c74ee8ae65 -> 11c74ee8ae65) -> `links cdom commit 11c74ee8..., host.mk's CDOM_PIN is 00c74ee8...` red.
- host.mk: CDOM_PIN moved in its first 8 characters, README not -> `shows '00c74ee8', not the pin's first 8 or more characters` red.
- host.mk: CDOM_PIN moved after its 8th character -> `links cdom commit 00c74ee8ae..., host.mk's CDOM_PIN is 00c74ee8be...` red.
- README.md: the short form another commit's (`[00c74ee9]`) -> `shows '00c74ee9', not the pin's first 8 or more characters` red.
- README.md: the short form 4 characters (`[00c7]`) -> the same check red.
- README.md: a second link to another cdom commit -> `links cdom commit aaaa..., host.mk's CDOM_PIN is 00c74ee8...` red.
- README.md: the "The pin is" line reworded -> `no line 'The pin is [<short>](...)'` red.

## The cdom adapter on cdom.mk, and lib/b64 in one list (adapter-on-cdom-mk)

client/hosts/cdom/adapter.mk used to list cdom's own files and flags (CBC_CDOM_LINK_SRC, `-isystem <cdom>/src/libc`, `-I<cdom>/src`), so cdom's file list lived in two repositories.
It now takes them from cdom's cdom.mk, stops with an `$(error)` when CDOM_CFLAGS is undefined, and names the modules it calls (CBC_CDOM_MODULES).
lib/b64/b64.c is client.mk's CBC_B64_SRC alone, out of CBC_OIDC_SRC and CBC_CDOM_SRC, so no app takes `$(sort ...)` of them.
client/hosts/cdom/adapter_mk_check.sh, run by `make -C client check` and check-host-cdom as check-cdom-adapter-mk, reads adapter.mk with make itself.
Each mutation was made in a copy-restored file and `make check-cdom-adapter-mk` (or `make host-cdom-wasm`) run.

- adapter.mk: the CDOM_CFLAGS `$(error)` made an `$(info)` -> `read without cdom.mk (CDOM_CFLAGS unset), and should stop` red.
- adapter.mk: lib/b64/b64.c added back to CBC_CDOM_SRC -> `in two of CBC_SRC, CBC_OIDC_SRC, CBC_B64_SRC and CBC_CDOM_SRC: ../lib/b64/b64.c` red.
- client.mk: lib/b64/b64.c added back to CBC_OIDC_SRC -> the same line red.
- adapter.mk: `random` dropped from CBC_CDOM_MODULES -> host-cdom-wasm's link through cdom.mk's APP_WASM rule red (`wasm-ld: undefined symbol: cd_random_bytes`), so the module list host.mk links is adapter.mk's.

## Two flags: safe to resend, and how fast a dead server is reported (round3-friction)

`CBC_C_READ` was both "safe to send again" and the reason a refused connection took about 3.5 s to report.
It is gone, with no alias: `CBC_C_IDEMPOTENT` (its bit and its meaning) and `CBC_C_FAIL_FAST` (a loss finishes the call at once, idempotent or not; an idempotent call is still sent again after a 503 busy).
client/test/unit_client.c `a_fail_fast_call_hears_a_dead_server_at_once` (over HTTP, plain and idempotent, then the busy resend) and `a_fail_fast_socket_call_is_over_at_the_close` (a socket loss) hold the new flag; `a_dead_server_is_heard_after_the_header_s_time` and `a_socket_loss` hold `CBC_C_IDEMPOTENT` as `CBC_C_READ` was held.
Each mutation was made in client/src/client.c a second after a copy, its object deleted, unit_client rebuilt and run, and the file restored.

- call_lost tests `CBC_C_IDEMPOTENT` alone (fail-fast ignored) -> line 449 `cbc_on_response(...) == 1` (the DONE at once) and line 477 `cbc_n_events(&c) == 1` (the socket close) red.
- app_call masks `CBC_C_FAIL_FAST` out of the call's flags -> the same two lines red.
- call_lost never resends (`if (0)`) -> `a_socket_loss` lines 390 to 396 red (the idempotent call is not sent at the next READY).
- the HTTP busy resend skipped for a fail-fast call -> lines 461 to 463 red (the 503 is the DONE, nothing goes again).

## The startup line's URL, and the CPU knob's line on macOS (round3-friction)

The startup line is `cbase: listening <host>:<port> <url>`, written by `cb_startup_line` (core/src/ingress_process.c), with a wildcard host's URL on the loopback.
core/test/unit_startup_line.c holds every host's form, core/test/smoke_boot.c `the_startup_line_names_the_port` the line a real serve prints, and tools/serve_test.sh, example/test/unit_web.c and smoke_boot read the port from the address word.
Where no thread can be pinned (macOS), the CPU knob's auto line is at debug: smoke_boot `the_cpu_knob_boots_or_refuses` reads every line of an info start up to "listening on" and finds none, then finds it in a debug start.
Each mutation was made a second after a copy, ingress_process.o deleted, build/cbase, smoke_boot and unit_startup_line rebuilt and run, and the file restored.

- the URL without its scheme and slash (`%d %s%s%s:%d\n`) -> unit_startup_line lines 13 and 14 (every case) and smoke_boot line 409 `line == want_line` red.
- the wildcard not mapped (`url_host` is `host`) -> unit_startup_line lines 13 and 14 in `a_wildcard_host_is_opened_on_the_loopback` red.
- the CPU line at info on macOS too -> smoke_boot line 295 `knob_lines == 0` red.
- the CPU line never said on macOS -> smoke_boot line 298, the wait for it in the debug start, red.
- tools/serve_test.sh: the port taken after the line's last `:` (the old parse, which now reads `<port>/`) -> `GET /health answered 404`, `did not boot on a .env.local` and the rest of the cases red.

## A product extends make serve with its own lines (round3-friction)

tools/serve_test.sh case 7 reads a second makefile after the example's with `serve: serve-test-prereq` (which writes a mark) and `serve: export CBASE_DEV := 1`, and runs `make serve` with no CBASE_DEV in its environment: the example keeps a store, so it boots with no JWT secret only when the export reached it.
Each mutation was made a second after a copy, `bash tools/serve_test.sh` run, and the file restored.

- cbase.mk: `serve::` (a double-colon rule, which a product's `serve:` line cannot join) -> `the product's export did not reach serve` and `the product's serve: <prerequisite> was not built before serve ran` red.
- tools/serve.sh: `exec env -u CBASE_DEV "$bin" serve` -> `the product's export did not reach serve` red (and the cases whose CBASE_DEV comes from the environment).

## The minimal app: one Makefile, a server and a page (round3-friction)

example/minimal/check.sh, run by client/hosts/cdom/host.mk's check-minimal-example (part of check-host-cdom), runs `make serve` in example/minimal with a clean environment and only `CBASE_LISTEN=127.0.0.1:0`, so the server and the page are built by the one Makefile and the server runs outside dev mode; then it reads the URL from the startup line and curls the route, the page and the module.
tools/repo_gate_test.sh allows the framework's name under `example/minimal/` alone, held by planted files beside it (`example/minimalx/`, `example/p.c`, a nested `x/example/minimal/`).
Each mutation was made a second after a copy, the example's outputs removed, the check (or the gate) run, and the file restored.

- server/minimal.c: the route answers `hello` -> `GET /api/hello answered 'hello ... 200', not 200 'hello from cbase'` red.
- Makefile: `APP_MODULES := net store` (the adapter's random module dropped) -> the module does not link (`wasm-ld: undefined symbol: cd_random_bytes`), so `make serve did not come up listening` red.
- Makefile: `serve:` with no prerequisites (the page not built first) -> `GET / answered 404` and `GET /page.wasm answered 404` red.
- server/minimal.c: `.storeless = false` -> outside dev mode serve refuses the start with no JWT secret, so `make serve did not come up listening` red.
- Makefile: adapter.mk included before client.mk -> adapter.mk's `$(error)` stops the make, `make serve did not come up listening` red.
- Makefile: cdom.mk included before cbase.mk -> the check stays green: both orders build today, and the Makefile's comment says so rather than claiming the other order breaks.
- tools/repo_gate_test.sh: the `^example/minimal/` exception dropped -> the planted files' line and the repository's own example/minimal lines red.
- tools/repo_gate_test.sh: the exception unanchored (`example/minimal/`) -> the planted `x/example/minimal/p.c` is let through, red.

## make new: the starter server (starter)

tools/new_test.sh, part of make check, runs `make -C <cbase> new DIR=hello` from build/new_test/, then `make serve` in the new server with a clean environment and a free port, asks GET / and GET /health, stops the server by PID, and checks that a non-empty DIR and a file are refused and that GIT=1 writes its submodule with no network.
Each mutation was made in tools/new.sh (the template the server is written from), the test run, and the file restored from a copy.

- new.sh: `cb_res_text(res, 200, "cbase")` (no newline) -> `GET / answered 200 with 'cbase', not 200 "cbase\n"` red.
- new.sh: `"Cbase\n"` -> `GET / answered 200 with 'Cbase', not 200 "cbase\n"` red.
- new.sh: `.n_route_lists = 0` (the route dropped from the app) -> `GET / answered 404 with 'not found', not 200 "cbase\n"` red.
- new.sh: `.health_route = true` dropped -> `GET /health answered 404, not 200` red.
- new.sh: the non-empty refusal (`[ -z "$(ls -A "$dir")" ] || die ...`) dropped -> `make new over the non-empty .../build/new_test/hello succeeded` red.

## cbc_query_add: a query parameter encoded once, in the client core (round4-friction)

client/test/unit_client.c holds cbc_query_add's own cases ('?' then '&', an empty value, every reserved byte and UTF-8 as %XX, a full buffer left as it was, bad arguments), and client/test/unit_query_wire.c reads its paths back with core's cb_http_parse and cb_http_query_find.
Each mutant is in client/test/mutants.py, so client/test/mutate.sh runs it with the rest; each was also run alone, with client.o deleted, and the source restored from a copy.

- client.c: `+` kept as it is (`|| b == '+'` in unreserved) -> `reserved_bytes_and_utf8_are_encoded` b == want red, and unit_query_wire's `every_reserved_byte_comes_back` got == vals[i] red.
- client.c: no `&` between parameters (`buf[at++] = '?'`) -> `a_query_opens_then_joins` b == "/api/hello?name=Ada&n=2" red, and 26 checks of unit_query_wire.
- client.c: cut short instead of CBC_E_FULL (`val_len = 0` when the value does not fit) -> `a_full_query_buffer_is_left_as_it_was` cbc_query_add(b, 9, ...) == CBC_E_FULL red.

## One include order in every doc (round4-friction)

client/hosts/cdom/adapter_mk_check.sh (make -C client check) reads every run of includes in README.md, client/hosts/cdom/README.md, adapter.mk's header and example/minimal/Makefile.
Each mutant swapped cbase.mk and cdom.mk in one file, and the file was restored from a copy.

- README.md -> `../README.md shows no run of the four includes` red.
- client/hosts/cdom/README.md -> `includes in the order 'cdom.mk cbase.mk client.mk adapter.mk'` red.
- adapter.mk's header -> `hosts/cdom/adapter.mk shows no run of the four includes` red.
- example/minimal/Makefile -> `../example/minimal/Makefile shows no run of the four includes` red.

## The README's product, built and asked (round4-friction)

tools/new_test.sh's fifth case puts the README's src/myapp.c in a starter, serves it and asks GET /v1/hello.
Each mutant was made in README.md's snippet and the file restored from a copy.

- `n > 0 ? name : "world"` made `n != CB_E_NOT_FOUND ? name : "world"` (the old example's behaviour) -> `README product: ?name= (empty): 200 'hello, ', not 200 'hello, world\n'` red.
- the 400 for CB_E_FULL dropped -> `README product: a name of 64 bytes: 200 'hello, world', not 400 'bad name\n'` red.

## A quiet start: one config line at info (round4-friction)

core/test/smoke_boot.c's the_default_start_is_quiet starts serve at info and reads every line to the listening one, then at debug.
Each mutant was made in core/src/ingress_process.c, its object deleted, and the file restored from a copy.

- log_config at CB_INFO again -> `settings == 0` red.
- the summary line skipped (`if (0) log_config_summary(...)`) -> `summaries == 1` red.
- log_config says nothing at any level -> the debug wait for ` config: CBASE_LISTEN=127.0.0.1:0` red (and the CPU knob's `CBASE_LOOP_CPU=off (not pinned)`).
- the dev start's JWT secret warning demoted to CB_DEBUG -> `warned == g_storeless ? 0 : 1` red.

## The minimal app on cdom's default page, bundled (round4-friction)

example/minimal/check.sh (make -C client check-minimal-example) reads GET / for the shim and the module bundled as a data: URL, compares that module with build/page/page.wasm, and asks GET /page.wasm for a 404.
Each mutant was made in example/minimal, its build/ deleted, and the file restored from a copy.

- Makefile: `APP_WASM_SEPARATE := 1` added (the module kept apart) -> `GET / bundles no module, or not build/page/page.wasm (magic '')` red.
- server/minimal.c: the `/page.wasm` route put back -> `GET /page.wasm answered 200, not 404` red.

## A non-2xx answer's body is the app's (page-on-server)

client.h now says what a DONE's span holds on a non-2xx answer: the server's error body, read as a 2xx's is.
The host suite's a_non_2xx_answer_hands_the_app_its_body answers an anonymous call 400 "bad name\n" and reads the DONE's span, on every host the suite runs on; socket.test.ts reads a 400's text off the CbError.
Each mutant was made in place, its object deleted (or build/ts/socket.ts edited), and the file restored from a copy.

- client.c: cbc_on_response's last call_done gives a span of 0 bytes -> `e->data == "bad name\n"` red (unit_host_posix); a row in client/test/mutants.py (C).
- cbc_host.c: cbc_host_http_answered hands the app NULL bytes for a non-2xx -> the same assertion red; a row in client/test/mutants.py (HOST).
- socket.ts: the DONE's bytes left off the CbError -> `a refusal is a CbError with its body` red at the 400's body; a row in client/test/mutants.py (TS).

## make new: the server named for its directory (page-on-server)

tools/new_test.sh reads APP_SERVE from the generated Makefile, checks that make serve built build/hello and no build/cbase, makes DIR=obj and DIR='my app:1', and runs make -n with APP_SERVE=obj in the starter.
Each mutant was made in place and the file restored from a copy.

- new.sh: the template's `APP_SERVE := $name` made `APP_SERVE := cbase` -> `APP_SERVE is 'cbase', not hello (DIR's name)` and `make serve built no build/hello, or a build/cbase` red, with the obj and odd-name cases.
- new.sh: the `-server` suffix for a CB_BUILD_OWN name dropped -> `DIR=obj did not get the server obj-server` red.
- cbase.mk: the CB_BUILD_OWN guard on APP_SERVE and APP_LAMBDA removed -> `cbase.mk took APP_SERVE=obj, one of its own build/ names` red.

## A cdom page on a cbase server: the section's quotes, and the page in Chrome (page-on-server)

client/hosts/cdom/quote_check.sh (make -C client check-cdom-readme-quotes) holds every block the adapter README marks as quoted to a run of lines of the file it names, and example/minimal/check.sh runs e2e.mjs, which opens the page in headless Chrome through cdom's tools/cdp.mjs.
Each mutant was made in place and the file restored from a copy (example/minimal's build/ deleted).

- README.md here: the quoted h_page's "no-store" made "no-cache" -> `a quote of example/minimal/server/minimal.c is not a run of its lines` red.
- README.md here: the e2e quote's marker names check.sh -> `a quote of example/minimal/check.sh is not a run of its lines` red.
- page/page.c: the call's path made "/api/hellx" -> `the page in Chrome shows "the server did not answer", not "hello from cbase"` red, with every curl check still green.

## A multi-field answer, key=value lines (page-on-server)

client/hosts/cdom/compile_check.sh (make -C client check-cdom-readme-code) compiles the adapter README's server block with cbase's headers and warnings, and builds and runs its page block's reader over an answer with a line that has no '=', an empty line, an empty value, a value that holds '=' and no last '\n'.
Each mutant was made in the README and the file restored from a copy.

- the reader's `if (key < line)` made `if (1)` -> `the page block's reader split the answer as 'served|3 no field here|...` red.
- the server block's `cb_res_text` misspelled -> `the server block does not compile` red.

## The system trust store, checked without the network (https-hermetic)

unit_https's `system_store_refuses_the_test_ca` replaces the request to example.com: under cb_https_set_ca_file(NULL) with $CBASE_CA_FILE unset, the local TLS peer signed by the test CA is refused; the test CA file accepts it; NULL again refuses it; and $CBASE_CA_FILE naming the test CA makes NULL accept.
Each mutant was made in place, build/test/unit_https rebuilt from a deleted object, and the file restored from a copy.

- tls.c: SSL_VERIFY_PEER made SSL_VERIFY_NONE -> `system_store_refuses_the_test_ca` red at both refusals (CB_E_IO and fail "tls"), with `verified_and_kept_alive`'s name check.
- https.c: cb_https_set_ca_file(NULL) keeps the last CA file (`g_ca_file[0] = 0` removed) -> `system_store_refuses_the_test_ca` red at the second refusal.
- https.c: cb_https_set_ca_file keeps the pool -> `system_store_refuses_the_test_ca` red at the second refusal (the connection the test CA trusted was reused).
- tls.c: $CBASE_CA_FILE ignored -> `system_store_refuses_the_test_ca` red at the env step's CB_OK and status 200.
- tls.c: the fixed list tried before OpenSSL's own bundle -> `system_store_refuses_the_test_ca` stays green, as it must: the test CA is in neither, so both orders refuse it, and only a real host whose roots differ between the two bundles would tell them apart.
  `openssl_bundle_before_the_system_list` catches it locally instead ($SSL_CERT_FILE names the test CA, and a fixed-list file that exists, /etc/ssl/cert.pem on macOS or /etc/ssl/certs/ca-certificates.crt on Ubuntu, loads first and refuses): red at its CB_OK and status 200.
  On a host with none of the fixed files it would stay green.

## The deploy tool's foundation: cbase.conf, groups, the state file (cli-foundation)

tools/cbase.d/test/cbase_test.sh runs tools/cbase as an app does, through the real AWS CLI, against tools/cbase.d/test/fake_aws.c on loopback.
Each mutant was made in place with perl, the whole test run, and the file restored from a copy (checked byte-equal); nothing is compiled from the mutated files, so make's whole-second mtimes do not matter.

- aws.sh: every put-object sent with no precondition (`--if-match`/`--if-none-match` replaced by `--metadata x=y`) -> `a new state file is written If-None-Match: *` red.
- aws.sh: the same mutant with the join section's two precondition log checks taken out of a copy of the test -> `racing joins x and y: not exactly one 412` red: the race alone catches a lost update.
- aws.sh: If-Match alone dropped (an existing file written unconditionally) -> `an existing state file is written If-Match` red.
- state.sh: a precondition failure fatal (no retry) -> `racing joins x and y: status 0 and 1` red.
- state.sh: the port claim ignores the ports members hold (a double claim) -> `b claims the next port` red.
- state.sh: a rejoin claims a new port instead of keeping its own -> `a rejoin keeps its port` red.
- state.sh: leave keeps the leaving app's line -> `the vm state file after a leave` red.
- state.sh: a port two members hold read as valid -> `a corrupt state file (line 3 gives port 8701 to c, and b holds it)` red.
- aws.sh: a group with no tagged resource treated as found -> `a missing vm group: status 0, not 1` red.
- conf.sh: the secret scan returns at once (every secret-looking value accepted) -> `a secret` red at its first case (an access key id in CBASE_ZONE).
- conf.sh: the access key id pattern removed -> `a secret` red at the access key id case.
- conf.sh: the long mixed-case run's length raised from 24 to 2400 -> `a secret` red at the AWS secret key case.
- conf.sh: SECRET and TOKEN dropped from the key-name words -> `a secret` red at `CBASE_API_TOKEN is named like a secret`.
- conf.sh: the syntax pass's line count started at 1 (every number one too high) -> `a bad cbase.conf` red at `cbase.conf line 2: is not KEY = value (no '=')`.
- README.md: the example's `CBASE_MEMORY = 256M` made `256` -> `README.md's example cbase.conf: status 1, not 0` red.

The config's defaults (owner's ruling: CBASE_APP is the one required key), the same way:

- conf.sh: the `/api/* vm` default dropped -> `the full shape resolved otherwise` red (CBASE_APP alone).
- conf.sh: the defaults applied even when routes are written (merged, not replaced) -> `config check printed another config` red (the good file's written routes gain `/api/* vm`).
- conf.sh: an undeclared memory not flagged as estimated -> `the full shape resolved otherwise` red.
- conf.sh: a VM-only app's default `* vm` made `* static` -> `the vm shape resolved otherwise` red.
- tools/cbase: an undeclared app joined with an empty mem instead of `~128` -> `an undeclared app's memory` red.

## A seed from the clock is a stray random (cli-static)

providers/aws/src/store/store_dynamo.c seeded its backoff jitter from `cb_mono_ms()` and a thread-local's address; it now draws the seed from `cb_random_bytes` through one macro, `JITTER_SEED`, that a single line fixes to a constant.
core/test/unit_random_gate.c now refuses a clock call (`time`, `clock_gettime`, `gettimeofday`, `cb_now_*`, `cb_mono_*`, `host_mono_*` and kin) inside `rng_seed64(...)`.

- store_dynamo.c: `rng_seed64(seed ^ (uint64_t)cb_mono_ms())` -> `every_draw_has_one_owner` red, naming store_dynamo.c and `cb_mono_ms`.
- unit_random_gate.c: the seed check not called -> `the_scanner_sees_each_kind` red on the three planted clock seeds.

## ./cbase deploy, phase 2: the static part (cli-static)

tools/cbase.d/test/cbase_test.sh deploys a static site through the real AWS CLI against tools/cbase.d/test/fake_aws.c, which now answers CloudFormation, ACM, Route 53, CloudFront and the rest of S3 the tool calls.
Each mutant below was made in a copy of tools/ and README.md in a scratch directory, the whole suite run on it, and the copy deleted; the source tree was never edited.

- stack.sh: the bucket gate's `ResourceType=='AWS::S3::Bucket'` made `'AWS::S3::None'` -> `a change set that would replace-bucket: status 0, not 1` red.
- stack.sh: the drift guard's `CBASE_ACCEPT_DRIFT` test made `true` -> `a drifted stack: status 0, not 1` red.
- tools/cbase: the dry run's `stack_discard` dropped -> `a dry run left its change set` red.
- tools/cbase: the dry run's stop made `if false` -> `a dry run: stdout lacks [dry run: change set cbase-deploy deleted unexecuted ...]` red.
- static.sh: prune's folder guard made `*) ;;` -> `a prune deleted outside the app's folder` red.
- static.sh: prune's `--prefix "$app/"` dropped -> first SURVIVED (the folder guard still kept every outside key); the normal prune now also asserts no outside key is listed, and the mutant is `the prune listed keys outside the app's folder` red. The two guards are kept and the code says what each covers.
- static.sh: `static_hashed` answering no -> `s3://site-bucket/site/assets/app.1a2b3c4d.js has [...|no-cache], not [...|public, max-age=31536000, immutable]` red.
- static.sh: html's exception from the hashed rule dropped -> `s3://site-bucket/site/assets/page.html has [...|immutable], not [...|no-cache]` red.
- static.sh: the upload phases run `3 2 1` -> `the upload order is not hashed, other, html` red.
- static_rules.tsv: `*.wasm` made `application/octet-stream` -> `s3://site-bucket/site/app.wasm has [application/octet-stream|no-cache], not [application/wasm|no-cache]` red.
- static.sh: the dot-file skip dropped -> `a dot file was uploaded` red.
- static.sh: the index.html check made `true ||` -> `a build with no index.html: status 0, not 1` red.
- stack.sh: the drift query's `!($filter)` dropped -> `the drift refusal: an origin header's value was printed` red.
- stack.sh: the change set query's `!($filter)` dropped -> `the change set: an origin header's value was printed` red.
- aws.sh: `aws_mask` made `cat` -> `the failed execute: an origin header's value was printed` red.
- The masking test also found a real leak before any mutant: a filter inside a projection's projection (`Changes[?...].Details[?filter]`) reads null fields in the CLI's JMESPath, so "not secret" held for everything; the queries now pipe to their one resource and the plain filter asks for a path that is there (fails closed).
- cert.sh: the wildcard made to cover any depth -> `no certificate was requested for a.corp.example.com` red.
- cert.sh: `cert_lookup`'s stop on a failed read dropped -> `a certificate read that failed went on` red (before the fix, a failed DescribeCertificate inside `$(cert_find ...)` read as "none covers" and requested a certificate; the test was written for it).
- cert.sh: the zone query's `Config.PrivateZone==false` dropped -> `the validation record was not written` red (it went to the private zone).
- cert.sh: the no-zone `exit 3` dropped -> `a domain with no zone: status 1, not 3` red.
- cert.sh: the alias write made `if false` -> `the A alias was not written` red.
- tools/cbase: the invalidation made `if false` -> `a redeploy invalidates: stdout lacks [invalidation I1FAKE of /* on E1FAKEDIST]` red.
- tools/cbase: the VM app's phase 3 stop dropped -> `a VM app's deploy: status 1, not 2` red.

## ./cbase, phase 3: group-init, the VM deploy, undeploy, group-destroy (cli-vm)

tools/cbase.d/test/cbase_vm_test.sh drives group-init, a VM app's deploy, undeploy and group-destroy through the real AWS CLI against tools/cbase.d/test/fake_aws.c, which now answers EC2, SSM and S3's bucket calls, and runs the scripts SSM would run under a scratch root with stand-ins for systemctl, ss and aws.
Each mutant below was made in a copy of tools/ in a scratch directory, the VM suite run on it, and the copy deleted; the source tree was never edited.

- state.sh: the memory fit's `[ "$total" -le "$STATE_FIT_LIMIT" ]` made `true` -> `an app that does not fit: status 0, not 1` red.
- vm.sh: the remote script's port check made `if false && [ -n "$(ss ...)" ]` -> `the deploy script on a taken port: status 0, not 3` red.
- vm.sh: the claim's release after a taken port dropped -> `the claim is released: stdout lacks [taken left vm group g9 ...]` red.
- vm.sh: the undeploy script's `--delete-data` branch taken always -> `the undeploy script did not keep the data` red.
- vm.sh: MemoryMax written for an undeclared app -> `an undeclared app's unit has a MemoryMax` red; MemoryMax never written -> `a declared app's unit lacks MemoryMax=64M` red.
- vm.sh: the command output's `grep '^CBASE: '` made `grep ''` (every line printed) -> `a deploy's command output: a secret was printed` red.
- group.sh: group-destroy's member refusal made `if false` -> `group-destroy of a group with members: status 0, not 1` red.
- group.sh: group-destroy's data refusal made `if false` -> `group-destroy of an instance holding data: status 0, not 1` red.
- group.sh: the `--yes` gate made `if false` -> `group-init vm without --yes: status 0, not 2` red.
- stack.sh: the keep guard's `'AWS::S3::Bucket'` made `'AWS::S3::None'` -> `a group-init whose change set would replace-bucket: status 0, not 1` red.
- stack.sh: the keep guard's `'AWS::EC2::Instance'` made `'AWS::EC2::None'` -> `a group-init whose change set would replace-instance: status 0, not 1` red.
- tools/cbase: undeploy's `--delete-files` test made `if true` (files deleted by default) -> `undeploy keeps the files: stdout lacks [undeploy: kept s3://g9-group-bucket/shop/ ...]` red, the first of the default undeploy's assertions to see the folder deleted.

## ./cbase: the gaps foolish's switch needed (cli-static-gaps)

tools/cbase.d/test/cbase_test.sh renders an app's template, cuts the Router's code out of it and runs it under node with sample requests: files, clean URLs of real pages, client-side routes, a missing asset, and a CBASE_SHELL override.
The router section was run alone for these checks; the whole suite ran green before and after.

- stack.sh: the router's PAGES test made `true` (every extensionless path its .html) -> `the router mapped a path otherwise` red.
- stack.sh: the router's PAGES test made `false` (every extensionless path the shell) -> `the router mapped a path otherwise` red.
- stack.sh: the router's file branch dropped -> `the router mapped a path otherwise` red (`/assets/missing.js` became the shell).
- stack.sh: the router's `/.well-known/` test dropped -> `the router mapped a path otherwise` red.
- stack.sh: the router's trailing-slash index dropped -> `the router mapped a path otherwise` red.
- stack.sh: CBASE_SHELL ignored (the shell always /index.html) -> `the router with CBASE_SHELL mapped a path otherwise` red.
- stack.sh: the shell's existence check dropped -> `a shell the build lacks: status 0, not 1` red.
- conf.sh: CBASE_SHELL's CBASE_STATIC = none refusal dropped -> `a bad cbase.conf (... CBASE_SHELL is a page of the static files, and CBASE_STATIC is none): status 0, not 1` red.
- conf.sh: CBASE_SHELL's path pattern loosened (no leading '/', any part) -> `a bad cbase.conf (... CBASE_SHELL is a page of the build, an absolute path ending in .html): status 0, not 1` red.
- stack.sh: the Aliases made the first of CBASE_DOMAIN's hostnames alone -> `the template lacks both aliases` red.
- cert.sh: a request's SANs cut to the second hostname -> `the request did not name every hostname` red.
- cert.sh: CERT_HOSTS made the first hostname alone -> `one certificate covers both hostnames: stdout lacks [certificate: ..., issued, covers example.com www.example.com]` red.
- tools/cbase: the alias loop made the first hostname alone -> `the A alias of www.example.com was not written` red.
- tools/cbase: the API host's `cert_point` dropped -> cbase_vm_test.sh's `the API host's alias is not its own distribution's` red.
- conf.sh: CBASE_DOMAIN's twice check made `true` -> `a bad cbase.conf (... CBASE_DOMAIN names www.example.com twice): status 0, not 1` red.
- conf.sh: the API host's check against CBASE_DOMAIN made `true` -> `a bad cbase.conf (... CBASE_API_HOST api.example.com is one of CBASE_DOMAIN's hostnames): status 0, not 1` red.
- conf.sh: config check's domain line made `$CONF_DOMAIN` (the first) -> `the domains shape resolved otherwise` red.
- static_rules.tsv: the `.well-known/apple-app-site-association` rule dropped -> `s3://site-bucket/site/.well-known/apple-app-site-association has [application/octet-stream|no-cache], not [application/json|no-cache]` red.
- stack.sh: the ApiDistribution's ws origin and ws behaviours dropped -> `/mqtt* is not on the API host's ws origin` red.
- stack.sh: the ApiDistribution's ws origin made 30 s and 5 s -> `the API host's ws origin's read timeout` red.

## ./cbase adopts the live VM and bucket (cli-adopt)

The four fixes found in review got one test each; the rest of this work is tested by the existing suites alone (the lean-testing ruling).

- vm_unit.service: `CBASE_BACKUP_KEY=@BACKUP_KEY@` made `backups/@APP@/cbase.sqlite` -> cbase_vm_test.sh's `the grandfathered unit lacks [Environment=CBASE_BACKUP_KEY=cbase/latest.sqlite]` red.
- vm_remote.sh: the `systemctl disable --now` of the replaced unit dropped -> `the deploy stopped other than old.service alone` red.
- vm_remote.sh: the port check's exception for the replaced unit dropped -> `the deploy that replaces old.service: status 3` red.
- README.md: the instance replacement line dropped -> cbase_test.sh's `README.md lacks the instance replacement line` red.
- stack.sh: the printed template masking `HeaderValue: !Ref OriginSecret` again -> `a full app's template does not use OriginSecret` red.

## Zero-downtime deploys: socket activation (zero-downtime)

- net/server.c: `inherited_listener` returning -1 (LISTEN_FDS ignored, a fresh bind) -> unit_socket_activation's `(int)port == g_port` and `answer(fd, 10000, body, sizeof body) == 200` red.
- net/server.c: `drain_idle` closing a connection whose request had begun arriving (the old drain: `started` and `in.len` not waited for) -> unit_socket_activation's `answer(half, 10000, body, sizeof body) == 200` red.
- vm_remote.sh: the first switch's `systemctl start "$sock"` dropped -> cbase_vm_test.sh's `a first deploy did not start the socket` red.

## ./cbase: the gaps foolish's live dry runs found (adopt-dryrun-fixes)

The two breaks got a test each (the lean-testing ruling); the adopted group's state bucket, a missing feature, is covered by the same dry run and was run once by hand as a real deploy against the fake.

- stack.sh: the router's "/x/ tried as /x" dropped (back to `page + 'index'`) -> cbase_test.sh's `the router mapped a path otherwise` red.
- vm.sh: vm_settings' adopted branch (`/<stack>/<app>/`) dropped -> cbase_vm_test.sh's `the paths derived from the adopted group` red.
- vm.sh: vm_artifacts' adopted branch (the code bucket's `vm/<app>/`) dropped -> `the paths derived from the adopted group` red.
- vm.sh: a dry run's missing origin secret stopping again (`exit 1`) -> `the dry run goes on` red.
- tools/cbase: the dry run's end exiting 0 with problems listed -> `an adopted group's dry run with no origin secret: status 0, not 1` red.
- group.sh: the dry run's `STATE_NO_BUCKET=1` dropped -> `the fit is still checked` red.
- state.sh: state_read reading the missing bucket anyway -> `the fit is still checked` red.

## ./cbase: IPv6-only VM groups by default, --ipv4 to opt in (group-ipv6)

Two new tests in cbase_vm_test.sh (the lean-testing ruling): the default group's template, and --ipv4's public IPv4 and its cost.

- group.sh: the Elastic IP rendered for every group (its `[ -z "$v4" ]` guard dropped) -> `the IPv6-only group's template has a public IPv4 or an IPv4 subnet` red.
- vm_boot.sh: the boot's `AssignIpv6Addresses` call dropped -> `the IPv6-only group's template lacks [Action=AssignIpv6Addresses...]` red.
- group.sh: the default prefix list back to CloudFront's IPv4 one -> `group-init vm's change set parameters` red (CloudFrontPrefixList=pl-3b927c52).
- group.sh: --ipv4's cost line dropped -> `--ipv4 prints its cost: stdout lacks [address: dual-stack (--ipv4): a public IPv4 is about $3.60 a month]` red.
- group.sh: the Elastic IP rendered for IPv6-only groups alone (the guard inverted) -> `the vm group's template lacks [Type: AWS::EC2::EIP]` red.

## ./cbase: the origin line, a flaky pipe, throttling retried (small-fixes2)

- vm.sh: vm_origin's line back to `${held:+ (its state file)}${held:-...}` (the host printed twice) -> cbase_vm_test.sh's `the origin's line is not the state file's` red.
- aws.sh: aws_call's retry dropped (a throttled call returns at once) -> cbase_test.sh's `apps g1 through two 429s: status 1, not 0` red.
- test/lib.sh: since's `|| [ $? -eq 141 ]` dropped -> the exact pipeline of cbase_vm_test.sh's `blog's stack lacks its port` (`since "$m" | grep -q ...` on a saved log) fails 26 of 3000 runs, sed=141 grep=0; with it, 0 of 3000.

## unit_https: a pooled connection's timeout bound (2026-11-10)

The upper bound of times_out_on_a_pooled_connection went from 600 to 2500 ms, because 600 failed once on a loaded CI runner (ubuntu).
- https.c bound(): the socket timeout never lowered (only raised) -> `times_out_on_a_pooled_connection took >= 190 && took < 2500` red (the pooled 5000 ms kept), and `timeouts_follow_the_deadline` red at 348 and 352.

## ./cbase deploy: no restart when nothing serve has loaded changed (norestart)

Five cases in cbase_vm_test.sh: nothing changed and active (not restarted), a new server, a changed setting, a changed unit, an inactive service.

- vm_remote.sh: the settings' `changed+=(settings)` dropped (the env file's hash ignored by the skip) -> cbase_vm_test.sh's `a changed setting did not restart the service` red.

## The deploy tool in Python (cli-in-python)

The C tool in tools/cbase_cli was ported to Python module by module, and the oracles ran unchanged against it: cbase_test.sh, cbase_vm_test.sh, cbase_group_test.sh, and vm_render_test.sh with its 49 golden files (its harness is now tools/cbase_cli/test/vm_render.py).
Every run of the oracles was also recorded for the C tool and for the Python one (arguments, status, stdout, stderr and the fake's log of the AWS calls of that run) and compared stream by stream, so output the tests check only by substring was held byte for byte too.
The order of the PUTs inside one `s3 cp --recursive`, and with it the order of a prune's deletions, is the AWS CLI's (it uploads with threads) and differed between two runs of the C tool alike, so that comparison sorts those runs of lines; a dropped PUT, a renamed key and a changed "pruned" line in a copy of a recording were each still reported.

The new tests, each mutation red on the assertion named:

- cbase_cli/stack.py given `import json` -> py_check.sh's `a module names json` red.
- cbase_cli/deploy.py without `from __future__ import annotations` -> py_check.sh's `a module lacks the annotations import` red.
- cbase_cli/group.py given a `match` statement -> py_check.sh's `a module is not Python 3.9` red.
- cbase_cli/state.py warning (DeprecationWarning) at import -> py_check.sh's `a module does not import with warnings as errors` red.
- tools/cbase without its Command Line Tools check -> launcher_test.sh's `the Command Line Tools stub: status 0, not 1` red.
- cbase_cli/cbase.py's floor (3, 9) made (3, 8) -> launcher_test.sh's `Python 3.8: stderr lacks [cbase: the deploy tool needs Python 3.9 or newer, and]` red.
- tools/cbase's "needs python3 (3.9 or newer) on PATH" sentence shortened -> launcher_test.sh's `no python3: stderr lacks [...]` red.
- tools/cbase passing `--help` instead of its arguments -> launcher_test.sh's `-f missing: status 0, not 1` red.
- tools/cbase without `-B` -> launcher_test.sh's `a __pycache__ under tools/cbase_cli` red under a Python that writes bytecode (Homebrew's, Linux's); Apple's /usr/bin/python3 writes none, so it survives there.
- cbase_cli/cli.py's usage "read" made "Read" -> cbase_test.sh's dispatch red on --help, and the recorded comparison shows the line.
- cbase_cli/main.py's `-f wants a file` exit 2 made 1 -> cbase_test.sh's `-f with no file: status 1, not 2` red, and the comparison shows `rc: 2` against `rc: 1`.
- cbase_cli/vm.py's OS_RESERVE 192 made 191, and one word of the undeploy script changed -> vm_render_test.sh red on the fit and the undeploy renders.
- cbase_cli/cli.py's signal handler not removing the temporary directory -> cbase_test.sh's `INT: a deploy stopped by INT left its temporary directory` red.
- cbase_cli/cli.py's signal handler ending with `os._exit(1)` instead of raising the signal again -> cbase_test.sh's `INT: the deploy ended with status 1, not 130 (signal 2)` red.
- cbase_cli/cli.py installing no handler when it makes the temporary directory -> cbase_test.sh's `INT: a deploy stopped by INT left its temporary directory` red.

## CBASE_VM_IRQ (vm-irq-split)

Each was run with the irq golden files re-rendered from the mutated text, so the named case is the first to fail and not the golden comparison.

- tools/cbase.d/vm_irq.sh's queue-count refusal (`[ "$nq" = "$ncpu" ] || leave ...`) removed -> cbase_vm_test.sh's irq case `the fewer-queues line` red.
- tools/cbase.d/vm_irq.sh's mapping `($3 + 1) % n` made `$3 % n` -> `Tx-Rx-0 is not on vCPU 1` red.
- tools/cbase.d/vm_irq_setup.sh's cmp skipped (`if false`) -> the idempotence case `the second setup does not say unchanged` red (and a daemon-reload on the second run).
- cbase_cli/deploy.py calling vm.irq for an app without the key (narrowed to the OFF case's app, since for every app the deploy section fails first) -> `a deploy without CBASE_VM_IRQ sent other than one SSM command` red.
- cbase_cli/vm.py's irq setup warning ending the deploy (`sys.exit(cli.EXIT_FAIL)`) -> `a deploy whose irq setup fails: status 1, not 0` red.
- tools/cbase.d/vm_irq.service with `Before=cbase-x.service` -> `vm_irq.service orders, requires or binds something` red.
- tools/cbase.d/vm_irq_check.sh's irqbalance-active rule dropped -> the STUB_ACTIVE=1 check case `the check does not refuse an active irqbalance` red.
- tools/cbase.d/vm_irq.sh's wait loop disabled (`while false && ...`) -> `the program did not say it waited` red.
- cbase_cli/vm.py's dry-run line for CBASE_VM_IRQ disabled (`if False:`) -> the irq case `the dry run's irq line` red.
- cbase_cli/cli.py's runner back to `close_fds=True` (Python's default, the port's behaviour until here: a parent make's jobserver pipe was closed, so `make serve-binary` under `make -j check` warned "jobserver unavailable", which CI's VM suite caught) -> launcher_test.sh's `an inherited descriptor did not reach the child cli.run started` red.
- cbase_cli/vm.py given `import subprocess` -> py_check.sh's `a module starts a process outside cli.run` red (a planted `os.execvp` is refused first, so the check cannot go blind).

## CBASE_MEDIA (media-folder)

Each was run on the section named (`CBASE_TEST_ONLY='conf media'`, group-template for the last), and restored by editing back.

- cbase_cli/static.py's prune listing with `--prefix ""` and the folder guard disabled (`if False and (...)`) -> cbase_test.sh's media section `the prune deleted other than the folder's stale file` red, the comparison showing `DELETE /site-bucket/_media/mgone/m/a.webp 204` as the extra line.
- cbase_cli/conf.py's `_media` prefix refusal disabled (`if False:`) -> `a bad cbase.conf (cbase.conf line 2: CBASE_STATIC_PREFIX cannot be _media or inside it): status 0, not 1` red.
- cbase_cli/stack.py's media behaviour given a `FunctionAssociations:` line (the Router's key) -> `/m/* has the Router on it` red.
- tools/cbase.d/templates/app.yaml's MediaWrites Resource widened to `__BUCKET__/*` -> `MediaWrites is not the app's m/ alone` red.
- cbase_cli/stack.py emitting the media behaviour after the other routes -> `the first behaviour is [          - PathPattern: "/api/*"], not /m/*` red.
- cbase_cli/conf.py's CBASE_STATIC = none refusal for media disabled (`if False:`) -> `a bad cbase.conf (cbase.conf line 3: CBASE_MEDIA keeps the uploads in the static group's bucket, and CBASE_STATIC is none): status 0, not 1` red.
- cbase_cli/stack.py's `stk_caps = "CAPABILITY_IAM"` for a media app made `""` -> `a media app's change set lacks CAPABILITY_IAM` red (the fake's log shows `caps=`).
- tools/cbase.d/templates/group-vm.yaml's RoleName Export removed -> cbase_group_test.sh's group-template case red, its diff showing the two removed lines (`Export:` and `Name: cbase-vm-g4-role`) against the golden text.

## The static folder rule (static-prefix-nesting)

Each was run on a copy of tools/ with `CBASE_TEST_ONLY=nesting` (group-template for the last two), under `env -i`, and checked to fail on its own assertion, not on an import error.

- The test against the code before the fix (77452ed6) -> `a join inside another member's folder: status 0, not 1` red.
- cbase_cli/state.py's `folders_overlap` reduced to `a == b` -> `a join inside another member's folder: status 0, not 1` red.
- `folders_overlap` without the holding direction (`b.startswith(a + "/")`) -> `a join whose folder holds another member's: status 0, not 1` red.
- The join's overlap check off (`j = -1`) -> `a join inside another member's folder: status 0, not 1` red.
- The read's overlap check off (`j = -1`) -> `a state file with overlapping folders: status 0, not 1` red.
- The join's line naming the app instead of the folder -> `a folder beside another's: stdout lacks [side joined static group g1: app=side folder=sites-admin/]` red.
- tools/cbase.d/templates/group-static.yaml given a line off its golden text -> cbase_group_test.sh's `group-template static g4 differs from its golden text` printed, red.
- The same, with the golden case's `|| true` removed -> the run ends without naming the case (`the run stopped before its end`), as before the fix.

## Media uploads (presigned-upload)

Each was run on the program named (rebuilt after the edit, its objects touched a second later since make compares whole seconds), and restored by editing back.

- providers/aws/src/aws_json.c's content-length-range condition dropped from the policy -> smoke_s3_post's `a file over the range` and `an empty file` cases red (`res.status == status`, got 204, want 400), and unit_s3_post's two policy-body checks red.
- aws_json.c's `{"key":K}` condition turned into `["starts-with","$key","_media/"]` -> smoke_s3_post's `the key changed` case red (`res.status == status`, got 204, want 403; the move out of the folder is still refused), and unit_s3_post's two policy-body checks red.
- aws/s3_post.c's cb_s3_post_sign over the base64-decoded policy JSON instead of the base64 text -> unit_s3_post's `sig == EX_SIGNATURE` (AWS's example) red, and every upload in smoke_s3_post refused (`res.status == 204` red, then the read-back checks).
- aws/s3_post.c's expires_s cap (`expires_s > CB_S3_POST_MAX_EXPIRES_S`) removed -> unit_s3_post's `refusals` red on the 301 case and on `f.n == 0`.
- core/src/media.c's type table given `image/svg+xml` -> unit_media's `types` red (`cb_media_post_with(... bad[i] ...) == CB_E_INVALID`, got 0, and `r.calls == 0`).
- core/src/media.c's `max_bytes > MEDIA_MAX_BYTES` refusal removed -> unit_media's `sizes` red (10 MiB + 1 taken, and the place reached).
- core/src/config.c's CBASE_MEDIA_PREFIX `/m/` ending check removed -> unit_media's `settings` red on `_media/app/m` and `_media/app/x/`.
- tools/cbase.d/test/fake_aws.c's signature comparison skipped (`if (0 && ...)`) -> smoke_s3_post's `a signature made with another secret` case red (got 204), and `one byte of the policy changed` red (got 400, not 403).
- fake_aws.c's field-coverage rule skipped -> smoke_s3_post's `a field the policy does not cover` case red (got 204).
- fake_aws.c's Access-Control-Allow-Origin echo dropped (the origin never kept) -> smoke_s3_post's listed-origin checks red on the POST, the GET and the preflight (lines 226, 227, 244, 254 to 256).
- core/src/media.c calling cb_s3_post_form_make directly -> `make symbol-gate` red: the local-only example does not link (`Undefined symbols ... _cb_s3_post_form_make, referenced from _cb_media_mutant in media.o`); restored, the gate reads 834 symbols and 120 of 32 aws objects and passes.
- aws/s3_blob.c's Host length check removed (the `name:port` Host cut, unchecked, as before gcc's -Wformat-truncation caught it) -> unit_s3_blob's `del_at(ep, "k") == CB_E_INVALID` red (got CB_E_IO: the cut host was sent for).
- aws/s3_blob.c's request path length check removed -> unit_s3_blob's `del_at("http://127.0.0.1:1", key) == CB_E_INVALID` red (got CB_E_IO: the cut path was sent).
- core/src/media.c's cb_media_configure dropping the place it opened before instead of closing it (`memset` without `cb_media_close`) -> unit_media under gcc's LeakSanitizer red (`96 byte(s) leaked`, the S3 context of the first configure; run in an ubuntu:24.04 container, since macOS's ASan has no leak check).

## lib/tz and lib/ics, the zone table, the time gate (zones-calendar)

Each was run on the test named, restored by editing back, and the objects deleted.
A mutation of the ics writer was run with the goldens already written from the unbroken code, so the named assertion is not hidden behind a golden that moved with it; where the golden comparison fails first, the named test's own assertion is red as well.
The oracle's checks (`lib/ics/test/ics_oracle.py`) were run with the goldens re-rendered from the mutated writer.
Oracle data: `lib/tz/test/transitions.tsv`, from Python's zoneinfo (tools/tz_gen.py).

- lib/tz/tz.c: the last week (w = 5) taken as week 4 -> tz_test's `oracle: tz_rule_transitions gives each transition zoneinfo has` red (Antarctica/Troll's M3.5.0 first), and `parser: J and n dates, and the last week` (the last Sunday of October 2027 is the 31st).
- lib/tz/tz.c: the /time default of 02:00 dropped (0) -> `oracle: tz_rule_transitions gives each transition zoneinfo has` and `parser: fields of a few rules` red.
- lib/tz/tz.c: an overlap taking the second instant -> `overlap: a time that happens twice takes the first` red, and `oracle: local times around a transition convert back` (`back <= u`).
- lib/tz/tz.c: a gap read in the later offset -> `gap: a time that never happens moves forward by the gap` red (New York 02:30 is not 07:30 UTC).
- lib/tz/tz.c: DST decided from the instant's own year only -> `gap: a southern zone's gap and overlap, and a zone whose DST is the lesser offset` and the oracle's one-minute-either-side check red (Australia/Lord_Howe).
- lib/tz/tz.c: the transition instant read as before the change (`<` for `<=`) -> `oracle: one minute either side of a transition has the offset before and after` red (the instant itself).
- lib/tz/tz.c: Jn counting February 29 -> `parser: J and n dates, and the last week` red (J60 is March 1 in 2028).
- lib/tz/tz.c: an hour of 168 accepted, a bare M13 accepted, a missing end date defaulted, text after the rule accepted -> `parser: refusals` red on `EST5EDT,M3.2.0/168,M11.1.0`, `EST5EDT,M13.1.0,M11.1.0`, `EST5EDT,M3.2.0` and `EST5EDT,M3.2.0,M11.1.0,M1.1.1` each.
- lib/tz/tz.c: the POSIX offset sign not inverted -> `parser: fields of a few rules` and the oracle's offsets red.
- lib/tz/tz.c: tz_find matching a prefix -> `gap: bad arguments write nothing` red (`America/New_Yorkx`).
- lib/tz/tz.c: the minute range not checked -> `gap: bad arguments write nothing` red (minute 1440).
- lib/tz/tz.c: an instant before 1970 truncated instead of floored -> `fixed: KST-9 and <+08>-8 at the year boundaries` red (the 1969-12-31 23:59:59.999 UTC reading).
- lib/tz/tz.c: a summer time read as standard (the DST-only branch of tz_rule_utc_ms removed) -> `weekly: a 07:00 run stays at 07:00 local across both changes, and the cities' gap moves between 6 and 5 hours` red.
- lib/tz/tz.c: a fixed rule counted as DST -> `fixed: KST-9 and <+08>-8 at the year boundaries` red (the abbreviation).
- lib/tz/test/transitions.tsv: one abbreviation changed (`EDT` to `EDX`) -> `oracle: one minute either side of a transition has the offset before and after` red, and a transition line deleted -> the count line (`the oracle holds 49 transitions, the rule gives 50`) red.
- lib/tz/tzdb.tsv: New York's rule changed to M3.3.0 -> `parser: every rule of lib/tz/tzdb.tsv parses, and the five of this test are the committed ones` red, and Seoul's rule made `KST-9,M1` -> the same test red on the parse.
- lib/ics/ics.c: the fold limit 75 made 76 -> ics_test's `fold: the 75th octet stays, the 76th goes to a continuation line of 74` and the golden shape check red.
- lib/ics/ics.c: a UTF-8 sequence not kept whole -> `fold: Hangul and Norwegian text folds only between characters` red (`fold inside UTF-8`).
- lib/ics/ics.c: `;` not escaped, and CRLF written as two newlines -> `escape: backslash, semicolon, comma and newlines in text` red.
- lib/ics/ics.c: control bytes not replaced in a UID host -> `escape: a control byte in id, host or url cannot inject a line` red.
- lib/ics/ics.c: the writer counting only what fits -> `length: the length needed, snprintf-style, whatever the capacity` red (length with no buffer is 0), and no NUL on a full buffer -> the same test red (`cut to fit`).
- lib/ics/ics.c: the zone ignored (UTC written) -> `zone: a repeating event is written in the zone's local time with a VTIMEZONE from its rule` red, and the golden for New York.
- lib/ics/ics.c: the last week written `5` instead of `-1` -> `zone: the last week is -1, a time other than 02:00 is the part's DTSTART` red.
- lib/ics/ics.c: DAYLIGHT's offsets swapped -> `zone: a repeating event is written in the zone's local time with a VTIMEZONE from its rule` red.
- lib/ics/ics.c: STANDARD's onset read on the standard wall clock instead of the DST one -> `zone: the last week is -1, a time other than 02:00 is the part's DTSTART` red (Oslo's 03:00).
- lib/ics/ics.c: a rule with a /24 end accepted by the VTIMEZONE -> `errors: an unknown zone, or a rule the VTIMEZONE cannot say` red (Cairo).
- lib/ics/ics.c: an unknown zone written in UTC -> the same test red.
- lib/ics/gcal.c: the link without `ctz` -> `zone: the link carries ctz and local times for a repeating event, UTC otherwise` red.
- lib/ics/ics.c: no UID host required -> `errors: refusals leave the empty string` red (`no UID host accepted`); end before start accepted -> the same test red; the upper year bound removed -> `time: UTC stamps, floored to the second, either side of the epoch` red.
- lib/ics/ics.c: a three-digit degree cut to two digits -> the golden comparison red (`golden: the .ics and the link of each case, byte for byte`, weekly.ics).
- lib/ics/gcal.c: `~` percent-encoded -> `gcal: percent-encoding and the link's parts` red.
- lib/ics/test/golden/weekly_oslo.ics: `CEST` made `CEXT` -> `golden: the .ics and the link of each case, byte for byte` red.
- lib/ics/ics.c: the last week written `1` (a wrong VTIMEZONE) -> ics_oracle.py red on weekly_oslo (`the file's zone has offset 2:00:00, zoneinfo 1:00:00`).
- lib/ics/ics.c: STANDARD's onset on the wrong wall clock -> ics_oracle.py red on weekly_ny (`the file's zone has offset -1 day, 19:00:00, zoneinfo -1 day, 20:00:00`).
- lib/ics/test/golden/weekly_ny_utc.ics: the UTC control replaced by a zoned event -> ics_oracle.py's `the control is in UTC` red, the negative control that shows the oracle sees the old bug.
- tools/tz_zones.awk: zones written in reverse order -> tools/tz_zones_test.sh `the order named is not kept` red; an unknown name ignored, a duplicate accepted, an empty list accepted -> the refusal cases (`status 0, not 1`) red; every zone of the tsv written -> `three zones asked, 596 written` red; the tsv's rule replaced by the name -> `Oslo's rule is not the tsv's` red.
- core/src/util/clock.c given `tzset()`, and lib/tz/tz.c given `localtime` -> core/test/unit_time_gate.c's `no_zone_lookup_goes_through_libc` red, naming the file and line each; `mktime` dropped from the gate's list -> `the_scanner_sees_each_name` red.
- lib/tz/tz.h given `foolish` and lib/ics/ics.h given `AWS` in their first lines -> core/test/unit_name_gate.c's `each_side_names_only_its_own` red, naming the file and the pattern.

tools/tz_gen.py is a generator, not a test, and its refusals were run rather than mutated: with no tools/tz_skip.txt it stops naming America/Havana, Asia/Gaza, Asia/Hebron and Cuba; with a stale line in the list it stops naming the zone; `Rule("EST5EDT")` stops with the no-dates refusal; and a second run writes both files byte for byte the same.
- lib/ics/ics.c's and gcal.c's refusal of a repeating event with no zone removed (the event written in UTC again, the drift bug) -> ics_test's `refusal: a repeating event with no zone is not written in UTC` red twice (`ics_write wrote a weekly event with no zone`, `gcal_url wrote a weekly event with no zone`).

## The resident AWS CLI (tools/cbase.d/test/aws_resident.py, aws_client.c, aws_resident_test.sh)

- aws_resident.py's child not replacing os.environ (it keeps the server's) -> aws_resident_test.sh `an environment change: a dead endpoint: exit status 255 through aws, 0 resident` red.
- aws_resident.py's child not changing directory -> `s3 cp up, a relative path: exit status 0 through aws, 255 resident` red.
- aws_client.c sending {0, 1, 0} as its descriptors (stderr lost) -> `a missing key: exit status 254 through aws, 255 resident` red (and its stderr diff behind it).
- aws_client.c's read treating EOF as "read again" (it ignores EOF) -> `the client did not end within 5 s of the server's death in the middle of a call (it hangs)` red, the bound a counter loop.
- aws_client.c not installing its TERM handler -> `TERM: the CLI's child is still running 3 s after its client got the signal (not forwarded)` red; the same for INT.
- cbase_test.sh's signals section with the TERM handler removed stays green: its shim answers describe-stacks with a 429 itself and the tool sleeps in its retry, so no signal ever arrives while a client call is running, and the signal goes to the tool, not to the client. What holds the forwarding is aws_resident_test.sh's `held_signal` (a call held in the fake, the signal sent to the client, the server's child gone).
- lib.sh's resident_python given a frozen aws (a stub script) -> `CBASE_TEST_AWS=resident: ... is not a Python awscli (a frozen build?)` fails the run, and aws_resident_test.sh without CBASE_TEST_AWS=resident prints SKIPPED and exits 0.
- aws_resident.py's server waiting for each handler before it accepts the next (a serializing server) -> aws_resident_test.sh `two calls held at the fake's gather did not both end within 10 s (the server serves one at a time)` red, the bound a counter loop.
- aws_resident.py's handler ignoring its lifeline (EOF: the server is gone) -> `the client did not end within 5 s of the server's death in the middle of a call (it hangs)` red.

## lib.sh's writers and an early-closing reader (test-since-epipe)

`CBASE_TEST_ONLY=helpers bash tools/cbase.d/test/cbase_test.sh` on macOS, each mutant restored by copying the saved fixed file back and touching it:

- lib.sh's since() back to `sed ... || [ $? -eq 141 ]` (main before this fix) -> `since, read by an early-closing grep with SIGPIPE ignored, failed the pipeline` red (BSD sed printed `sed: stdout: Broken pipe` and exited 1; GNU sed exits 4 the same way, the CI failure on #57).
- emit_file's write no longer tolerated (`|| true` removed) -> the same assertion red.
- emit_file's number check removed -> `emit_file took a line that is not a number` red.
- emit_file's readable-file check removed -> `emit_file read a file that is not there` red.

## The fake Stripe (tools/fake_stripe, tools/fake_stripe/test)

### On cbase's server (branch fake-stripe-on-core)

The fake is served by cbase's loop, server and router (core/test/fake_stripe_host.c), so its request reader, reqbuf and drain are gone.
Every mutant below was re-run on Linux x86-64 (gcc 13) with `make fake-stripe-test`'s programs, each one edit, built, run, and the file restored from a saved copy with the suite green again after each.
A mutant in core (core/src/net/http.c, core/src/util/str.c) is one of the objects the fake links (cbase.mk FAKE_STRIPE_CORE), rebuilt for the run.

The old reader's mutants, moved to what now enforces each limit:

- the reqbuf refusal (`hlen + blen > sizeof reqbuf - 1`) has no equivalent: cbase keeps the head (16 KiB) and the body (1 MiB) under caps of their own in a buffer that grows, so no long head can push a body past an end.
  Its nearest is the body cap: http.c scan_head's last `if (x > max_body) return -413;` removed -> test_limits.c `a body one byte past 1 MiB is 413` red (answered 200) and `Content-Length one past the limit is 413` red (408: the server waited for a body it should have refused).
- the same mutant under `make fake-stripe-asan` -> the same two assertions red, and no AddressSanitizer report: there is no fixed buffer left to write past, which is the point of the move.
- the Content-Length parse back to `strtoull` -> its equivalent, scan_head's digit check (`if (v[k] < '0' || v[k] > '9') return -400;`) removed -> `Content-Length '12abc' is refused with 400` red (408), and `'-1'`, `'+12'`, `'0x10'`, `'1 2'`, `'1e3'`, `'12.0'` each red (408 or 413).
- the second Content-Length not compared with the first -> scan_head's `have_cl && x != cl` refusal made false -> `two different Content-Length headers are refused` red (answered 200).
- both of scan_head's body-cap checks removed (the one in the digit loop and the one after it) -> `Content-Length '99999999999999999999' is refused with 413` red (408), with the two 413 cases above; either check alone holds it, so each alone survives that case.
- NOT HELD, and gone: the fake's `drain`. cbase's server answers a refusal and closes; the refusal cases pass on Linux, where the old note said an RST would show.

The fake's own mutants, re-run against the new code:

- the signature over the body without the `T.` prefix -> test_webhook.c's `passes with the configured secret` red for every event (and the tolerance cases behind it).
- the id generator not seeded from `--seed` (a fixed name) -> test_client.c's `a different seed gives a different id` and `default seed is a fixed name` red.
- the id generator's state xored with the wall clock -> `ids do not depend on the wall clock` red.
- `AMOUNT_MAX` and `QTY_MAX` made INT64_MAX -> `a unit_amount past 99999999 is refused`, `int64 amounts that would overflow the total are refused` and `a quantity past 999999 is refused` red.
- `url_ok` always true -> `a success_url with CR LF is refused`, `a cancel_url with CR LF is refused` and `a success_url with a space is refused` red.
- the event queue back to 64 events (queue_event drops past 64 a call) -> `70 checkout.session.expired webhooks arrive (got 64)` red.
- `sane_state` always true -> `a session whose account index is out of range is refused at start` red, and the status, line item and charge index cases behind it.
- `sane_state`'s status range check alone removed -> `a session whose status is out of range is refused at start` red, and no other.
- `--port` read with `atoi` -> `--port 12abc is refused`, `--port 70000 is refused`, `--port -1 is refused` red.

New with the move:

- the state's lock taken out of fs_handle -> test_client.c `4 clients at once make every session` red (152 of 400 made), `every session made at once has an id of its own` red (2 shared) and `reads back as it was made` red; red in each of four runs.
  Under `make fake-stripe-asan` the same three red, and UBSan's `index 14197 out of bounds for type 'account_t [256]'` in j_session.
- the harness's per-thread answer buffer made one static buffer again (`_Thread_local` dropped) -> `4 clients at once make every session` red (340 of 400) and `reads back as it was made` red (47 with another's amount): the case cannot pass on a client that is not safe at once.
- the host's body cap one byte short (`o.max_body = FS_REQ_MAX - 1`) -> `9 KB of headers and a 1048576-byte body are served` red (413).
- http.c scan_head's 431 for a head past CB_HTTP_MAX_HEAD removed -> `a head past 16 KiB is 431` red (408).
- the host ignores cb_http_query_each's refusal -> `a bad percent escape is refused in Stripe's shape` red (the fake read no t) and `a value past 1023 bytes is refused` red (answered 200).
- reads_form true for every call -> `a call that reads no form ignores it` red (a GET refused for its body).
- cb_url_decode's percent branch never taken (core/src/util/str.c) -> `an escape decodes` and `a bad percent escape is refused in Stripe's shape` red.
- cb_http_query_each stopping at an empty pair (the old parser instead kept it as a pair with an empty key and went on) -> `an empty pair is skipped, not the end` red.
- the host's `s->close = true` removed -> `an answer to a keep-alive request still closes` red.

### Before the move (macOS, clang)

`make fake-stripe-test` on macOS (clang), each mutant one edit of tools/fake_stripe/fake_stripe.c, restored from a saved copy and the suite green again after each:

- the `hlen + blen > sizeof reqbuf - 1` refusal removed -> test_limits.c's `9 KB of headers and Content-Length 1048576 is refused with 400` red (the fake answered 200 and wrote past reqbuf), and every later case in that program red behind it (`a body that fills the room left exactly is accepted`, `one byte more than fits is refused with 400`: the fake was gone).
- the same mutant under `make fake-stripe-asan` -> `ERROR: AddressSanitizer: global-buffer-overflow ... WRITE of size 10449 ... 0 bytes after global variable 'reqbuf' ... read_request`, and the same assertions red.
- the Content-Length parse back to `strtoull` -> `Content-Length '12abc' is refused with 400` red (answered 200), and `'-1'`, `'+12'`, `'0x10'`, `'1 2'`, `'1e3'`, the empty value each red behind it.
- the second Content-Length not compared with the first -> `two different Content-Length headers are refused` red.
- the signature over the body without the `T.` prefix -> test_webhook.c's `passes with the configured secret` red for every event (and the tolerance cases behind it).
- the id generator not seeded from `--seed` (a fixed state) -> test_client.c's `a different seed gives a different id` and `default seed is a fixed name` red.
- the id generator's state xored with the wall clock -> `ids do not depend on the wall clock` red (the same-seed pair a second apart differs).
- `AMOUNT_MAX` and `QTY_MAX` made INT64_MAX -> `a unit_amount past 99999999 is refused` and `a quantity past 999999 is refused` red.
- `url_ok` always true -> `a success_url with CR LF is refused`, `a cancel_url with CR LF is refused` and `a success_url with a space is refused` red.
- the event queue back to 64 events -> `70 checkout.session.expired webhooks arrive (got 64)` red.
- `sane_state` always true -> `a session whose account index is out of range is refused at start` red, and the status, line item and charge index cases behind it.
- `sane_state`'s status range check alone removed -> `a session whose status is out of range is refused at start` red, and no other.
- `--port` read with `atoi` -> `--port 12abc is refused`, `--port 70000 is refused`, `--port -1 is refused` red.

NOT HELD: the fake's `drain` (it reads and drops what a refused request still sends, so the close is a FIN and not an RST that can take the 400 from the client). With `drain` made a no-op the suite stays green on macOS, where loopback delivers the 400 either way; it is there for Linux's stack and CI is where it would show.

## queryAdd: cbc_query_add for a TypeScript page (ts-query-add)

socket.test.ts's queryAdd case encodes through the module's cbcw_query_add and reads the path back, the call's URL, the bound and the refusals.
The socket.ts mutants are rows in client/test/mutants.py (TS).
The cbc_wasm.c mutants were each made in place, the modules rebuilt, and the file restored from a copy.

Each turns the queryAdd case red:

- socket.ts: the value written over the byte that ends the key -> the first `assert.equal` (`/api/hello?name=Ada%20%26%20Grace`) red.
- socket.ts: CBC_E_FULL answered with the path as it was -> `Missing expected exception (RangeError)` red.
- socket.ts: a refused key answered with the path as it was -> `Missing expected exception (TypeError)` red.
- socket.ts: the check against the io buffer removed -> the RangeError for 65279 bytes of value red (a TypeError came).
- socket.ts: the check of a path already past CBC_PATH_MAX removed -> the RangeError for a 257-byte path red (a TypeError came).
- cbc_wasm.c: cbcw_query_add answers the old length on a refusal -> `Missing expected exception (RangeError)` red.
- cbc_wasm.c: a NUL in the key ends it early -> `Missing expected exception (TypeError)` red.
- cbc_wasm.c: the key left without its ending NUL -> an `assert.equal` of an encoded path red.
- cbc_wasm.c: the bound one byte past CBC_PATH_MAX -> `Missing expected exception (RangeError)` red.
- cbc_wasm.c: the value read from the byte that ends the key -> an `assert.equal` of an encoded path red.
- cbc_wasm.c: the value bound of the door one byte wider -> the door's `-2 !== -1` red.
- client.c: cbc_query_add without its `*len > cap` check, the owner of the door's path_len -> the door's `261 !== -1` red.

## OIDC exp and iat bounded where they are read (2026-11-26: core_json.c, unit_oidc, fz_oidc)

`cb_js_oidc_claims` refuses an `exp` or `iat` outside 0 to `CB_OIDC_TIME_MAX` (`oidc_time`), so the skew sums in oidc.c `verify` and the milliseconds in auth.c `oidc_claim` fit.
Each mutant was one edit, the file restored by rewriting it with its objects deleted, run on Linux (gcc, the asan build: ASan and UBSan, no recovery) as `build/asan/test/unit_oidc` and `build/asan/fuzz/oidc` on each `repro-*` of `core/fuzz/corpus/oidc`.
- core_json.c: the upper bound dropped (`*out >= 0` alone) -> `claim_times_bounded_where_read` `got == CASES[i].ok` red (five cases), then UBSan `oidc.c:364:32: signed integer overflow: 9223372036854775807 + 59` in `claim_times_bounded_before_the_signature`; replay of `repro-exp-ms-overflow` and `repro-exp-ms-overflow-large` FZ_CHECK `id->exp >= 0 && id->exp <= CB_OIDC_TIME_MAX`, of `repro-exp-skew-overflow` the same UBSan line; a mode 1 input with exp 253402300800 FZ_CHECK `c.exp >= 0 && c.exp <= CB_OIDC_TIME_MAX && c.iat >= 0 && c.iat <= CB_OIDC_TIME_MAX`.
- the same mutant with the two verifier-level tests left out of the run -> `a_far_exp_signs_in_at_the_bound_only` UBSan `auth.c:627:13: signed integer overflow: 179000000000000661 * 1000`.
- core_json.c: the lower bound dropped (`*out <= CB_OIDC_TIME_MAX` alone) -> `claim_times_bounded_where_read` `got == CASES[i].ok` red (three cases), then UBSan `oidc.c:364:50: signed integer overflow: -9223372036854775808 - 60`; replay of `repro-iat-skew-overflow` the same UBSan line.
- core_json.c: the upper bound off by one (`<` for `<=`) -> `claim_times_bounded_where_read` `got == CASES[i].ok`, `claim_times_bounded_before_the_signature` `verify(...) == CB_OK` and `id.exp == CB_OIDC_TIME_MAX`, `a_far_exp_signs_in_at_the_bound_only` `oidc(...) == 200` red.
- core_json.c: the lower bound off by one (`> 0` for `>= 0`) -> `claim_times_bounded_where_read` `got == CASES[i].ok` and `claim_times_bounded_before_the_signature` `verify(...) == CB_OK` (iat 0) red.
- core_json.c: `iat` read with `cb_json_get_i64` again -> `claim_times_bounded_where_read` `got == CASES[i].ok` red (three cases), then UBSan `oidc.c:364:50`; replay of `repro-iat-skew-overflow` the same.
- core_json.c: `exp` read with `cb_json_get_i64` again -> `claim_times_bounded_where_read` `got == CASES[i].ok` red (five cases), then UBSan `oidc.c:364:32`; replay of `repro-exp-ms-overflow` and `repro-exp-ms-overflow-large` FZ_CHECK `id->exp >= 0 && id->exp <= CB_OIDC_TIME_MAX`, of `repro-exp-skew-overflow` UBSan `oidc.c:364:32`; the mode 1 input FZ_CHECK at fz_oidc.c:99.
- auth.c: `oidc_claim` holds the token until 0 -> `a_far_exp_signs_in_at_the_bound_only` `oidc(...) == 400` and `refused(CBW_WHY_ACCOUNT, CBW_ACCOUNT_E_BAD_IDENTITY)` red, and `new_identity_asks_a_name_then_signs_in` and `link_rules` behind it.

## OAuth server step 1 (2026-12-01: CBASE_TRUSTED_PROXIES, CBASE_OAUTH_*, oauth_server boot rules, forwarded viewer address)

Each mutant was one edit, built and run as `build/test/unit_trusted_proxy` or `build/test/unit_config` (the fuzz mutants as `build/asan/fuzz/<target>` on `core/fuzz/corpus/<target>`), and the file restored by rewriting it with its objects rebuilt after a whole-second wait.
`core/src/net/trusted_proxy.c`, `matcher and list parse`:
- trusted_proxy.c: `bits_equal` returns true once the whole bytes agree (the leftover bits ignored) -> `the_matcher` `172.31.255.255` in, `172.32.0.0` out, for `172.16.5.9/12`.
- trusted_proxy.c: `cb_proxy_list_has` without the family compare -> `the_matcher` `0.0.0.0/0` holds no IPv6 and `::/0` no IPv4 (lines 114 and 115).
- trusted_proxy.c: the prefix bound always 128 -> `the_list_refuses` `10.0.0.0/33` taken (`!ok`, `l.n == 0`, the sentence).
- trusted_proxy.c: IPv4-mapped detection never true -> `the_list_takes` (`2001:db8::/32` and the mapped `/104` entry refused: `ok`) and the mixed list.
- trusted_proxy.c: the empty-entry check off -> `the_list_refuses` sentence lacks "empty entry" (three entries).
- trusted_proxy.c: `cb_proxy_list_has` true for the empty list -> `the_matcher` `!cb_proxy_list_has(&empty, "10.0.0.1")` and `the_chain_right_to_left` with no proxies (the right-most entry skipped).
`cb_forwarded_client`:
- trusted_proxy.c: the walk takes the right-most entry whatever the list says -> `the_chain_right_to_left` `203.0.113.7, 10.0.0.5` and the spoofed-leftmost case.
- trusted_proxy.c: the leftmost-when-all-trusted rule dropped -> `the_chain_right_to_left` `10.0.0.9, 10.0.0.5` == `10.0.0.9`, `forwarded_header` the same for `for=`.
- trusted_proxy.c: an unbracketed IPv6 taken in Forwarded -> `the_chain_refuses` `for=2001:db8::1` and the quoted form.
- trusted_proxy.c: an entry that is no address skipped instead of ending the walk -> `the_chain_refuses` `203.0.113.7, garbage`, the empty right-most entry and `for=203.0.113.7, for=unknown`.
- trusted_proxy.c: X-Forwarded-For read before Forwarded's for= is tried -> `forwarded_header` Forwarded over X-Forwarded-For, `the_chain_refuses` `for=unknown` with a good X-Forwarded-For, and the `Forwarded` case of `viewer_key_behind_a_proxy`.
- trusted_proxy.c: a second `for=` in one element no longer voids it -> `the_chain_refuses` `for=203.0.113.7;for=198.51.100.1`.
- trusted_proxy.c: the element split ignores quotes -> `forwarded_header` `by="x, for=6.6.6.6"`.
- trusted_proxy.c: the pair split ignores quotes -> `forwarded_header` `by="x;for=6.6.6.6"`.
- trusted_proxy.c: the Forwarded chain bound one past 64 -> `the_chain_refuses` 65 `for=` elements taken.
- trusted_proxy.c: the X-Forwarded-For chain bound one past 64 -> `the_chain_refuses` 65 entries taken.
- trusted_proxy.c: the walk starts at the left (`i` from 0) -> fz_forwarded replay FZ_CHECK `strcmp(out2, out3) == 0` (the spoofed entry added at the left of X-Forwarded-For changes the answer).
`cb_viewer_key`:
- rate_limits.c: a request's repeated X-Forwarded-For lines not joined (the first only) -> `viewer_key_behind_a_proxy` the two-line case == `203.0.113.7`.
- rate_limits.c: the peer's membership in the list not checked -> `viewer_key_behind_a_proxy` the three untrusted-peer cases (`198.51.100.9`).
- rate_limits.c: the peer read as a bare address only (no `ip:port`) -> `viewer_key_behind_a_proxy` the `10.0.0.5:5555` and bracketed-peer cases.
- rate_limits.c: the peer check on a trusted peer made always true -> fz_viewer_key replay FZ_CHECK `cap == 0 || from_proxy || strcmp(out, base) == 0` (seed `untrusted-peer`).
- rate_limits.c: the `trusted_proxies.n > 0` guard removed -> unit_trusted_proxy green: an equivalent mutant, kept as a fast path (the empty list matches nothing, and the matcher mutant above is what the empty-list cases catch).
`core/src/config.c` and `core/src/boot.c`:
- config.c: `CBASE_OAUTH_CODE_TTL_S` lower bound 9 -> `proxy_and_oauth_settings` `9` taken (`rc == CB_E_INVALID`).
- config.c: `CBASE_OAUTH_REGISTER_BURST` lower bound 0 -> `proxy_and_oauth_settings` `0` taken.
- config.c: the resource path's `?` and `#` check removed -> `proxy_and_oauth_settings` `/mcp?x=1` and `/mcp#frag` taken.
- config.c: the resource path length bound 129 -> `proxy_and_oauth_settings` the 129-byte path taken.
- config.c: the redirect allowlist's blank check removed -> `proxy_and_oauth_settings` `https://a.example/cb, https://b.example/cb` taken.
- config.c: the trusted proxy text not parsed -> `proxy_and_oauth_settings` `c.trusted_proxies.n == 2` and every list refusal.
- boot.c: the `CBASE_PUBLIC_URL` refusal for `oauth_server` off -> `oauth_server_boot_rules` `cb_boot == CB_E_INVALID`.
- boot.c: the storeless refusal for `oauth_server` off -> `oauth_server_boot_rules` both storeless cases (`cb_boot == CB_E_INVALID`, then the sentence).
Found by the fuzz target, not by a unit test: fz_viewer_key (libFuzzer, 11 M runs after the fixes) first disagreed with `peer_host` on a peer `[10.0.0.55` with no closing bracket (the old cut-at-the-bracket reading took it for `10.0.0.55`); `peer_host` now takes a bare address or the strict `ip:port` only.

## OAuth server step 2 (2026-12-01: PKCE, redirect URIs, the form reader, the OAuth JSON)

Each mutant was one edit, built and run as `build/test/<unit>` (the fuzz mutants as `build/asan/fuzz/<target>` on `core/fuzz/corpus/<target>`), and the file restored from a copy with its objects rebuilt after a whole-second wait.
A mutant that loops forever is killed by a 20 s alarm (counted as killed).
`core/src/oauth/pkce.c` (`unit_oauth_pkce`):
- pkce.c: the verifier's upper bound one past 128 -> `verifier_shapes` the 129-byte verifier taken.
- pkce.c: the verifier's lower bound 43 -> 44 -> `rfc_vector` (`cb_pkce_verifier_valid(RFC_VERIFIER)` and the check) and the 43-byte case.
- pkce.c: `~`, `_` and `-` each dropped from the verifier alphabet -> `verifier_shapes` (the full unreserved set) and `rfc_vector`.
- pkce.c: the challenge length test `!=` 43 -> `<` 43 -> `challenge_shapes` the 44-byte and the padded challenge taken.
- pkce.c: the alphabet check off, and `+` or `/` added -> `challenge_shapes` the standard-alphabet challenges.
- pkce.c: the compare cut to 20 bytes -> `a_wrong_verifier` the challenge that differs in its last character.
- pkce.c: the verifier validity check dropped from `cb_pkce_check_s256` -> `nulls` (a NULL verifier reaches strlen); the challenge check dropped -> `challenge_shapes` (`RFC_CHALLENGE "A"`).
- pkce.c: the hash taken over the challenge instead of the verifier -> `rfc_vector`.
- Survivors, equivalent: `b64_decode(...) == 32` -> `>= 0` (43 characters decode to 32 bytes or fail); `=` added to the alphabet (b64_decode refuses `=` inside the text, and a trailing one makes 44 characters). The canonical-form check is `b64_decode`'s own (it refuses a last character with unused bits set); an earlier re-encode in `cb_pkce_challenge_valid` was a second owner of that rule (its mutant survived) and was removed, `challenge_shapes` `...-cN` and `...-c1` hold the rule.
`core/src/oauth/redirect.c` (`unit_oauth_redirect`):
- redirect.c: the length bound 255 -> 256; blanks and controls, 0x7f, `"`, `<` `>`, backslash, `#` each dropped from the byte refusal; `https://` read case-sensitively -> `parse_refuses` and `parse_parts` (`HTTPS://Claude.AI/Cb`).
- redirect.c: the `]` check for an empty IPv6 literal dropped -> `parse_refuses` `https://[]/x`; the byte after `]` not required to be `:` -> `https://[::1]x80/x` (added, it survived at first); the empty-host check removed -> `https:///x`, `https://:443/x`.
- redirect.c: the port bound 1..65535 as 0..65535 and 1..65536; the five-digit rule off -> `parse_refuses` `:0`, `:65536`, `:000080`.
- redirect.c: `http` allowed off loopback -> `parse_refuses` `http://a.example/x`; loopback by prefix (`localhost`, `127.0.0.1` with strncmp) -> `http://localhost.evil.test/x`, `http://127.0.0.1.evil.test/x`.
- redirect.c: the dot-segment test off, `%2E` read as `%2e` only, the one-dot case dropped, the length guard off -> `parse_refuses` the `..`, `.`, `%2e%2e`, `%2E.`, `.%2e` cases.
- redirect.c: the trailing `/` of an entry kept; an empty entry path refusing instead of matching all; a path match by prefix alone, and by `==` alone; the path compared without case -> `registerable_entries`, `registerable_refuses` (`auth_callback2`, `/API/`) and `registerable_allows`.
- redirect.c: scheme not compared; host compared by prefix; the port of an https entry not compared, and compared for http too -> `registerable_refuses` (`https://localhost:8080/x`, `claude.ai:443`), `registerable_entries` (the loopback entry's own port ignored).
- redirect.c: an entry with a query accepted; the entry length guard off (a 600-byte entry then overflows its copy) -> `registerable_entries`.
- redirect.c: blanks around an entry kept (leading, trailing) -> `registerable_allows`; the scan of later entries after a bad one stopped -> `registerable_entries`.
- redirect.c: `cb_redirect_equal` without the empty check, and case-insensitive -> `equal_exact`; the host's size bound `>=` -> `>` -> `host_for_display`; the output not emptied on refusal -> `host_for_display`.
- Equivalent, removed instead of kept: the explicit `@` refusal in the authority and the `alen == 0` refusal were second owners of what the host byte check and the empty-host check already refuse (their mutants survived); the host check is now their one owner, with a comment, and the tests for `user@host` and `https:///x` hold it.
`core/src/oauth/form.c` (`unit_oauth_form`):
- form.c: an empty piece between `&` an error; an empty key taken; `+` not a space in a key, and in a value; the decoded-NUL check dropped for the key and for the value; the pair bound `>=` -> `>` and +1; `=` found from the end (replaced by a NULL `eq`, memrchr is absent on macOS) -> `each_decodes`, `each_refuses`, `each_caps`.
- form.c: a known key given twice taken; a value of exactly the field's cap taken; the key matched by its first five bytes; the present bit not set; the struct not wiped on refusal; `cb_oauth_params_clear` a no-op -> `params_refuse_duplicates`, `params_caps`, `params_known`, `params_clear`.
- Survivors: `OPENSSL_cleanse(key, ...)` on the reader's stack buffer (a wipe of memory that is dead on return: nothing in a test can observe it); `which >= 0` on an enum the compiler treats as unsigned (the `(cb_oauth_param)-1` case passes either way; the test is kept for a signed one).
`core/src/core_json.c`, OAuth section (`unit_oauth_json`):
- core_json.c: the scope array's blank skip removed (an infinite loop, killed by the alarm) and the empty-token guard removed; `bearer`, `plain`, a secret's expiry 1, a NULL optional written as null, the secret always written, grant types always both, the revocation methods cut to two, `iss` support false -> the byte-for-byte documents of `resource_metadata`, `server_metadata`, `token_body`, `error_body`, `registration_body`.
- core_json.c: the duplicate-key check off (twice: the whole call, and the repeat test of a member, and the unescape of the key) -> `register_duplicates` (`redirect_uris`, two scopes apart, a string with braces between them).
- core_json.c: the body bound 4096 -> 4097; five URIs -> six; zero URIs taken; an empty URI taken; a control byte, 0x7f, each dropped; the UTF-8 check off; the overlong `E0`, `F0`, `C0 C1` leads, the surrogate `ED`, the `F4` limit and the lead range up to `F7` each loosened; the continuation byte check off -> `register_lengths`, `register_redirect_uris`, `register_members` (the cases `\xe0\x80\x80`, `\xf0\x80\x80\x80`, `\xf5...`, `\xc3\x28`, `\xc1\xbf` were added when these first survived).
- core_json.c: an optional member of another type read as absent; the default auth method `client_secret_basic`; the default application type `native`; `application_type` narrowed to `web`; `grant_types` of 5 entries (an empty one is refused by the next rule, `authorization_code` required: that mutant is equivalent); `authorization_code` not required; an unknown grant not refused; the refresh flag always true; a `response_types` array of two or a non-`code` entry taken; a non-object body taken; the error names swapped -> `register_takes`, `register_members`, `register_not_json`, `register_redirect_uris`.
- Survivors, equivalent: the `i + k > n` bound in the UTF-8 check (the text is NUL-terminated, so the byte after the end fails the continuation test anyway); the `depth == 0` early return in the value skip for a scalar closing the object (nothing follows it). Removed as second owners: the `gt == CB_JSON_ARR` and `rt != CB_JSON_ARR` guards (`cb_json_array_len` answers -1 for a non-array; their mutants survived).
Fuzz (`fz_redirect`, `fz_oauth_form`, `fz_oauth_register`, run with their replays and 3 M libFuzzer runs each after the fixes):
- redirect.c: the host byte check always true -> fz_redirect replay FZ_CHECK on the host's bytes (seeds `userinfo-https`, `bracket-junk-port`); `http` allowed off loopback; `#` allowed; `cb_redirect_equal` by 5-byte prefix -> fz_redirect replay.
- redirect.c: the dot-segment test off -> fz_redirect FZ_CHECK on the path's segments (added to the target when this survived); an https entry's port not compared -> fz_redirect FZ_CHECK `!cb_redirect_registerable(uri, other)` (added when this survived).
- form.c: a duplicate known key taken; a value over its cap taken; the pair bound off by one; `cb_oauth_params_clear` a no-op (the refusal's zero struct) -> fz_oauth_form replay (the model in the target).
- core_json.c: the duplicate-key check off; the UTF-8 check off; the 0x7f check dropped (seed `del-in-name` added when this survived) -> fz_oauth_register replay; five URIs -> six taken -> fz_oauth_register.
- Found by the fuzz target, not by a unit test: fz_redirect first failed on its own invariant (an `@` after the host, in a query, is legal; the target now says so); nothing else in 3 M runs of each target.

## OAuth server step 3 (2026-12-01: jwt version 2, the audience rule, cb_auth_check_password, fz_jwt)

Each mutant was one edit, built and run as `build/test/<unit>` (the fuzz mutants as `build/asan/fuzz/jwt` on `core/fuzz/corpus/jwt`), and the file restored from a copy with its object and the test binary deleted so make rebuilt both (a whole-second mtime comparison had made the first batch of mutants run a stale binary: those results were thrown away and redone).
`core/src/auth/jwt.c` (`unit_jwt`):
- jwt.c: the version test taking only 1, only 2, and anything up to 3 -> `v2_round_trip`, `round_trip`, `v2_verify_refusals` (versions 0 and 3..255 over a v2 body and over a v1 body; the v1-body case was added when `> 3` survived).
- jwt.c: the v1 trailing-byte check (`o != n`) off -> `refusals` (the byte too many) and `v2_verify_refusals`; a v2 token with an empty audience taken (`al == 0` off) -> `v2_verify_refusals` (the MAC'd empty audience, with and without a scope); the `+ 1` for the scope length byte -> equivalent, see below.
- jwt.c: the audience alphabet check in the verifier off, and the scope's alphabet check off -> `v2_verify_refusals` (control bytes, 0x80, space in an audience, a double and a trailing space in a scope).
- jwt.c: the scope length required to land on the end (`!=` -> `>`) -> `v2_verify_refusals` (a scope length one short leaves a byte over).
- jwt.c: the username length bound against the payload (`o + ul > n`) -> `v2_verify_refusals` (the version 2 payload cut after the username, which read a length byte from the MAC).
- jwt.c: the scope-without-audience refusal in the minter off -> `v2_mint_refusals`; the 255 bound on aud and scope off -> `v2_mint_refusals` (arrays with no NUL); the 255 bound on email and username off -> `v2_largest_token` (a 256-byte email); the alphabet check off in the minter, and each of its edges (0x20 is the space branch, see below; 0x21 to 0x22; 0x7e to 0x7d and 0x7f; the upper bound dropped; the first, last and doubled space of a scope; spaces allowed in an audience) -> `v2_mint_refusals`.
- jwt.c: version always 2 -> `round_trip` (the v1 recorded token), `recorded_v1_token_verifies` (the minter writes the recorded string byte for byte); the aud bytes or the scope bytes not written -> `v2_round_trip` (payload length and claims).
- jwt.c: `VCACHE_TOKEN_MAX` 512 -> 256 -> `v2_served_by_cache` (a 300-odd character v2 token must cost one HMAC over two verifications); 512 -> 2048 -> `v2_largest_token` (the largest token, 1474 characters, must not be cached).
- Survivors, equivalent: `o + al + 1 > n` as `o + al > n` (the next line's `o + sl != n` refuses the same bytes); `o + ul > n` removed and `o < n ? raw[o++] : 0` as `raw[o++]` (each is a guard against reading the MAC's bytes as a length: with it off the audience length is read from the MAC and the token is refused by a later check, or the guard before it); the minter's `(al > 0 || sl > 0)` for the version (a scope with no audience is already refused above it); the lower alphabet bound 0x21 -> 0x20 (a space never reaches the range test, it is the branch above); `strnlen` -> `strlen` for aud and scope (an unterminated array is over 255 either way: strlen reads on into the next bytes, which are not a NUL for 256 bytes; the strnlen only prevents the over-read).
`core/src/auth/auth.c`, the audience rule (`unit_auth`, `audience_rule`):
- auth.c: the audience check in `verify_as` off; only the first-party half (`aud != 0 && !oauth`); only the OAuth half (`aud == 0 && oauth`) -> `audience_rule` (the OAuth token at `cb_auth_verify_token` and `_bearer`, the first-party token at the OAuth entries).
- auth.c: the same three edits on the socket's user in `bearer_as` -> `audience_rule` (`req->auth_user` first-party refused by the OAuth entry, a user with an audience refused by the first-party one).
- auth.c: `bearer_as` passing `false` or `true` whatever the entry; each of the four public entries with the other flag; the aud or the scope not copied into `cb_user` -> `audience_rule`.
`core/src/auth/auth.c`, `cb_auth_check_password` (`unit_auth`, `check_password_alone`):
- auth.c: the dummy bcrypt for an unknown email removed -> `check_password_alone` (a miss costs at least 10 ms) and `signup_then_signin`; `*out = u` not written -> `signup_then_signin` and `check_password_alone`; a `user_touch_sign_in` added to `check_password_at` -> `check_password_alone` (`last_sign_in_at` unchanged after a successful check).
- auth.c: the lock check off; the clear on success off; `count_failure`'s lock off -> `signin_lockout` and `check_password_alone`; the public entry reading the clock an hour ahead -> `check_password_alone` (the lock it sets is read by `cb_auth_signin`: one count, one clock); the `!password` guard off -> `check_password_alone` (a NULL password).
`core/fuzz/fz_jwt.c` (`build/asan/fuzz/jwt` replaying `core/fuzz/corpus/jwt`; 3.9 M libFuzzer runs of the new target found nothing):
- jwt.c: the scope-without-audience refusal in the minter off -> the claims round trip (`want ? m > 0 : m == CB_E_INVALID`, seed `claims-scope-no-aud`).
- jwt.c: the alphabet's 0x7e -> 0x7f in the minter (seed `claims-del-in-aud`), the scope's double-space rule off (`claims-bad-scope`), the minter's audience check off -> the same line.
- jwt.c: the verifier's audience alphabet check off, and the scope's off -> the `model_text_ok` check on verified claims (seeds `v2-aud-control`, `v2-aud-del`, `v2-scope-double-space`; the first two survived until the seeds were added).
- jwt.c: the empty-audience refusal in the verifier off -> `cl.scope[0] == 0 || cl.aud[0] != 0` (seed `v2-empty-aud-scope`); version always 2 in the minter -> the round trip's verify.
- Survivor at the fuzz level: the v1 trailing-byte check (`o != n` as `o > n`): the target holds no model of the layout's lengths, only of what verified, so `unit_jwt` is its owner.

## OAuth server step 4 (2026-12-01: the store's OAuth rows, schema 11, OAUTHCLIENT# OAUTHCODE# OAUTHGRANT#)

Each mutant was one edit, built and run as `build/test/<unit>`, and the file restored from a copy with its object and the test binary deleted so make rebuilt both (make compares whole seconds).
The DynamoDB conformance mutant ran against DynamoDB Local (`providers/aws/ops/dynamo_local.sh`, the unit as `build/test/unit_conf_auth_dynamo`).
The cases are in `core/test/conformance/auth.c` (`oauth_client_rows`, `oauth_code_rows`, `oauth_code_double_take`, `oauth_grant_rows`; run by `unit_conf_auth_local` and `unit_conf_auth_dynamo`), `providers/local/test/unit_schema11.c`, `providers/aws/test/unit_dynamo_ops.c` (`oauth_rows`) and `providers/aws/test/unit_items.c`.
`providers/local/src/store/store_sqlite.c` (`unit_conf_auth_local`):
- store_sqlite.c: take does not mark the code used (the UPDATE skipped) -> `oauth_code_rows` `g.used` on the second take; the used column not read back -> the same line.
- store_sqlite.c: take ignores the retention (`expires_at <= now` as `< 0`), and `<=` as `<` -> `oauth_code_rows` take at `t0 + 660000` == CB_E_NOT_FOUND (a used code and an unused one).
- store_sqlite.c: the client get's `<=` as `<` -> `oauth_client_rows` get at expires_at; the grant get's `<=` as `<` -> `oauth_grant_rows` get at expires_at.
- store_sqlite.c: client put as a plain INSERT (no replace) -> `oauth_client_rows` the replacing put; grant put as a plain INSERT -> `oauth_grant_rows`; code put as INSERT OR REPLACE -> `oauth_code_rows` the duplicate put == CB_E_CONFLICT.
- store_sqlite.c: touch never answers CB_E_NOT_FOUND, and bind never does -> `oauth_client_rows` touch of a client that is none, `oauth_code_rows` bind of a code that is none.
- store_sqlite.c: bind writes a NULL session; the put binds no session; the session column not read back -> `oauth_code_rows` `g.session_id == sess` (after a bind, and after a put with a session).
- store_sqlite.c: the redirect separator `,` for a newline; the reader's cap one under five -> `oauth_client_rows` five URIs back; the application type, the refresh flag and a grant's client id not read back -> their `T_EQ_INT` / `T_CHECK` lines in the round trips.
- store_sqlite.c: the take's `cb_store_hash_ok` guard removed -> `oauth_code_rows` take of the upper-case spelling of a stored hash (b_hash decodes upper case, so the guard is not redundant: it keeps the one spelling per code on both backends; the case was added when the lower-case-only hash mutant in store.c survived).
`providers/local/sql/schema.sql`, `CB_SCHEMA_VERSION` (`unit_schema11`):
- store_sqlite.c: each table's sweep bound to 0 (the sweep never deletes) -> `expired_rows_go_at_the_next_write` (clients, codes, grants each); the clients sweep `<=` as `<`; the code sweep deleting from the clients table, and the grant sweep deleting from the codes table -> the same case (one table's write must sweep that table only).
- store.h: `CB_SCHEMA_VERSION` left at 10; schema.sql with the clients table renamed -> `a_schema_10_database_upgrades` (`CB_SCHEMA_VERSION == 11`, `user_version() == 11`, the copy beside the database; the open itself fails for the renamed table).
`core/src/store/store.c`, the one validity rule (`unit_conf_auth_local`):
- store.c: the client's `expires_at > 0` as `>= 0`, the code's, the grant's -> `oauth_client_rows` / `oauth_code_rows` / `oauth_grant_rows` put with expires_at 0 == CB_E_INVALID.
- store.c: a newline allowed in a redirect URI; the secret hash's alphabet check off; `#` allowed in a client id; the code's user id unchecked -> the matching `CB_E_INVALID` line of `oauth_client_rows` / `oauth_code_rows`.
- store.c: the hash alphabet taking upper case; a 63-character hash taken (`strlen(hex) != 64` as `< 63` with a 63-character loop) -> `oauth_code_rows` (the upper-case take and put, the one-character-short put; both cases were added when these survived), `oauth_client_rows` (a 64-character `A...` secret hash).
- Survivors: `strlen(hex) < 64` for `!= 64` (equivalent: every row's text sits in a 65-byte array that ends in a NUL, so a longer hash cannot be presented); the count bound `n_redirects > 5` as `> 6` (not observable: the sixth slot is the two padding bytes before the count, so the empty-URI rule refuses it either way; the bound is the owner).
`core/src/store/rows_auth.c` (`unit_dynamo_ops` `oauth_rows`, and `unit_conf_auth_dynamo` on DynamoDB Local for the last):
- rows_auth.c: the take's condition without `attribute_exists(pk)` (it would make a row out of nothing), and without the retention clause -> `oauth_rows` the request lacks `attribute_exists(pk) AND (... > :c1)` and `:c1` is the clock.
- rows_auth.c: the take setting `used` to false; a refusal answered CB_E_DB instead of CB_E_NOT_FOUND -> `oauth_rows` `:used` true; the take past the retention.
- rows_auth.c: the take as a read, then an unconditional write -> `oauth_code_double_take` `fresh == 1` and the retention lines of `oauth_code_rows`, on DynamoDB Local (the scripted transport cannot race, so this is the conformance case's mutant).
- rows_auth.c: code put not fresh -> `oauth_rows` the request lacks `attribute_not_exists`; client put fresh -> `attribute_not_exists` present in a replace; the client's TTL dropped -> `expires_ms` and `expires_at` (seconds) in the put's body.
- rows_auth.c: the client get's `<=` as `<`, the grant get's `<=` as `<` -> `oauth_rows` get at expires_ms (the grant's was added when it survived).
- rows_auth.c: touch and bind not present-only -> the request lacks `attribute_exists(pk)`; the URI list not written; `session_id` always written (an empty string before it is bound); the grant under the code's key family -> `oauth_rows`.
`core/src/store/store.c` (the console's families) and `providers/aws/src/aws_json.c` (the key-capture templates):
- store.c: `OAUTHCODE` dropped from the families -> `admin_collections_are_the_families` (the six, in order); aws_json.c: `OAUTHCODE#{}` dropped from the pk templates, `CODE` dropped from the sk templates -> `unit_items` `dynamo_txn_and_query` (the keys normalize to `OAUTHCLIENT#{}`, `OAUTHCODE#{}`, `OAUTHGRANT#{}` and their sort keys, not `?`).

## OAuth server step 5a (2026-12-01: derived values, metadata, registration, OAuth sessions, cb_oauth_require)

Each mutant was one edit, built and run as `build/test/<unit>`, and the file restored from a copy with its object and the test binary deleted so make rebuilt both (make compares whole seconds).
The cases are in `core/test/unit_oauth.c`, `core/test/unit_oauth_http.c` and the OAuth cases at the end of `core/test/unit_auth.c`.
`core/src/oauth/oauth.c` (`unit_oauth`):
- oauth.c: the issuer's trailing-slash loop removed -> `issuer_drops_trailing_slashes`; the canonical form's scheme lowercase and host lowercase each off, the https default port 443 as 80 and the http default 80 as 443, the trailing-slash strip off -> `canonical_form` (the expected strings).
- oauth.c: the canonicalizer's `#` and `?` refusal off (each alone for `?`), the userinfo refusal off, the port's lower bound 1 as 0, its upper bound 65535 as 65536 -> `canonical_form` (each refused input).
- oauth.c: `cb_oauth_resource_matches` with a case-sensitive scheme and host compare, the path compared without case, the path not compared, the head cut at the scheme -> `matches_the_canonical_form_and_its_case_variant` (the upper-case spellings, `/MCP`, the trailing slash, the query).
- oauth.c: `cb_oauth_scope_has_all` matching a prefix of a token (`m >= n`), not requiring every token, `NULL` needing nothing as false -> `scope_sets`.
- oauth.c: the client id's length check as `<`, the `c_` prefix to `c`, the alphabet without `_`, the shape guard in `cb_oauth_client_find` off -> `client_ids`, `register_a_client_with_a_secret`, `register_a_public_client` (the guard-off mutant crashed the test, which is red too).
- oauth.c: the retention not added, the secret hashed from the client id, the secret from 16 bytes, the id from 8 bytes, the client_secret_post/basic numbers swapped, the application type always web, the refresh flag false, a secret made for a public client, the failure path not wiping `*out` -> `register_a_public_client`, `register_a_client_with_a_secret`, `a_store_failure_is_returned_and_leaves_no_secret`.
`core/src/auth/auth.c` (`unit_auth`, `oauth_*`, `the_two_kinds_of_refresh_token_never_cross`):
- auth.c: the first-party refresh taking any token kind (`!token_kind`), the "o1." prefix not compared (the odd-prefix tokens `O1.` and `o2.` were added when this survived: a token of the right length that is read from no row), the OAuth refresh taking the first-party kind -> `the_two_kinds_of_refresh_token_never_cross` (`auth_fakestore_takes` unchanged) and the first-party `refresh_rotates_and_reuse_revokes`.
- auth.c: the audience, the scope not minted; the prefix not written; `out->user.aud` and `.scope` not filled; the grant row not stored, its end not the session's, its created_at not set, its client not copied; the sign-in time not touched -> `oauth_begin_issues_a_version_2_token`, `oauth_refresh_rotates_and_keeps_the_session_end`.
- auth.c: the resource and scope size guards in `cb_auth_oauth_begin` off -> `oauth_begin_issues_a_version_2_token` (a 299-byte resource and scope, and no session row written; both survived until the cases were added).
- auth.c: a refresh with the client check off, the resource check off (and its code as BAD_REFRESH), the scope subset check off or reversed, the narrowed scope not applied (the token minted from the grant's scope), the OAuth refresh issuing a first-party pair, the new refresh row hashed without the prefix -> `oauth_refresh_refusals`, `oauth_refresh_rotates_and_keeps_the_session_end`.
- auth.c: a client mismatch that revokes the session -> `oauth_refresh_refusals` (the access token must still verify and the same token inside the grace must still refresh).
- auth.c: a session with no grant not revoked -> `oauth_refresh_without_a_grant_revokes`.
- auth.c: `end_session` not telling the held table and the sockets (`ended`) -> `a_held_session_reads_nothing_and_ends_at_once`, `logout_password_delete` and `oauth_revocation` (held sessions: an access token stops verifying at once).
- auth.c: `cb_auth_oauth_revoke_token` with the refresh-token branch off, an unknown refresh token answered as an error, an authentication failure answered as an error, the access token verified with the first-party entry, the NULL guard of `cb_auth_oauth_revoke_session` off (it crashed the test) -> `oauth_revocation`.
`core/src/oauth/oauth_http.c` (`unit_oauth_http`):
- oauth_http.c: Access-Control-Allow-Origin dropped from the resource's metadata, and from the server's (each alone), the no-store dropped, the content type as text/plain -> `metadata_documents`, `metadata_headers_methods_and_cors` (the checks run with an origin the app does not list, so the router's own `*` does not stand in; the server's one survived until the unlisted-origin GET was added), `register_*`.
- oauth_http.c: offline_access in the resource's scopes, left out of the server's, the resource route on the pool, the registration with no body cap, the resource's own path fixed to `/mcp`, the token endpoint's path -> `metadata_documents`, `oauth_routes_exist_only_when_on`.
- oauth_http.c: the registration limit off, keyless, no Retry-After, 429 as 400 -> `register_is_limited_per_address`; the content type unchecked, any suffix accepted, the match case-sensitive -> `register_refusals`, `register_a_public_client`; the allow-list check off, the name not echoed, the secret not returned, 200 for 201, the issue time in ms (a substring check matched it; the check now ends at the comma), one URI echoed, a store failure answered as a client error, the wrong error name for a bad URI -> `register_refusals`, `register_a_public_client`, `register_a_client_with_a_secret`, `register_store_failures_are_not_client_errors`.
- oauth_http.c: `cb_oauth_require` with the oauth_server guard off, the error attribute dropped from a presented token, added to an absent one, the audience unchecked, the scope unchecked, 403 as 401, a failed check treated as a 401, a quote not escaped, a control byte kept, `who` not set, the scope left out of the 401 or the 403, a socket's user not counted as a presented token, the metadata URL without the resource path, no-store dropped from the challenge, the missing auth module not answered, the first-party bearer entry used, the audience compared against a fixed string, every request taken as having a token -> `require_*` (the exact header strings).
- Survivors, equivalent and removed: a second `!ctx->store` guard in `h_register` (`cb_oauth_register_client` answers CB_E_STATE for it with the same 503; deleted so one place owns it) and a `tok[0]` test in `cb_oauth_require` (`cb_http_bearer` never returns an empty token; deleted); the `OPENSSL_cleanse` of the registration body in `h_register` and of `reg` (memory is not observable from a unit).
`core/src/rate_limits.c` (`unit_oauth_http`, `register_limit_defaults`, `register_is_limited_per_address`):
- rate_limits.c: `cb_limits_configure` not setting the registration burst, the setter ignoring it -> `register_is_limited_per_address` (burst 3 then 429); the window a minute (ten minutes on there must be no token), the default burst 5 -> `register_limit_defaults`, `register_is_limited_per_address`.
`core/src/routes.c` (`unit_oauth_http`, `oauth_off_changes_nothing`):
- routes.c: the OAuth routes registered whatever `oauth_server` says -> `oauth_off_changes_nothing` (every OAuth path must answer as a path no route has, with every other probe unchanged).

## OAuth server step 5b (2026-12-01: the token-burn fix, limits, CSRF tokens, pages, /authorize, /token, /revoke)

Each mutant was one edit, built and run as `build/test/<unit>`, and the file restored from a copy with its object and the test binary deleted so make rebuilt both (make compares whole seconds).
The harness is a script that applies one exact-text edit, builds, runs, prints KILLED or SURVIVED and restores.

### The refresh token given back (`refresh_unspend`)
`core/src/auth/auth.c` (`unit_auth`, `oauth_refusals_give_the_token_back`):
- auth.c: the client mismatch, the resource mismatch and the scope widening each without the `unspend` call (each alone) -> `oauth_refusals_give_the_token_back` (the row is spent, and the later correct refresh is reuse).
- auth.c: `unspend` without its `r->revoked` guard -> survived at first (the store's stamp condition made it harmless unless the refusal falls in the very millisecond of the first take); the retry in the same ms was added and now kills it (`oauth_refusals_give_the_token_back`, the last case: a spent token must still read as spent).
`providers/local/src/store/store_sqlite.c` (`unit_conf_auth_local`, `refresh_unspend_gives_the_first_take_back`):
- store_sqlite.c: the `revoked_at = ?2` condition dropped (a stamp that is not the take's undid it), the end not restored (`expires_at` kept), the `?2 > 0` guard dropped (survived until the migrated spent row with no stamp was added) -> the conformance case.
`core/src/store/rows_auth.c` (`unit_dynamo_ops`, `refresh_unspend_once`; DynamoDB Local was not available here, so the item layer's conformance run was skipped and the scripted transport is the proof):
- rows_auth.c: the stamp condition (`#revoked_at = :c1`) dropped, `revoked_at` not set back to 0 -> `refresh_unspend_once` (the request lacks what the script expects, and the body checks).

### The two limits (`core/src/rate_limits.{h,c}`, `unit_oauth_http`, `register_limit_defaults`)
- rate_limits.c: the login burst 20 as 21, the token window five minutes as ten, the two kinds in the other order -> `register_limit_defaults` (the numbers, the 21st login refused, the last-two positions).

### The signed form tokens (`core/src/oauth/oauth.c`, `unit_oauth`, `form_tokens_*`)
- oauth.c: the kind not compared, the expiry not compared, `<` for `<=`, the MAC compared over 31 bytes and over 8, the user left out of the MAC, the binding replaced by zeros, the domain string changed or cut one byte, the MAC made straight under the secret, the empty-secret refusal off, the binding's separator `\n` as NUL -> `form_tokens_verify_only_for_what_they_were_made_for` (every position changed, the six fields, the pinned canonical string) and `form_tokens_use_a_derived_key` (the expected MAC rebuilt in the test).
- oauth.c: the canonical re-encoding compare dropped -> survived until the unused bits of the last character and the standard-alphabet spelling were tried; both are now refused by it (the `+`, `/` and padded variants and the four last characters of one byte).
- oauth.c: the decoded-length check dropped -> survives, and is kept: the re-encoding compare also refuses such a token, but without the count it would read bytes the decoder never wrote (a comment says so). The text-length check that stood beside it was a second owner of the same rule and was removed (it survived every case).

### The endpoints (`core/test/unit_oauth_flow.c`)
Each mutant below was one exact-text edit of the file named, built and run as `build/test/unit_oauth_flow` (or the unit named), then restored.
`core/src/oauth/oauth_authorize.c`:
- the redirect match made always true -> `redirect_and_client_are_judged_first` (eight near misses and an unregistered client must each be the same 400 page with no Location).
- the S256 check, the challenge shape check and the response_type check each removed -> `later_errors_redirect`.
- the login csrf check removed, the consent csrf check removed -> `csrf_is_required_and_bound`.
- the consent token given the login lifetime, the login token given the consent lifetime -> `csrf_is_required_and_bound` (the last second of 15 minutes works and the next does not; 5 minutes for consent).
- the authorize limit removed -> `authorize_is_rate_limited` (20 then 429, another address its own bucket, refilled after five minutes).
- the decision check removed (anything not "deny" allowed) -> `consent_deny_and_signup`.
- `iss` dropped from the redirect -> `the_whole_flow`, `later_errors_redirect`, `consent_deny_and_signup`.
`core/src/oauth/oauth_token.c`:
- the expiry `>=` as `>` -> `code_exchange_refusals` (valid_until is the first moment it no longer works).
- the code's client, the code's redirect_uri and the PKCE check each removed -> `code_exchange_refusals`, `plain_never_works` (a row forged with the verifier as its challenge).
- the second-use branch removed, and the session revoke inside it removed -> `replay_revokes_the_session` (the first session's access token and refresh token die) and the log line check.
- Pragma dropped from the token answers -> every JSON check (`check_json`) and `every_token_answer_is_no_store`.
- the `WWW-Authenticate: Basic` challenge dropped, the secret compare made true -> `client_authentication`.
- the refresh grant allowed to a client registered without it -> `refresh_needs_the_grant`.
`core/src/oauth/oauth_pages.c`:
- `<` and `"` left unescaped -> `pages_escape_and_carry_headers`.
- X-Frame-Options, Pragma dropped, the CSP weakened, the state field not carried -> `check_page_headers` in every page test, and `the_whole_flow`.
`core/src/auth/auth.c` (`cb_auth_oauth_revoke_token` with the client):
- the grant's client not compared -> `revoke_rules` (flow) and `oauth_revocation` (unit_auth); a foreign refresh token not given back -> `oauth_revocation`.
- Survivor, not caused by this step: the dummy bcrypt for an account with no password hash (`cb_auth_check_password`, auth.c) can be dropped and no test notices, because no test makes a password-less account. It is the timing path of an identity-provider account, outside the OAuth endpoints; noted for a later step.

### The fuzz target (`core/fuzz/fz_oauth_authorize.c`, 24 seeds in `core/fuzz/corpus/oauth_authorize/`)
Mutants run against the replay build (`build/asan/fuzz/oauth_authorize` over the corpus), the object and the binary deleted before each build:
- `<` left unescaped in `cb_page_escape` -> killed (a raw `<script` in a page; the seed with a script in the state).
- the redirect URI match made always true -> killed (a Location that is not a registered URI; the near-miss seeds that go on to a redirect error).
- `iss` dropped from the redirect -> killed (the Location holds no issuer).
- the Content-Security-Policy header dropped -> killed. Cache-Control dropped from the pages -> killed.
- First runs of the two page and redirect mutants SURVIVED: the seeds named a client id of 20 characters, which is not a valid id, so every GET ended in the same 400 page and nothing reached the code under test. The ids were corrected (22 characters after `c_`) and seeds that go from a near-miss redirect on to a redirect error were added.

## OAuth server step 6 (2026-12-02: the MCP todo example, its end-to-end smoke, the SDK conformance script)

### The smoke (`example/mcp_todo/test/smoke_mcp_todo.c`, one test, assertions numbered A(n, ...))
Each mutant was one exact-text edit of the file named, built into the example's `build/cbase` (the server the smoke starts), the smoke run, the file rewritten from its saved copy and its object deleted.
The assertion numbers are the ones in the smoke's header comment.
`example/mcp_todo/src/mcp_todo_app.c`:
- the Origin check made always pass -> (16): the foreign Origin is 403 with and without a token, and on GET.
- the protocol-version header check removed -> (8): MCP-Protocol-Version 1999-01-01 is 400.
- `cb_oauth_require` removed (nothing protects the route) -> (1), (2), (7), (8), (9), (10), (11): no 401 for the missing token, and no session ever ends the access.
- the client's protocol version not echoed -> (8). The 202 for a notification made 200 -> (8). GET /mcp made 200 -> (16).
`example/mcp_todo/src/todo_store.c`:
- the list query without the person's filter -> (8): the guest sees the owner's items and the owner the guest's.
- the insert always stored for one user id -> (8) and (12): the owner's list loses its items, and the list after the restart does.
`example/mcp_todo/src/mcp_json.h`: the method-not-found code -32601 made -32600 -> (8).
`core/src/oauth/oauth_http.c`: the `error` attribute written even when no token was presented -> (1).
`core/src/oauth/oauth_token.c`:
- the revoke of the session on a replayed code replaced by a no-op -> (7): the first access token still works and its refresh token is not refused.
- the second-use branch removed (a spent code taken again) -> (7) and (13): the replay is 200, and both racers win.
- the PKCE compare removed, and the redirect_uri compare removed -> (7): the wrong verifier and the other redirect are each 400 invalid_grant.
- the revoke call replaced by a no-op -> (10). Cache-Control: no-store dropped from the token answers -> (14).
`core/src/oauth/oauth_authorize.c`: `iss` dropped from the redirect -> (6). `core/src/oauth/redirect.c`: every redirect URI registerable -> (3).
`core/src/auth/auth.c`:
- the audience-kind check (first-party token or OAuth token) dropped from `verify_as` -> (11).
- the reuse branch off -> (9): the spent token past its 10 s grace is accepted. The grace never taken (`0 &&`) -> (9), (11), (12): the retry within the grace is refused.
`core/src/rate_limits.c` (`cb_viewer_key`):
- the forwarded header never read -> (15): B, the address-less request and the 11th attempt from a new address at one name.
- the forwarded header read from any peer (`trusted_proxies.n > 0` and the list test removed) -> (15) on the run without CBASE_TRUSTED_PROXIES: the limit is not reached by one client sending 30 different forwarded addresses.
- Two first forms of these were not mutants and are recorded so nobody tries them again: `CB_AUTH_REUSE_GRACE_MS` set to 1 (the retry came inside one millisecond on loopback, so the grace still held; 0 && the branch is the mutant), and `trusted_proxies.n > 0` alone removed (an empty list holds no peer, so the second test still refuses it).
- Survivors: none. Not covered by this smoke, by design (they are `unit_oauth_flow`'s): a token for another resource, a missing scope (403 insufficient_scope), a confidential client, deny at the consent page.

### The gates over the example (`make -C example/mcp_todo gates`)
- a string literal with a JSON key in `mcp_todo_app.c` -> `unit_json_gate` names the file and line; `APP_JSON_FILES` removed from the Makefile -> the gate names `mcp_json.c` (its include of util/json.h, and every call).
- `name_allow.txt` emptied -> `unit_name_gate`: sixteen lines of `todo_store.c` name the database library.

### The SDK conformance script (`tools/oauth_conformance.sh`)
Not part of `make check` and not a test: it needs the network. Its outcome is recorded in the commit that added it.

## OAuth server step 8 (2026-12-02: the issuer must be https outside dev mode, a client in use is kept)

Each mutant was one edit, built and run as `build/test/unit_config` or `build/test/unit_oauth_flow`, and the file restored by rewriting it with its object touched after a whole-second wait.
`core/src/config.c`, `cb_config_issuer_url_ok`, caught by `issuer_url_rule` (line 614, a refused value accepted):
- the scheme compare made case-insensitive -> `HTTPS://a.example` accepted.
- the scheme check removed -> `http://a.example`, `a.example`, `ftp://a.example` and the empty string accepted.
- the slash left out of the host's stop bytes -> `https://a.example/`, `/x` and `//` accepted.
- the `@` check removed -> `https://u@a.example` accepted.
- the `?` check removed -> `https://a.example?x` accepted.
- the empty host allowed -> `https://` and `https://:8443` accepted.
- an empty port allowed (`https://a.example:`) -> accepted.
`core/src/boot.c`, caught by `oauth_server_boot_needs_https` and `oauth_server_boot_rules`:
- the rule switched off (`0 &&`) -> line 644 (the http and slash values boot).
- `!cfg->dev` removed -> `oauth_server_boot_rules` line 594 (dev mode with the default http URL is refused).
- `ctx->app->oauth_server` removed (any app held to it) -> line 662 (the app without oauth_server is refused on the issuer rule).
`core/src/oauth/oauth_token.c`, caught by `a_used_client_is_kept` in `unit_oauth_flow`:
- the touch after a code exchange removed -> line 908 (the first refresh, after the consent's retention ended, is invalid_client).
- the touch after a refresh removed -> line 911 (the second refresh, after the exchange's retention ended, is invalid_client).
- Survivors: none.

## OAuth: a failing store is answered (the coverage gate's three functions)

Test: `a_failing_store_is_answered` in `core/test/unit_oauth_flow.c`.
It swaps the store's code operations for ones that return a chosen failure, then drives the consent POST and the token exchange.

| Mutant | Result |
| --- | --- |
| `send_server_page` answers a busy store with 500 instead of 503 | killed at the consent POST status check |
| `cb_oauth_server_failed` answers a busy store with 500 instead of 503 | killed at the token exchange status check |
| `send_server_page` drops the `Retry-After` header on a busy store | killed at the `Retry-After` check |

## The after/edge, rt core, admin app and aws edge purge cases (2026-12-02)

- after.c: a step's `drop` never called -> `deferred_steps` g_a.n == 7.
- after.c: the queue stays open while it runs (`t_open = false` dropped) -> `deferred_steps` !cb_after_open() and `a_step_cannot_defer` !g_inner_deferred.
- edge.c: marks not masked to the declared paths (`paths &= declared()` dropped) -> `edge_declared_paths` cb_edge_pending() == 0.
- after.c: `cb_after_run` no longer flushes the edge -> `after_run_flushes_the_edge` g_p.calls == 1.
- realtime.c: `level_ok` allows a 65 byte id -> `topics_from_patterns` cb_rt_topic(&past, ...) == -1.
- realtime.c: a stray `}` no longer refused by `cb_rt_families_check` -> `families_are_checked` refused pattern == CB_E_INVALID.
- realtime.c: `{user}` allowed in a room family -> `families_are_checked` refused pattern "s/{doc}/{user}" == CB_E_INVALID.
- boot.c: boot skips `cb_rt_families_check` -> `boot_refuses_a_bad_family` err names "topic family wild".
- realtime.c: `cb_rt_publish` never ends its batch -> `publish_zero_one_several` g_t.lane_calls == 1 and `failures_are_counted` take == 2.
- realtime.c: the failure count shared by threads (`_Thread_local` dropped) -> `failures_are_counted` seen == 0.
- admin.c: the app's calls searched before the platform's -> `the_platforms_name_shadows_the_apps` g_ran[2] == 0.
- admin.c: a known name with another method answers 404 (`cb_router_not_allowed` skipped) -> `a_wrong_method_on_an_app_call_is_405` POST panel == 405.
- admin.c: a call name matched by prefix -> `a_wrong_method_on_an_app_call_is_405` near-miss names == 404 (and the 405 checks).
- admin.c: the app's counter asked with no store -> `the_overview_counter_is_the_apps` counter_type == CB_JSON_NULL.
- admin.c: the app's counter never asked -> `the_overview_counter_is_the_apps` counter_type == CB_JSON_NUM.
- core_json.c: only `< -1` counts as no counter -> `the_overview_counter_is_the_apps` counter_type == CB_JSON_NULL.
- core_json.c: a counter of 0 shown as null -> `the_overview_counter_is_the_apps` counter_type == CB_JSON_NUM.
- provider_aws.c: `aws_edge_purge` dereferences a NULL config -> `edge_purge_called_directly` crashes at `edge_purge(NULL, ...)` (SIGSEGV).
- provider_aws.c: the distribution check dropped -> `edge_purge_called_directly` edge_purge(&cfg, paths, 2) == CB_OK.
- provider_aws.c: the provider no longer declares `CB_PROV_EDGE_PURGE` -> `edge_purge_called_directly` flags & CB_PROV_EDGE_PURGE.
- provider_aws.c: `aws_edge_purge` returns CB_OK whatever CloudFront answered -> `edge_purge_called_directly` edge_purge(&cfg, paths, 1) == CB_E_IO.

## App-owned numbered SQL migrations (cb_store_app.sql_migrations)

All in providers/local/src/store/store_sqlite.c; the test is providers/local/test/unit_app_migrations.c.

- the `version <= stored` filter dropped (every migration runs at every open) -> `a_new_migration_runs_alone_after_a_copy` g_ran[1] == 0 (and the open fails on the table that exists).
- the version upsert skipped -> `a_fresh_database_runs_all_and_a_reopen_none` version_of(s) == 2 and the `cb_app_schema` row == 2.
- the write at an unchanged version kept (`stored == n` early return dropped) -> `a_fresh_database_runs_all_and_a_reopen_none` the trigger's `wlog` count == 0.
- the newer-database check dropped -> `a_newer_database_is_refused` open_with(TWO, 2) == CB_E_STATE.
- the newer-database check `>=` -> `a_fresh_database_runs_all_and_a_reopen_none` the reopen at the same version == CB_OK.
- the `.pre-app<n>` copy dropped -> `a_new_migration_runs_alone_after_a_copy` exists(".pre-app3").
- the copy also taken for a fresh database (`stored > 0` dropped) -> `a_fresh_database_runs_all_and_a_reopen_none` !exists(".pre-app2").
- the contiguity check dropped -> `a_malformed_table_is_refused_before_the_database_is_touched` open_with(GAP) == CB_E_INVALID.
- the both-sql-and-fn check narrowed to neither-only -> `a_malformed_table_is_refused_before_the_database_is_touched` open_with(BOTH) == CB_E_INVALID.
- the neither-sql-nor-fn check dropped -> the neither case calls a NULL function (SIGSEGV at `open_with(NEITHER)`).
- the failure's log line dropped (sql migration) -> `a_failed_migration_rolls_the_open_back` logged "app migration 2 failed".
- the open committed after a failed migration -> `a_failed_migration_rolls_the_open_back` has_table("m1") == 0.
- `cb_store_app_version` answers 0 whatever is stored -> `a_fresh_database_runs_all_and_a_reopen_none` version_of(s) == 2.

## OAuth behind a path prefix (2026-12-03: oauth-path-prefix)

- oauth_pages.c: the form action written as the literal `/authorize` -> `forms_post_to_the_issuers_authorize_url` `body_has(want)` and `!body_has("action=\"/authorize\"")`, and smoke_mcp_todo `(17) strcmp(action, authz_ep) == 0` (and every later step of the trip: the post goes to the proxy's 404).
- oauth_pages.c: the form action written without the page escape -> `forms_post_to_the_issuers_authorize_url` `body_has(want)` for the issuer `https://api.example/a&b`.
- oauth_http.c: the RFC 9728 inserted route (`/.well-known/oauth-protected-resource<issuer path><resource path>`) not registered -> `require_challenge_behind_a_path_prefix` `get(url) == 200`, and smoke_mcp_todo `(17) rqu("GET", prm_url) == 200`.
- oauth_http.c: the RFC 8414 inserted route (`/.well-known/oauth-authorization-server<issuer path>`) not registered -> `metadata_behind_a_path_prefix` `get(as[i]) == 200`, and smoke_mcp_todo `(17) rqu("GET", url) == 200`.
- oauth.c: `cb_oauth_prm_url` builds the path-appended form (the issuer's path after the resource's, no insertion) -> `prm_url_inserts_the_well_known_segment_after_the_authority`, `require_challenge_behind_a_path_prefix` `challenge_is(...)`, and smoke_mcp_todo `(17) strcmp(prm_url, v) == 0`.
- oauth.c: `cb_oauth_prm_url` leaves out the resource path -> `prm_url_without_an_issuer_path_is_unchanged` `b == SAME[i].want` and `b == old` (the old formula, written out in the test).
- oauth_http.c: the two inserted routes registered even when they equal the plain ones (the de-duplication dropped) -> `metadata_without_an_issuer_path_registers_each_form_once` `cb_routes_register(&g_ctx) == CB_OK` (the router answers CB_E_CONFLICT), and every flow test's setup.
- config.c: `.` and `..` segments accepted in the issuer's path -> `issuer_url_rule` `!cb_config_issuer_url_ok(BAD[i])` ("/a/./b", "/a/..").
- config.c: an empty segment accepted in the issuer's path -> `issuer_url_rule` `!cb_config_issuer_url_ok(BAD[i])` ("/x/", "/a//b") and `oauth_server_boot_needs_https` `cb_boot == CB_E_INVALID` ("https://mcp.example.com/x/").
- config.c: `%` and a blank accepted in the issuer's path -> `issuer_url_rule` `!cb_config_issuer_url_ok(BAD[i])` ("/a%2Fb", "/a b") and `oauth_server_boot_needs_https` `cb_boot == CB_E_INVALID` ("https://mcp.example.com/a b").

## The MCP module, core/src/mcp and its JSON in core_json.c (2026-12-03)

Each mutant was applied by rewriting the file, the test rebuilt and run, and the file rewritten back and touched a second later.
Tests are `core/test/unit_mcp.c` unless named; the fuzz mutants were run through the replay build of `core/fuzz/fz_mcp.c` (`build/asan/fuzz/mcp`).
One mutant survived and is equivalent: `mcp_integral`'s scan for `.`, `e` and `E` dropped, since `num_parse_i64` refuses those bytes itself and the scan only saves the call.

- core_json.c: a lone low surrogate escape taken -> `edge_refuses_what_is_not_strict_json` ping_with("\"\\udc00\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: a high surrogate's partner not checked to be low -> `edge_refuses_what_is_not_strict_json` ping_with("\"\\ud800\\u0041\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: a raw control byte taken in a string -> `edge_refuses_what_is_not_strict_json` ping_with("\"a\tb\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: overlong two-byte leads (0xC0, 0xC1) taken -> `edge_refuses_what_is_not_strict_json` ping_with("\"\xc0\xaf\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: a raw surrogate code point (0xED 0xA0..) taken -> `edge_refuses_what_is_not_strict_json` ping_with("\"\xed\xa0\x80\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: equal neighbours not refused (no duplicate-key check) -> `edge_refuses_what_is_not_strict_json` ping_with("{\"a\":1,\"a\":2}") == CB_JS_MCP_BAD_JSON.
- core_json.c: an object's keys not sorted before the neighbours are compared -> `edge_refuses_what_is_not_strict_json` ping_with("{\"z\":1,\"y\":2,\"x\":3,\"w\":4,\"y\":5}") == CB_JS_MCP_BAD_JSON.
- core_json.c: an array's depth limit off by one (>=) -> `edge_refuses_what_is_not_strict_json` nested(16) == CB_JS_MCP_REQUEST.
- core_json.c: an array's depth not limited -> `edge_refuses_what_is_not_strict_json` nested(17) == CB_JS_MCP_BAD_JSON.
- core_json.c: bytes after the value taken -> `edge_refuses_what_is_not_strict_json` KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} x") == CB_JS_MCP_BAD_JSON.
- core_json.c: no number is ever integral -> `i64_is_exact` cb_mcp_arg_i64(d, "i", &v) == CB_OK.
- core_json.c: cb_mcp_str's FULL off by one (cap instead of cap-1) -> `getters_say_absent_null_or_another_kind` cb_mcp_arg_str(d, "s", out, 6, NULL) == CB_E_FULL.
- core_json.c: cb_mcp_str hands out a string holding a NUL -> `getters_say_absent_null_or_another_kind` cb_mcp_arg_str(d, "z", out, sizeof out, NULL) == CB_E_INVALID.
- core_json.c: null answered as another kind (CB_E_INVALID) -> `getters_say_absent_null_or_another_kind` cb_mcp_arg_str(d, "n", out, sizeof out, &len) == CB_E_NULL.
- core_json.c: f64 past the double range taken (infinity) -> `i64_is_exact` cb_mcp_arg_f64(d, "huge", &f) == CB_E_INVALID.
- core_json.c: an id of null taken -> `edge_refuses_what_is_not_one_message` KIND("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}") == CB_JS_MCP_BAD_RPC.
- core_json.c: jsonrpc not checked -> `edge_refuses_what_is_not_one_message` KIND("{\"id\":1,\"method\":\"ping\"}") == CB_JS_MCP_BAD_RPC.
- core_json.c: a message with no id read as a request -> `edge_refuses_what_is_not_one_message` KIND("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}") == CB_JS_MCP_NOTIFICATION.
- core_json.c: textf opens a new block every time -> `what_the_function_answers` body_is (the whole answer).
- core_json.c: kf64 always 17 digits -> `structured_content` body_is (the whole answer).
- core_json.c: kf64 writes NaN and infinity as numbers -> `structured_content` body_is (the whole answer).
- core_json.c: the encoded answer's size not held to CB_MCP_RESULT_MAX -> `the_result_cap_counts_the_encoded_answer` cb_js_mcp_call_result(&b, (cb_span){ "1", 1 }, r) == CB_E_FULL.
- core_json.c: an enum on a nullable string left without null -> `input_schema_byte_for_byte` the schema string.
- core_json.c: additionalProperties false on every object -> `input_schema_byte_for_byte` the schema string.
- core_json.c: a single kind written as an array -> `input_schema_byte_for_byte` cb_js_mcp_input_schema(&b, &t) == CB_OK.
- core_json.c: idempotentHint from the read-only flag -> `tools_list_keeps_the_table` body_is (the whole answer).
- core_json.c: a value after the top object closed not refused -> `structured_content` cb_js_mcp_call_result(&b, id, r) == CB_E_INVALID.
- core_json.c: text that is not UTF-8 taken -> `structured_content` cb_js_mcp_call_result(&b, id, r) == CB_E_INVALID.
- mcp.c: an integer no longer fits a NUMBER mask -> `validation_holds_the_table` accepted("{\"text\":\"t\",\"ratio\":2}").
- mcp.c: a string's max_len off by one (>=) -> `validation_holds_the_table` accepted("{\"text\":\"0123456789\"}").
- mcp.c: the enum not held -> `validation_holds_the_table` refusal_of("{\"text\":\"t\",\"colour\":\"blue\"}", m, sizeof m) == "argument colour: is not one of the allowed values".
- mcp.c: a required member not required -> `validation_holds_the_table` refusal_of("{}", m, sizeof m) == "argument text: is required".
- mcp.c: a strict object's unknown member tolerated -> `validation_holds_the_table` refusal_of("{\"text\":\"t\",\"opts\":{\"depth\":2,\"zz\":1}}", m, sizeof m) == "argument opts: has an unknown member \"zz\"".
- mcp.c: the function runs after a gate that failed the call -> `before_runs_first_and_may_answer` g_trace == "before,".
- mcp.c: the function runs after a gate that refused the arguments -> `before_runs_first_and_may_answer` g_trace == "before,".
- mcp.c: mcp_before never called -> `before_runs_first_and_may_answer` g_trace == "before,fn,".
- mcp.c: a function's failure code ignored (its result sent) -> `what_the_function_answers` body_is (the whole answer).
- mcp.c: a refusal of the arguments answered 400, not 200 -> `validation_holds_the_table` refusal_of("{}", m, sizeof m) == "argument text: is required".
- mcp.c: the Origin rule after the token -> `the_origin_rule_comes_first` send_rq((rq){ .origin = "https://evil.example", .body = INIT }) == 403.
- mcp.c: initialize echoes an unsupported version -> `version_header_body_and_methods` body_is (the whole answer).
- mcp.c: a parse error answered 200 -> `version_header_body_and_methods` post("{not json") == 400.
- mcp.c: GET's Allow header dropped -> `the_origin_rule_comes_first` has_header("Allow", "POST").
- mcp.c: GET's Origin rule dropped -> `the_origin_rule_comes_first` send_rq((rq){ .method = "GET", .origin = "https://evil.example" }) == 403.
- mcp.c: a SLOW tool leaves the route on the request pool -> `the_route_follows_the_config` post_r != NULL && post_r->flags == CB_ROUTE_SLOW.
- mcp.c: the app's mcp_max_body ignored -> `the_body_cap_is_the_routes` send_rq((rq){ .bearer = g_token, .body = body, .body_len = 101 }) == 413.
- mcp.c: the resource path ignored (always /mcp) -> `the_route_follows_the_config` post_r != NULL && post_r->flags == CB_ROUTE_POOL && post_r->max_body == (1u << 20).
- mcp.c: boot takes tools without the OAuth server -> `boot_refuses_a_malformed_table` cb_mcp_check(&g_app, g_err, sizeof g_err) == CB_E_INVALID.
- mcp.c: boot takes a '.' in a tool's name -> `boot_refuses_a_malformed_table` check_tools(t, 2) == CB_E_INVALID.
- mcp.c: boot takes a tool twice -> `boot_refuses_a_malformed_table` check_tools(t, 2) == CB_E_INVALID.
- mcp.c: boot's nesting limit off by one (>=) -> `boot_refuses_a_malformed_table` check_tools(deep, 1) == CB_OK.
- mcp.c: boot takes an ARRAY with no items -> `boot_refuses_a_malformed_table` check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_ARRAY | CB_MCP_NULL }) == CB_E_INVALID.
- mcp.c: boot does not look inside an items element -> `boot_refuses_a_malformed_table` check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_ARRAY, .items = &BAD_ITEM }) == CB_E_INVALID.
- mcp.c: an item's index left out of the path -> `validation_holds_the_table` refusal_of("{\"text\":\"t\",\"tags\":[\"a\",7]}", m, sizeof m) == "argument tags[1]: must be string".
- mcp.c: an array's item count not held -> `validation_holds_the_table` refusal_of("{\"text\":\"t\",\"tags\":[\"a\",\"b\",\"c\",\"d\"]}", m, sizeof m) == "argument tags: has more than 3 items".
- mcp.c: an array's items not validated -> `validation_holds_the_table` refusal_of("{\"text\":\"t\",\"tags\":[\"a\",7]}", m, sizeof m) == "argument tags[1]: must be string".
- mcp.c: the version header not checked -> `version_header_body_and_methods` send_rq((rq){ .bearer = g_token, .version = "1999-01-01", .body = INIT }) == 400.
- mcp.c: a notification dispatched as a request (its case moved beside REQUEST) -> `version_header_body_and_methods` post("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}") == 202.
- core_json.c: a high surrogate escape decoded without its low partner -> `fz_mcp` over its corpus and 3000 mutated inputs, FZ_CHECK utf8_ok(s, m) (the decoded string).
- core_json.c: mcp_skip ignores a backslash inside a string -> `fz_mcp`, FZ_CHECK cb_js_mcp_strict(v.p, v.n) == CB_OK (a reached value cut short).
- core_json.c: cb_mcp_len counts one more than the iteration -> `fz_mcp`, FZ_CHECK count == rl.
- core_json.c: cb_mcp_kstr writes one byte short -> `fz_mcp`, FZ_CHECK memcmp(back, s, n) == 0 (the structured member read back).
- boot.c: cb_boot never runs cb_mcp_check -> `boot_runs_the_check` strstr(err, "the app unit-mcp declares MCP tools (cb_app.mcp_tools)").
- err.c: CB_E_NULL has no name -> `boot_runs_the_check` cb_strerror(CB_E_NULL) == "CB_E_NULL".
- routes.c: the MCP route never registered -> `validation_holds_the_table` refusal_of("{}") == "argument text: is required" (and every route test).
- example/mcp_todo/src/mcp_todo_app.c: add_todo's text max_len 5 instead of 500 -> `smoke_mcp_todo` (8) call_tool(add_todo, "buy milk") == 200 && out == "added".
- core_json.c: `cb_mcp_bad_args` keeps a message that is not UTF-8 (the check dropped) -> `what_the_function_answers` body_is (-32603 "internal error" for the message "bad \xff byte") and the logged "its result could not be written".
- mcp.c: boot takes `enum_values` beside STRING | INTEGER (the check dropped) -> `boot_refuses_a_malformed_table` check_param(STRING | INTEGER with enum_values) == CB_E_INVALID.
- mcp.c: boot refuses `enum_values` beside STRING | NULL (the mask allows STRING alone) -> `boot_refuses_a_malformed_table` check_param(STRING | NULL with enum_values) == CB_OK.
- mcp.c: boot's parameter nesting limit back to CB_MCP_DEPTH_MAX (16) -> `boot_refuses_a_malformed_table` check_tools(deep, 1) == CB_E_INVALID (one level past CB_MCP_PARAM_DEPTH_MAX) and err_has("nests deeper than 13").
- mcp.h: CB_MCP_PARAM_DEPTH_MAX as CB_MCP_DEPTH_MAX - 2 (a table one level too deep taken) -> `the_deepest_table_can_be_called` g_a.status == 200 (a call with every level filled is -32700 from the edge) and `boot_refuses_a_malformed_table` CB_MCP_PARAM_DEPTH_MAX == 13.
- core_json.c: `mcp_utf8_seq` takes the overlong three-byte form (the 0xE0 rule dropped) -> `edge_refuses_what_is_not_strict_json` ping_with("\"\xe0\x80\x80\"") == CB_JS_MCP_BAD_JSON and ping_with("\"\xe0\x9f\xbf\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: `mcp_utf8_seq` takes the overlong four-byte form (the 0xF0 rule dropped) -> `edge_refuses_what_is_not_strict_json` ping_with("\"\xf0\x8f\xbf\xbf\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: `mcp_utf8_seq` takes a lead past 0xF4 (0xF5..0xF7) -> `edge_refuses_what_is_not_strict_json` ping_with("\"\xf5\x80\x80\x80\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: `mcp_utf8_seq` takes 0xF8 as a four-byte lead -> `edge_refuses_what_is_not_strict_json` ping_with("\"\xf8\x88\x80\x80\"") == CB_JS_MCP_BAD_JSON.
- core_json.c: a surrogate pair decoded without the + 0x10000 -> `getters_say_absent_null_or_another_kind` cb_mcp_str("\"\\ud83d\\ude00\"") == "\xf0\x9f\x98\x80" (and U+10FFFF).
- core_json.c: `cb_js_mcp_first_unknown`'s cut loop removed (the 64 bytes taken as they are) -> `an_unknown_member_is_cut_on_a_character` the refusal text and `cb_js_mcp_strict(g_a.body, g_a.len) == CB_OK` (a 2, 3 or 4 byte character straddling byte 64).
- core_json.c: the one kind-name table names NUMBER "float" -> `the_kind_names_are_one_table` cb_js_mcp_kind_name(T[i].kind) == T[i].name, `input_schema_byte_for_byte` the schema string and `validation_holds_the_table` "argument ratio: must be number" (both the schema's "type" and a refusal read the same function).
- mcp.c: a refusal's kind names joined with " " not " or " -> `validation_holds_the_table` refusal_of("{\"text\":\"t\",\"n\":\"3\"}") == "argument n: must be integer or null".
- mcp.c: the name check (a tool's and a parameter's, now one function) takes '.', '[' and ']' -> `boot_refuses_a_malformed_table` check_param(".name = \"a.b\"") == CB_E_INVALID and check_param(".name = \"a[0]\"") == CB_E_INVALID (and a tool named "a.b").

## Floating-point parsing (2026-12-03: num_parse_f64 and num_format_f64, lib/num_parse.h)

Each mutant was applied by rewriting the file, the test rebuilt and run, and the file rewritten back.
Tests are `lib/num_parse_test.c` (run once more under a locale with a comma decimal point, built with `localedef -i de_DE -f UTF-8` into a `LOCPATH` directory) unless named.
One mutant survived and is equivalent: `num_format_f64`'s `v != v` and range guard dropped, since the text snprintf writes for NaN and infinity is no number and the read-back refuses it; the NaN check is killed by the mutant that answers it with a text instead.

- num_parse.h: a leading zero followed by more digits taken ("01") -> `grammar` `!f(bad[i])` ("01", "-01", "00").
- num_parse.h: a '+' sign taken -> `grammar` `!f(bad[i])` ("+1").
- num_parse.h: a fraction's digits not required -> `grammar` `!f(bad[i])` ("5.", "1.e3").
- num_parse.h: the overflow to infinity taken -> `range` `!f("1.8e308")`.
- num_parse.h: the length limit raised past the buffer -> `range` `!num_parse_f64(t, 65, &g_v)`.
- num_parse.h: strtod in place of strtod_l with the C locale -> `locale_free` `f("1.5") && g_v == 1.5` (under de_DE).
- num_parse.h: the value's sign dropped for a zero (-0 and underflow to -0 read as +0) -> `grammar` `f("-0") && g_v == 0.0 && signbit(g_v)` and `range` `f("-1e-400") && ...`.
- num_parse.h: num_format_f64 leaves snprintf's decimal separator -> `locale_free` `num_format_f64(1.5, buf, sizeof buf) && strcmp(buf, "1.5") == 0` (under de_DE).
- num_parse.h: num_format_f64 always writes 17 digits -> `round_trip` `num_format_f64(0.1, buf, sizeof buf) && strcmp(buf, "0.1") == 0`.
- num_parse.h: num_format_f64 takes the first precision without reading it back -> `round_trip` `num_parse_f64(buf, ...) && memcmp(&back, &table[i], sizeof back) == 0`.
- num_parse.h: num_format_f64 answers NaN with a text ("null") -> `round_trip` `!num_format_f64(NAN, buf, sizeof buf)`.
- num_parse.h: num_format_f64 cuts a number to the buffer instead of refusing -> `round_trip` `!num_format_f64(0.30000000000000004, small, sizeof small)`.
- unit_num_gate.c: core_json.c a float home again (FLOAT_HOME) -> `the_scanner_sees_each_kind` planted("core/src/core_json.c", strtod) == 1.
- unit_num_gate.c: strtod_l, strtof_l, strtold_l left off the list -> `the_scanner_sees_each_kind` planted("core/src/core_json.c", strtod_l) == 1.
## App-declared rate limits

All in core/src/rate_limits.c unless named (app_limits.c holds the three calls a handler makes); the tests are core/test/unit_app_limits.c.

- rate_limits.c: every app kind read the first entry's rule -> `keys_and_limits_are_independent` `!cb_app_limit_take(NULL, L_READS, "alice", &retry)` (the second limit's burst of 2).
- rate_limits.c: an index past the table allowed through -> `index_out_of_range_is_refused` `!cb_app_limit_take(NULL, L_N, "alice", &retry)`.
- rate_limits.c: an index past the table answers true -> `index_out_of_range_is_refused` `!cb_app_limit_take(NULL, L_N, "alice", &retry)` and `retry == 1`.
- rate_limits.c: an app limit taken under a platform kind's hash and rule -> `burst_then_refused_then_refilled` `retry == 21` (the platform kind's window gives another retry).
- app_limits.c: `cb_app_limit_peek` takes -> `peek_takes_nothing` `cb_app_limit_peek(NULL, L_READS, "alice", &retry)`.
- app_limits.c: an empty key refused by the app calls -> `empty_key_is_not_limited` `cb_app_limit_take(NULL, L_WRITES, "", &retry)`.
- app_limits.c: `cb_app_limit_within` does not write the 429 -> `a_route_answers_429_once_exhausted` `post(&ctx, "alice", ra, sizeof ra) == 429`.
- app_limits.c: `cb_app_limit_within` writes Retry-After 0 -> `a_route_answers_429_once_exhausted` `ra == "21"`.
- rate_limits.c: the platform's `cb_limit_take` lets a kind past the platform's reach the app table -> `app_kinds_are_independent_of_platform_kinds` `cb_limit_take((cb_limit_kind)(CB_LIMIT_KINDS + L_WRITES), ...)`.
- rate_limits.c: an empty name accepted -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` (the empty and NULL names).
- rate_limits.c: the 32-character name limit dropped, and moved to 33 -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` (the 33-character name).
- rate_limits.c: `-` allowed in a name -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` ("has-dash").
- rate_limits.c: upper case allowed in a name -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` ("Upper").
- rate_limits.c: the duplicate-name check dropped -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` (the "dup" pair).
- rate_limits.c: a burst of 0 accepted -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` (burst 0).
- rate_limits.c: a window below 1000 ms accepted -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` (window 999).
- rate_limits.c: a window above 86400000 ms accepted -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID` (window 86400001).
- rate_limits.c: the table installed with no entries -> `burst_then_refused_then_refilled` `cb_app_limit_take(NULL, L_WRITES, "alice", &retry)` (every index out of range).
- rate_limits.c: the 16-entry maximum moved to 17 -> `boot_refuses_each_invalid_table` aborts (the copy overruns the table, SIGABRT) before `strstr(err, "at most 16")`.
- rate_limits.c: a NULL table with entries accepted -> `boot_refuses_each_invalid_table` aborts (SIGSEGV on the copy) at `boot_with(NULL, 1, ...)`.
- boot.c: the call that checks and installs the table dropped -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID`, and `a_route_answers_429_once_exhausted` `post(...) == 200`.
- boot.c: the table's refusal ignored (boot goes on) -> `boot_refuses_each_invalid_table` `boot_with(...) == CB_E_INVALID`.

## lib/tz: every zone's history compiled in (APP_TZ_HISTORY, 2026-12-03)

Each was run on the test named, restored by editing back, and the file touched a second later, because make compares whole seconds.
Oracle data: the history section of `lib/tz/test/transitions.tsv` (Python's zoneinfo, tools/tz_gen.py) and `lib/tz/tzhist.c`, both from tzdata 2026f.

- lib/tz/tz.c: the transition search off by one (`at[mid] < t` for `<=`, the transition instant read as before it) -> tz_hist_test's `history oracle: a second before, at and after each change zoneinfo reports, 1800..2100` red (Africa/Addis_Ababa at -1946168836: 8836 LMT, zoneinfo 9000 +0230) and `history oracle: a 169-hour step from 1900 through 2100` red.
- lib/tz/tz.c: the time before the first transition read in the first transition's type, not type 0 -> `history oracle: a second before, at and after each change zoneinfo reports, 1800..2100` red (Africa/Abidjan a second before 1912-01-01: 0 GMT, zoneinfo -968 LMT) and the 169-hour step red.
- lib/tz/tz.c: the rule not used past the last transition (the last type kept forever) -> `history oracle: a second before, at and after each change zoneinfo reports, 1800..2100` red (Africa/Cairo at 1698354000: EEST, zoneinfo EET) and the 169-hour step red.
- lib/tz/tz.c: a gap at an explicit transition read in the later offset (moved back, not forward) -> `fixed: New York in 2006 (first Sunday of April) and 2007 (second Sunday of March)`, `fixed: Moscow 2011 (+3 to +4) and 2014 (+4 to +3), standard both sides, a gap and an overlap at explicit transitions`, `fixed: Lord Howe's 30-minute DST, in its history and under its rule` and `fixed: a gap moves forward and an overlap takes the first instant, in the history and under the rule` red (Moscow 02:30 on 2011-03-27 an hour early).
- lib/tz/tz.c: an overlap at an explicit transition taking the later instant -> `fixed: a local mean time offset with seconds` (New York 12:00 on 1883-11-18), `fixed: Moscow 2011 (+3 to +4) and 2014 (+4 to +3), ...` (01:30 on 2014-10-26), `fixed: Lord Howe's 30-minute DST, ...` and `fixed: a gap moves forward and an overlap takes the first instant, ...` red.
- tools/tz_gen.py: the agreement check between tzhist.c and tzdb.tsv not comparing the rules (`if False:`) -> tools/tz_zones_test.sh red at `tz_gen.py --self-test` (`a rule that differs: 0 disagreements, want 1`).
- tools/tz_libc_oracle.c: a disagreement not refused (the exit status always 0) -> tools/tz_zones_test.sh red (`New York without its history: status 0, not 1`).
- tools/tz_libc_oracle.c: only the offset compared -> tools/tz_zones_test.sh red (`an abbreviation alone that differs is not refused`); the DST flag not compared -> the same test red (`a DST flag alone that differs is not refused`).
- tools/tz_gen.py: the trimming checking only the start of each span (`ok = rule.state(a) == want`) -> `make tz-update` on tzdata 2026f refused by the libc differential, nothing written (America/Havana at 1320555600, 2011-11-06T05:00:00Z: lib/tz -18000 CST, libc -14400 CDT).
- core/test/unit_time_gate.c: a third exemption (`lib/tz/tz.c`) added to EXEMPT -> `the_exemptions_are_two` red (the count, and lib/tz/tz.c not exempt).

### Review fixes on PR 81 (2026-12-03)

Each was run on the test named, restored by editing back, and the file touched a second later.

- Item 1, `hist_utc_ms`'s gap found from the transition itself. The algorithm before the fix (the smallest offset whose t lands after the change) -> tz_test's `history gap: the gap is found from its own transition, not the smallest offset that would move forward` red (Test/Up 1006620 answered L itself, an hour late) and `history gap: two gaps of different sizes close together` red.
- lib/tz/tz.c: the gap read in the later offset (`L - after`) -> `history gap: the gap is found ...`, `history gap: two gaps ...` red.
- lib/tz/tz.c: the gap test without its upper bound (`L < at + after` dropped) -> `history gap: the gap is found ...` (Test/Up 1006620, 1004820) and `history gap: two gaps ...` red.
- lib/tz/tz.c: the gap test without its lower bound (`at + before <= L` dropped) survives, and is equivalent: the gap pass runs only when no solution exists, and then the earliest rising transition in the walk is the one whose gap holds L.
- lib/tz/tz.c: an overlap taking the latest instant (`c > t`) -> `history gap: an overlap, then a gap, in one window` red (Test/OverlapGap 1000920).
- Item 2, the local-time oracle (`local oracle: each local time at a transition converts as zoneinfo's fold=0 says, code and UTC second`, 51,373 cases from zoneinfo in `lib/tz/test/transitions.tsv`, 19,288 gaps and 18,990 overlaps). The gap algorithm before item 1's fix, put back whole -> NOT killed: all 51,373 cases still pass, because no real zone of 2026f has two rising transitions inside one +-M window with a smaller offset in it; item 1's synthetic zones in tz_test are the only test of that bug.
- lib/tz/tz.c: an overlap taking the latest instant (`c > t`) -> `local oracle: ...` red (Africa/Addis_Ababa, local -1261960200: rc 2, an hour and more late), as are the fixed overlap cases.
- lib/tz/tz.c: the gap read in the later offset -> `local oracle: ...` red (Africa/Abidjan, local -1830384000: rc 1 but 968 s early).
- lib/tz/tz.c: an overlap reported as TZ_OK -> `local oracle: ...` red (Africa/Addis_Ababa, rc 0, zoneinfo rc 2).
- Item 3, the format and platform rules of `make tz-update`. Each run on `bash tools/tz_zones_test.sh` (which runs `tz_gen.py --self-test`, its end-to-end fixture, and the libc differential's cases).
- tools/tz_gen.py: `is_rearguard` always false -> the self-test red (`rearguard: is_rearguard is False, want True`).
- tools/tz_gen.py: `check_format` not called -> the fixture red (`rearguard data is not refused with nothing written: status 0`).
- tools/tz_gen.py: posixrules, localtime and Factory not skipped by name -> the fixture red (zones `['Europe/Dublin', 'Factory', 'localtime', 'posixrules']`).
- tools/tz_libc_oracle.c: the platform not compared when an exclusion is applied -> `an entry of another platform excuses a disagreement or is called stale` red.
- tools/tz_libc_oracle.c: the staleness check ignoring the platform -> red (the Darwin entries of the real list are called stale on Linux, and the stale entry of another platform is an error).
- tools/tz_libc_oracle.c: the staleness check removed -> `a stale entry of this platform is not an error` red.
- The Darwin entries themselves (Nuuk, Godthab, Scoresbysund from 2038) could not be checked here: no macOS libc runs on Linux. They are taken from the review's measurement, are inert on other platforms (the cases above), and the staleness check calls them out on the first Darwin run if they no longer hold.
- Item 4, APP_TZ_HISTORY (tools/tz_zones_test.sh, on a minimal product it writes into its temp directory). cbase.mk: the APP_TZ_ZONES refusal made unreachable (`ifneq (x,x)`) -> `APP_TZ_HISTORY with APP_TZ_ZONES is not refused` red.
- cbase.mk: the value check made always false (`$(strip $(APP_TZ_HISTORY)),$(strip $(APP_TZ_HISTORY))`) -> `APP_TZ_HISTORY=yes is not refused` red.
- cbase.mk: `lib/tz/tzhist.c` left out of the link under APP_TZ_HISTORY -> `a product with APP_TZ_HISTORY := 1 does not link` red.
- Item 5, the supported range (tz.h TZ_DAY_LIMIT, TZ_MS_LIMIT; tz_test's `extremes: a day or an instant outside the supported range is an error, one inside it is answered`, run in tz_test and under UBSan in asan_tz_test). lib/tz/tz.c: the day bound of tz_utc_ms removed -> red in both (day 2000000001 and, in the sanitized build, INT32_MAX's overflow in tz_civil_from_days).
- lib/tz/tz.c: the instant bound removed from tz_local, from tz_offset_s, from tz_isdst (one each) -> red each (instant TZ_MS_LIMIT + 1 answered).
- lib/tz/tz.c: the day bound off by one (`>=` for `>`) -> red (day 2000000000, an in-range day, refused).
- lib/tz/tz.c: the instant bound off by one (`<` for `<=`) -> red (the instant TZ_MS_LIMIT itself refused).
- Item 6, the window's offsets (tz_test's `many offsets: a window of 16 distinct offsets is answered, one of 18 is an error`, tools/tz_gen.py's self-test). The silent drop in add_off put back -> `many offsets` red (18 offsets: rc 0).
- lib/tz/tz.c: the overflow check of `hist_utc_ms` removed -> `many offsets` red (18 offsets: rc 0, 1000200000 ms).
- lib/tz/tz.c: TZ_WINDOW_OFFS 15 -> `many offsets` red (16 offsets: rc -1).
- tools/tz_gen.py: the refusal of a zone over the limit disabled (`if False:`) -> the self-test red (`a zone with 18 offsets in one window is not refused`).
- tools/tz_gen.py: the window one largest-offset wide, not two -> the self-test red (`a window is not twice the largest offset wide`).
- tools/tz_gen.py: a window that stops counting at two offsets -> the self-test red (`15 transitions inside one window: 2 offsets counted, want 16`).
- On tzdata 2026f the fullest window of any zone holds 2 offsets, against a limit of 16 (printed by `make tz-update`).
- Item 7, RFC 8536's range of a utoff (tools/tz_gen.py's self-test, the cases -89999 and 93599 taken, -90000, 93600, -2**31 and 2**31-1 refused). The bounds widened to the 32-bit range -> red (`a type with utoff -90000 is taken, want refused`); the lower bound off by one (-89998) -> red (-89999 refused); the upper bound off by one either way (93598, 93600) -> red.

## The Mac app template

All in providers/local/ops (mac_app.sh and its templates mac_app.plist, mac_app.env, mac_app.caddy); the test is providers/local/ops/test/mac_app_test.sh, 92 assertions.
Each mutant was made on a copy of those files, the test run against the copy, and the copy thrown away, so the tree stayed as committed; together the 80 mutants turned every one of the 92 assertions red at least once.
The test reaches the real caddy only through a wrapper that passes on `validate` alone, so a mutant that reloads Caddy cannot reach the live server.

- mac_app.sh: install's binary copied from the script itself -> `the binary is the one given`, `no placeholder is left in any file`.
- mac_app.sh: install's binary mode 750 -> `the binary is 0755`.
- mac_app.sh: install's binary owner root:staff -> `the binary is root's`.
- mac_app.sh: the bin directory 0700 -> `the binary's directory is 0755 and root's`.
- mac_app.sh: the data directory 0755 -> `the data directory is 0700`.
- mac_app.sh: the data directory root's -> `the data directory is the serving user's`.
- mac_app.sh: the new env file 0644 -> `the env file is 0600`, `a second install writes nothing`.
- mac_app.sh: the new env file root's -> `the env file is the serving user's`, `a second install writes nothing`.
- mac_app.env: the prefix left out of CBASE_PUBLIC_URL -> `the env file's public URL is the host and the prefix`, `a second install succeeds`.
- mac_app.env: CBASE_LISTEN on 0.0.0.0 -> `the env file listens on loopback at the port`.
- mac_app.env: CBASE_DB outside the data directory -> `the env file's database is in the data directory`.
- mac_app.env: CBASE_TRUSTED_PROXIES 10.0.0.1 -> `the env file trusts the proxy on loopback`.
- mac_app.env: the secret prefixed with x -> `the env file's secret is 64 hex digits`.
- mac_app.sh: the key listing without its indent -> `the output names every key of the env file`.
- mac_app.sh: the key listing shows the secret -> `the output never shows the secret`.
- mac_app.sh: the plist 0640 -> `the plist is 0644 and root's`.
- mac_app.sh and mac_app.plist: the script's plutil -lint dropped and mac_app.plist broken -> `the plist passes plutil -lint`, `the plist's label`, `the plist runs as the serving user`, `the plist runs the binary's serve`, `the plist names the env file`, `the plist works in the data directory`, `the plist's umask is 077`, `the plist starts at boot and restarts`, `the plist logs to the app's log`.
- mac_app.plist: Label com.cbase.__NAME__ -> `the plist's label`.
- mac_app.plist: UserName root -> `the plist runs as the serving user`.
- mac_app.plist: run instead of serve -> `the plist runs the binary's serve`.
- mac_app.plist: the env file in /etc/cbase-mac -> `the plist names the env file`.
- mac_app.plist: WorkingDirectory the app directory -> `the plist works in the data directory`.
- mac_app.plist: Umask 77 -> `the plist's umask is 077`.
- mac_app.plist: KeepAlive false -> `the plist starts at boot and restarts`.
- mac_app.plist: StandardOutPath /tmp -> `the plist logs to the app's log`.
- mac_app.sh: the log 0644 -> `the log exists, 0600, the serving user's`.
- mac_app.sh: the capped-logs line never added -> `the watchdog caps the log`.
- mac_app.sh: the snippet 0600 -> `the snippet is 0644 and root's`.
- mac_app.caddy: handle instead of handle_path -> `the snippet strips the prefix`.
- mac_app.caddy: the RFC 8414 path left out -> `the snippet hands the two well-known paths over unchanged`.
- mac_app.caddy: the well-known proxy to 8080 -> `the snippet proxies to the port, both times`.
- mac_app.sh: fill's __GROUP__ and its leftover check dropped -> `the plist runs as the serving user`, `no placeholder is left in any file`.
- mac_app.sh: validate_sites never called -> `caddy validates before the snippet goes in`, `a snippet that fails validation is refused`, `a refused snippet is not installed`, `the real caddy refuses a broken site file, and install with it`.
- mac_app.sh: reload_caddy runs under --root too -> `install succeeds`, `Caddy is not reloaded under --root`, `the health check asks the public URL`, `the prefix /a/b-c_d.e~f is taken`, `install validates with the real caddy`, `remove succeeds`, `remove unloads the job`, `remove deletes the plist`, `remove deletes the binary`, `remove drops the capped-logs line`, `remove says where the data and the env file are`, `a second remove calls no launchctl verb that acts`.
- mac_app.sh: bootstrap given the live plist path -> `the job is bootstrapped`.
- mac_app.sh: the health URL without the prefix -> `the health check asks the public URL`, `upgrade checks the health`, `status prints the health check`.
- mac_app.sh: put_file copies the temp file over the old one -> `the binary is 0755`, `the plist is 0644 and root's`, `the snippet is 0644 and root's`, `no temp file is left`, `a second install writes nothing`, `upgrade renames a new file in (a new inode)`, `upgrade leaves no temp file`.
- mac_app.sh: put_file writes even when the bytes are the same -> `a second install writes nothing`, `a second install neither loads, unloads nor restarts the job`.
- mac_app.sh: the job reloaded on every install -> `a second install neither loads, unloads nor restarts the job`.
- mac_app.sh: an existing env file rewritten -> `a second install writes nothing`, `the edited env file is kept as it was`.
- mac_app.sh: an existing env file's mode left alone -> `the env file's mode is put back to 0600`.
- mac_app.sh: a --port that differs from the env file's taken -> `a port that differs from the env file's is refused`.
- mac_app.sh: upgrade puts no binary -> `upgrade puts the new binary in`, `upgrade renames a new file in (a new inode)`.
- mac_app.sh: upgrade's binary 0700 -> `upgrade keeps the binary 0755`.
- mac_app.sh: upgrade's kickstart without -k -> `upgrade restarts the job with kickstart -k`.
- mac_app.sh: upgrade's health check given 0 tries -> `upgrade succeeds`, `upgrade checks the health`.
- mac_app.sh: upgrade's health check dropped -> `upgrade checks the health`, `upgrade fails when the health check does`.
- mac_app.sh: upgrade rewrites the plist (a copy renamed over it) -> `upgrade leaves the plist alone`.
- mac_app.sh: upgrade's installed check dropped -> `upgrade of an app that is not installed is refused, saying so`.
- mac_app.sh: status's grep without state -> `status prints the job's state`.
- mac_app.sh: status's tail of 0 lines -> `status prints the log's last lines`.
- mac_app.sh: status's health given 0 tries -> `status succeeds`, `status prints the health check`.
- mac_app.sh: status's health dropped -> `status prints the health check`.
- mac_app.sh: prefix_ok takes an empty segment -> `the prefix [/a/] is refused`, `the prefix [/a//b] is refused`, `the prefix [/] is refused`, `a refused prefix writes no env file`.
- mac_app.sh: prefix_ok's leading-slash check dropped -> `the prefix [a] is refused`, `a refused prefix writes no env file`, `caddy validates the main Caddyfile with the snippet`, `install validates with the real caddy`.
- mac_app.sh: prefix_ok's . and .. check dropped -> `the prefix [/a/./b] is refused`, `the prefix [/a/..] is refused`, `a refused prefix writes no env file`.
- mac_app.sh: prefix_ok's class widened with blank, % and : -> `the prefix [/a b] is refused`, `the prefix [/a%2Fb] is refused`, `the prefix [/a:b] is refused`, `a refused prefix writes no env file`, `caddy validates the main Caddyfile with the snippet`, `install validates with the real caddy`.
- mac_app.sh: prefix_ok's class without ~ -> `the prefix /a/b-c_d.e~f is taken`.
- mac_app.sh: a bad prefix warned, not refused -> `the prefix [/a/] is refused`, `the prefix [a] is refused`, `the prefix [/a//b] is refused`, `the prefix [/a/./b] is refused`, `the prefix [/a/..] is refused`, `the prefix [/a b] is refused`, `the prefix [/a%2Fb] is refused`, `the prefix [/] is refused`, `the prefix [/a:b] is refused`, `a refused prefix writes no env file`, `caddy validates the main Caddyfile with the snippet`, `install validates with the real caddy`.
- mac_app.sh: the name check dropped -> `a bad name is refused, saying what a name is`.
- mac_app.sh: the port-taken check dropped -> `a port another app's env file holds is refused`, `the refusal names the app that holds the port`, `a refused port writes no env file`.
- mac_app.sh: the port-taken refusal without the file -> `the refusal names the app that holds the port`.
- mac_app.sh: the prefix-taken check dropped -> `a prefix another app serves under is refused`.
- mac_app.sh: a failed validation warned, not refused -> `a snippet that fails validation is refused`, `a refused snippet is not installed`, `the real caddy refuses a broken site file, and install with it`.
- mac_app.sh: the snippet put in before validation -> `a refused snippet is not installed`.
- mac_app.sh: the Caddyfile import check dropped -> `a Caddyfile that does not import the sites is refused, saying to re-run mac_setup.sh`.
- mac_app.caddy: an unknown directive -> `caddy validates the main Caddyfile with the snippet`, `install validates with the real caddy`.
- mac_app.sh: validate_sites stages this app's snippet alone -> `the real caddy refuses a broken site file, and install with it`.
- mac_app.sh: remove's bootout dropped -> `remove unloads the job`.
- mac_app.sh: remove keeps the plist -> `remove deletes the plist`.
- mac_app.sh: remove keeps the snippet -> `remove deletes the snippet`.
- mac_app.sh: remove keeps the binary -> `remove deletes the binary`.
- mac_app.sh: remove keeps the capped-logs line -> `remove drops the capped-logs line`.
- mac_app.sh: remove deletes the data directory -> `remove keeps the data directory`.
- mac_app.sh: remove deletes the env file -> `remove keeps the env file`.
- mac_app.sh: remove's Kept line dropped -> `remove says where the data and the env file are`.
- mac_app.sh: remove refuses an app that is not installed -> `a second remove succeeds`.
- mac_app.sh: remove unloads whether loaded or not -> `a second remove calls no launchctl verb that acts`.
- mac_app.sh: ensure_dir makes a directory that exists -> `a second install succeeds`, `install over an edited env file succeeds`, `the env file's mode is put back to 0600`, `the prefix /a/b-c_d.e~f is taken`, `install validates with the real caddy`.
- mac_app.sh: install refuses an env file with no secret -> `install over an edited env file succeeds`.

## The Mac app health check reads the body (2026-12-03: mac-app-health)

providers/local/ops/mac_app.sh health(); the test is providers/local/ops/test/mac_app_test.sh, whose stub curl now answers FAKE_CURL_BODY.
- The repro first: with health() taking any 200 (the code before this change), the stub answering the public name's placeholder ("<host> is up") -> red at `upgrade fails when a 200 is not cbase serve's health` and `status reports a 200 that is not cbase serve's health` (got `0 no`).
- The `"ok cbase "*` case widened to `*` -> the same two red.
- The "is not cbase serve's /health" message dropped (the no-answer line for both) -> the same two red on their `out_has` half.

## The pooled connection's /short timeout, widened (2026-12-03: https-short-timeout-flake)

core/test/unit_https.c times_out_on_a_pooled_connection: the /short answer now comes 1000 ms late (lib_tls TLS_LATER) against a 1300 ms deadline, so the bound is 1250..2000 ms where it was 190..440 (failed on a loaded macOS runner).
- core/src/net/https.c exchange(): the read loop's `bound(c, deadline)` removed (the read after a partial answer keeps the request's whole timeout, about 2300 ms) -> red at unit_https.c:402 `took >= 1250 && took < 2000`.
- Both `bound` calls in exchange() removed (the pooled connection keeps its 5000 ms timeout) -> red at unit_https.c:393 and :402.
- The `bound` before the write alone removed -> green: the read loop's call sets the same timeout before the first read (an equivalent mutant).

## Local backups, dailies, hook and check-in (2026-12-03: backup-local)

All in providers/local/src/store/ (blob_dir.c, backup.c, backup_hook.c); the test is providers/local/test/unit_backup_local.c.
Not mutation-checked, because no assertion can see it: the fsync of the temporary file and of the directory in blob_dir.c (a crash that loses the page cache is not simulated).

- blob_dir.c: temp not removed on failed rename -> `a_crash_before_the_rename_leaves_the_old_object` `system(cmd) == 0`.
- blob_dir.c: .. allowed -> `a_key_cannot_leave_the_directory` `b.put(b.ud, BAD[i], src) == CB_E_INVALID`.
- blob_dir.c: . allowed -> `a_key_cannot_leave_the_directory` `b.put(b.ud, BAD[i], src) == CB_E_INVALID`.
- blob_dir.c: empty segment allowed -> `a_key_cannot_leave_the_directory` `b.put(b.ud, BAD[i], src) == CB_E_INVALID`.
- blob_dir.c: mkdir 0755 -> `the_directory_blob_round_trips` `st.st_mode & 0777 == 0700`.
- blob_dir.c: file mode 0644 -> `the_directory_blob_round_trips` `st.st_mode & 077 == 0`.
- blob_dir.c: owner check dropped -> `a_directory_that_is_not_safe_is_refused` `cb_blob_dir_open(g_place, g_db, &b) == CB_E_INVALID`.
- blob_dir.c: group-write allowed -> `a_directory_that_is_not_safe_is_refused` `cb_blob_dir_open(g_place, g_db, &b) == CB_E_INVALID`.
- blob_dir.c: other-write allowed -> `a_directory_that_is_not_safe_is_refused` `cb_blob_dir_open(g_place, g_db, &b) == CB_E_INVALID`.
- blob_dir.c: db dir allowed -> `a_directory_that_is_not_safe_is_refused` `cb_blob_dir_open(dbdir, g_db, &b) == CB_E_INVALID`.
- blob_dir.c: del of none is an error -> `the_directory_blob_round_trips` `b.del(b.ud, "cbase/latest.sqlite.daily/2026-12-03") == CB_OK`.
- blob_dir.c: get missing is IO -> `the_directory_blob_round_trips` `rc == CB_E_NOT_FOUND`.
- blob_dir.c: trailing slash allowed -> `a_key_cannot_leave_the_directory` `b.put(b.ud, BAD[i], src) == CB_E_INVALID`.
- blob_dir.c: not-a-directory allowed -> `a_directory_that_is_not_safe_is_refused` `cb_blob_dir_open(p, g_db, &b) == CB_E_INVALID`.
- blob_dir.c: missing dir answers INVALID -> `a_directory_that_is_not_safe_is_refused` `cb_blob_dir_open(p, g_db, &b) == CB_E_NOT_FOUND`.
- blob_dir.c: key that does not fit accepted -> `a_key_cannot_leave_the_directory` `cb_blob_dir_key_path("/r", "a/b", out, 5) == CB_E_INVALID`.
- backup.c: UTC day shifted by 1h -> `the_day_is_the_utc_day` `daily_exists("2026-12-03") && !daily_exists("2026-12-04")`.
- backup.c: every backup keeps one -> `three_days_keep_one_daily_each` `s.dailies == 3`.
- backup.c: sweep starts a day late -> `the_oldest_daily_is_deleted_past_keep_days` `!daily_exists("2026-12-01")`.
- backup.c: sweep starts a day early -> `the_oldest_daily_is_deleted_past_keep_days` `daily_exists("2026-12-01") && daily_exists("2026-12-02")`.
- backup.c: sweep window 1 -> `the_oldest_daily_is_deleted_past_keep_days` `!daily_exists("2026-11-20")`.
- backup.c: day marked before the put -> `a_failure_does_not_use_up_the_day` `daily_exists("2026-12-01")`.
- backup.c: quiet day copies nothing -> `a_quiet_day_still_keeps_its_daily` `cb_backup_once(r.b) == 1`.
- backup.c: no-del said every time -> `a_place_without_del_keeps_them_and_says_so_once` `said == 1`.
- backup.c: no-del never said -> `a_place_without_del_keeps_them_and_says_so_once` `said == 1`.
- backup.c: del not used -> `the_oldest_daily_is_deleted_past_keep_days` `!daily_exists("2026-12-01")`.
- backup.c: keep_days 0 still keeps -> `no_keep_days_keeps_no_dailies` `!exists("%s/cbase/latest.sqlite.daily%s", g_place, "")`.
- backup.c: latest not put when changed -> `three_days_keep_one_daily_each` `count_rows(p, "SELECT count(*) FROM signin_fails WHERE email LIKE 'p%'") == 4`.
- backup.c: latest put on a quiet day too -> `a_quiet_day_still_keeps_its_daily` `g_latest_puts == puts`.
- backup.c: last_ok not set -> `the_status_and_the_log_line_carry_the_times_and_counts` `strstr(e[i].msg, "last ok 2026-12-01T10:00:00") != NULL`.
- backup.c: last_daily not set -> `the_status_and_the_log_line_carry_the_times_and_counts` `strstr(e[i].msg, "last daily 2026-12-01T10:00:00") != NULL`.
- backup.c: dailies not counted -> `three_days_keep_one_daily_each` `s.dailies == 3`.
- backup.c: failure time not set -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `s.last_fail_ms == at(2026, 12, 1, 10, 0, 0, 0)`.
- backup.c: log line dropped -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `status`.
- backup.c: failure log line dropped -> `the_status_and_the_log_line_carry_the_times_and_counts` `lines == 1`.
- backup.c: not run -> `the_hook_runs_after_each_daily_with_its_path` `runs() == 1`.
- backup.c: handed the key for a dir place -> `the_hook_runs_after_each_daily_with_its_path` `a == want`.
- backup.c: handed the path for a bucket -> `a_bucket_place_hands_the_hook_the_key` `a == "cbase/latest.sqlite.daily/2026-12-01"`.
- backup.c: success not counted -> `the_hook_runs_after_each_daily_with_its_path` `s.offsite_ok == 2`.
- backup.c: failure not counted -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `s.offsite_failed == 1`.
- backup.c: failure not recorded -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `s.last_fail_ms == at(2026, 12, 1, 10, 0, 0, 0)`.
- backup.c: failure counted as a failed backup -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `s.failed == 0`.
- backup.c: tail not logged -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `tail`.
- backup.c: timeout wording -> `a_hook_that_runs_too_long_is_killed` `strstr(s.last_fail_reason, "timed out") != NULL`.
- backup_hook.c: group not killed -> `a_hook_that_runs_too_long_is_killed` `!exists("%s/child.alive%s", g_dir, "")`.
- backup_hook.c: nonzero exit is ok -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `s.offsite_failed == 1`.
- backup_hook.c: timeout not flagged -> `a_hook_that_runs_too_long_is_killed` `strstr(s.last_fail_reason, "timed out") != NULL`.
- backup_hook.c: _KEY not withheld -> `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "CBASE_APPLE_PRIVATE_KEY") == NULL && strstr(e, "apple-key-value") == NULL`.
- backup_hook.c: _SECRET not withheld -> `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "CBASE_JWT_SECRET") == NULL && strstr(e, "jwt-secret-value") == NULL`.
- backup_hook.c: _TOKEN not withheld -> `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "CBASE_ADMIN_TOKEN") == NULL && strstr(e, "admin-token-value") == NULL`.
- backup_hook.c: _PASSWORD not withheld -> `the_withheld_names` `cb_hook_env_withheld("CBASE_ANY_PASSWORD")`.
- backup_hook.c: nothing withheld -> `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "CBASE_JWT_SECRET") == NULL && strstr(e, "jwt-secret-value") == NULL`.
- backup_hook.c: everything withheld -> `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "UNIT_BACKUP_MARK=mark-value") != NULL`.
- backup_hook.c: non-CBASE secrets withheld -> `the_withheld_names` `!cb_hook_env_withheld("AWS_SECRET_ACCESS_KEY")`.
- backup_hook.c: stderr tail not cut at a line -> `a_hook_that_does_not_start_is_a_failed_step` `strncmp(hr.tail, "line ", 5) == 0`.
- backup_hook.c: stderr not read -> `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `tail`.
- backup.c: success path dropped -> `a_check_in_follows_success_and_failure` `g_nreq == 1`.
- backup.c: success on hook failure -> `a_failing_hook_pings_fail_and_not_success` `g_reqs[0] == "POST /hc/fail HTTP/1.1"`.
- backup.c: fail ping on every failure -> `a_check_in_follows_success_and_failure` `g_nreq == 2`.
- backup.c: fail ping only first -> `a_check_in_follows_success_and_failure` `g_nreq == 3`.
- backup.c: fail ping dropped -> `a_check_in_follows_success_and_failure` `g_nreq == 2`.
- backup.c: streak not reset on success -> `a_check_in_follows_success_and_failure` `g_nreq == 5`.
- backup.c: query before /fail -> `a_check_in_follows_success_and_failure` `g_reqs[0] == "POST /abc-123/fail?rid=7 HTTP/1.1"`.
- backup.c: trailing slash kept -> `a_check_in_follows_success_and_failure` `g_reqs[0] == "POST /abc-123/fail?rid=7 HTTP/1.1"`.
- backup.c: GET not POST -> `a_check_in_follows_success_and_failure` `g_reqs[0] == "POST /abc-123 HTTP/1.1"`.
- backup.c: failure fails the backup -> `a_check_in_that_cannot_connect_does_not_fail_the_backup` `s.failed == 0`.
- backup.c: both places allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: keep_days default 7 -> `serve_starts_with_the_defaults_and_says_so` `defaults`.
- backup.c: keep_days max 36500 -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: keep_days min 0 -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: hook timeout default 60 -> `serve_starts_with_the_defaults_and_says_so` `defaults`.
- backup.c: hook timeout min 0 -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: hook timeout max -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: relative hook allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: non-executable hook allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: directory hook allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: http ping allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: userinfo in ping allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: port range -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: empty host allowed -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: restore from the place -> `a_start_restores_from_the_directory_and_stops_when_it_cannot` `count_rows(g_db, "SELECT count(*) FROM signin_fails WHERE email = 'p0'") == 1`.
- backup.c: key setting ignored -> `a_start_restores_from_the_directory_and_stops_when_it_cannot` `prepare(g_db) == CB_OK`.
- backup.c: hook without place not said -> `serve_starts_with_the_defaults_and_says_so` `said`.

### Review fixes on PR #85 (U8)

The hook is run by core/src/spawn.h `cb_spawn_wait` now; the backup_hook.c mutants above that name the deleted runner (group kill, stderr read, tail cut) are replaced by the ones below, and the tests they named are unchanged and green.
The test rig runs a loop and a spawner on their own thread, as serve does.

- core/src/spawn.c (close_from, temporary): the descriptors left open -> `a_descriptor_open_in_the_server_is_not_in_the_hook` `f == "closed\n"`.
- backup_hook.c: `inherit_env` true -> `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "CBASE_JWT_SECRET") == NULL && strstr(e, "jwt-secret-value") == NULL`.
- backup_hook.c: no timeout handed to the spawner -> `a_hook_that_runs_too_long_is_killed` `(int64_t)time(NULL) - t0 < 6`.
- backup_hook.c: timeout not flagged -> `a_hook_that_runs_too_long_is_killed` `strstr(s.last_fail_reason, "timed out") != NULL`.
- backup_hook.c: exit status not read -> `a_hook_that_does_not_start_is_a_failed_step` `hr.status == 0`, and `a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup` `tail`.
- backup_hook.c: the CBASE_ prefix not withheld -> `the_withheld_names` `cb_hook_env_withheld("CBASE_PLAIN")`, and `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "CBASE_PLAIN") == NULL && strstr(e, "plain-value") == NULL`.
- backup_hook.c: _SECRET not withheld -> `the_withheld_names` `cb_hook_env_withheld("FOO_SECRET")`.
- backup_hook.c: _KEY not withheld -> `the_withheld_names` `cb_hook_env_withheld("FOO_KEY")`, and `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "AWS_SECRET_ACCESS_KEY") == NULL && strstr(e, "aws-secret-value") == NULL`.
- backup_hook.c: _TOKEN not withheld -> `the_withheld_names` `cb_hook_env_withheld("AWS_SESSION_TOKEN")`, and `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "AWS_SESSION_TOKEN") == NULL && strstr(e, "aws-session-value") == NULL`.
- backup_hook.c: _PASSWORD not withheld -> `the_withheld_names` `cb_hook_env_withheld("DB_PASSWORD")`, and `the_hook_gets_no_secrets_and_no_shell` `strstr(e, "DB_PASSWORD") == NULL && strstr(e, "db-password-value") == NULL`.
- backup_hook.c: a suffix without its underscore (KEY for _KEY) -> `the_withheld_names` `!cb_hook_env_withheld("MONKEY")`.
- backup_hook.c: the prefix without its underscore (CBASE for CBASE_) -> `the_withheld_names` `!cb_hook_env_withheld("CBASE")`.
- core/src/util/clock.c: the day of the month off by one in cb_civil_from_days -> `three_days_keep_one_daily_each` `daily_exists("2026-12-01")`.
- backup.c: the month off by one in the daily's name -> `three_days_keep_one_daily_each` `daily_exists("2026-12-01")`.
- backup.c: a daily for any other day (`!=` for `>`) -> `a_clock_going_back_does_not_overwrite_a_daily` `s.dailies == 2`, `count_rows(d2, rows) == 1`.
- backup.c: the "clock is behind" line said on every backup -> `a_clock_going_back_does_not_overwrite_a_daily` `said == 1`.
- backup.c: the "clock is behind" line never said -> `a_clock_going_back_does_not_overwrite_a_daily` `said == 1`.
- backup.c: the sweep never skipped after a jump -> `a_clock_jump_forward_does_not_wipe_the_dailies` `daily_exists(date)`.
- backup.c: the sweep skipped from a gap of two days -> `the_sweep_skips_a_gap_of_more_than_two_days_only` `!daily_exists("2026-12-02") && !daily_exists("2026-12-01")`.
- backup.c: the sweep skipped only from a gap of four days -> `the_sweep_skips_a_gap_of_more_than_two_days_only` `daily_exists("2026-12-03") && daily_exists("2026-12-05") && daily_exists("2026-12-08")`.
- backup.c: the marker not written -> `a_restart_in_the_middle_of_a_day_keeps_one_daily` `m == "2026-12-01\n"`, and `a_restart_finds_the_day_in_the_marker_or_in_the_directory` `st.dailies == 0`.
- backup.c: the marker not renamed into place -> `a_restart_in_the_middle_of_a_day_keeps_one_daily` `m == "2026-12-01\n"`.
- backup.c: the marker not read at start -> `a_restart_finds_the_day_in_the_marker_or_in_the_directory` `st.dailies == 0` (bucket place).
- backup.c: today's daily in the directory not looked for -> `a_restart_finds_the_day_in_the_marker_or_in_the_directory` `st.dailies == 0` (marker lost).
- backup.c: the marker's date not read from the text (a fixed date) -> `a_restart_finds_the_day_in_the_marker_or_in_the_directory` `st.dailies == 0`.
- backup.c: a failure not remembered for the check-in -> `a_check_in_follows_success_and_failure` `g_nreq == 6`.
- backup.c: the owed success not cleared -> `a_check_in_follows_success_and_failure` `g_nreq == 6` (a second one is sent).
- backup.c: a daily's check-in not clearing the debt -> `a_check_in_follows_success_and_failure` `g_nreq == 4`.
- backup.c: the recovery said though the day's hook failed -> `a_failing_hook_pings_fail_and_not_success` `g_nreq == 2`.
- backup.c: the day of a failed hook not kept -> `a_failing_hook_pings_fail_and_not_success` `g_nreq == 2`.
- blob_dir.c: errno read after the log line instead of saved before it -> `a_directory_that_is_not_safe_is_refused` `rc_closed == CB_E_NOT_FOUND` (stderr closed, so the log's write leaves EBADF).
- Not mutated, because no assertion can see it: the fsync of each parent directory after a mkdir in make_parents (blob_dir.c), like the other fsyncs of the section.
- backup.c: an interval out of range falls back to 60 -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: interval lower bound 0 -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: interval upper bound 86401 -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: a key as long as the buffer allowed -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID` (256 characters).
- backup.c: the key's shape not checked (a bucket place with "../x") -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: the key that is the database not refused -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(dbp) == CB_E_INVALID`.
- backup.c: the same file (hard link) not compared -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(dbcopy) == CB_E_INVALID`.
- backup.c: only the file name compared, not the directory -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(elsewhere) == CB_OK`.
- backup.c: only the directory compared, not the file name -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(dbsym) == CB_OK`.
- backup.c: the directories not resolved (symlinks) -> `the_interval_and_the_key_are_refused_when_they_do_not_hold` `prepare(dbsym) == CB_E_INVALID`.
- backup.c: a blank allowed in the check-in URL -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: DEL (0x7f) allowed in the check-in URL -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: '#' allowed in the check-in URL -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: control bytes below 0x1f allowed in the check-in URL -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID`.
- backup.c: only CR, LF, blank, DEL and '#' refused -> `the_settings_are_refused_when_they_do_not_hold` `prepare(g_db) == CB_E_INVALID` (tab, 0x01, 0x1f).

## The Mac app health check compares with the app's own answer (2026-12-03: mac-app-health-app-body)

providers/local/ops/mac_app.sh health(); the test is providers/local/ops/test/mac_app_test.sh, whose stub curl answers the app on 127.0.0.1 and the public name apart.
- The repro first: on us-east-3 openloops serves its own /health ("openloops ok"), and the check that wanted "ok cbase " failed a good install. With the stub answering like openloops, the old health() -> red at `install succeeds`, `upgrade succeeds`, `an app with its own /health body is healthy` and 11 more (96 assertions, 14 failed).
- The body comparison dropped (any two 200s pass) -> red at `upgrade fails when the public 200 is not the app's own answer` and `status reports a public 200 that is not the app's own answer`.
- The retry dropped (one try) -> red at `upgrade waits out a public 502 at the start` (got `1 1`, want `0 3`).
## The pages' form-action names the redirect URI (2026-12-03: oauth-csp-form-action)

core/src/oauth/oauth_pages.c cb_page_csp_for and cb_page_send_to, core/src/oauth/oauth_authorize.c render_login and render_consent; the tests are example/mcp_todo/test/oauth_browser.mjs (headless Chrome) and core/test/unit_oauth_flow.c.
- The repro first: on main the browser test fails at `the browser never reached http://127.0.0.1:<port>/callback: Sending form data to 'http://127.0.0.1:<port>/authorize' violates the following Content Security Policy directive: "form-action 'self'"`.
- cb_page_send_to sending CB_PAGE_CSP ('self' alone) -> the browser test red with the same line.
- ';' and ',' taken as path bytes (not encoded) -> red at unit_oauth_flow.c `form_action_names_the_redirect_uri` `cb_buf_cstr(&b) == want`.
- render_consent back on cb_page_send -> red at `check_page_headers` `has_header("Content-Security-Policy", forms ? CSP_TO : CSP)` in `the_whole_flow` and `pages_escape_and_carry_headers`.
- One refusal path: cb_page_csp_source checks scheme, host and port before it writes, and cb_page_csp_for adds the source only when it was built whole. Tested by `csp_source_refuses_whole` with parts the parse never gives (port 70000, 0, -2; a host with ';'; an empty host; ftp).
- The range check removed -> 6 checks red in `csp_source_refuses_whole`.
- scheme://host written before the port check (the 40548c06 shape) -> red at `csp_source_refuses_whole` `cb_buf_cstr(&b) == CASES[i].src` (3 cases).
## ci_apt.sh bounds each apt-get attempt (2026-12-04: ci-apt-stall-timeout)

tools/ci_apt.sh; the test is tools/ci_apt_test.sh (a stub apt-get whose first update sleeps 70 s), run in CI's make check job.
- The repro: the hpack fuzz-smoke job of run 47229958464 and #96's mcp job both sat in `apt-get update` after "Get:5 https://archive.ubuntu.com/ubuntu noble-security InRelease" until the 20 minute job limit.
- `timeout -k 10 "$update_s"` removed from the update -> red at `a stalled attempt held ci_apt.sh for 71 s (the bound is 2 s)` and `update ran 1 times, not 2`.
- Restored -> `ok   ci_apt_test` in 2 s.
## The Mac app's fd ceiling is cbase.service's, the soft limit serve's own (2026-12-03: mac-app-fd-limit)

providers/local/ops/mac_app.plist HardResourceLimits; the tests are in providers/local/ops/test/mac_app_test.sh.
- The repro first: `cbase serve` under soft=hard=10240 (the old plist) logs `fd limit 10240 is below CBASE_MAX_CONNS+64`; under soft 256 and hard 65536 (the new plist) it logs nothing, because serve raises its own soft limit.
- The plist hard limit back at 10240 -> red at `the plist's fd ceiling is cbase.service's LimitNOFILE`.
- SoftResourceLimits 10240 put back -> red at `the plist leaves the soft fd limit to serve`.
- cbase.service LimitNOFILE=10240 -> red at `the fd ceiling leaves room for the default CBASE_MAX_CONNS+64` (and the equality check).
## The fake Claude connector (tools/fake_claude, tools/fake_claude/test)

Every mutant below was run on Linux x86-64 (gcc 12) as one edit to the named file, `make build/fake_claude` and the test program rebuilt, the program run, and the file restored with the suite green again (a second's wait before the rebuild).
The three programs are `make fake-claude-test`'s: `test_units`, `test_stub` and `test_trip`.
A stub case is named by its mode, `[mode]`, and the assertion is the one on that case: either its step (`FAIL <step>` and exactly one `FAIL` line) or the text its output must hold.

### The steps (tools/fake_claude/fake_claude.c, held by test_stub)

- fake_claude.c: the `state` comparison of the `code` step dropped -> `test_stub` `[state_mismatch]` code (exit 0).
- fake_claude.c: the `state` comparison of a denial dropped -> `test_stub` `[deny_other_state]` the output holds "the same state on the denial".
- fake_claude.c: the form action's `inside` check dropped -> `test_stub` `[action_root]` and `[action_root_consent]` the output holds "a form action inside the issuer".
- fake_claude.c: `inside` accepts a URL that merely begins with the issuer (the character after it unchecked) -> `test_stub` `[action_sibling]` the output holds "a form action inside the issuer ... /stubby/authorize".
- fake_claude.c: `resolve` takes `//host/path` as a path of the origin -> `test_stub` `[action_other_host]` the output holds "a form action that resolves to an http URL".
- fake_claude.c: `resolve` takes a relative action against the origin's root, not the page's directory -> every `[ok]` case, PASS (the stub answers 404 at `/authorize`) and `[action_relative]`.
- fake_claude.c: the token request sends the challenge as the `code_verifier` -> every `[ok]` case, PASS (the stub checks the S256 proof and answers `invalid_grant`).
- fake_claude.c: the authorization request leaves out `resource` -> every `[ok]` case, PASS (the stub answers 400 to the request).
- fake_claude.c: `offline_access` not appended to the scope when advertised -> every `[ok]` case, PASS.
- fake_claude.c: the challenge's `scope` not preferred over `scopes_supported` -> `test_stub` `[prm_has_more]` PASS.
- fake_claude.c: the `Origin` header left off the form posts -> every `[ok]` case, PASS (the stub answers 403).
- fake_claude.c: the cookies the page set are not sent back -> every `[ok]` case, PASS.
- fake_claude.c: the five page entities are not decoded -> every `[ok]` case, PASS (the stub compares the `csrf` it gave).
- fake_claude.c: single-quoted and bare attribute values not read -> every `[ok]` case, PASS (the stub's `state` input is written `name=state value="..."`).
- fake_claude.c: comments not skipped by the page reader -> every `[ok]` case, PASS (the stub's commented-out form holds a hidden `evil` field it refuses).
- fake_claude.c: a `<script>` in the login page tolerated -> `test_stub` `[page_script]` authorize.
- fake_claude.c: the missing-form check passes -> `test_stub` `[page_noform]` the output holds "a page with a post form".
- fake_claude.c: the consent-page check of the login dropped -> `test_stub` `[login_200]` login (exit 1) and the text "200 and the consent page / 200".
- fake_claude.c: the consent status check dropped -> `test_stub` `[consent_200]` the output holds "302 or 303 to the redirect URI / 200".
- fake_claude.c: the redirect's base compared with nothing -> `test_stub` `[consent_wrong_redirect]` consent (exit 0).
- fake_claude.c: an `error` on an allowed consent tolerated -> `test_stub` `[allow_gives_error]` the output holds "a redirect with a code after Allow".
- fake_claude.c: `iss` not compared -> `test_stub` `[bad_iss]` code (exit 0).
- fake_claude.c: `iss` not required when the metadata advertises it -> `test_stub` `[no_iss]` code (exit 0).
- fake_claude.c: the `resource_metadata` of the challenge not required -> `test_stub` `[no_rm]` challenge (exit 0).
- fake_claude.c: the auth-param reader matches inside another name (`error_resource_metadata=`) -> `test_stub` `[rm_not_first]` PASS.
- fake_claude.c: the `resource` equality dropped -> `test_stub` `[bad_resource]` resource.
- fake_claude.c: the JSON content type not required -> `test_stub` `[prm_text_plain]` resource (exit 0).
- fake_claude.c: the metadata `issuer` equality dropped -> `test_stub` `[as_issuer]` asmeta (exit 0).
- fake_claude.c: the `S256` check dropped -> `test_stub` `[no_s256]` asmeta (exit 0).
- fake_claude.c: the endpoints' inside-the-issuer check dropped -> `test_stub` `[ep_outside]` the output holds "token_endpoint inside the issuer".
- fake_claude.c: the fallback metadata location never tried -> `test_stub` `[no_inserted]` PASS.
- fake_claude.c: the fallback location tried first and the inserted one never -> `test_trip` (2) "the server metadata is read at the inserted location, not by the fallback" and `test_stub` `[ok]` the output holds "ok asmeta: ... /.well-known/oauth-authorization-server/stub,".
- fake_claude.c: an empty `client_id` accepted -> `test_stub` `[register_empty_id]` the output holds "a client_id / an empty one".
- fake_claude.c: the redirect URI echo of the registration not required -> `test_stub` `[register_no_redirect_echo]` register (exit 0).
- fake_claude.c: the registered auth method not checked -> `test_stub` `[register_auth_basic]` register (exit 0).
- fake_claude.c: `token_type` not checked -> `test_stub` `[token_type_mac]` token (exit 0).
- fake_claude.c: `expires_in` not required -> `test_stub` `[no_expires]` token (exit 0) and `[expires_zero]`.
- fake_claude.c: `expires_in` allowed to be zero -> `test_stub` `[expires_zero]` token (exit 0).
- fake_claude.c: `refresh_token` not required -> `test_stub` `[no_refresh_token]` token (exit 1: the later refresh step fails instead) and the text "a refresh_token / none".
- fake_claude.c: the JSON-RPC id of an answer not compared -> `test_stub` `[mcp_bad_id]` mcp (exit 0).
- fake_claude.c: a JSON-RPC `error` tolerated -> `test_stub` `[mcp_error]` the output holds "a JSON-RPC error".
- fake_claude.c: `result.tools` not required to be an array -> `test_stub` `[mcp_no_tools]` mcp (exit 0).
- fake_claude.c: `isError` ignored -> `test_stub` `[mcp_is_error]` mcp (exit 0).
- fake_claude.c: the `data:` line of an event stream not read -> `test_stub` `[mcp_sse]` PASS.
- fake_claude.c: `MCP-Protocol-Version` not sent after `initialize` -> every `[ok]` case, PASS (the stub answers 400).
- fake_claude.c: the rotated-refresh-token comparison dropped -> `test_stub` `[refresh_same]` refresh (exit 0).
- fake_claude.c: the new access token not tried at the MCP endpoint -> `test_stub` `[new_access_dead]` refresh (exit 0).
- fake_claude.c: the spent refresh token not presented again (the live one sent instead) -> every `[ok]` case, PASS, and `test_stub` `[ok]` the output holds "ok refresh: the spent refresh token is refused (invalid_grant)".
- fake_claude.c: the status of the revoke call not checked -> `test_stub` `[revoke_500]` the output holds "200 from the revocation endpoint / 500".
- fake_claude.c: the refresh after the revoke not required to be refused -> `test_stub` `[revoke_refresh_alive]` revoke (exit 0) and `[ok]` the output holds "ok revoke: 200, and a refresh with the revoked token is refused".
- fake_claude.c: the access token after the revoke not required to be refused -> `test_stub` `[revoke_access_alive]` revoke (exit 0).
- fake_claude.c: the fresh sign-in of the revoke step skipped after a spent refresh -> `test_stub` `[ok]` the output holds "ok revoke: the refresh step spent this session, signing in again for a live one" (the stub does not end a session on reuse, so the outcome alone cannot tell; the line is the record that the revoke ran on a live one).

### Against the example server (test_trip)

- fake_claude.c: the rotation check's wait for the grace skipped -> `test_trip` (1) "the whole trip on the root server passes" (the server treats the first reuse inside the grace as a retry and hands out a pair), (1) "the spent refresh token is refused", and (2) the same behind the prefix.
- fake_claude.c: Deny reported as success (the step returns 0) -> `test_trip` (4) "a denial fails at consent".
- fake_claude.c: the seed ignored (a constant used) -> `test_trip` (5) "another seed draws another state".
- fake_claude.c: a range in `--steps` runs only its first step -> `test_trip` (3) and (5) (their `1-6` and `1-5` runs stop at the challenge, so no login or authorize line).
- fake_claude.c: the loopback check of `main` dropped -> `test_trip` (7) "a host that is not loopback is refused" and "https is out of scope" (the run goes on to fail at the challenge, exit 1, not 2).
- fake_claude.c: the `--call` arguments not validated as a JSON object -> `test_trip` (7) "call arguments that are not a JSON object are a usage error".
- fake_claude.c: a usage error exits 1 -> `test_trip` (7) "an unknown step is a usage error" and the `--call` case.
- fc_http.c: the header block of an answer keeps the blank line that ends it -> `test_trip` (2) "the whole trip behind the prefix passes" (the test's proxy relays that head and the body is read as headers), and the three assertions after it.

### The reader and the client (tools/fake_claude/fc_json.c, fc_http.c, held by test_units)

- fc_json.c: a duplicate key accepted -> `test_units` (1) "a duplicate key is refused".
- fc_json.c: bytes after the value accepted -> `test_units` (1) "bytes after the value are refused".
- fc_json.c: a control byte in a string accepted -> `test_units` (1) "a raw control byte in a string is refused".
- fc_json.c: a lone low surrogate accepted -> `test_units` (1) "a lone or mismatched surrogate is refused".
- fc_json.c: a high surrogate not required to have a low one -> `test_units` (1) "a lone or mismatched surrogate is refused".
- fc_json.c: `\u0000` accepted -> `test_units` (1) "a NUL escape is refused".
- fc_json.c: UTF-8 lead bytes `0xC0` and `0xC1` accepted -> `test_units` (1) "overlong, surrogate, out-of-range and cut UTF-8 are refused".
- fc_json.c: the surrogate range of three-byte UTF-8 accepted -> `test_units` (1) "overlong, surrogate, out-of-range and cut UTF-8 are refused".
- fc_json.c: code points above U+10FFFF accepted -> `test_units` (1) "overlong, surrogate, out-of-range and cut UTF-8 are refused".
- fc_json.c: the depth limit doubled -> `test_units` (1) "40 levels of nesting are refused".
- fc_json.c: a leading zero accepted in a number -> `test_units` (1) "numbers outside JSON's grammar are refused".
- fc_json.c: a fraction with no digits accepted -> `test_units` (1) "numbers outside JSON's grammar are refused".
- fc_http.c: the loopback host check dropped -> `test_units` (3) "another host is refused", "a host that begins like loopback is refused" and "userinfo is refused".
- fc_http.c: the `http://` scheme check dropped -> `test_units` (3) "https is refused".
- fc_http.c: port 0 accepted -> `test_units` (3) "a port out of range or not a number is refused".
- fc_http.c: the target length check dropped -> `test_units` (3) "a target past its buffer is refused".
- fc_http.c: junk after a chunk size accepted -> `test_units` (5) "a chunk size with trailing junk is an error".
- fc_http.c: an empty chunk size accepted -> `test_units` (5) "an empty chunk size is an error".
- fc_http.c: a form value's space left unencoded -> `test_units` (4) "a form is percent-encoded and joined with &".
- fc_http.c: `+` not decoded as a blank -> `test_units` (4) "%XX and + decode".
- fc_http.c: the percent decoder's output bound off by one -> `test_units` (4) "the output must hold the text and its NUL".
- fc_http.c: header names compared case-sensitively -> `test_units` (5) "a header is found by name, case aside, the nth of repeats too".
- fc_http.c: the nth header ignored -> `test_units` (5) the same assertion.
- fc_http.c: a header that does not fit is cut to fit -> `test_units` (5) "a header that does not fit is not cut".
- fc_http.c: a body with no framing not read -> `test_units` (5) "an answer framed by Content-Length" and "a body with no framing runs to the close".

Two attempted mutants were equivalent and are not records: the fake taking the RFC 9728 URL from the MCP URL instead of the challenge (behind `/openloops` both are the same string), and the percent decoder's `i + 2 >= n` loosened (the next byte of a NUL-terminated input is the NUL, which is not a hex digit).

### The review fixes (fake_claude.c, fc_http.c and their tests)

Each mutant is one edit, the build and the named program rerun, the file restored and the suite green again.
`[mode]` is a `test_stub` case; the assertions are the step it must fail at (or PASS) and the text its output must hold.

- fake_claude.c: `refused()` takes a 401 as well as a 400 -> `test_stub` `[reuse_401_invalid_grant]` refresh and `[revoked_401_invalid_grant]` revoke (exit 0).
- fake_claude.c: `refused()` takes any `error` member, not only `invalid_grant` -> `test_stub` `[reuse_invalid_request]` refresh and `[revoked_invalid_request]` revoke (exit 0 and the text).
- fake_claude.c: the dot-segment check of the form action dropped -> `test_stub` `[action_dotdot]`, `[action_dotdot_pct]` and `[action_dot_pct]` the output holds "a form action with no . or .. segment in its path / ORIGIN/stub/...".
- fake_claude.c: the dot-segment check of the metadata endpoints dropped -> `test_stub` `[ep_dotdot]` and `[ep_dotdot_pct]` asmeta (exit 1 at authorize) and the text "authorization_endpoint with no . or .. segment in its path / ...".
- fake_claude.c: `%2e` not read as a dot -> `test_stub` `[ep_dotdot_pct]` and `[ep_dot_pct]` asmeta.
- fake_claude.c: `%2E` (upper case) not read as a dot -> `test_stub` `[ep_dotdot_pct]` and `[ep_dot_pct]` asmeta.
- fake_claude.c: a single `.` segment not a dot segment -> `test_stub` `[ep_dot_pct]` asmeta and `[action_dot_pct]` the output holds "a form action with no . or .. segment in its path / ORIGIN/stub/%2E/authorize".
- fake_claude.c: any segment holding a dot flagged -> `test_stub` `[ep_dotted_name]` PASS (exit 1, "authorization_endpoint with no . or .. segment in its path / ORIGIN/stub/a.b").
- fake_claude.c: `resource` read before the MCP URL is canonicalized (the old order) -> `test_stub` `[no_resource_member]` and `[resource_not_url]` the output holds "FAIL resource: resource equal to the MCP URL ORIGIN/stub/mcp / no resource member" (and "/ nonsense") exactly.
- fake_claude.c: the registration accepts a 200 -> `test_stub` `[register_200]` register (exit 0) and "201 from ORIGIN/stub/register / 200".
- fake_claude.c: `notifications/initialized` accepts a 200 -> `test_stub` `[initialized_200]` mcp (exit 0) and "202 for notifications/initialized / 200".
- fake_claude.c: the Deny redirect's `iss` not required when advertised -> `test_stub` `[deny_no_iss]` the output holds "iss ORIGIN/stub on the denial (RFC 9207) / none".
- fake_claude.c: the Deny redirect's `iss` not compared with the issuer -> `test_stub` `[deny_bad_iss]` and `[deny_bad_iss_unadv]` the output holds "... on the denial (RFC 9207) / http://evil.example".
- fake_claude.c: the Deny redirect's `iss` required even when not advertised -> `test_stub` `[iss_unadvertised]` with `--consent deny` the output holds "the person denied".
- fake_claude.c: a form is posted to the action resolved against the authorization endpoint, not the page's own URL -> `test_stub` `[action_relative_nested]` PASS (exit 1, 404 at consent).
- fake_claude.c: the consent page's URL not taken from the login post -> `test_stub` `[action_relative_nested]` PASS (exit 1, 404 at consent).
- fake_claude.c: an event stream's request of the server's own (it has a `method`) taken as the answer -> `test_stub` `[mcp_sse_notify]` PASS (exit 1, "a result for initialize / none").
- fake_claude.c: any event taken as the answer, whatever its id -> `test_stub` `[mcp_sse_notify]` PASS and `[mcp_sse_bad_id]` the output holds "an event answering initialize with id 1 in the event stream".
- fake_claude.c: the id of an event not compared with the request's -> `test_stub` `[mcp_sse_bad_id]` the output holds "an event answering initialize with id 1 in the event stream".
- fake_claude.c: an event's data lines joined with nothing -> `test_stub` `[mcp_sse_split_string]` the output holds "an event answering initialize with id 1 in the event stream" (a newline inside a string is not JSON, a join with nothing makes it one).
- fake_claude.c: only the last data line of an event kept -> `test_stub` `[mcp_sse_split]` PASS (exit 1).
- fake_claude.c: only LF ends an event stream line -> `test_stub` `[mcp_sse_split]` PASS (exit 1; its lines end in CRLF).
- fake_claude.c: the token response's `Cache-Control: no-store` not required -> `test_stub` `[token_no_cache_control]` and `[token_cache_private]` token (exit 0) and the text "Cache-Control: no-store on a token response (RFC 6749 section 5.1) / 200 application/json".
- fake_claude.c: only the first directive of `Cache-Control` read -> `test_stub` `[token_cache_list]` PASS ("no-cache, No-Store").
- fake_claude.c: `no-store` matched case-sensitively -> `test_stub` `[token_cache_list]` PASS.
- fake_claude.c: an empty `scope` of a token response accepted -> `test_stub` `[token_empty_scope]` token (exit 0) and "a scope / an empty one".
- fake_claude.c: the text of the `code` step's state failure prints the fake's own state where the redirect's belongs -> `test_stub` `[state_mismatch]` the output holds " in the redirect / other-state-other-state".
- fc_http.c: a quoted auth-param read as a token (quotes not honoured) -> `test_units` (6) "a quoted value is read whole, a comma inside it included", "the next parameter is found after it", "a name inside a quoted value is not a parameter (the real one after it is)", "an escaped-quote string holding `, scope=\"x\"` has no scope parameter", "backslash escapes in a quoted string are undone" and "blanks around the equals sign are allowed".
- fc_http.c: the text inside a quoted value scanned again for parameters (what the old reader did) -> `test_stub` `[challenge_quoted_scope]` PASS (exit 1, 400 at authorize) and `test_units` (6) "a name inside a quoted value is not a parameter (the real one after it is)".
- fc_http.c: the auth-param name matched by prefix -> `test_units` (6) "the name is matched whole".
- fc_http.c: the auth-param name matched case-sensitively -> `test_units` (6) "the name is matched case aside, and a token is a value".
- fc_http.c: backslash escapes of a quoted value kept -> `test_units` (6) "backslash escapes in a quoted string are undone".
- fc_http.c: a quoted string that never closes accepted -> `test_units` (6) "a quoted string that never closes is no value".
- fc_http.c: blanks around the equals sign not skipped -> `test_units` (6) "blanks around the equals sign are allowed".
- fc_http.c: a token value (not quoted) not read -> `test_units` (6) "the name is matched case aside, and a token is a value".
- fc_http.c: the output size of an auth-param not checked -> `test_units` (6) "a value that does not fit, and a header with no parameters, are not found".
- fc_http.c: a body shorter than its Content-Length accepted -> `test_units` (5) "a close before Content-Length bytes arrived is an error".
- fc_http.c: a body longer than its Content-Length accepted -> `test_units` (5) "bytes past Content-Length are an error".
- fc_http.c: two different Content-Length headers accepted -> `test_units` (5) "two different Content-Length headers are an error".
- fc_http.c: junk after the digits of a Content-Length accepted -> `test_units` (5) "a Content-Length that is not all digits is an error".
- fc_http.c: the CRLF after a chunk's data not verified -> `test_units` (5) "a chunk whose data is not followed by a CRLF is an error".
- fc_http.c: `Transfer-Encoding` accepted as chunked by its first seven bytes -> `test_units` (5) "Transfer-Encoding that only begins with chunked is an error".
- fc_http.c: `Transfer-Encoding: chunked` matched case-sensitively -> `test_units` (5) "chunked is the whole token, case aside, blanks around it allowed".
- fc_http.c: the blanks after the `Transfer-Encoding` value not trimmed -> `test_units` (5) "chunked is the whole token, case aside, blanks around it allowed".
- fc_http.c: another transfer coding than chunked accepted -> `test_units` (5) "Transfer-Encoding that only begins with chunked is an error" and "a list of codings is an error".
- fc_http.c: a blank in a request target accepted -> `test_units` (3) "a blank or a control byte in the target is refused (header injection into the request line)".
- fc_http.c: DEL (0x7f) in a request target accepted -> `test_units` (3) the same assertion.
- fc_http.c: control bytes below 0x20 in a request target accepted -> `test_units` (3) the same assertion.
- fc_http.c: the bytes of the fragment (never sent) checked as the target -> `test_units` (3) "an encoded blank or CRLF is fine, and bytes in the fragment (never sent) are not looked at".
- test_trip.c: the port a server logs not read back -> `test_trip` "the root server did not start".
- test_trip.c: the root proxy never told where its server listens -> `test_trip` (1) "the whole trip on the root server passes" and the assertions after it.
- Makefile: not a mutant, a check: after `touch lib/b64/b64.c` the dry run `make -n build/fake_claude_test/test_stub build/fake_claude_test/test_units` rebuilds `test_stub` (whose sources hold it) and leaves `test_units` alone, and the same for lib/sha256.c.
## MCP strict top-level arguments

Each was run on core/test/unit_mcp.c, restored by editing back, and the file touched a second later, because make compares whole seconds.

- core/src/mcp/mcp.c: the CB_MCP_STRICT flag ignored (valid_object's strict argument `false`) -> `a_strict_tool_refuses_an_unknown_argument` red (the -32602 code, the message `arguments: has an unknown member "extra"`, and the function not called).
- core/src/core_json.c: cb_js_mcp_input_schema not emitting `additionalProperties:false` for a strict tool -> `a_strict_tool_refuses_an_unknown_argument` red (the tools/list schema of the strict tool).
- core/src/mcp/mcp.c: CB_MCP_STRICT left out of MCP_FLAGS_ALL -> `boot_refuses_a_malformed_table` red (a table with the flag refused) and `a_strict_tool_refuses_an_unknown_argument` red (boot refused).
## The resident AWS CLI's INT in the gap after the fork (2026-12-03: resident-int-gap)

tools/cbase.d/test/aws_resident.py serve_one; the test is tools/cbase.d/test/aws_resident_test.sh (CBASE_TEST_AWS=resident), held_signal with its 2 s gap (CBASE_TEST_RESIDENT_SIGNAL_GAP_S).
- The `signal.signal(signal.SIGINT, signal.SIG_DFL)` before the fork removed -> red at `INT in the gap before the child sets its handlers: the client ended with status 0, not 130`; restored -> `aws_resident_test: ok` three runs in a row.
## The S3 off-site hook (2026-12-04: offsite-s3-hook)

Each mutant was built, `build/test/smoke_offsite_s3 build/test/fake_aws build/cbase-offsite-s3` run, and the file rewritten from a copy.

- offsite_s3.c: the config's access key id not overwriting the environment's (setenv without overwrite) -> `the_configs_credentials_win_over_the_environments` `r.status == 0` and `object_is_the_daily(...)`.
- offsite_s3.c: the config's secret not overwriting the environment's -> `the_configs_credentials_win_over_the_environments` `r.status == 0` and `object_is_the_daily(...)`.
- offsite_s3.c: AWS_SESSION_TOKEN left in the environment -> `the_configs_credentials_win_over_the_environments` `r.status == 0` (the fake refuses a stray security token).
- offsite_s3.c: the group and other permission check removed -> `a_config_others_can_read_is_refused` `r.status == 1` and `strstr(r.err, want) != NULL` (0644 and 0640).
- offsite_s3.c: the date-name check removed -> `the_file_must_be_a_daily` `r.status == 1` and `not named YYYY-MM-DD` (five names).
- offsite_s3.c: the month range widened from 1..12 to 1..99 -> `the_file_must_be_a_daily` `r.status == 1` (2026-13-04).
- offsite_s3.c: the regular-file check on FILE removed -> `the_file_must_be_a_daily` `strstr(r.err, "not a regular file") != NULL` (a directory named 2026-12-08).
- offsite_s3.c: the `..` segment not refused in the prefix -> `a_prefix_that_climbs_or_does_not_end_in_a_slash_is_refused` `r.status == 1` and `conf:7:` (a/../ and ../).
- offsite_s3.c: the prefix's trailing `/` not required -> `a_prefix_that_climbs_or_does_not_end_in_a_slash_is_refused` `r.status == 1` and `conf:7:` (x).
- offsite_s3.c: the access key id printed in the failure line -> `a_secret_the_fake_does_not_know_is_refused` `strstr(r->err, KEY_ID) == NULL`.
- offsite_s3.c: the secret printed in the missing-key line -> `a_config_that_does_not_hold_is_refused_with_its_line` `strstr(r->err, SECRET) == NULL`.
- offsite_s3.c: the duplicate-key check removed -> `a_config_that_does_not_hold_is_refused_with_its_line` `r.status == 1` and `conf:8: duplicate key region`.
- offsite_s3.c: the unknown-key check removed -> `a_config_that_does_not_hold_is_refused_with_its_line` `r.status == 1` and `conf:8: unknown key`.
- offsite_s3.c: the absolute-path check of OFFSITE_S3_CONF removed -> `the_config_path_must_be_absolute` `strstr(r.err, "OFFSITE_S3_CONF") != NULL` (the relative name).
- offsite_s3.c: one or more arguments accepted (`argc < 2`) -> `the_argument_count_is_one` `r.status == 2` (two arguments).
- fake_aws.c: --verify-sigv4 not checking the signature -> `a_secret_the_fake_does_not_know_is_refused` `r.status == 1`, `status 403`, the failed line and `read_object(...) == CB_E_NOT_FOUND`.

## The Mac tunnel

All in providers/local/ops: mac_tunnel.sh with its tests test/mac_tunnel_test.sh, mac_watchdog.sh's tunnel mode with test/mac_watchdog_test.sh, and mac_Caddyfile's tunnel door with mac_app.caddy and test/mac_caddy_tunnel_test.sh (the real caddy in a scratch directory).
Each mutant was made in the tree, the test run, and the file restored from a copy and compared byte for byte.

- mac_tunnel.sh: the door grep's `|| die` made a no-op -> `a Caddyfile without the tunnel's door is refused`.
- mac_tunnel.sh: the cert.pem test made always false -> `a second install does not log in again`.
- mac_tunnel.sh: tunnel_id's `$2 == n` dropped -> `an existing tunnel of another name is not taken`.
- mac_tunnel.sh: the credentials made 644 -> `the credentials are the user's, 0600`.
- mac_tunnel.sh: `--overwrite-dns` dropped -> `the record is pointed at the tunnel, replacing an A record`.
- mac_tunnel.sh: the ingress rule check's `|| die` made a no-op -> `a config that does not send the name to the door is refused`.
- mac_tunnel.sh: the job step's cmp short-circuit made always false -> `a second install leaves the job running`.
- mac_tunnel.sh: the capped-logs grep made always false -> `the tunnel's log is capped once`.
- mac_tunnel.sh: remove's rm of the marker made a no-op -> `remove turns tunnel mode off`.
- mac_watchdog.sh: the tunnel guard dropped from the A record check -> `tunnel mode: the A record is not asked`.
- mac_watchdog.sh: the router door's elif made a separate if -> `tunnel mode: the router's door is not asked`.
- mac_watchdog.sh: the cloudflared kickstart made a no-op -> `tunnel mode: a disconnected cloudflared is kickstarted`.
- mac_watchdog.sh: the second readiness test's `!` dropped -> `tunnel mode: still disconnected checks in to /fail`.
- mac_watchdog.sh: the tunnel front door's `!` dropped -> `tunnel mode: a name that does not answer through Cloudflare checks in to /fail`.
- mac_watchdog.sh: the tunnel guard dropped from the Wi-Fi address check -> `tunnel mode: healthy checks in to the plain URL`.
- mac_watchdog.sh: the cloudflared block's guard made always true -> `router mode: cloudflared is not asked`.
- mac_watchdog.sh: the `tunnel=` addition to the status line made a no-op -> `tunnel mode: the status line names the tunnel`.
- mac_Caddyfile: `client_ip_headers Cf-Connecting-IP` deleted -> `the door names the visitor Cloudflare names`.
- mac_app.caddy: `{client_ip}` put back to `{remote_host}` -> the same.
- mac_Caddyfile: the servers block's listener address dropped (trust on every listener) -> `HTTPS does not believe Cf-Connecting-IP`.
- mac_Caddyfile: the door's catch-all for other names deleted -> `the door turns other names away`.
- mac_Caddyfile: the door's site block deleted -> the test's precheck, `the scratch Caddyfile has no door`.

Then an app at its own name (mac_app.sh --host, mac_app_host.caddy; mac_app_test.sh, now 122 assertions) and a tunnel serving several names:

- mac_app.sh: the CBASE_ALLOWED_ORIGINS line not appended -> `a new env file allows the public name's origin`.
- mac_app.sh: --host's public URL made the public name's prefix -> `a new env file's issuer is the app's name`.
- mac_app.sh: install's door_health dropped -> `a door that does not answer with the app fails install`.
- mac_app.sh: door_health returning at once -> the same.
- mac_app.sh: the hosts import check made always false -> `a Caddyfile that does not import the hosts refuses --host`.
- mac_app.sh: the name-taken die made a no-op -> `another app at the same name is refused`.
- mac_app.sh: remove leaving the host site -> `remove deletes the host site`.
- mac_app.sh: the env lines to set not printed -> `and says which lines to change`.
- mac_app.sh: --host equal to the public name allowed -> `a --host that is the public name is refused`.
- mac_app.sh: an env file at the app's name read as holding the prefix -> `an install without --host keeps the host site`.
- mac_app_host.caddy: `{client_ip}` put back to `{remote_host}` -> `an app's own name gets the whole path, the visitor's address, ...`.
- mac_Caddyfile: the hosts import deleted -> the same.
- mac_app_host.caddy: the site made `https://__APP_HOST__` -> `an app's own name is not served on HTTPS`.
- mac_watchdog.sh: the names read from the tunnel file's first line -> `tunnel mode: each listed name is asked`.
- mac_watchdog.sh: the fallback to the public name dropped -> `tunnel mode: the front door is asked by the name alone`.
- mac_watchdog.sh: the per-name check's `!` dropped -> `tunnel mode: the /fail line names the app's name`.
- mac_tunnel.sh: the ingress rules written for the first name alone -> `the config has a rule for each name, to the door`.
- mac_tunnel.sh: the twice-given check made always true -> `a name given twice is refused`.
- mac_tunnel.sh: the tunnel file without the names -> `tunnel mode lists the tunnel, then the names`.

Then the review of 558f1816 (H1-H4, M1-M6, L1-L4) and the dispatcher's changes; each mutant made in the tree, the test run, the file restored from a copy and compared byte for byte:

- mac_tunnel.sh: the readiness die made a no-op -> `not ready: DNS untouched`.
- mac_tunnel.sh: the tunnel file written before the DNS loop -> `the tunnel file is written only after DNS`.
- mac_tunnel.sh: ingress validate of the new config skipped -> `a config cloudflared refuses stops the install`.
- mac_tunnel.sh: the job reloaded only when not loaded -> `a second install reloads the job, so it runs the config just written`.
- mac_tunnel.sh: the installed names left out of the union -> `a new name is added to the installed ones`.
- mac_tunnel.sh: --replace ignored -> `--replace drops the names not given`.
- mac_tunnel.sh: the installed tunnel's name not enforced -> `a --name other than the installed tunnel's is refused`.
- mac_tunnel.sh: the link test dropped from the staged credentials -> `credentials that are a link are refused, nothing copied`.
- mac_tunnel.sh: config.yml written through instead of renamed -> `a link at config.yml is replaced, its target untouched`.
- mac_tunnel.sh: the {remote_host} refusal made a no-op -> `a site that names the visitor by {remote_host} is refused`.
- mac_tunnel.sh: the DNS state line dropped -> `it says which names moved, which failed and which were not tried`.
- mac_tunnel.sh: the records before not kept -> `the records before are kept`.
- mac_tunnel.sh: the copied credentials 0440 -> `the credentials are the serving user's alone to read`; owned by root:group -> the same.
- mac_tunnel.sh: the re-run's mode fix 0440 -> `a re-run puts the installed credentials back to the user's alone`.
- mac_tunnel.sh: the directory owned by the user -> `the directory is root's, so the user cannot replace the credentials or link in their place`.
- mac_tunnel.sh: dns-before 0600 -> `the config and the records before are root's, the group may read`.
- mac_tunnel.sh: -f dropped from the page through Cloudflare -> `a Cloudflare error page fails Verify`.
- mac_tunnel.sh: remove's DNS lines dropped -> `remove prints each name's DNS now and before`.
- mac_tunnel.sh: the user's staged credentials left -> `the user's copy of the credentials is removed`.
- mac_tunnel.sh: the public-name refusal made always false -> `the server's own public name is refused without --public-name`.
- mac_tunnel.sh: the tunnel named for the first name instead of the server -> `it creates the tunnel, named for the server, ...`.
- mac_tunnel.sh: same_page made always true -> `a page Cloudflare rewrote fails Verify`.
- mac_tunnel.sh: the login's deletion made a no-op -> `once Verify passes the account login is deleted`.
- mac_tunnel.sh: --keep-login ignored -> `--keep-login keeps the account login, and says to delete it`.
- mac_tunnel.sh: a failed Verify going on to delete the login -> `a failed Verify keeps the login for the re-run`.
- mac_app.sh: upgrade's prefix from the env file alone -> `upgrade asks the health under the installed site's prefix`.
- mac_app.sh: install's site-prefix branch skipped -> `an install without --prefix after the issuer moved keeps the site's own prefix, not the default`.
- mac_app.sh: the door's health label dropped -> `in tunnel mode the health line names the door`; the door's request made 443's -> `in tunnel mode the health is asked at the door with the public name`.
- mac_app.sh: the reload made a no-op -> `an install that changes nothing still reloads Caddy`.
- mac_app.sh: remove leaving the name in the tunnel file -> `remove takes its name out of the tunnel file, keeping the tunnel's name`.
- mac_app.sh: the site-prefix refusal made a no-op -> `another app at the moved app's prefix is refused, by its site`.
- mac_app.sh: both origins reduced to the public name's -> `a new env file allows both origins`; phase 1 never said -> `and says phase 1`; phase 1 always said -> `with phase 1 done, only phase 2 is said`; phase 2 never said -> `and phase 2, the issuer once the name answers from outside`.
- mac_watchdog.sh: public_tunneled always 1 -> `app name only: the public name's A record is still asked`, `... router door ...`, `... a private Wi-Fi address still checks in to /fail`; the loop's != made = -> the first of those.
- mac_watchdog.sh: the certificate's checkend "!" dropped -> `a certificate that runs out within 21 days checks in to /fail`; CERT_WARN_DAYS 0 -> the same; CERT_WARN_DAYS 60 -> `a certificate with 30 days left is not an alarm yet`; the cert_end guard dropped -> `no certificate to read is not an alarm here`; the public_tunneled guard dropped -> `the public name in the tunnel: its certificate is not asked`.
- mac_watchdog.sh: a fallback to the public name for a file with no names put back -> `a tunnel file with no names left keeps the public name's router checks`.
- mac_setup_lib.sh: the five mutations listed in test/mac_setup_lib_test.sh's header.
- mac_app_host.caddy: {client_ip} put back to {remote_host} -> `the app gets the visitor's address with the upgrade`; `request_header -Upgrade` added -> `a WebSocket upgrade through the door comes back 101`.

Then the second review of 67457b9b (N1-N10) and the credential layout it settled (the directory root:<group> 0750, only <id>.json the user's 0400):

- mac_tunnel.sh: STOP_WAIT_S 30 -> `the reload waits for an old job that drains for 45 s (ExitTimeOut 40)`.
- mac_tunnel.sh: BOOTSTRAP_TRIES 1 -> `a bootstrap that fails twice is tried again`.
- mac_tunnel.sh: the DOWN line made a no-op -> `a bootstrap that keeps failing says the tunnel is DOWN and how to start it`.
- mac_tunnel.sh: same_page without the two 200 checks -> `two error pages that match do not pass Verify`.
- mac_tunnel.sh: same_page without the non-empty checks -> `two empty pages do not pass Verify`.
- mac_tunnel.sh: the staged credentials' id check dropped -> `staged credentials that are not this tunnel's (a link elsewhere) are refused, nothing copied`.
- mac_tunnel.sh: dns_now asking 1.1.1.1 -> `the records before and Verify ask the zone's own name server`.
- mac_tunnel.sh: VERIFY_TRIES 1 -> `Verify waits for a slow zone instead of failing`.
- mac_tunnel.sh: config.yml's names not read -> `a re-run with one name keeps the other one of the stopped install`.
- mac_tunnel.sh: a login that existed before deleted too -> `a login that existed before the run is kept, with the step to delete it`.
- mac_tunnel.sh: the directory made the user's -> `the directory is root's, so the user cannot replace the credentials or link in their place`.
- mac_watchdog.sh: no-router left out of router_checks -> `no-router: the public name's A record is not asked`, `no-router: a router door that cannot answer and a private Wi-Fi address are not alarms`.
- mac_watchdog.sh: the certificate check under router_checks -> `no-router: the certificate is still asked`.
- mac_app.sh: the last name's message always the install -> `remove of the tunnel's last name says to remove the tunnel, not an install with no names`.
- mac_tunnel.sh: the staged credentials read as root -> `a hard link to a file the user cannot read gets nothing, even one naming the tunnel`; the deletes made as root -> `the staged credentials are read, and they and the login deleted, with the user's rights`; cloudflared run as root -> `every cloudflared the script runs, it runs as the user`.
- mac_tunnel.sh: same_page without the cf-ray header -> `a page that did not come through Cloudflare (no cf-ray) does not pass Verify`.
- mac_tunnel.sh: remove leaving config.yml -> `an install after a remove does not bring the removed names back`.
- mac_setup_lib.sh: public_route reading the tunnel file's first line too -> `the tunnel's own name line is not a name it serves`; its grep without -x -> `a name that only contains the public name is not it`; no no-router branch -> `no-router: neither the router nor Cloudflare is expected`.

Then a change of internet provider. These were made on scratch copies of providers/local/ops, never in the tree:

- mac_tunnel.yml: edge-ip-version left out -> `the config takes IPv4 or IPv6 as the network offers them, and names no address but loopback`.
- mac_tunnel.plist: KeepAlive false -> `launchd keeps cloudflared running: at boot, and again whenever it exits (no network at its start)`.
- mac_tunnel.sh: remove without the house's address now -> `remove says the house's address now, beside the record from before`.
- mac_watchdog.sh: cloudflared not restarted -> `new provider: a tunnel still down after the gap is restarted, and the check-in is healthy`.
- mac_watchdog.sh: the house's address written in -> `new provider: the status line carries the new address`, `new provider with a router that forwards: the old A record is an alarm that names the new address`.
- A LAN address in mac_tunnel.yml, a public one in MAC_RUNBOOK.md, the Tailscale one in mac_watchdog.sh -> `no file holds a house's address`; a 2601: address in mac_pf.conf -> `no file holds a global IPv6 address` (mac_network_test.sh).

Then the third review of ebce4ca0 (W1-W3), on scratch copies as well:

- mac_tunnel.sh: zone_ns starting at the name itself -> `the new name is never asked of the public resolver, only its zone is`; starting at the parent even when that is a top-level domain -> `a name that is the zone itself asks its own zone's name server`.
- mac_tunnel.sh: the script's login not recorded, or its record left behind -> `a login made by a run whose Verify failed is deleted by the later run that passes, with its record`; the record believed without comparing the checksum -> `a login that has replaced the script's since is not the script's, and stays`; any login taken for the script's -> `a login from before any run stays through a failed run and the one that passes`.
- mac_tunnel.sh: remove not asking whether the job is gone, or going on when it is not -> `a job that will not unload: remove says so, not unloaded, and changes nothing`; not waiting for it -> `remove waits for a job that drains for 45 s`.
- mac_tunnel.sh: remove not reading dns-before -> `a second remove lists the DNS names again, and says the job was not loaded`.
