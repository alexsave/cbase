// store_priv.h - what the store backends share and nothing else needs, so
// SQLite and DynamoDB cannot drift.
#ifndef CB_STORE_PRIV_H
#define CB_STORE_PRIV_H

#include "store.h"
#include "util/str.h"

// THE ADMIN CONSOLE'S COLLECTIONS, the same on both backends: the key
// families of the item layout (aws_json.h "THE ITEM LAYOUT"). The i-th
// (NULL past the last); and the pk prefix a collection's items start with,
// with `prefix` after it ("USER#ab", or a whole family's own name), into out:
// false for a name that is not one (an alias the product declares is its family).
// `a` is the store's product (cb_store s->app), NULL for none.
const char *cb_store_collection(const cb_store_app *a, int i);
bool cb_store_collection_pk(const cb_store_app *a, const char *c, const char *prefix, char *out, size_t cap);

// users_list's search: `needle` ("" matches all) is in the email or the
// username, ASCII case-insensitively.
bool cb_store_user_matches(const cb_user_row *u, const char *needle);

// THE OAUTH ROWS' ONE VALIDITY RULE (store.h cb_oauth_*_row), which both backends apply before they
// write, so a row one refuses the other refuses alike (CB_E_INVALID, nothing written): every text
// field inside its array, a client id of [A-Za-z0-9_-] alone, a hash 64 lowercase hex characters, ids
// canonical UUIDs (a code's session_id may be ""), a positive expires_at, counts and kinds in range, and
// no newline in a redirect URI (SQLite keeps the URIs one to a line).
bool cb_store_hash_ok(const char *hex);
bool cb_store_client_id_ok(const char *id);
bool cb_oauth_client_ok(const cb_oauth_client_row *r);
bool cb_oauth_code_ok(const cb_oauth_code_row *r);
bool cb_oauth_grant_ok(const cb_oauth_grant_row *r);

// The DynamoDB backend over a transport the caller supplies: what
// cb_store_open_dynamo does with HTTPS and SigV4, and what providers/aws/test/unit_dynamo.c
// does with recorded answers. `send` posts one request (its X-Amz-Target and
// JSON body) and fills the HTTP status and the response body; it returns
// CB_OK, or CB_E_IO when nothing came back.
typedef int (*cb_dynamo_send_fn)(void *ud, const char *target, const uint8_t *body, size_t len, int *status,
                                 cb_buf *resp);
int cb_store_open_dynamo_with(const char *table, cb_dynamo_send_fn send, void *ud, cb_store **out);

// Bulk mode, for cbase-import (an offline tool with no one waiting): throttling
// is retried with no give-up (jittered pauses up to 2 s), and every send is
// paced to the table's provisioned capacity, read with DescribeTable (the
// smallest of the table's and its indexes' units; on-demand is unpaced), out
// of a token bucket each response's ConsumedCapacity is taken from. The
// request path never turns it on. CB_OK, or CB_E_DB when DescribeTable failed
// (bulk retrying is on, unpaced), CB_E_INVALID for a store that is not DynamoDB.
int cb_store_dynamo_bulk(cb_store *s);
// Temporary credentials run out (a login session's last minutes, not months). With a command set, a
// request answered with an expired-credentials error runs it (a credential_process: it prints
// {"AccessKeyId","SecretAccessKey","SessionToken"} on stdout), puts the result in the process's
// credential environment variables, and sends the request again, at most 3 times a request.
// CB_E_INVALID for any other store.
int cb_store_dynamo_creds_process(cb_store *s, const char *command);
// After cb_store_dynamo_bulk: holds the READ pacing to `share` (> 0, at most 1)
// of the provisioned read capacity, so an export can leave the rest to the
// live traffic. Writes keep their pace. CB_E_INVALID outside bulk mode; on an
// on-demand table (unpaced) it changes nothing.
int cb_store_dynamo_read_share(cb_store *s, double share);
// The clock the pauses and the pacing use (tests: a fake one).
void cb_store_dynamo_clock(cb_store *s, int64_t (*mono)(void), void (*sleep)(int64_t ms));


#endif
