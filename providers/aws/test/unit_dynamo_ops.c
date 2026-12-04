// unit_dynamo_ops.c - every store_dynamo.c operation unit_dynamo.c leaves to
// DynamoDB Local, over the same kind of scripted transport: the request each
// sends (its target and key), how it reads DynamoDB's answer into rows, and
// how each failure maps (a lost condition, a cancelled transaction, a
// ValidationException). The shapes are the DynamoDB API reference's, as in
// unit_dynamo.c; `make check-dynamo` runs the same store contract against
// DynamoDB Local itself. The platform's own rows are here (accounts, sessions,
// identities, the console's collections); a product's are its own tests.
#include "t.h"
#include "lib_platform_store.h"

#include "aws_json.h"
#include "store/store_priv.h"
#include "util/clock.h"
#include "util/json.h"
#include "util/log.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define U1 "aaaaaaaa-0000-4000-8000-000000000001"
#define U2 "aaaaaaaa-0000-4000-8000-000000000002"

typedef struct {
    const char *op;          // the target after "DynamoDB_20120810."
    const char *contains;    // the body must contain this (NULL: anything)
    int         status;
    const char *answer;
} step;

typedef struct {
    const step *steps;
    int         n, at;
    char        bodies[24][4096];
} script;

static const char VALIDATION[] =
    "{\"__type\":\"com.amazon.coral.validate#ValidationException\",\"message\":\"One or more parameter values were invalid\"}";
static const char COND_NO_ITEM[] =
    "{\"__type\":\"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException\",\"message\":\"The conditional request failed\"}";
static const char CANCEL_0[] =
    "{\"__type\":\"com.amazonaws.dynamodb.v20120810#TransactionCanceledException\","
    "\"CancellationReasons\":[{\"Code\":\"ConditionalCheckFailed\"},{\"Code\":\"None\"},{\"Code\":\"None\"}]}";
static const char NOITEM[] = "{}";

static int fake_send(void *ud, const char *target, const uint8_t *b, size_t len, int *status, cb_buf *resp) {
    script *s = ud;
    if (s->at >= s->n) {
        T_CHECK(!"a request past the end of the script");
        fprintf(stderr, "     unexpected %s %.*s\n", target, (int)(len > 300 ? 300 : len), (const char *)b);
        *status = 400;
        cb_buf_puts(resp, VALIDATION);
        return CB_OK;
    }
    const step *st = &s->steps[s->at];
    const char *dot = strchr(target, '.');
    if (strcmp(dot ? dot + 1 : target, st->op) != 0) fprintf(stderr, "     step %d: %s, want %s\n", s->at, target, st->op);
    T_EQ_STR(dot ? dot + 1 : target, st->op);
    T_CHECK(cb_json_valid((const char *)b, len));
    int slot = s->at < 24 ? s->at : 23;
    snprintf(s->bodies[slot], sizeof s->bodies[0], "%.*s", (int)len, (const char *)b);
    if (st->contains && !strstr(s->bodies[slot], st->contains)) {
        T_CHECK(!"the request lacks what the script expects");
        fprintf(stderr, "     step %d wants %s in %.*s\n", s->at, st->contains, (int)(len > 400 ? 400 : len), (const char *)b);
    }
    *status = st->status;
    cb_buf_puts(resp, st->answer);
    s->at++;
    return CB_OK;
}

#define RUN(script_steps, store_var)                                                                     \
    script sc_ = { .steps = (script_steps), .n = (int)(sizeof(script_steps) / sizeof((script_steps)[0])) }; \
    cb_store *store_var = NULL;                                                                          \
    T_EQ_INT(t_open_dynamo_with("cbase", fake_send, &sc_, &store_var), CB_OK)

#define USER_ITEM(id, email) \
    "{\"pk\":{\"S\":\"USER#" id "\"},\"sk\":{\"S\":\"PROFILE\"},\"id\":{\"S\":\"" id "\"},\"email\":{\"S\":\"" email "\"}," \
    "\"password_hash\":{\"S\":\"$2b$10$x\"},\"username\":{\"S\":\"ANN\"},\"created_at\":{\"N\":\"5\"}}"

// ---- users -------------------------------------------------------------------------------------

static void users_by_email_password_touch(void) {
    static const step steps[] = {
        { "GetItem", "\"EMAIL#ann@x.io\"", 200, "{\"Item\":{\"pk\":{\"S\":\"EMAIL#ann@x.io\"},\"user_id\":{\"S\":\"" U1 "\"}}}" },
        { "GetItem", "\"USER#" U1 "\"", 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "GetItem", "EMAIL#nobody@x.io", 200, NOITEM },
        { "GetItem", "EMAIL#bad@x.io", 200, "{\"Item\":{\"pk\":{\"S\":\"EMAIL#bad@x.io\"}}}" },   // no user_id
        { "GetItem", NULL, 400, VALIDATION },
        { "UpdateItem", "password_hash", 200, "{}" },
        { "UpdateItem", "password_hash", 400, COND_NO_ITEM },
        { "UpdateItem", "last_sign_in_at", 200, "{}" },
        { "UpdateItem", "last_sign_in_at", 400, COND_NO_ITEM },
        { "UpdateItem", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    cb_user_row u;
    T_EQ_INT(CB_STORE_CALL(s, user_by_email, "ann@x.io", &u), CB_OK);
    T_EQ_STR(u.id, U1);
    T_EQ_STR(u.username, "ANN");
    T_EQ_INT(u.created_at, 5);
    T_EQ_INT(CB_STORE_CALL(s, user_by_email, "nobody@x.io", &u), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_by_email, "bad@x.io", &u), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, user_by_email, "err@x.io", &u), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, user_set_password, U1, "$2b$10$y", ""), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_set_password, U2, "$2b$10$y", ""), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_touch_sign_in, U1, 77), CB_OK);
    T_CHECK(strstr(sc_.bodies[7], "\"N\":\"77\"") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, user_touch_sign_in, U2, 77), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_touch_sign_in, U2, 77), CB_E_DB);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// A global sign-out: session_gen one up and none kept, in one write to an account that exists.
static void users_end_sessions(void) {
    static const step steps[] = {
        { "UpdateItem", "#session_gen = if_not_exists(#session_gen, :session_gen0) + :session_gen", 200, "{}" },
        { "UpdateItem", "\"USER#" U2 "\"", 400, COND_NO_ITEM },
        { "UpdateItem", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    T_EQ_INT(CB_STORE_CALL(s, user_end_sessions, U1), CB_OK);
    T_CHECK(strstr(sc_.bodies[0], "attribute_exists(pk)") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":kept_session\":{\"S\":\"\"}") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, user_end_sessions, U2), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_end_sessions, U1), CB_E_DB);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// The import (store.h user_import): the account read first (its generation is never lowered), then
// one transaction whose EMAIL# put holds only when the email is absent or already this account's,
// and which gives a changed email's old item up.
static void users_import(void) {
    static const step steps[] = {
        // a new account: its two items, the email's condition on the email item
        { "GetItem", "\"USER#" U1 "\"", 200, NOITEM },
        { "TransactWriteItems", "(attribute_not_exists(#user_id) OR #user_id = :c0)", 200, "{}" },
        // the same account with a changed email and a lower generation: the old email goes
        { "GetItem", "\"USER#" U1 "\"", 200,
          "{\"Item\":{\"pk\":{\"S\":\"USER#" U1 "\"},\"sk\":{\"S\":\"PROFILE\"},\"id\":{\"S\":\"" U1 "\"},"
          "\"email\":{\"S\":\"ann@x.io\"},\"password_hash\":{\"S\":\"$2b$10$x\"},\"session_gen\":{\"N\":\"4\"},"
          "\"kept_session\":{\"S\":\"" U2 "\"}}}" },
        { "TransactWriteItems", "\"Delete\"", 200, "{}" },
        // another account's email: the transaction refused
        { "GetItem", NULL, 200, NOITEM },
        { "TransactWriteItems", NULL, 400, CANCEL_0 },
        // the read failing: nothing written
        { "GetItem", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    cb_user_row u = { .id = U1, .email = "ann@x.io", .password_hash = "$2b$10$x", .created_at = 5 };
    T_EQ_INT(CB_STORE_CALL(s, user_import, &u), CB_OK);
    T_CHECK(strstr(sc_.bodies[1], "\"Delete\"") == NULL);
    strcpy(u.email, "bob@x.io");
    u.session_gen = 1;
    T_EQ_INT(CB_STORE_CALL(s, user_import, &u), CB_OK);
    const char *t = sc_.bodies[3];
    T_CHECK(strstr(t, "\"EMAIL#bob@x.io\"") != NULL);
    T_CHECK(strstr(t, "\"EMAIL#ann@x.io\"") != NULL);   // the delete's key
    T_CHECK(strstr(t, "\"session_gen\":{\"N\":\"4\"}") != NULL);   // the stored generation, not the lower one
    T_CHECK(strstr(t, "\"kept_session\":{\"S\":\"" U2 "\"}") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, user_import, &u), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, user_import, &u), CB_E_DB);
    cb_user_row bad = u;
    strcpy(bad.id, "not-a-uuid");
    T_EQ_INT(CB_STORE_CALL(s, user_import, &bad), CB_E_INVALID);   // asks nothing
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// The delete (store.h user_delete): the account read, its refresh tokens and identities found on
// GSI1 (keys only) and deleted in one batch, then the account's two items in one transaction.
static void users_delete(void) {
    static const step steps[] = {
        { "GetItem", "\"USER#" U1 "\"", 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "Query", "USERREFRESH#" U1, 200,
          "{\"Items\":[{\"pk\":{\"S\":\"REFRESH#h1\"},\"sk\":{\"S\":\"TOKEN\"}},{\"pk\":{\"S\":\"REFRESH#h2\"},\"sk\":{\"S\":\"TOKEN\"}},"
          "{\"pk\":{\"S\":\"REFRESH#nosk\"}}],\"Count\":3}" },
        { "Query", "USERIDENT#" U1, 200, "{\"Items\":[{\"pk\":{\"S\":\"IDENT#1#s1\"},\"sk\":{\"S\":\"IDENT\"}}],\"Count\":1}" },
        { "BatchWriteItem", "REFRESH#h2", 200, "{\"UnprocessedItems\":{}}" },
        { "TransactWriteItems", "EMAIL#ann@x.io", 200, "{}" },
        // none: nothing more asked
        { "GetItem", NULL, 200, NOITEM },
        // the account with nothing hung off it: no batch
        { "GetItem", NULL, 200, "{\"Item\":" USER_ITEM(U2, "bob@x.io") "}" },
        { "Query", NULL, 200, "{\"Items\":[],\"Count\":0}" },
        { "Query", NULL, 200, "{\"Items\":[],\"Count\":0}" },
        { "TransactWriteItems", "EMAIL#bob@x.io", 200, "{}" },
        // a query failing: the account stays
        { "GetItem", NULL, 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "Query", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, U1), CB_OK);
    const char *b = sc_.bodies[3];
    T_CHECK(strstr(b, "REFRESH#h1") && strstr(b, "IDENT#1#s1"));
    T_CHECK(strstr(b, "REFRESH#nosk") == NULL);   // a key without its sort key is skipped
    T_CHECK(strstr(sc_.bodies[1], "\"IndexName\":\"gsi1\"") != NULL);
    T_CHECK(strstr(sc_.bodies[4], "USER#" U1) != NULL);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, U1), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, U2), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, U1), CB_E_DB);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// THE ONE-ACCOUNT RULE (store.h user_create, rows_auth.c): with the store's one_account set, each creation first
// looks on GSI2 USERS for an account a consistent read still finds (an account made before the rule, which gets the
// item written for it), then sends the one-account item ACCOUNT#ONE, absent, in the account's own transaction;
// that item refused is CB_E_CLOSED. The delete takes the item in its last transaction.
#define CANCEL_AT_2 \
    "{\"__type\":\"com.amazonaws.dynamodb.v20120810#TransactionCanceledException\"," \
    "\"CancellationReasons\":[{\"Code\":\"None\"},{\"Code\":\"None\"},{\"Code\":\"ConditionalCheckFailed\"}]}"
#define CANCEL_AT_3 \
    "{\"__type\":\"com.amazonaws.dynamodb.v20120810#TransactionCanceledException\"," \
    "\"CancellationReasons\":[{\"Code\":\"None\"},{\"Code\":\"None\"},{\"Code\":\"None\"},{\"Code\":\"ConditionalCheckFailed\"}]}"
static const char NO_USERS[] = "{\"Items\":[],\"Count\":0}";

static void one_account_items(void) {
    static const step steps[] = {
        // an empty store: the account and the item, one transaction
        { "Query", "\"USERS\"", 200, NO_USERS },
        { "TransactWriteItems", "ACCOUNT#ONE", 200, "{}" },
        // a creation that lost the race: the item refused
        { "Query", "\"USERS\"", 200, NO_USERS },
        { "TransactWriteItems", "ACCOUNT#ONE", 400, CANCEL_AT_2 },
        // a store that held its account before the rule: the item written for it, then refused
        { "Query", "\"USERS\"", 200, "{\"Items\":[" USER_ITEM(U1, "ann@x.io") "],\"Count\":1}" },
        { "GetItem", "\"USER#" U1 "\"", 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "PutItem", "ACCOUNT#ONE", 200, "{}" },
        // ... and again, the item there already
        { "Query", "\"USERS\"", 200, "{\"Items\":[" USER_ITEM(U1, "ann@x.io") "],\"Count\":1}" },
        { "GetItem", "\"USER#" U1 "\"", 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "PutItem", "ACCOUNT#ONE", 400, COND_NO_ITEM },
        // the index still lists an account its delete took: none, so the creation goes on
        { "Query", "\"USERS\"", 200, "{\"Items\":[" USER_ITEM(U2, "bob@x.io") "],\"Count\":1}" },
        { "GetItem", "\"USER#" U2 "\"", 200, NOITEM },
        { "TransactWriteItems", "ACCOUNT#ONE", 200, "{}" },
        // the reads failing: the store's failure, nothing written
        { "Query", "\"USERS\"", 400, VALIDATION },
        { "Query", "\"USERS\"", 200, "{\"Items\":[" USER_ITEM(U1, "ann@x.io") "],\"Count\":1}" },
        { "GetItem", "\"USER#" U1 "\"", 400, VALIDATION },
        // an account made by an identity that lost the race: its item is the fourth write
        { "Query", "\"USERS\"", 200, NO_USERS },
        { "TransactWriteItems", "ACCOUNT#ONE", 400, CANCEL_AT_3 },
        // the delete: the account's two items and the one-account item
        { "GetItem", "\"USER#" U1 "\"", 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "Query", "USERREFRESH#" U1, 200, NO_USERS },
        { "Query", "USERIDENT#" U1, 200, NO_USERS },
        { "TransactWriteItems", "ACCOUNT#ONE", 200, "{}" },
    };
    RUN(steps, s);
    s->one_account = true;
    cb_user_row u = { .id = U2, .email = "d@x.io", .username = "D", .password_hash = "$2b$10$x", .created_at = 1 };
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
    int conds = 0;   // each of the three writes must be absent: the email, the profile, the one-account item
    for (const char *p = sc_.bodies[1]; (p = strstr(p, "attribute_not_exists")) != NULL; p++) conds++;
    T_EQ_INT(conds, 3);
    T_CHECK(strstr(sc_.bodies[1], "\"user_id\":{\"S\":\"" U2 "\"}") != NULL);   // the item names the account
    T_CHECK(strstr(sc_.bodies[0], "\"IndexName\":\"gsi2\"") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_E_CLOSED);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_E_CLOSED);
    T_CHECK(strstr(sc_.bodies[6], "attribute_not_exists") != NULL);
    T_CHECK(strstr(sc_.bodies[6], "\"user_id\":{\"S\":\"" U1 "\"}") != NULL);   // the item for the account found
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_E_CLOSED);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_E_DB);
    cb_identity_row i4 = { .idp = 1, .subject = "s4", .user_id = U2 };
    T_EQ_INT(CB_STORE_CALL(s, user_create_identity, &u, &i4), CB_E_CLOSED);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, U1), CB_OK);
    T_CHECK(strstr(sc_.bodies[21], "EMAIL#ann@x.io") != NULL);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// Without the rule a creation sends the account's two items alone, reads nothing first, and a delete takes no item.
static void one_account_unset_reads_nothing(void) {
    static const step steps[] = {
        { "TransactWriteItems", "EMAIL#d@x.io", 200, "{}" },
        { "GetItem", "\"USER#" U1 "\"", 200, "{\"Item\":" USER_ITEM(U1, "ann@x.io") "}" },
        { "Query", "USERREFRESH#" U1, 200, NO_USERS },
        { "Query", "USERIDENT#" U1, 200, NO_USERS },
        { "TransactWriteItems", "EMAIL#ann@x.io", 200, "{}" },
    };
    RUN(steps, s);
    T_CHECK(!s->one_account);
    cb_user_row u = { .id = U2, .email = "d@x.io", .username = "D", .password_hash = "$2b$10$x", .created_at = 1 };
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
    T_CHECK(strstr(sc_.bodies[0], "ACCOUNT#ONE") == NULL);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, U1), CB_OK);
    T_CHECK(strstr(sc_.bodies[4], "ACCOUNT#ONE") == NULL);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

typedef struct { int n; char ids[8][40]; int stop_after; } users_seen;
static bool see_user(const cb_user_row *u, void *ud) {
    users_seen *w = ud;
    if (w->n < 8) snprintf(w->ids[w->n], 40, "%s", u->id);
    w->n++;
    return w->stop_after <= 0 || w->n < w->stop_after;
}

// The console's list: every account, newest first, the search on email or
// name, an offset, a limit, and a row that does not read as an account skipped.
static void users_list_pages(void) {
    static const char P1[] = "{\"Items\":[" USER_ITEM(U1, "ann@x.io") ",{\"pk\":{\"S\":\"USER#broken\"}}],"
                             "\"LastEvaluatedKey\":{\"pk\":{\"S\":\"USER#" U1 "\"},\"sk\":{\"S\":\"PROFILE\"}}}";
    static const char P2[] = "{\"Items\":[" USER_ITEM(U2, "bob@y.io") "]}";
    static const step steps[] = {
        { "Query", "\"ScanIndexForward\":false", 200, P1 },
        { "Query", "ExclusiveStartKey", 200, P2 },
        { "Query", NULL, 200, P1 },
        { "Query", NULL, 200, P2 },
        { "Query", NULL, 200, P1 },   // offset 1: U1 skipped, the page after it read
        { "Query", NULL, 200, P2 },
        { "Query", NULL, 200, P1 },   // a callback that stops: no second page
        { "Query", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    users_seen w = { 0 };
    T_EQ_INT(CB_STORE_CALL(s, users_list, "", 0, 0, see_user, &w), 2);
    T_EQ_STR(w.ids[0], U1);
    T_EQ_STR(w.ids[1], U2);
    memset(&w, 0, sizeof w);
    T_EQ_INT(CB_STORE_CALL(s, users_list, "BOB", 0, 10, see_user, &w), 1);   // the search, case-blind
    T_EQ_STR(w.ids[0], U2);
    memset(&w, 0, sizeof w);
    T_EQ_INT(CB_STORE_CALL(s, users_list, "", 1, 1, see_user, &w), 1);       // offset 1, limit 1
    T_EQ_STR(w.ids[0], U2);
    memset(&w, 0, sizeof w);
    w.stop_after = 1;
    T_EQ_INT(CB_STORE_CALL(s, users_list, "", 0, 0, see_user, &w), 1);
    T_EQ_INT(CB_STORE_CALL(s, users_list, "", 0, 0, see_user, &w), CB_E_DB);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// ---- refresh tokens -----------------------------------------------------------------------------

// A token row carries its TTL (store.h cb_refresh_row, finding M2), and a
// session ends in one write to its own item (M3): nothing is listed.
static void refresh_put_and_revoke_session(void) {
    static const step steps[] = {
        { "PutItem", "\"expires_at\":{\"N\":\"5\"}", 200, "{}" },
        { "PutItem", "REFRESH#h1", 400, COND_NO_ITEM },   // the hash is taken
        { "UpdateItem", "SESSION#s1", 200, "{}" },
        { "UpdateItem", "SESSION#s2", 400, VALIDATION },
    };
    RUN(steps, s);
    cb_refresh_row r = { .token_hash = "h1", .user_id = U1, .session_id = "s1", .created_at = 9, .expires_at = 5000 };
    T_EQ_INT(CB_STORE_CALL(s, refresh_put, &r), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, refresh_put, &r), CB_E_CONFLICT);
    T_EQ_INT(CB_STORE_CALL(s, session_revoke, "s1", U1, 9000), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, session_revoke, "s2", U1, 9000), CB_E_DB);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

#define TOKEN_ITEM(extra) \
    "{\"pk\":{\"S\":\"REFRESH#h1\"},\"sk\":{\"S\":\"TOKEN\"},\"token_hash\":{\"S\":\"h1\"},\"user_id\":{\"S\":\"" U1 "\"}," \
    "\"session_id\":{\"S\":\"s1\"},\"created_at\":{\"N\":\"9\"}" extra "}"

// The take (store.h refresh_take): the first one spends the token in one write whose condition
// says it exists, was never taken and is not past its time; any other is a strongly consistent
// read that writes nothing, so a later take neither keeps the row longer nor brings an expired
// one back as spent.
static void refresh_take_once(void) {
    static const step steps[] = {
        // the first take: spent, the token as it was
        { "UpdateItem", "attribute_exists(pk) AND (attribute_not_exists(#revoked_at) OR #revoked_at = :c1) AND "
                        "(attribute_not_exists(#expires_ms) OR #expires_ms > :c2)", 200,
          "{\"Attributes\":" TOKEN_ITEM(",\"revoked\":{\"BOOL\":false},\"expires_ms\":{\"N\":\"5000\"}") "}" },
        // a later take: refused, then read as spent
        { "UpdateItem", "\"REFRESH#h1\"", 400, COND_NO_ITEM },
        { "GetItem", "\"ConsistentRead\":true", 200,
          "{\"Item\":" TOKEN_ITEM(",\"revoked\":{\"BOOL\":true},\"revoked_at\":{\"N\":\"100\"},\"expires_ms\":{\"N\":\"60100\"}") "}" },
        // past its time: refused, then read and found expired
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        { "GetItem", NULL, 200, "{\"Item\":" TOKEN_ITEM(",\"revoked\":{\"BOOL\":false},\"expires_ms\":{\"N\":\"5000\"}") "}" },
        // none
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        { "GetItem", NULL, 200, NOITEM },
        // a row that is not a token
        { "UpdateItem", NULL, 200, "{\"Attributes\":{\"pk\":{\"S\":\"REFRESH#h1\"}}}" },
        // the backend failing, on the write and on the read
        { "UpdateItem", NULL, 400, VALIDATION },
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        { "GetItem", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    cb_refresh_row r;
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 100, 60000, &r), CB_OK);
    T_CHECK(!r.revoked);
    T_EQ_STR(r.user_id, U1);
    T_EQ_STR(r.session_id, "s1");
    T_EQ_INT(r.created_at, 9);
    T_EQ_INT(r.expires_at, 5000);
    // the first take's write: revoked, revoked_at and the TTL set; the condition's values
    T_CHECK(strstr(sc_.bodies[0], "\"ReturnValues\":\"ALL_OLD\"") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":c1\":{\"N\":\"0\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":c2\":{\"N\":\"100\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":revoked_at\":{\"N\":\"100\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":expires_ms\":{\"N\":\"60100\"}") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 200, 60000, &r), CB_OK);
    T_CHECK(r.revoked);
    T_EQ_INT(r.revoked_at, 100);
    T_EQ_INT(r.expires_at, 60100);
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 6000, 60000, &r), CB_E_NOT_FOUND);
    T_EQ_INT(r.user_id[0], 0);
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 100, 60000, &r), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 100, 60000, &r), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 100, 60000, &r), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, refresh_take, "h1", 100, 60000, &r), CB_E_DB);
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// The un-spend (store.h refresh_unspend): one conditional write, the token exists and was spent at exactly the
// stamp given; it sets revoked false, revoked_at 0 and the TTL back.
static void refresh_unspend_once(void) {
    static const step steps[] = {
        { "UpdateItem", "attribute_exists(pk) AND #revoked_at = :c1", 200, "{}" },
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        { "UpdateItem", NULL, 400, VALIDATION },
    };
    RUN(steps, s);
    T_EQ_INT(CB_STORE_CALL(s, refresh_unspend, "h1", 100, 5000), CB_OK);
    T_CHECK(strstr(sc_.bodies[0], "\"REFRESH#h1\"") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":c1\":{\"N\":\"100\"}") != NULL);          // the stamp it must have been spent at
    T_CHECK(strstr(sc_.bodies[0], "\":revoked\":{\"BOOL\":false}") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":revoked_at\":{\"N\":\"0\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\":expires_ms\":{\"N\":\"5000\"}") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, refresh_unspend, "h1", 100, 5000), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, refresh_unspend, "h1", 100, 5000), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, refresh_unspend, "h1", 0, 5000), CB_E_NOT_FOUND);   // 0 is no stamp: no request at all
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// ---- identities and one-time claims (store.h cb_identity_row, once_claim) ------------------------

#define IDENT_ITEM(sub, user) \
    "{\"pk\":{\"S\":\"IDENT#1#" sub "\"},\"sk\":{\"S\":\"IDENT\"},\"idp\":{\"N\":\"1\"},\"subject\":{\"S\":\"" sub "\"}," \
    "\"user_id\":{\"S\":\"" user "\"},\"client_id\":{\"S\":\"com.example.web\"},\"email\":{\"S\":\"r@privaterelay.appleid.com\"}," \
    "\"email_verified\":{\"BOOL\":true},\"private_email\":{\"BOOL\":true},\"grant\":{\"S\":\"00ff\"}," \
    "\"created_at\":{\"N\":\"5\"},\"updated_at\":{\"N\":\"6\"}}"

static bool count_ident(const cb_identity_row *r, void *ud) {
    T_EQ_INT(r->idp, 1);
    (*(int *)ud)++;
    return true;
}

static void identities_and_claims(void) {
    static const step steps[] = {
        // get: the item, then none, then an item that is not an identity
        { "GetItem", "\"IDENT#1#s1\"", 200, "{\"Item\":" IDENT_ITEM("s1", U1) "}" },
        { "GetItem", "\"IDENT#1#s2\"", 200, NOITEM },
        { "GetItem", "\"IDENT#1#s3\"", 200, "{\"Item\":{\"pk\":{\"S\":\"IDENT#1#s3\"}}}" },
        // put: fresh (absent, or refused), and a replace with no condition
        { "PutItem", "\"gsi1pk\":{\"S\":\"USERIDENT#" U1 "\"}", 200, "{}" },
        { "PutItem", "attribute_not_exists", 400, COND_NO_ITEM },
        { "PutItem", "\"grant\":{\"S\":\"\"}", 200, "{}" },
        // of: GSI1 by the user
        { "Query", "USERIDENT#" U1, 200, "{\"Items\":[" IDENT_ITEM("s1", U1) "," IDENT_ITEM("s2", U1) ",{\"pk\":{\"S\":\"x\"}}]}" },
        // the account and its identity in one transaction; each refusal of the three is taken
        { "TransactWriteItems", "IDENT#1#s4", 200, "{}" },
        { "TransactWriteItems", NULL, 400, CANCEL_0 },
        { "TransactWriteItems", NULL, 400, "{\"__type\":\"com.amazonaws.dynamodb.v20120810#TransactionCanceledException\","
                                             "\"CancellationReasons\":[{\"Code\":\"None\"},{\"Code\":\"None\"},{\"Code\":\"ConditionalCheckFailed\"}]}" },
        // a claim: taken, then refused while it stands
        { "PutItem", "ONCE#" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 200, "{}" },
        { "PutItem", "attribute_not_exists", 400, COND_NO_ITEM },
    };
    RUN(steps, s);
    cb_identity_row r;
    T_EQ_INT(CB_STORE_CALL(s, identity_get, 1, "s1", &r), CB_OK);
    T_EQ_STR(r.user_id, U1);
    T_EQ_STR(r.client_id, "com.example.web");
    T_CHECK(r.email_verified && r.private_email);
    T_EQ_STR(r.grant, "00ff");
    T_EQ_INT(r.updated_at, 6);
    T_EQ_INT(CB_STORE_CALL(s, identity_get, 1, "s2", &r), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, identity_get, 1, "s3", &r), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, identity_get, 1, "", &r), CB_E_NOT_FOUND);   // asks nothing
    cb_identity_row w = { .idp = 1, .subject = "s1", .user_id = U1, .client_id = "com.example.web", .grant = "00ff" };
    T_EQ_INT(CB_STORE_CALL(s, identity_put, &w, true), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, identity_put, &w, true), CB_E_CONFLICT);
    w.grant[0] = 0;
    T_EQ_INT(CB_STORE_CALL(s, identity_put, &w, false), CB_OK);
    T_CHECK(strstr(sc_.bodies[5], "attribute_not_exists") == NULL);   // a replace holds no condition
    cb_identity_row bad = { .idp = 1, .subject = "", .user_id = U1 };
    T_EQ_INT(CB_STORE_CALL(s, identity_put, &bad, true), CB_E_INVALID);   // asks nothing
    int n = 0;
    T_EQ_INT(CB_STORE_CALL(s, identities_of, U1, count_ident, &n), 2);
    T_EQ_INT(n, 2);
    T_EQ_INT(CB_STORE_CALL(s, identities_of, "x", count_ident, &n), CB_E_INVALID);
    cb_user_row u = { .id = U2, .email = "d@x.io", .username = "D", .created_at = 1 };
    cb_identity_row i4 = { .idp = 1, .subject = "s4", .user_id = U2 };
    T_EQ_INT(CB_STORE_CALL(s, user_create_identity, &u, &i4), CB_OK);
    int conds = 0;   // each of the three writes must be absent: the email, the profile, the identity
    for (const char *p = sc_.bodies[7]; (p = strstr(p, "attribute_not_exists")) != NULL; p++) conds++;
    T_EQ_INT(conds, 3);
    T_EQ_INT(CB_STORE_CALL(s, user_create_identity, &u, &i4), CB_E_CONFLICT);   // the email
    T_EQ_INT(CB_STORE_CALL(s, user_create_identity, &u, &i4), CB_E_CONFLICT);   // the identity
    i4.user_id[0] = 0;
    T_EQ_INT(CB_STORE_CALL(s, user_create_identity, &u, &i4), CB_E_INVALID);    // asks nothing
    const char *k = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    T_EQ_INT(CB_STORE_CALL(s, once_claim, k, 9000, 1000), CB_OK);
    T_CHECK(strstr(sc_.bodies[10], "expires_ms") != NULL);   // the condition reads the claim's end
    T_EQ_INT(CB_STORE_CALL(s, once_claim, k, 9000, 1000), CB_E_CONFLICT);
    T_EQ_INT(CB_STORE_CALL(s, once_claim, "short", 9000, 1000), CB_E_INVALID);   // asks nothing
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// ---- the OAuth server's rows (store.h cb_oauth_*_row): their keys, TTLs and conditions ------------------

#define H1 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define CLIENT_ITEM(exp) \
    "{\"pk\":{\"S\":\"OAUTHCLIENT#c_abc\"},\"sk\":{\"S\":\"CLIENT\"},\"client_id\":{\"S\":\"c_abc\"},\"secret_hash\":{\"S\":\"\"}," \
    "\"name\":{\"S\":\"A\"},\"redirect_uris\":{\"L\":[{\"S\":\"https://a.example/cb\"},{\"S\":\"https://b.example/cb\"}]}," \
    "\"application_type\":{\"N\":\"1\"},\"auth_method\":{\"N\":\"2\"},\"refresh_token\":{\"BOOL\":true}," \
    "\"scope\":{\"S\":\"profile\"},\"created_at\":{\"N\":\"7\"},\"expires_ms\":{\"N\":\"" exp "\"}}"
#define CODE_ITEM(used) \
    "{\"pk\":{\"S\":\"OAUTHCODE#" H1 "\"},\"sk\":{\"S\":\"CODE\"},\"code_hash\":{\"S\":\"" H1 "\"},\"client_id\":{\"S\":\"c_abc\"}," \
    "\"redirect_uri\":{\"S\":\"https://a.example/cb\"},\"challenge\":{\"S\":\"ch\"},\"resource\":{\"S\":\"r\"}," \
    "\"scope\":{\"S\":\"s\"},\"user_id\":{\"S\":\"" U1 "\"},\"created_at\":{\"N\":\"10\"},\"valid_until\":{\"N\":\"70\"}," \
    "\"used\":{\"BOOL\":" used "},\"expires_ms\":{\"N\":\"600070\"}}"

static void oauth_rows(void) {
    static const step steps[] = {
        // client put: replaces (no condition), the TTL in ms and in seconds, the URIs a list
        { "PutItem", "\"OAUTHCLIENT#c_abc\"", 200, "{}" },
        // client get: strongly consistent; live, past its time, none
        { "GetItem", "\"ConsistentRead\":true", 200, "{\"Item\":" CLIENT_ITEM("9000") "}" },
        { "GetItem", "\"OAUTHCLIENT#c_abc\"", 200, "{\"Item\":" CLIENT_ITEM("9000") "}" },
        { "GetItem", NULL, 200, NOITEM },
        // touch: a present-only move of the TTL
        { "UpdateItem", "attribute_exists(pk)", 200, "{}" },
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        // code put: fresh
        { "PutItem", "attribute_not_exists", 200, "{}" },
        { "PutItem", NULL, 400, COND_NO_ITEM },
        // take: ONE conditional update, the old item back; refused when none or past its retention
        { "UpdateItem", "attribute_exists(pk) AND (attribute_not_exists(#expires_ms) OR #expires_ms > :c1)", 200,
          "{\"Attributes\":" CODE_ITEM("false") "}" },
        { "UpdateItem", NULL, 200, "{\"Attributes\":" CODE_ITEM("true") "}" },
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        { "UpdateItem", NULL, 200, "{\"Attributes\":{\"pk\":{\"S\":\"OAUTHCODE#" H1 "\"}}}" },   // not a code
        { "UpdateItem", NULL, 400, VALIDATION },
        // bind: a present-only set
        { "UpdateItem", "attribute_exists(pk)", 200, "{}" },
        { "UpdateItem", NULL, 400, COND_NO_ITEM },
        // grant put and get
        { "PutItem", "\"OAUTHGRANT#" U1 "\"", 200, "{}" },
        { "GetItem", "\"OAUTHGRANT#" U1 "\"", 200,
          "{\"Item\":{\"pk\":{\"S\":\"OAUTHGRANT#" U1 "\"},\"sk\":{\"S\":\"GRANT\"},\"session_id\":{\"S\":\"" U1 "\"},"
          "\"client_id\":{\"S\":\"c_abc\"},\"resource\":{\"S\":\"r\"},\"scope\":{\"S\":\"s\"},\"created_at\":{\"N\":\"3\"},"
          "\"expires_ms\":{\"N\":\"9000\"}}}" },
        { "GetItem", NULL, 200, "{\"Item\":{\"pk\":{\"S\":\"OAUTHGRANT#" U1 "\"},\"session_id\":{\"S\":\"" U1 "\"},\"expires_ms\":{\"N\":\"100\"}}}" },
    };
    RUN(steps, s);
    cb_oauth_client_row c;
    memset(&c, 0, sizeof c);
    strcpy(c.client_id, "c_abc");
    strcpy(c.name, "A");
    c.n_redirects = 2;
    strcpy(c.redirect_uris[0], "https://a.example/cb");
    strcpy(c.redirect_uris[1], "https://b.example/cb");
    c.created_at = 7;
    c.expires_at = 9000000;
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_put, &c), CB_OK);
    T_CHECK(strstr(sc_.bodies[0], "attribute_not_exists") == NULL);
    T_CHECK(strstr(sc_.bodies[0], "\"expires_ms\":{\"N\":\"9000000\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[0], "\"expires_at\":{\"N\":\"9000\"}") != NULL);   // seconds
    T_CHECK(strstr(sc_.bodies[0], "\"redirect_uris\":{\"L\":[{\"S\":\"https://a.example/cb\"},{\"S\":\"https://b.example/cb\"}]}") != NULL);
    cb_oauth_client_row g;
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_get, "c_abc", 8999, &g), CB_OK);
    T_EQ_INT(g.n_redirects, 2);
    T_EQ_STR(g.redirect_uris[1], "https://b.example/cb");
    T_EQ_INT(g.application_type, 1);
    T_EQ_INT(g.auth_method, 2);
    T_CHECK(g.refresh_token);
    T_EQ_STR(g.scope, "profile");
    T_EQ_INT(g.expires_at, 9000);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_get, "c_abc", 9000, &g), CB_E_NOT_FOUND);   // at its end: gone
    T_EQ_STR(g.client_id, "");
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_get, "c_none", 1, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_get, "c#", 1, &g), CB_E_NOT_FOUND);   // asks nothing
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_touch, "c_abc", 77000), CB_OK);
    T_CHECK(strstr(sc_.bodies[4], "\":expires_ms\":{\"N\":\"77000\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[4], "\":expires_at\":{\"N\":\"77\"}") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_touch, "c_abc", 77000), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_touch, "c_abc", 0), CB_E_INVALID);   // asks nothing
    cb_oauth_code_row k;
    memset(&k, 0, sizeof k);
    strcpy(k.code_hash, H1);
    strcpy(k.client_id, "c_abc");
    strcpy(k.user_id, U1);
    k.valid_until = 70;
    k.expires_at = 600070;
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_put, &k), CB_OK);
    T_CHECK(strstr(sc_.bodies[6], "\"OAUTHCODE#" H1 "\"") != NULL && strstr(sc_.bodies[6], "\"CODE\"") != NULL);
    T_CHECK(strstr(sc_.bodies[6], "\"session_id\"") == NULL);   // none until bound
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_put, &k), CB_E_CONFLICT);
    cb_oauth_code_row t;
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_take, H1, 50, &t), CB_OK);
    T_CHECK(!t.used);
    T_EQ_STR(t.client_id, "c_abc");
    T_EQ_STR(t.redirect_uri, "https://a.example/cb");
    T_EQ_STR(t.challenge, "ch");
    T_EQ_STR(t.user_id, U1);
    T_EQ_STR(t.session_id, "");
    T_EQ_INT(t.valid_until, 70);
    T_EQ_INT(t.expires_at, 600070);
    T_CHECK(strstr(sc_.bodies[8], "\"ReturnValues\":\"ALL_OLD\"") != NULL);
    T_CHECK(strstr(sc_.bodies[8], "\":used\":{\"BOOL\":true}") != NULL);
    T_CHECK(strstr(sc_.bodies[8], "\":c1\":{\"N\":\"50\"}") != NULL);
    T_CHECK(strstr(sc_.bodies[8], "expires_at") == NULL);   // the take leaves the TTL alone
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_take, H1, 51, &t), CB_OK);
    T_CHECK(t.used);
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_take, H1, 600070, &t), CB_E_NOT_FOUND);
    T_EQ_STR(t.user_id, "");
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_take, H1, 50, &t), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_take, H1, 50, &t), CB_E_DB);
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_take, "short", 50, &t), CB_E_NOT_FOUND);   // asks nothing
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_bind, H1, U2), CB_OK);
    T_CHECK(strstr(sc_.bodies[13], "\":session_id\":{\"S\":\"" U2 "\"}") != NULL);
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_bind, H1, U2), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_bind, H1, "x"), CB_E_INVALID);   // asks nothing
    cb_oauth_grant_row gr;
    memset(&gr, 0, sizeof gr);
    strcpy(gr.session_id, U1);
    strcpy(gr.client_id, "c_abc");
    gr.expires_at = 9000;
    T_EQ_INT(CB_STORE_CALL(s, oauth_grant_put, &gr), CB_OK);
    T_CHECK(strstr(sc_.bodies[15], "\"GRANT\"") != NULL && strstr(sc_.bodies[15], "\"expires_at\":{\"N\":\"9\"}") != NULL);
    cb_oauth_grant_row gg;
    T_EQ_INT(CB_STORE_CALL(s, oauth_grant_get, U1, 8999, &gg), CB_OK);
    T_EQ_STR(gg.client_id, "c_abc");
    T_EQ_STR(gg.resource, "r");
    T_EQ_INT(gg.created_at, 3);
    T_EQ_INT(gg.expires_at, 9000);
    T_EQ_INT(CB_STORE_CALL(s, oauth_grant_get, U1, 100, &gg), CB_E_NOT_FOUND);   // at its end
    T_EQ_INT(CB_STORE_CALL(s, oauth_grant_get, "x", 1, &gg), CB_E_NOT_FOUND);    // asks nothing
    T_EQ_INT(sc_.at, sc_.n);
    cb_store_close(s);
}

// ---- games ---------------------------------------------------------------------------------------


// A game's human members (a chat's audience): one consistent Query of the
// game's seat items, the bots left out; fn may stop it; a failed read is the
// store's error.
typedef struct { int n; char ids[4][40]; int stop_after; } ids_seen;

typedef struct { int n; char names[8][80]; } names_seen;

// ---- admin and the import -------------------------------------------------------------------------

static bool see_name(const char *name, void *ud) {
    names_seen *w = ud;
    if (w->n < 8) snprintf(w->names[w->n], sizeof w->names[0], "%s", name);
    w->n++;
    return w->n < 6;
}

static void admin_collections_are_the_families(void) {
    static const step none[] = { { "GetItem", NULL, 200, NOITEM } };
    script sc_ = { .steps = none, .n = 0 };
    cb_store *s = NULL;
    T_EQ_INT(t_open_dynamo_with("cbase", fake_send, &sc_, &s), CB_OK);
    names_seen w = { 0 };
    T_EQ_INT(CB_STORE_CALL(s, admin_collections, see_name, &w), 6);   // stopped after six
    T_EQ_STR(w.names[0], "USER");
    T_EQ_STR(w.names[1], "EMAIL");
    T_EQ_STR(w.names[2], "REFRESH");
    T_EQ_STR(w.names[3], "OAUTHCLIENT");
    T_EQ_STR(w.names[4], "OAUTHCODE");
    T_EQ_STR(w.names[5], "OAUTHGRANT");
    T_CHECK(dw_collection(NULL, -1) == NULL);
    T_CHECK(dw_collection(NULL, 6) == NULL);   // the platform's six, with no product
    T_CHECK(dw_collection_valid(NULL, "OAUTHCODE"));
    T_CHECK(!dw_collection_valid(NULL, "ORDER"));
    T_EQ_INT(sc_.at, 0);
    cb_store_close(s);
}

// A PRODUCT'S FAMILIES (cbase/app.h, store.h cb_store_app families): after the platform's six,
// browsed by "<FAMILY>#prefix", a whole family by its own name, an alias as its family; the store's
// own product, never a global one.
static const cb_store_family FX_FAMILIES[] = { { "ORDER", false }, { "QUEUE", true } };
static const cb_store_alias FX_ALIASES[] = { { "orders", "ORDER" } };
static const cb_store_app FX = { .families = FX_FAMILIES, .n_families = 2, .family_aliases = FX_ALIASES, .n_family_aliases = 1 };

static void a_products_families_follow_the_platforms(void) {
    T_EQ_STR(dw_collection(&FX, 5), "OAUTHGRANT");
    T_EQ_STR(dw_collection(&FX, 6), "ORDER");
    T_EQ_STR(dw_collection(&FX, 7), "QUEUE");
    T_CHECK(dw_collection(&FX, 8) == NULL);
    T_CHECK(dw_collection_valid(&FX, "orders") && dw_collection_valid(&FX, "QUEUE"));
    T_CHECK(!dw_collection_valid(&FX, "queue") && !dw_collection_valid(NULL, "ORDER"));
    static const step steps[] = {
        { "Scan", "{\"S\":\"ORDER#ab\"}", 200, "{\"Items\":[]}" },
        { "Scan", "{\"S\":\"QUEUE\"}", 200, "{\"Items\":[]}" },
    };
    script sc_ = { .steps = steps, .n = 2 };
    cb_store *s = NULL;
    T_EQ_INT(t_open_dynamo_with("cbase", fake_send, &sc_, &s), CB_OK);
    if (!s) return;
    s->app = &FX;
    char next[64];
    T_EQ_INT(CB_STORE_CALL(s, admin_browse, "orders", "ab", NULL, 10, NULL, NULL, next, sizeof next), 0);
    T_EQ_INT(CB_STORE_CALL(s, admin_browse, "QUEUE", NULL, NULL, 10, NULL, NULL, next, sizeof next), 0);
    T_EQ_INT(sc_.at, 2);
    cb_store_close(s);
}

int main(void) {
    cb_log_init(CB_LOG_ERROR + 1, 0);
    T_RUN(users_by_email_password_touch);
    T_RUN(users_list_pages);
    T_RUN(users_end_sessions);
    T_RUN(users_import);
    T_RUN(users_delete);
    T_RUN(one_account_items);
    T_RUN(one_account_unset_reads_nothing);
    T_RUN(refresh_put_and_revoke_session);
    T_RUN(refresh_take_once);
    T_RUN(refresh_unspend_once);
    T_RUN(identities_and_claims);
    T_RUN(oauth_rows);
    T_RUN(admin_collections_are_the_families);
    T_RUN(a_products_families_follow_the_platforms);
    return T_DONE();
}
