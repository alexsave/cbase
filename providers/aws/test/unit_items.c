// unit_items.c - the item layer (store/items.h) on DynamoDB (SQLite keeps plain tables), and the
// key-capture proof's shapes (aws_json.h dw_shape): just enough to hold
// the coverage floors through stage 5 (docs/history/PLATFORM_SPLIT.md section 9 lists the
// full suite owed by stage 8).
#include "t.h"
#include "lib_platform_store.h"

#include "aws_json.h"
#include "lib_proc.h"
#include "store/items.h"
#include "store/store.h"
#include "store/store_priv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_dir[256];

typedef struct {
    int  n;
    char sk[8][32];
} sks;

static bool collect(const cb_item *it, void *ud) {
    sks *k = ud;
    if (k->n < 8) cb_item_s(it, "sk", k->sk[k->n++], sizeof k->sk[0]);
    return true;
}

// A transaction applies whole or not at all, and a query lists by an index.
// The DynamoDB spelling of a transaction and a query, over a recorded answer.
static const char *g_answer;
static char g_target[64];
static cb_buf g_body;

static int answer(void *ud, const char *target, const uint8_t *body, size_t len, int *status, cb_buf *resp) {
    snprintf(g_target, sizeof g_target, "%s", target);
    cb_buf_reset(&g_body);
    cb_buf_append(&g_body, body, len);
    *status = 200;
    cb_buf_puts(resp, g_answer);
    return CB_OK;
}

static void dynamo_txn_and_query(void) {
    cb_buf_init(&g_body);
    cb_store *s = NULL;
    T_EQ_INT(t_open_dynamo_with("cbase", answer, NULL, &s), CB_OK);
    if (!s) return;
    const cb_av a[] = { CB_AVS("gsi1pk", "L#x"), CB_AVBOOL("b", true), CB_AVB("bytes", (const uint8_t *)"\1\2", 2) };
    cb_iwrite w[2] = {
        { .op = CB_IW_PUT, .key = { "P#1", "A" }, .attrs = a, .n_attrs = 3, .ttl_ms = 5000, .cond = { CB_IF_ABSENT }, .n_cond = 1 },
        { .op = CB_IW_CHECK, .key = { "P#2", "B" }, .cond = { CB_IF_EXISTS }, .n_cond = 1 },
    };
    g_answer = "{}";
    T_EQ_INT(CB_STORE_CALL(s, item_txn, w, 2, NULL, NULL), CB_OK);
    T_EQ_STR(g_target, "DynamoDB_20120810.TransactWriteItems");
    T_CHECK(strstr(cb_buf_cstr(&g_body), "\"ConditionCheck\"") != NULL);
    // And its shape: one line an item, the keys normalized.
    cb_buf shape;
    cb_buf_init(&shape);
    dw_shape(NULL, g_target, cb_span_of((const char *)g_body.p, g_body.len), &shape);
    T_CHECK(strstr(cb_buf_cstr(&shape), "Txn.Put item=b:BOOL,bytes:B,expires_at:N,expires_ms:N,gsi1pk:S=?,pk:S=?,sk:S=?\n") != NULL);
    T_CHECK(strstr(cb_buf_cstr(&shape), "Txn.ConditionCheck key=pk:S=?,sk:S=?\n") != NULL);
    cb_buf_free(&shape);
    g_answer = "{\"Items\":[{\"pk\":{\"S\":\"P#1\"},\"sk\":{\"S\":\"A\"},\"n\":{\"N\":\"-3\"}}],\"Count\":1}";
    sks k = { 0 };
    cb_iquery qd = { .index = 1, .pk = "L#x", .sk_prefix = "A", .page = 10 };
    T_EQ_INT(CB_STORE_CALL(s, item_query, &qd, collect, &k), CB_OK);
    T_EQ_INT(k.n, 1);
    T_EQ_STR(k.sk[0], "A");
    T_CHECK(strstr(cb_buf_cstr(&g_body), "\"IndexName\":\"gsi1\"") != NULL);
    T_CHECK(strstr(cb_buf_cstr(&g_body), "begins_with(#gsi1sk, :sk)") != NULL);
    cb_buf_init(&shape);
    dw_shape(NULL, g_target, cb_span_of((const char *)g_body.p, g_body.len), &shape);
    T_EQ_STR(cb_buf_cstr(&shape), "Query index=gsi1 names=gsi1pk,gsi1sk vals=S:?,S:{}#{}(prefix)\n");
    cb_buf_free(&shape);
    // A batch's shapes, one line an item, with an email and a hash normalized.
    cb_buf_init(&shape);
    dw_shape(NULL, "DynamoDB_20120810.BatchWriteItem",
             CB_SPAN_LIT("{\"RequestItems\":{\"cbase\":[{\"DeleteRequest\":{\"Key\":{\"pk\":{\"S\":\"AUTHFAIL#a@x.io\"},"
                         "\"sk\":{\"S\":\"FAILS\"}}}},{\"DeleteRequest\":{\"Key\":{\"pk\":{\"S\":\"REFRESH#ab12cd\"},\"sk\":{\"S\":\"TOKEN\"}}}}]}}"),
             &shape);
    T_EQ_STR(cb_buf_cstr(&shape), "Batch.DeleteRequest key=pk:S=AUTHFAIL#{},sk:S=FAILS\n"
                                  "Batch.DeleteRequest key=pk:S=REFRESH#{},sk:S=TOKEN\n");
    cb_buf_free(&shape);
    cb_buf_init(&shape);
    dw_shape(NULL, "DynamoDB_20120810.BatchGetItem",
             CB_SPAN_LIT("{\"RequestItems\":{\"cbase\":{\"Keys\":[{\"pk\":{\"S\":\"USER#aaaaaaaa-0000-4000-8000-000000000001\"},"
                         "\"sk\":{\"S\":\"PROFILE\"}}]}}}"),
             &shape);
    T_EQ_STR(cb_buf_cstr(&shape), "BatchGet key=pk:S=USER#{},sk:S=PROFILE\n");
    cb_buf_free(&shape);
    // The OAuth server's families are the platform's: each key normalizes to its template, never to "?".
    cb_buf_init(&shape);
    dw_shape(NULL, "DynamoDB_20120810.BatchGetItem",
             CB_SPAN_LIT("{\"RequestItems\":{\"cbase\":{\"Keys\":[{\"pk\":{\"S\":\"OAUTHCLIENT#c_abc\"},\"sk\":{\"S\":\"CLIENT\"}},"
                         "{\"pk\":{\"S\":\"OAUTHCODE#0123abcd\"},\"sk\":{\"S\":\"CODE\"}},"
                         "{\"pk\":{\"S\":\"OAUTHGRANT#aaaaaaaa-0000-4000-8000-000000000001\"},\"sk\":{\"S\":\"GRANT\"}}]}}}"),
             &shape);
    T_EQ_STR(cb_buf_cstr(&shape), "BatchGet key=pk:S=OAUTHCLIENT#{},sk:S=CLIENT\n"
                                  "BatchGet key=pk:S=OAUTHCODE#{},sk:S=CODE\n"
                                  "BatchGet key=pk:S=OAUTHGRANT#{},sk:S=GRANT\n");
    cb_buf_free(&shape);
    cb_store_close(s);
    cb_buf_free(&g_body);
}

// The record SQLite keeps, every kind, and a cut one refused; DynamoDB's
// item read, and a value of a type the layer has no kind for refused.
static void records_and_reads(void) {
    cb_item it, back;
    cb_item_init(&it);
    cb_item_init(&back);
    const cb_av v[] = { CB_AVS("s", "text"), CB_AVN("n", -7), CB_AVBOOL("b", true), CB_AVB("y", (const uint8_t *)"\0\1", 2) };
    for (int i = 0; i < 4; i++) T_CHECK(cb_item_add(&it, &v[i]));
    cb_buf rec;
    cb_buf_init(&rec);
    T_CHECK(cb_item_record_encode(&it, &rec));
    T_CHECK(cb_item_record_decode(rec.p, rec.len, &back));
    T_EQ_INT(back.n, 4);
    char small[3];
    T_CHECK(!cb_item_s(&back, "s", small, sizeof small));
    T_CHECK(!cb_item_s(&back, "n", small, sizeof small));
    bool b = false;
    T_CHECK(cb_item_bool(&back, "b", &b) && b);
    T_EQ_INT(cb_item_n_or(&back, "missing", 42), 42);
    for (size_t cut = 1; cut < rec.len; cut++) {
        cb_item_reset(&back);
        // Cut inside an attribute: refused; at a boundary: the attributes before it.
        T_CHECK(!cb_item_record_decode(rec.p, cut, &back) || back.n < 4);
    }
    cb_buf_free(&rec);
    cb_item_reset(&back);
    T_CHECK(dw_item_read(CB_SPAN_LIT("{\"a\":{\"S\":\"x\"},\"b\":{\"BOOL\":false},\"c\":{\"B\":\"AAE=\"},\"d\":{\"N\":\"12\"}}"), &back));
    T_EQ_INT(back.n, 4);
    cb_item_reset(&back);
    T_CHECK(!dw_item_read(CB_SPAN_LIT("{\"a\":{\"L\":[{\"N\":\"1\"}]}}"), &back));   // a list holds strings only
    T_CHECK(!dw_item_read(CB_SPAN_LIT("{\"a\":{\"N\":\"1.5\"}}"), &back));
    T_CHECK(!dw_item_read(CB_SPAN_LIT("{\"a\":{\"B\":\"!!\"}}"), &back));
    cb_item_free(&it);
    cb_item_free(&back);
}

// A list attribute holds strings up to CB_ITEM_LIST_STR_MAX - 1 bytes (an OAuth
// client's redirect URIs are CB_OAUTH_URI_MAX): a write the layer takes reads
// back, through DynamoDB's item JSON and through SQLite's record, and a longer
// string is refused at write time, for both stores alike.
static void list_strings_read_back(void) {
    char s255[CB_ITEM_LIST_STR_MAX], s200[201], s256[CB_ITEM_LIST_STR_MAX + 1];
    memset(s255, 'a', CB_ITEM_LIST_STR_MAX - 1);
    s255[CB_ITEM_LIST_STR_MAX - 1] = 0;
    memset(s200, 'b', 200);
    s200[200] = 0;
    memset(s256, 'c', CB_ITEM_LIST_STR_MAX);
    s256[CB_ITEM_LIST_STR_MAX] = 0;
    // Write side: 255 and 200 bytes pass, 256 does not.
    const char *ok_list[2] = { s255, s200 };
    const char *bad_list[2] = { s200, s256 };
    cb_av ok_av = CB_AVSL("l", ok_list, 2), bad_av = CB_AVSL("l", bad_list, 2);
    cb_iwrite w = { .op = CB_IW_PUT, .key = { "P#1", "S" }, .attrs = &ok_av, .n_attrs = 1 };
    T_EQ_INT(cb_iwrite_check(&w, 1, false), CB_OK);
    w.attrs = &bad_av;
    T_EQ_INT(cb_iwrite_check(&w, 1, false), CB_E_INVALID);
    // DynamoDB's item JSON.
    char json[2 * CB_ITEM_LIST_STR_MAX + 64];
    snprintf(json, sizeof json, "{\"l\":{\"L\":[{\"S\":\"%s\"},{\"S\":\"%s\"}]}}", s255, s200);
    cb_item it;
    cb_item_init(&it);
    T_CHECK(dw_item_read(cb_span_of(json, strlen(json)), &it));
    cb_av got;
    T_CHECK(cb_item_get(&it, "l", &got) && got.kind == CB_AV_SL && got.n_list == 2);
    if (got.n_list == 2) {
        T_EQ_STR(got.list[0], s255);
        T_EQ_STR(got.list[1], s200);
    }
    // SQLite's record.
    cb_item back;
    cb_item_init(&back);
    cb_buf rec;
    cb_buf_init(&rec);
    T_CHECK(cb_item_record_encode(&it, &rec));
    T_CHECK(cb_item_record_decode(rec.p, rec.len, &back));
    T_CHECK(cb_item_get(&back, "l", &got) && got.n_list == 2);
    if (got.n_list == 2) T_EQ_STR(got.list[0], s255);
    cb_buf_free(&rec);
    cb_item_free(&back);
    cb_item_free(&it);
}

// THE KEY-CAPTURE PROOF'S CLASSES ARE POSITIONAL (data safety: the proof
// holds the production keys). An id may be all digits of any length, all
// letters, or a word the layout also uses; the shape of a request must not
// change with it. The keys are a fixture product's, its templates its own
// (store.h cb_store_app key_templates) beside the platform's.
static const char *const FX_PK[] = { "ORDER#{}", "NOTE#{}", NULL };
static const char *const FX_SK[] = { "LINE#{}", "{}#{}", NULL };
static const char *const FX_GSI1PK[] = { "USERORDERS#{}", NULL };
static const cb_store_app FX = { .key_templates = { FX_PK, FX_SK, FX_GSI1PK } };

static void shape_of_order(const char *oid, cb_buf *out) {
    char pk[64], gsk[64], note[64];
    snprintf(pk, sizeof pk, "ORDER#%s", oid);
    snprintf(gsk, sizeof gsk, "001760000000000#%s", oid);
    snprintf(note, sizeof note, "NOTE#%s", oid);
    cb_buf_reset(out);
    const cb_iset st[] = { { CB_AVS("order_id", oid), CB_SET_TO }, { CB_AVS("gsi1pk", "USERORDERS#aaaaaaaa-0000-4000-8000-000000000001"), CB_SET_TO },
                           { CB_AVS("gsi1sk", gsk), CB_SET_TO } };
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { pk, "LINE#aaaaaaaa-0000-4000-8000-000000000001" }, .sets = st, .n_sets = 3 };
    dw_req r;
    dw_req_init(&r);
    T_CHECK(dw_iwrite(&r, "cbase", &w, false));
    dw_shape(&FX, r.target, cb_span_of((const char *)r.body.p, r.body.len), out);
    const cb_av a[] = { CB_AVS("order_id", oid) };
    cb_iwrite p = { .op = CB_IW_PUT, .key = { note, gsk }, .attrs = a, .n_attrs = 1 };
    T_CHECK(dw_iwrite(&r, "cbase", &p, false));
    dw_shape(&FX, r.target, cb_span_of((const char *)r.body.p, r.body.len), out);
    const cb_iquery q = { .index = 0, .pk = pk, .sk_prefix = "LINE#", .forward = true };
    dw_iquery(&r, "cbase", &q, cb_span_of("", 0));
    dw_shape(&FX, r.target, cb_span_of((const char *)r.body.p, r.body.len), out);
    dw_req_free(&r);
}

static void shapes_ignore_what_an_id_looks_like(void) {
    static const char *const IDS[] = { "1234567890", "123456789012345", "0000000000", "000000000000000", "7", "123456", "123456789012", "ABC123", "LINE", "NOTE",
                                       "a1b2c3d4e5f6", "aaaaaaaa-0000-4000-8000-000000000001" };
    cb_buf first, other;
    cb_buf_init(&first);
    cb_buf_init(&other);
    shape_of_order("ab12cd", &first);
    T_CHECK(strstr(cb_buf_cstr(&first), "pk:S=ORDER#{}") != NULL);
    T_CHECK(strstr(cb_buf_cstr(&first), "sk:S={}#{}") != NULL);
    for (size_t i = 0; i < sizeof IDS / sizeof IDS[0]; i++) {
        shape_of_order(IDS[i], &other);
        T_EQ_STR(cb_buf_cstr(&other), cb_buf_cstr(&first));
    }
    // Without the product, its keys are no template's: the proof shows them as unknown.
    cb_buf_reset(&other);
    dw_req r;
    dw_req_init(&r);
    const cb_av a[] = { CB_AVS("order_id", "x") };
    cb_iwrite p = { .op = CB_IW_PUT, .key = { "ORDER#x", "LINE#y" }, .attrs = a, .n_attrs = 1 };
    T_CHECK(dw_iwrite(&r, "cbase", &p, false));
    dw_shape(NULL, r.target, cb_span_of((const char *)r.body.p, r.body.len), &other);
    T_CHECK(strstr(cb_buf_cstr(&other), "pk:S=?") != NULL);
    dw_req_free(&r);
    cb_buf_free(&first);
    cb_buf_free(&other);
}

// cb_av_same, the one value comparison (SQLite's conditions, the request's
// shared placeholder), over every kind; the name is not compared. Written to
// hold the coverage floor (docs/history/PLATFORM_SPLIT.md section 9, stage 7).
static void values_compare_by_kind_and_value(void) {
    const char *l1[] = { "a", "b" }, *l2[] = { "a", "c" }, *l3[] = { "a" };
    const uint8_t b1[] = { 1, 2 }, b2[] = { 1, 3 };
    cb_av s1 = CB_AVS("x", "v"), s2 = CB_AVS("y", "v"), s3 = CB_AVS("x", "w"), sn = CB_AVS("x", NULL), se = CB_AVS("x", "");
    T_CHECK(cb_av_same(&s1, &s2));   // another name, the same value
    T_CHECK(!cb_av_same(&s1, &s3));
    T_CHECK(cb_av_same(&sn, &se));   // NULL reads as ""
    cb_av n1 = CB_AVN("n", 5), n2 = CB_AVN("n", 5), n3 = CB_AVN("n", 6);
    T_CHECK(cb_av_same(&n1, &n2));
    T_CHECK(!cb_av_same(&n1, &n3));
    T_CHECK(!cb_av_same(&n1, &s1));   // another kind
    cb_av t1 = CB_AVBOOL("b", true), t2 = CB_AVBOOL("b", true), t3 = CB_AVBOOL("b", false);
    T_CHECK(cb_av_same(&t1, &t2));
    T_CHECK(!cb_av_same(&t1, &t3));
    cb_av y1 = CB_AVB("y", b1, 2), y2 = CB_AVB("y", b1, 2), y3 = CB_AVB("y", b2, 2), y4 = CB_AVB("y", b1, 1),
          y0 = CB_AVB("y", NULL, 0), y00 = CB_AVB("y", b2, 0);
    T_CHECK(cb_av_same(&y1, &y2));
    T_CHECK(!cb_av_same(&y1, &y3));
    T_CHECK(!cb_av_same(&y1, &y4));
    T_CHECK(cb_av_same(&y0, &y00));   // empty is empty, wherever it points
    cb_av a1 = CB_AVSL("l", l1, 2), a2 = CB_AVSL("l", l1, 2), a3 = CB_AVSL("l", l2, 2), a4 = CB_AVSL("l", l3, 1);
    T_CHECK(cb_av_same(&a1, &a2));
    T_CHECK(!cb_av_same(&a1, &a3));
    T_CHECK(!cb_av_same(&a1, &a4));
}

// THE PROOF'S CAPTURE (data safety: what `make check-dynamo` compares with
// the golden): with CBASE_DYNAMO_CAPTURE set, every request the DynamoDB store
// sends is appended to the file as its shape lines.
static char g_capture[400];

static void the_capture_records_every_request(void) {
    FILE *f = fopen(g_capture, "r");
    T_CHECK(f != NULL);
    if (!f) return;
    char line[512];
    int puts = 0, checks = 0, queries = 0;
    while (fgets(line, sizeof line, f)) {
        puts += strncmp(line, "Txn.Put ", 8) == 0;
        checks += strncmp(line, "Txn.ConditionCheck ", 19) == 0;
        queries += strncmp(line, "Query ", 6) == 0;
    }
    fclose(f);
    T_EQ_INT(puts, 1);
    T_EQ_INT(checks, 1);
    T_EQ_INT(queries, 1);
}

int main(void) {
    if (tp_tempdir(g_dir, sizeof g_dir) != 0) return 1;
    // Set before the first DynamoDB request (the store reads it once).
    snprintf(g_capture, sizeof g_capture, "%s/capture.txt", g_dir);
    setenv("CBASE_DYNAMO_CAPTURE", g_capture, 1);
    T_RUN(dynamo_txn_and_query);
    T_RUN(the_capture_records_every_request);
    T_RUN(records_and_reads);
    T_RUN(list_strings_read_back);
    T_RUN(values_compare_by_kind_and_value);
    T_RUN(shapes_ignore_what_an_id_looks_like);
    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
    if (system(cmd) != 0) return 1;
    return T_DONE();
}
