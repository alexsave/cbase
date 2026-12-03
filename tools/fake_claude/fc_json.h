/* fc_json: the strict JSON reader of fake_claude, and a string quoter for the requests it writes.
 * JSON is the wire format of OAuth and MCP, the one thing a connector reads, so it appears here and
 * nowhere in core (tools/ is outside the JSON gate; tools/fake_stripe/README.md says why).
 * Strict means: one value and nothing after it, no duplicate key in an object, no control byte or
 * invalid UTF-8 in a string, no NUL (a C string could not hold it), numbers in JSON's grammar, and a
 * depth of at most 32. Nothing here is shared with fake_stripe, so neither tool leans on the other. */
#ifndef FC_JSON_H
#define FC_JSON_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { FCJ_NULL, FCJ_BOOL, FCJ_NUM, FCJ_STR, FCJ_ARR, FCJ_OBJ } fcj_kind;
typedef struct fcj fcj;

/* The value of s[0..n), or NULL with a sentence in err. Free it with fcj_free. */
fcj *fcj_parse(const char *s, size_t n, char *err, size_t err_cap);
void fcj_free(fcj *v);

fcj_kind fcj_kind_of(const fcj *v);                       /* FCJ_NULL for NULL */
const fcj *fcj_get(const fcj *obj, const char *key);      /* NULL when obj is not an object or has no key */
const char *fcj_str(const fcj *v);                        /* the string, or NULL when v is not a string */
bool fcj_int(const fcj *v, int64_t *out);                 /* a number written as an integer in range */
bool fcj_bool(const fcj *v, bool *out);
size_t fcj_len(const fcj *v);                             /* members of an array or object, else 0 */
const fcj *fcj_at(const fcj *arr, size_t i);              /* element i of an array, else NULL */
/* obj.key as a string (NULL when absent or not a string). */
const char *fcj_get_str(const fcj *obj, const char *key);
/* Does the array hold the string s? */
bool fcj_has_str(const fcj *arr, const char *s);

/* Writes s as a JSON string, quotes included, into out; returns the length it needs (like snprintf),
 * so a result >= cap means it did not fit. Bytes below 0x20 and the quote and backslash are escaped. */
size_t fcj_quote(char *out, size_t cap, const char *s);

#endif
