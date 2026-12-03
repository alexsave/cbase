/* num_parse.h - the one strict decimal integer parser, kept once.
 *
 * Every integer read from text that someone else wrote (a setting, a port, a
 * query parameter, a cursor, a header, an import's cell) goes through
 * num_parse_i64. Header only and freestanding (stdint.h, stdbool.h,
 * stddef.h, no libc), so a wasm kernel can take it with nothing added to a
 * build list, the same way as rng.h.
 *
 * WHAT IT ACCEPTS is exactly
 *
 *     -?[0-9]+
 *
 * with the '-' allowed only when lo < 0, and the value in lo..hi (lo > hi is
 * an empty range: nothing is in it). No whitespace, no '+', no empty string,
 * nothing after the digits (a NUL inside the given length is something after
 * the digits). Overflow is seen digit by digit, never by clamping. Leading
 * zeros are taken ("007" is 7, "-0" is 0): the base is always 10, so a zero
 * changes no value and a zero-padded field reads the same as a bare one.
 *
 * WHY NOT THE C LIBRARY. strtol and its kin take a leading blank and a '+',
 * strtoull wraps "-1" to 2^64 - 1, and a caller that ignores the end pointer
 * takes anything after the digits; atoi and atol take all of that and cannot
 * report an error at all. cbase's test/unit_num_gate.c refuses them under
 * cbase/src.
 *
 * WHAT IS NOT HERE, ON PURPOSE: atoi and atol. They are the C library's, and
 * a C library is the final program's (a wasm module supplies its own, with
 * the same lenient rules: a blank, a '+', wrap on overflow, because a kernel
 * compiled for wasm and natively must behave the same). They stay lenient;
 * code that reads untrusted text calls this file instead.
 *
 * The test is cbase's test/unit_num.c, and fuzz/fz_num.c holds it against a
 * model that accumulates in __int128.
 *
 * THE FLOATING-POINT PAIR (num_parse_f64, num_format_f64) is the one home of
 * the C library's floating parsers and of "%g" for a number written out:
 * cbase's test/unit_num_gate.c refuses strtod, strtof and strtold in every
 * other file. They need libc (stdlib.h, locale.h, stdio.h, a POSIX 2008
 * C-locale object), so they are there only for a file that asks:
 *
 *     #define NUM_PARSE_F64
 *     #include "num_parse.h"
 *
 * A freestanding includer (a wasm kernel) never defines it and sees nothing
 * more than the integer parser. Their test is lib/num_parse_test.c. */
#ifndef SHARED_NUM_PARSE_H
#define SHARED_NUM_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The n bytes at s (not NUL-terminated in general). On success *out is the
 * value and the answer is true; on failure *out is untouched. */
static inline bool num_parse_i64(const char *s, size_t n, int64_t lo, int64_t hi, int64_t *out)
{
    if (!s || n == 0) return false;   /* an empty range (lo > hi) refuses at the range check */
    size_t i = 0;
    bool neg = false;
    if (s[0] == '-') {
        if (lo >= 0) return false;
        neg = true;
        i = 1;
    }
    if (i == n) return false;   /* "" or a lone '-' */
    /* The magnitude, bounded by what the sign can hold: INT64_MAX, or one
     * more for a negative value (INT64_MIN's magnitude). */
    const uint64_t limit = neg ? (uint64_t)INT64_MAX + 1u : (uint64_t)INT64_MAX;
    uint64_t mag = 0;
    for (; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return false;
        uint64_t d = (uint64_t)(c - '0');
        if (mag > (limit - d) / 10u) return false;   /* mag * 10 + d would pass the limit */
        mag = mag * 10u + d;
    }
    int64_t v;
    if (!neg) v = (int64_t)mag;
    else if (mag == (uint64_t)INT64_MAX + 1u) v = INT64_MIN;
    else v = -(int64_t)mag;
    if (v < lo || v > hi) return false;
    *out = v;
    return true;
}

/* The same over a C string (NULL is refused). */
static inline bool num_parse_i64_cstr(const char *s, int64_t lo, int64_t hi, int64_t *out)
{
    if (!s) return false;
    size_t n = 0;
    while (s[n]) n++;
    return num_parse_i64(s, n, lo, hi, out);
}

#ifdef NUM_PARSE_F64

#include <locale.h>
#if defined(__APPLE__)
#include <xlocale.h>   /* strtod_l: macOS declares it here, glibc in stdlib.h */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The longest JSON number text num_parse_f64 takes, in bytes. A double needs
 * 17 significant digits to be told from its neighbours; the rest of 64 is the
 * sign, the point and an exponent, and a longer text is refused. */
#define NUM_F64_TEXT_MAX 64

/* The "C" locale, made once and kept: strtod_l with it reads '.' whatever
 * LC_NUMERIC the program (or a library it links) has set, and setlocale is
 * never called here, so no other thread's locale moves. Racing threads each
 * make one and the compare-and-swap keeps the first; the loser frees its own. */
static inline locale_t num_c_locale(void)
{
    static locale_t loc;
    locale_t l = __atomic_load_n(&loc, __ATOMIC_ACQUIRE);
    if (l) return l;
    l = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    if (!l) return (locale_t)0;
    locale_t none = (locale_t)0;
    if (!__atomic_compare_exchange_n(&loc, &none, l, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        freelocale(l);
        l = none;
    }
    return l;
}

/* The n bytes at s as a double: exactly a JSON number,
 *
 *     -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)?
 *
 * (no '+', no hex, no inf or nan, no blank, no empty string, no NUL), at most
 * NUM_F64_TEXT_MAX bytes. A value past the double range is refused; underflow
 * to 0 or to a subnormal is taken, with its sign. On failure *out is untouched.
 *
 * The grammar is checked here, byte by byte, and the value is strtod_l's with
 * the C locale: strtod alone would take what this refuses (hex, "inf", a
 * leading blank) and read the point by the program's locale. The conversion
 * itself is the library's because getting the nearest double exactly right
 * for every digit string is what it is for; a hand-written converter is a
 * second place to be wrong. */
static inline bool num_parse_f64(const char *s, size_t n, double *out)
{
    if (!s || n == 0 || n > NUM_F64_TEXT_MAX) return false;
    size_t i = 0;
    if (s[i] == '-') i++;
    if (i == n) return false;
    if (s[i] == '0') {
        i++;
    } else if (s[i] >= '1' && s[i] <= '9') {
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
    } else {
        return false;
    }
    if (i < n && s[i] == '.') {
        size_t at = ++i;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
        if (i == at) return false;
    }
    if (i < n && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < n && (s[i] == '+' || s[i] == '-')) i++;
        size_t at = i;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
        if (i == at) return false;
    }
    if (i != n) return false;
    locale_t loc = num_c_locale();
    if (!loc) return false;
    char t[NUM_F64_TEXT_MAX + 1];
    memcpy(t, s, n);
    t[n] = 0;
    char *end = NULL;
    double d = strtod_l(t, &end, loc);
    if (end != t + n) return false;
    if (d > 1.7976931348623157e308 || d < -1.7976931348623157e308) return false;   /* overflow made it infinity */
    *out = d;
    return true;
}

/* A finite double as the shortest of 15, 16 and 17 significant digits that
 * num_parse_f64 reads back as the same value, in buf (cap bytes with the NUL;
 * 32 always suffice). The text is a JSON number ("-0" for negative zero,
 * "1e+21" for a large one). false, with buf untouched, for NaN or infinity
 * (the caller decides what those are written as: null in JSON) and for a
 * buffer too small.
 *
 * snprintf writes the program's decimal separator, so the separator (whatever
 * bytes it is, ',' or a multibyte one) is put back to '.' in snprintf's text,
 * and only then is the read-back check made, which is locale-free. */
static inline bool num_format_f64(double v, char *buf, size_t cap)
{
    if (!buf || cap == 0 || v != v || v > 1.7976931348623157e308 || v < -1.7976931348623157e308) return false;
    char t[48];
    for (int prec = 15; prec <= 17; prec++) {
        int k = snprintf(t, sizeof t, "%.*g", prec, v);
        if (k <= 0 || (size_t)k >= sizeof t) return false;
        size_t at = (t[0] == '-') ? 1u : 0u;
        while (t[at] >= '0' && t[at] <= '9') at++;
        if (t[at] && t[at] != 'e' && t[at] != 'E') {   /* the separator: up to the next digit */
            size_t e = at;
            while (t[e] && !(t[e] >= '0' && t[e] <= '9')) e++;
            t[at] = '.';
            memmove(t + at + 1, t + e, strlen(t + e) + 1);
        }
        double back;
        if (num_parse_f64(t, strlen(t), &back) && (back == v || prec == 17)) {
            size_t n = strlen(t);
            if (n + 1 > cap) return false;
            memcpy(buf, t, n + 1);
            return true;
        }
    }
    return false;
}

#endif /* NUM_PARSE_F64 */

#endif
