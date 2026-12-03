/* num_parse_test.c - num_parse_f64 and num_format_f64 (num_parse.h), the one floating-point home.
 *
 *   cc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Werror -Ilib lib/num_parse_test.c -lm -o num_parse_test
 *
 * Exits 1 on any failure. */
#define NUM_PARSE_F64
#include "num_parse.h"
#include "test/check.h"

#include <float.h>
#include <locale.h>
#include <math.h>
#include <string.h>

/* One parse of a C string: true and *g_v, or false. */
static double g_v;
static bool f(const char *s)
{
    g_v = 777.0;
    return num_parse_f64(s, strlen(s), &g_v);
}

static void grammar(void)
{
    TEST("num_parse_f64: the JSON number grammar and nothing else");
    CHECK(f("0") && g_v == 0.0, "0");
    CHECK(f("-0") && g_v == 0.0 && signbit(g_v), "-0 keeps its sign");
    CHECK(f("12") && g_v == 12.0, "12");
    CHECK(f("-12.5") && g_v == -12.5, "-12.5");
    CHECK(f("1e3") && g_v == 1000.0, "1e3");
    CHECK(f("1E+3") && g_v == 1000.0, "1E+3");
    CHECK(f("25e-1") && g_v == 2.5, "25e-1");
    CHECK(f("0.5") && g_v == 0.5, "0.5");
    CHECK(f("0.1") && g_v == 0.1, "0.1 is the nearest double");
    CHECK(f("1.5e0") && g_v == 1.5, "1.5e0");
    static const char *const bad[] = {
        "", "+1", "-", "01", "-01", "00", ".5", "5.", "1.e3", "1e", "1e+", "1e-", "e3", "0x10", "0X1p3", "inf", "-inf", "Infinity", "nan", "NaN",
        " 1", "1 ", "\t1", "1\n", "1,5", "1_0", "--1", "1.2.3", "1e3e3", "١٢", "1d3", "0b1", "1f",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        g_v = 777.0;
        CHECK(!f(bad[i]), "refused");
        if (f(bad[i])) printf("    accepted: \"%s\"\n", bad[i]);
        CHECK(g_v == 777.0, "a refusal leaves *out alone");
    }
    /* The length is the text's: a NUL inside it is something after the digits, and no NUL is needed. */
    CHECK(!num_parse_f64("1\0" "2", 3, &g_v), "a NUL inside");
    CHECK(num_parse_f64("12345", 2, &g_v) && g_v == 12.0, "exactly the n bytes");
    CHECK(!num_parse_f64("1", 0, &g_v), "empty");
    CHECK(!num_parse_f64(NULL, 1, &g_v), "NULL");
}

static void range(void)
{
    TEST("num_parse_f64: the double range");
    CHECK(f("1.7976931348623157e308") && g_v == DBL_MAX, "DBL_MAX is taken");
    CHECK(f("-1.7976931348623157e308") && g_v == -DBL_MAX, "-DBL_MAX is taken");
    CHECK(!f("1.8e308"), "one past the range is refused");
    CHECK(!f("-1.8e308"), "and the negative");
    CHECK(!f("1e999"), "far past");
    CHECK(f("5e-324") && g_v == 4.9406564584124654e-324 && g_v > 0.0, "the least subnormal");
    CHECK(f("1e-400") && g_v == 0.0, "underflow is 0");
    CHECK(f("-1e-400") && g_v == 0.0 && signbit(g_v), "underflow keeps the sign");
    CHECK(f("2.2250738585072014e-308") && g_v == DBL_MIN, "the least normal");
    CHECK(f("9007199254740993") && g_v == 9007199254740992.0, "the nearest even, as strtod rounds");
    /* A number's length is bounded: 64 bytes in, 65 refused (a 65 digit zero fraction is still no JSON number this edge takes). */
    char t[80];
    memset(t, '0', sizeof t);
    t[0] = '1';
    t[1] = '.';
    CHECK(num_parse_f64(t, 64, &g_v) && g_v == 1.0, "64 bytes");
    CHECK(!num_parse_f64(t, 65, &g_v), "65 bytes");
    CHECK(!num_parse_f64(t, sizeof t, &g_v), "80 bytes");
}

static void round_trip(void)
{
    TEST("num_format_f64: the shortest text that reads back, and what it refuses");
    static const double table[] = {
        0.0, -0.0, 1.0, -1.0, 0.1, 0.2, 0.3, 1.0 / 3.0, 2.0 / 3.0, 1e21, 1e-7, 123456789012345680.0, 5e-324, DBL_MIN, DBL_MAX, -DBL_MAX,
        DBL_EPSILON, 1.0 + DBL_EPSILON, 9007199254740993.0, 4503599627370497.5, 0.1 + 0.2, 1e22, 1e23, 3.141592653589793, 2.718281828459045,
        1.7976931348623157e308, 100.0, 1e15, 1e16, 1e17, 123456.789e3,
    };
    char buf[40];
    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++) {
        bool ok = num_format_f64(table[i], buf, sizeof buf);
        CHECK(ok, "a finite double is written");
        double back = 555.0;
        CHECK(ok && num_parse_f64(buf, strlen(buf), &back) && memcmp(&back, &table[i], sizeof back) == 0, "reads back the same bits");
        if (!(ok && back == table[i])) printf("    %.17g -> \"%s\"\n", table[i], buf);
        CHECK(strchr(buf, ',') == NULL, "no comma");
    }
    /* The shortest of 15, 16 and 17 digits: 0.1 is 15 digits' "0.1", 0.1+0.2 needs 17. */
    CHECK(num_format_f64(0.1, buf, sizeof buf) && strcmp(buf, "0.1") == 0, "0.1");
    CHECK(num_format_f64(0.1 + 0.2, buf, sizeof buf) && strcmp(buf, "0.30000000000000004") == 0, "0.30000000000000004");
    CHECK(num_format_f64(-0.0, buf, sizeof buf) && strcmp(buf, "-0") == 0, "-0");
    CHECK(num_format_f64(1e21, buf, sizeof buf) && strcmp(buf, "1e+21") == 0, "1e+21");
    CHECK(num_format_f64(5e-324, buf, sizeof buf) && strcmp(buf, "4.94065645841247e-324") == 0, "5e-324 in 15 digits");
    /* The caller decides what NaN and infinity are written as: this refuses them and touches nothing. */
    strcpy(buf, "keep");
    CHECK(!num_format_f64(NAN, buf, sizeof buf), "NaN");
    CHECK(!num_format_f64(INFINITY, buf, sizeof buf), "inf");
    CHECK(!num_format_f64(-INFINITY, buf, sizeof buf), "-inf");
    CHECK(strcmp(buf, "keep") == 0, "a refusal leaves buf alone");
    /* A buffer too small is refused, never cut (a cut number reads back as another). */
    char small[8];
    CHECK(!num_format_f64(0.30000000000000004, small, sizeof small), "too small");
    CHECK(!num_format_f64(1.0, small, 0), "no room at all");
    CHECK(!num_format_f64(1.0, NULL, 10), "NULL");
}

static void locale_free(void)
{
    TEST("num_parse_f64 and num_format_f64 do not follow LC_NUMERIC");
    const char *names[] = { "de_DE.UTF-8", "de_DE.utf8", "de_DE", "fr_FR.UTF-8", "fr_FR.utf8" };
    const char *got = NULL;
    for (size_t i = 0; i < sizeof names / sizeof names[0] && !got; i++) got = setlocale(LC_NUMERIC, names[i]);
    if (!got) {
        printf("    skipped: no de_DE or fr_FR locale is installed here\n");
        return;
    }
    const struct lconv *lc = localeconv();
    if (strcmp(lc->decimal_point, ".") == 0) {
        printf("    skipped: %s uses '.' as its decimal point\n", got);
        setlocale(LC_NUMERIC, "C");
        return;
    }
    char buf[40];
    CHECK(num_format_f64(1.5, buf, sizeof buf) && strcmp(buf, "1.5") == 0, "1.5 under a comma locale");
    CHECK(num_format_f64(-0.30000000000000004, buf, sizeof buf) && strcmp(buf, "-0.30000000000000004") == 0, "17 digits under a comma locale");
    CHECK(num_format_f64(1e21, buf, sizeof buf) && strcmp(buf, "1e+21") == 0, "an exponent under a comma locale");
    CHECK(f("1.5") && g_v == 1.5, "1.5 is read under a comma locale");
    CHECK(!f("1,5"), "1,5 is refused under a comma locale");
    CHECK(f("0.1") && g_v == 0.1, "0.1");
    setlocale(LC_NUMERIC, "C");
}

int main(void)
{
    grammar();
    range();
    round_trip();
    locale_free();
    return report("num_parse_f64");
}
