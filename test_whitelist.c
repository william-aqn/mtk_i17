#include "whitelist.h"
#include <stdio.h>

static const wl_number trusted[] = {
    { "79000000001" }, { "442079460000" }, { "81234567890" },
    { "12345678" }, { "123456789012345" }
};

#define COUNT(a) ((unsigned)(sizeof(a) / sizeof((a)[0])))
static unsigned checks, failures;

static void check(int actual, int expected, int line, int event)
{
    ++checks;
    if (actual != expected) {
        fprintf(stderr, "Line %d, event %d: expected %d, got %d\n",
                line, event, expected, actual);
        ++failures;
    }
}

/* Run each address test for both kinds of incoming traffic. */
static void both(const wl_number *list, unsigned count, enum wl_source source,
                 const char *address, unsigned length, int expected, int line)
{
    check(wl_allow(list, count, WL_INCOMING_CALL, source, address, length),
          expected, line, WL_INCOMING_CALL);
    check(wl_allow(list, count, WL_INCOMING_SMS, source, address, length),
          expected, line, WL_INCOMING_SMS);
}

/* sizeof keeps embedded NULs in the tested address length. */
#define ADDRESS(kind, literal, expected) \
    both(trusted, COUNT(trusted), kind, literal, COUNT(literal) - 1, \
         expected, __LINE__)

static void test_addresses(void)
{
    static const char raw[] = { '1','2','3','4','5','6','7','8' };
    ADDRESS(WL_INTERNATIONAL, "+79000000001", 1);
    ADDRESS(WL_INTERNATIONAL, "79000000001", 1);
    ADDRESS(WL_RU_DOMESTIC, "89000000001", 1);
    ADDRESS(WL_RU_DOMESTIC, "79000000001", 1);
    ADDRESS(WL_RU_DOMESTIC, "89000000002", 0);
    ADDRESS(WL_RU_DOMESTIC, "9000000001", 0);
    ADDRESS(WL_RU_DOMESTIC, "+79000000001", 0);
    ADDRESS(WL_RU_DOMESTIC, "8900000000x", 0);

    ADDRESS(WL_INTERNATIONAL, "+442079460000", 1);
    ADDRESS(WL_INTERNATIONAL, "+442079460001", 0);
    ADDRESS(WL_INTERNATIONAL, "+89000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "89000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "+81234567890", 1);
    ADDRESS(WL_RU_DOMESTIC, "81234567890", 0);
    ADDRESS(WL_INTERNATIONAL, "+19000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "9000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "7900000000", 0);
    ADDRESS(WL_INTERNATIONAL, "790000000012", 0);

    ADDRESS(WL_UNAVAILABLE, "", 0);
    ADDRESS(WL_UNAVAILABLE, "79000000001", 0);
    ADDRESS(WL_ALPHANUMERIC, "Bank", 0);
    ADDRESS(WL_ALPHANUMERIC, "79000000001", 0);
    ADDRESS((enum wl_source)99, "79000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "900", 0);
    ADDRESS(WL_INTERNATIONAL, "", 0);
    ADDRESS(WL_INTERNATIONAL, "+", 0);
    ADDRESS(WL_INTERNATIONAL, "++79000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "+7 9000000001", 0);
    ADDRESS(WL_INTERNATIONAL, "79000000001\0x", 0);
    ADDRESS(WL_INTERNATIONAL, "7900000000O", 0);
    ADDRESS(WL_INTERNATIONAL, "1234567", 0);
    ADDRESS(WL_INTERNATIONAL, "12345678", 1);
    ADDRESS(WL_INTERNATIONAL, "123456789012345", 1);
    ADDRESS(WL_INTERNATIONAL, "+123456789012345", 1);
    ADDRESS(WL_INTERNATIONAL, "1234567890123456", 0);
    ADDRESS(WL_INTERNATIONAL, "+1234567890123456", 0);
    both(trusted, COUNT(trusted), WL_INTERNATIONAL, raw, COUNT(raw), 1, __LINE__);
    both(trusted, COUNT(trusted), WL_INTERNATIONAL, NULL, 11, 0, __LINE__);
    check(wl_allow(trusted, COUNT(trusted), (enum wl_event)0,
                   WL_INTERNATIONAL, "79000000001", 11), 0, __LINE__, 0);
}

static void test_lists(void)
{
    static const wl_number invalid[] = {
        { "" }, { "1234567" }, { "01234567" }, { "+79000000001" },
        { "7900000000O" },
        { { '1','2','3','4','5','6','7','8','9','0','1','2','3','4','5','6' } }
    };
    wl_number pair[2];
    unsigned i;
    check(wl_valid_list(trusted, COUNT(trusted)), 1, __LINE__, 0);
    check(wl_valid_list(NULL, 1), 0, __LINE__, 0);
    check(wl_valid_list(trusted, 0), 0, __LINE__, 0);
    both(NULL, 1, WL_INTERNATIONAL, "79000000001", 11, 0, __LINE__);
    both(trusted, 0, WL_INTERNATIONAL, "79000000001", 11, 0, __LINE__);
    /* A match at the start must not hide a corrupt later entry. */
    pair[0] = trusted[0];
    for (i = 0; i < COUNT(invalid); ++i) {
        pair[1] = invalid[i];
        check(wl_valid_list(pair, COUNT(pair)), 0, __LINE__, 0);
        both(pair, COUNT(pair), WL_INTERNATIONAL, "79000000001", 11, 0, __LINE__);
    }
}

int main(void)
{
    test_addresses();
    test_lists();
    printf("%u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
