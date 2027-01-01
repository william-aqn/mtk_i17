#include "whitelist.h"

static int digits_only(const char *s, unsigned length)
{
    unsigned i;
    for (i = 0; i < length; ++i) {
        if (s[i] < '0' || s[i] > '9')
            return 0;
    }
    return 1;
}

int wl_valid_list(const wl_number *list, unsigned count)
{
    unsigned i, length;
    if (!list || !count)
        return 0;
    for (i = 0; i < count; ++i) {
        const char *s = list[i].digits;
        length = 0;
        while (length < sizeof(list[i].digits) && s[length])
            ++length;
        if (length < 8 || length > 15 || s[0] == '0' ||
            !digits_only(s, length))
            return 0;
    }
    return 1;
}

int wl_allow(const wl_number *list, unsigned count, enum wl_event event,
             enum wl_source source, const char *address, unsigned length)
{
    unsigned i, j;
    char first;
    if ((event != WL_INCOMING_CALL && event != WL_INCOMING_SMS) ||
        !address || length == 0 || length > 16)
        return 0;

    if (source == WL_INTERNATIONAL) {
        if (address[0] == '+') {
            ++address;
            --length;
        }
        if (length < 8 || length > 15 || address[0] == '0')
            return 0;
        first = address[0];
    } else if (source == WL_RU_DOMESTIC) {
        /* Don't confuse an international number beginning with 8 with
         * a Russian domestic trunk prefix. No suffix-only matches. */
        if (length != 11 || (address[0] != '8' && address[0] != '7'))
            return 0;
        first = '7';
    } else {
        return 0;
    }

    if (!digits_only(address, length) || !wl_valid_list(list, count))
        return 0;
    for (i = 0; i < count; ++i) {
        const char *entry = list[i].digits;
        if (entry[0] != first)
            continue;
        for (j = 1; j < length && address[j] == entry[j]; ++j) {
            /* Match every digit. A shorter entry stops at its terminator. */
        }
        if (j == length && entry[j] == '\0')
            return 1;
    }
    return 0;
}
