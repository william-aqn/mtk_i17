#include "v315.h"

int wl_v315_call(const wl_number *list, unsigned count,
                 const unsigned char *ucs2, unsigned units,
                 unsigned capacity_bytes, enum wl_source source)
{
    unsigned i;
    char address[16];
    if (!ucs2 || units == 0 || units > sizeof(address) ||
        capacity_bytes < (units + 1) * 2)
        return 0;
    if (ucs2[units * 2] || ucs2[units * 2 + 1])
        return 0;
    for (i = 0; i < units; ++i) {
        /* Reject non-ASCII code units before narrowing to one byte. */
        if (ucs2[2 * i + 1] || !ucs2[2 * i] || ucs2[2 * i] > 127)
            return 0;
        address[i] = (char)ucs2[2 * i];
    }
    return wl_allow(list, count, WL_INCOMING_CALL, source, address, units);
}

int wl_v315_sms(const wl_number *list, unsigned count,
                const unsigned char *field, unsigned capacity_bytes, int ru)
{
    enum wl_source source;
    unsigned length;
    if (!field || capacity_bytes < 2)
        return 0;
    length = field[1];
    if (!length || length > 15 || length > capacity_bytes - 2)
        return 0;
    /* V315 stores the address type, digit count and unpacked digits here.
     * Only accept a known telephone numbering plan. No implicit decision
     * about local numbering for TON unknown or alphanumeric IDs. */
    if (field[0] == 0x91)
        source = WL_INTERNATIONAL;
    else if (field[0] == 0xa1 && ru && field[2] == '8')
        source = WL_RU_DOMESTIC;
    else
        return 0;
    if (field[2] == '+')
        return 0;
    return wl_allow(list, count, WL_INCOMING_SMS, source,
                    (const char *)(field + 2), length);
}
