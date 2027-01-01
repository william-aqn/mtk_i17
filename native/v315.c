/* Two original call routes and the ordinary SMS-DELIVER path only. */
#include "access.h"

int v315_block(unsigned units, const u8 *wide, unsigned slot, const u8 *event, unsigned update)
{
    /* A rejection by the stock blacklist always wins. */
    int stock = MMI(0x252479, int, unsigned, const u8 *, unsigned)(units, wide, slot);
    if (stock)
        return stock;
    const u8 *origin = 0;
    if (event && update) {
        const u8 *cache = *(const u8 *volatile *)0xF017169Cu;
        if (cache && !(cache[0x46d] & 0x60))
            origin = event + 0xd0;
    } else if (event && !(event[0xab] && (event[0xac] & 0x60))) {
        origin = event + 5;
    }
    return access_voice(origin, wide, units);
}
