/* V315 idle operator rows and the two signal meters. Do not change the
 * modem state, SIM selection or the shared "Insert SIM" string. */
#include "access.h"

static int hidden(unsigned slot)
{
    return (slot == 1 || slot == 2) && MMI(0x228e75, unsigned, unsigned)(slot) == 0x6e18 &&
           MMI(0x168ccd, unsigned, void)() == 1;
}

static void meter(unsigned slot, int hide)
{
    /* V315 uses icons 0 and 2. Icon 1 is the battery. The stock setter
     * invalidates the status bar and the hide path also resets animation. */
    unsigned id = slot == 1 ? 0 : 2;
    const volatile u32 *state = (const volatile u32 *)(0xf00e05e8u + 0x24 * id + 0x1c);
    if ((*state & 1) == (unsigned)hide) {
        if (hide)
            MMI(0x16888d, void, unsigned)(id);
        else
            MMI(0x166d71, void, unsigned)(id);
    }
}

void sim_label(unsigned slot, u16 *row)
{
    int empty = hidden(slot);
    if (slot == 1 || slot == 2)
        meter(slot, empty);
    if (empty)
        access_clear(row, 2 * 0x3a);
    else
        MMI(0x2170e1, void, unsigned, u16 *)(slot, row);
}

void sim_icon(unsigned slot, int *primary, int *secondary)
{
    MMI(0xe3c4d, void, unsigned, int *, int *)(slot, primary, secondary);
    if (*primary == 0 || *primary == 2) {
        int empty = hidden(slot);
        meter(slot, empty);
        if (empty)
            *primary = -1; /* stock "no icon" sentinel */
    }
}
