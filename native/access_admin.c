/* V315 MMI SMS auto-reply. Explicitly enabled per list, with an ordinary
 * incoming message, visible local feedback and no network location service. */
#include "access.h"
#include <stddef.h>

#define T(ru, en) (english ? u##en : u##ru)
#define POP(text) MMI(0x16f1b1, void, const u16 *, unsigned, unsigned, unsigned)(text, 3, 5, 0)
#define MINUTES_BETWEEN_REPLIES 5u

/* TP-SCTS is set by the SMS centre, in swapped semi-octets. This is a
 * duplicate/cost guard, never a proof of the sender's identity. */
static u32 stamp(const u8 *p)
{
    u8 t[7];
    for (unsigned i = 0; i < 7; i++) {
        unsigned high = p[i] >> 4, low = p[i] & (i == 6 ? 7 : 15);
        if (high > 9 || low > 9)
            return 0;
        t[i] = (u8)(10 * low + high);
    }
    static const u8 lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    unsigned year = t[0], month = t[1];
    if (year < 20 || month < 1 || month > 12 || !t[2] || t[3] >= 24 || t[4] >= 60 || t[5] >= 60 ||
        t[6] > 56)
        return 0;
    u32 days = year * 365 + ((year + 3) >> 2);
    for (unsigned m = 1; m <= month; m++) {
        unsigned max = lengths[m - 1] + (m == 2 && !(year & 3));
        if (m < month)
            days += max;
        else if (t[2] > max)
            return 0;
    }
    int zone = (int)t[6] * 15;
    return ((days + t[2]) * 24 + t[3]) * 60 + t[4] + ((p[6] & 8) ? zone : -zone);
}

static int command(const u8 *p)
{
    /* Literal single-part UCS2 text only. No binary, flash, reports,
     * UDH/ports/concatenation, reply path or user-specified destination. */
    if (p[0x39] != 8 || p[0x59] & 0xc3 || p[0x5c] || p[0x5d] || p[0x62] != 4 || p[0x63] != 2 ||
        p[0xdc] != 20 || p[0xdd] || p[0xb1] != 0x91)
        return 0;
    for (unsigned i = 0; i < 10; i++) {
        unsigned hi = p[0xde + 2 * i], lo = p[0xdf + 2 * i];
        if (lo >= 0x10 && lo <= 0x2f)
            lo += 0x20;
        if (hi != 4 || lo != (u"координаты"[i] & 255))
            return 0;
    }
    return 1;
}

struct reply {
    u16 text[71];
    u8 english, point;
};
struct completion {
    u8 success, kind;
    u16 error;
    void *info;
    struct reply *user;
};
_Static_assert(offsetof(struct completion, user) == 8, "V315 SMS completion");

static void release(struct reply *r)
{
    access_clear(r, sizeof(*r));
    ROM(0x45d31, void, void *, unsigned, unsigned)(r, 0, 0);
}

static void done(void *ctx)
{
    const struct completion *event = ctx;
    struct reply *r = event->user;
    if (!r)
        return;
    int english = r->english, point = r->point;
    release(r);
    if (!event->success)
        POP(T("Ошибка автоответа SMS", "SMS auto-reply failed"));
    else if (point)
        POP(T("Район отправлен по SMS", "GSM area sent by SMS"));
    else
        POP(T("Ответ SMS без координат", "SMS sent without location"));
}

/* Use the stock asynchronous single-recipient sender with normal UI
 * notifications. UI+14D276 stores a pointer. Its text must outlive the
 * SMS-DELIVER buffer and our stack. UI+11CEEE owns the sender handle. */
static void respond(const u16 *to, unsigned sim, int english)
{
    struct reply *r = ROM(0x45d3f, struct reply *, unsigned, unsigned, unsigned)(sizeof(*r), 0, 0);
    if (!r)
        return;
    r->english = (u8)english;
    r->point = (u8)admin_reply(r->text, english, sim - 0x101);
    unsigned n = 0;
    while (n <= 70 && r->text[n])
        n++;
    if (!n || n > 70) {
        release(r);
        return;
    }
    struct handle *h = MMI(0x22ea59, struct handle *, void)();
    if (!h) {
        release(r);
        return;
    }
    if (!MMI(0x14c9c1, int, struct handle *, const u16 *)(h, to)) {
        MMI(0x22b949, void, struct handle *)(h);
        release(r);
        return;
    }
    MMI(0x14d2b1, void, struct handle *, unsigned)(h, 8);
    MMI(0x14d277, void, struct handle *, u16 *, unsigned)(h, r->text, n * 2);
    MMI(0x22eb6f, void, struct handle *, unsigned)(h, 2);
    MMI(0x14c995, void, struct handle *, unsigned)(h, 0);
    MMI(0x14d297, void, struct handle *, unsigned)(h, sim);
    POP(r->point ? T("Автоответ SMS с районом", "Sending area by SMS")
                 : T("Автоответ SMS без точки", "Sending SMS without area"));
    access_send_sms(h, done, r);
}

static void admin_command(const u8 *p, unsigned sim)
{
    if ((sim != 0x101 && sim != 0x102) || !command(p))
        return;
    struct preferences s;
    struct phone_key k;
    unsigned n = p[0xb2];
    if (!access_number(&k, (const char *)(p + 0xb3), n, 0) || p[0xb3 + n] ||
        admin_load(&s) != NORMAL || s.mode != SELECTED)
        return;
    int index = access_index(&s, &k);
    if (index < 0)
        return;
    /* Always reconstruct the full international destination from the
     * saved number. Never use text in a message as the reply address. */
    char digits[16];
    int count = access_decode(&s.entries[index], digits);
    if (!count || count != (int)n)
        return;
    u16 dest[22];
    access_clear(dest, sizeof(dest));
    dest[0] = '+';
    for (int i = 0; i < count; i++)
        dest[i + 1] = (u16)digits[i];
    if (MMI(0x252479, int, unsigned, const u16 *, unsigned)(n + 1, dest, sim - 0x101))
        return;
    u32 now = stamp(p + 0x3a);
    u32 old = s.russian | ((u32)s.reserved[0] << 8) | ((u32)s.reserved[1] << 16) |
              ((u32)s.reserved[2] << 24);
    if (!now || now <= old || now - old < MINUTES_BETWEEN_REPLIES)
        return;
    /* The admin file uses bytes 12..15 for one UTC minute, shared across
     * SIMs and administrators. No message text, fix or cell ID is stored. */
    s.russian = (u8)now;
    for (unsigned i = 0; i < 3; i++)
        s.reserved[i] = (u8)(now >> (8 * (i + 1)));
    if (!admin_save(&s, 0))
        return;
    const u16 *label = MMI(0x12c2f0, const u16 *, unsigned)(0x912b);
    respond(dest, sim, label && *label == 'W');
}

/* MAX setup accepts a single plain message. It does not depend on the
 * coordinates auto-reply switch and can never send an SMS. */
static int bot_command(const u8 *p, unsigned sim)
{
    if ((sim != 0x101 && sim != 0x102) || (p[0x59] & 0xc3) || p[0x5c] || p[0x5d] || p[0x62] != 4 ||
        p[0xdd] || p[0xdc] < 22)
        return 0;
    unsigned step = p[0x39] == 8 ? 2 : 1;
    if ((step == 1 && (p[0x39] || p[0x63])) || (step == 2 && (p[0x63] != 2 || p[0xdc] < 44)))
        return 0;
    for (unsigned i = 0; i < 4; i++)
        if (p[0xdd + (i + 1) * step] != "MAX "[i])
            return 0;
    struct preferences s;
    struct phone_key k;
    unsigned n = p[0xb2];
    int ok = p[0xb1] == 0x91 && access_number(&k, (const char *)(p + 0xb3), n, 0) && !p[0xb3 + n] &&
             admin_load(&s) == NORMAL && access_index(&s, &k) >= 0;
    if (ok) {
        u16 dest[17];
        dest[0] = '+';
        for (unsigned i = 0; i <= n; i++)
            dest[i + 1] = p[0xb3 + i];
        ok = !MMI(0x252479, int, unsigned, const u16 *, unsigned)(n + 1, dest, sim - 0x101);
    }
    return ((int (*)(const u8 *, unsigned))0x100dab11u)(p, ok);
}

int v315_quiet(const u8 *decoded, unsigned sim)
{
    unsigned pid = decoded[0x38], cls = decoded[0x62];
    if (pid == 0x40)
        return 1;
    if (pid || decoded[0x58] || (cls != 0 && cls != 1 && cls != 4))
        return 0;
    if (access_sms(decoded + 0xb1))
        return 1;
    if (bot_command(decoded, sim))
        return 1;
    admin_command(decoded, sim);
    return 0;
}
