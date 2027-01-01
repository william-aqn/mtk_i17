/* V315 MMI. Check a call before it owns any resources. Check each SMS
 * after the editor has copied its final destination, before queuing it. */
#include <stddef.h>
#include "access.h"

struct dial {
    u16 mask, padding;
    const u16 *number;
};

struct message {
    u8 header[0x30];
    u16 to[22];
    u8 pad[4];
    u32 fields;
    u8 options[0x5c];
    void (*callback)(void *);
    void *user;
};
struct handle {
    u8 type, padding[3];
    struct message *body;
};
_Static_assert(offsetof(struct message, fields) == 0x60, "V315 SMS flags");
_Static_assert(offsetof(struct message, callback) == 0xc0, "V315 SMS callback");
_Static_assert(sizeof(struct message) == 0xc8, "V315 SMS body");

static int sos_sms(const u16 *p) { return p && p[0] == '1' && p[1] == '1' && p[2] == '2' && !p[3]; }

static int emergency(const u16 *number)
{
    if (!number || !number[0])
        return 0;
    unsigned n = 0;
    while (n <= 40 && number[n])
        ++n;
    if (n > 40)
        return 0;
    /* In particular these exact numbers never depend on the phonebook,
     * SIM state or the settings files. No prefix or suffix match. */
    const u16 *p = number + (number[0] == '+');
    if (n == (p == number ? 3u : 4u) &&
        (sos_sms(p) || (p[0] == '9' && p[1] == '1' && p[2] == '1') ||
         (p[0] == '1' && p[1] == '0' && p[2] >= '1' && p[2] <= '4')))
        return 1;
    /* Same UCS2 input and both-SIM selector as UI+243cfa, including
     * emergency entries supplied by the SIM. Keep the unmodified dialer. */
    return MMI(0x16dc09, int, const u16 *, unsigned, unsigned, unsigned, void *, void *,
               void *)(number, n, 1, 4, 0, 0, 0) != 0;
}

static int denied(const u16 *number, unsigned capacity)
{
    struct preferences s;
    struct phone_key k;
    /* Never impose a new outgoing lock without an explicit, saved opt-in. */
    if (access_load(&s) < 0 || s.mode == ANY || !s.outgoing)
        return 0;
    return !access_wide(&k, number, capacity) || !access_matches(&s, &k);
}

int access_call_denied(const struct dial *request)
{
    if (!request || emergency(request->number) || !denied(request->number, 41))
        return 0;
    const u16 *label = MMI(0x12c2f0, const u16 *, unsigned)(0x912b);
    MMI(0x16f1b1, void, const u16 *, unsigned, unsigned, unsigned)
    (label && *label == 'W' ? u"Call restricted" : u"Вызов запрещён", 3, 5, 0);
    return 1;
}

void access_send_sms(struct handle *h, void (*callback)(void *), void *user)
{
    /* Only the editor calls this entry. Service traffic and saves have
     * different callers. Do not reinterpret a different handle type. */
    if (h && h->type == 1 && h->body) {
        struct message *b = h->body;
        const u16 *to = (b->fields & 1) ? b->to : 0;
        if (!sos_sms(to) && denied(to, 22)) {
            b->callback = callback;
            b->user = user;
            /* The stock invalid-destination completion releases the
             * sender, reports failure and advances the recipient loop. */
            MMI(0x11ceef, void, struct handle *, unsigned, unsigned)(h, 0, 0x15c);
            return;
        }
    }
    MMI(0x22eb05, void, struct handle *, void (*)(void *), void *)(h, callback, user);
}
