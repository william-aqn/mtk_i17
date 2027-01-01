/* Local civil time only. The profile belongs to the scheduler only while
 * it is still the silent one we selected. No SIM, SMS or alarm changes. */
#include "quiet.h"

struct state {
    u32 magic, revision;
    struct hours hours;
    u8 prior, reserved;
    u32 session, check;
};
struct date {
    u16 year;
    u8 month, day, hour, minute, second, weekday;
};
_Static_assert(sizeof(struct state) == 24, "Quiet-hours record");
static const u16 path[2][16] = {u"Z:\\@I17Q0.DAT", u"Z:\\@I17Q1.DAT"};
#define TAG 0x31514831u
#define ACTIVE 2
#define PROFILE() MMI(0x15a265, unsigned, void)()

static int ok(const struct hours *h)
{
    return h->enabled <= 1 && h->days > 0 && h->days < 128 && h->from.hour < 24 &&
           h->from.minute < 60 && h->to.hour < 24 && h->to.minute < 60 &&
           (h->from.hour != h->to.hour || h->from.minute != h->to.minute);
}

static int read_slot(unsigned i, struct state *s)
{
    int fd = ROM(0x43911, int, const u16 *, unsigned)(path[i], 0x100);
    if (fd < 0)
        return fd == -9 ? INITIAL : UNREADABLE;
    u32 len = 0, n = 0;
    int rc = UNREADABLE;
    if (ROM(0x40b19, int, int, u32 *)(fd, &len) >= 0) {
        if (len != sizeof(*s))
            rc = DAMAGED;
        else if (ROM(0x41eb7, int, int, void *, unsigned, u32 *)(fd, s, len, &n) >= 0 && n == len)
            rc = s->magic == TAG && s->revision && (s->revision & 1) == i && !s->reserved &&
                         ok(&s->hours) && s->prior <= 4 && s->prior != ACTIVE &&
                         (!s->prior || s->session) && s->check == access_sum(s, sizeof(*s) - 4)
                     ? NORMAL
                     : DAMAGED;
    }
    return ROM(0x4391b, int, int)(fd) < 0 ? UNREADABLE : rc;
}

static int load(struct state *s)
{
    struct state other;
    int a = read_slot(0, s), b = read_slot(1, &other);
    if (a == UNREADABLE || b == UNREADABLE)
        return 0;
    if (a == INITIAL && b == INITIAL) {
        access_clear(s, sizeof(*s));
        s->magic = TAG;
        s->hours.from.hour = 8;
        s->hours.to.hour = 15;
        s->hours.days = 31;
        return 1;
    }
    if (b == NORMAL && (a != NORMAL || other.revision > s->revision)) {
        *s = other;
        return 1;
    }
    return a == NORMAL;
}

static int store(struct state *s)
{
    if (!ok(&s->hours) || s->revision == 0xffffffffu)
        return 0;
    unsigned i = ++s->revision & 1;
    s->check = access_sum(s, sizeof(*s) - 4);
    int fd = ROM(0x43911, int, const u16 *, unsigned)(path[i], 0x20000);
    if (fd < 0)
        return 0;
    u32 n = 0;
    int wrote = ROM(0x3f1a9, int, int, const void *, unsigned, u32 *)(fd, s, sizeof(*s), &n);
    struct state read;
    return ROM(0x4391b, int, int)(fd) >= 0 && wrote >= 0 && n == sizeof(*s) &&
           read_slot(i, &read) == NORMAL && read.revision == s->revision && read.check == s->check;
}

/* Return 0 for outside, -1 for an invalid clock, or the local date on
 * which the interval started. Overnight intervals belong to the start day. */
static int window(const struct hours *h)
{
    if (!h->enabled)
        return 0;
    struct date d;
    MMI(0x163749, void, struct date *)(&d);
    static const u8 lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    unsigned y = d.year - 2000;
    if (y > 99 || !d.month || d.month > 12 || !d.day || d.hour > 23 || d.minute > 59 ||
        d.weekday > 6)
        return -1;
    unsigned date = 1 + y * 365 + ((y + 3) >> 2) + d.day;
    for (unsigned m = 1; m <= d.month; m++) {
        unsigned last = lengths[m - 1] + (m == 2 && !(y & 3));
        if (m == d.month) {
            if (d.day > last)
                return -1;
        } else
            date += last;
    }
    unsigned day = d.weekday ? d.weekday - 1 : 6; /* V315 Sunday=0 */
    unsigned from = h->from.hour * 60 + h->from.minute, to = h->to.hour * 60 + h->to.minute;
    unsigned now = d.hour * 60 + d.minute;
    if (from < to) {
        if (now < from || now >= to)
            return 0;
    } else if (now < to) {
        --date;
        day = day ? day - 1 : 6;
    } else if (now < from)
        return 0;
    return h->days & (1u << day) ? (int)date : 0;
}

static int apply(unsigned id)
{
    /* The second argument disables the native activation popup. */
    MMI(0x11d015, void, unsigned, unsigned)(id, 0);
    return PROFILE() == id;
}

static int reconcile(struct state *s)
{
    int slot = window(&s->hours);
    if (slot < 0)
        return 0;
    if (!slot && !s->session)
        return 1;
    unsigned current = PROFILE();
    if (current < 1 || current > 4)
        return 0;
    if ((unsigned)slot == s->session) {
        if (!s->prior || current == ACTIVE)
            return 1;
        s->prior = 0; /* manual override; leave the user in control */
        return store(s);
    }
    if (!slot) {
        if (s->prior && current == ACTIVE && !apply(s->prior))
            return 0;
        s->prior = 0;
        s->session = 0;
        return store(s);
    }
    s->session = (u32)slot;
    if (current == ACTIVE)
        return store(s);
    /* Commit the return profile before muting, including across a reboot. */
    s->prior = (u8)current;
    if (!store(s))
        return 0;
    if (apply(ACTIVE))
        return 1;
    s->session = s->prior = 0;
    store(s);
    return 0;
}

void quiet_tick(void)
{
    struct state s;
    if (load(&s))
        reconcile(&s);
}

int quiet_load(struct hours *out)
{
    struct state s;
    if (!load(&s))
        return 0;
    *out = s.hours;
    return 1;
}

int quiet_commit(const struct hours *h)
{
    struct state s;
    if (!ok(h) || !load(&s))
        return 0;
    s.hours = *h;
    if (!store(&s))
        return 0;
    return reconcile(&s) ? 1 : 2;
}
