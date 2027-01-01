/* Settings files on the V315 internal drive. No raw NVRAM addresses,
 * no card required. The previously committed file survives a failed write. */
#include "access.h"

#define MAGIC 0x574c3137u
#define ADMIN_MAGIC 0x41443137u
#define FS_MISSING (-9)
#define FS_READ_ONLY 0x100
#define FS_REPLACE 0x20000
#define FS_OPEN ROM(0x43911, int, const u16 *, unsigned)
#define FS_CLOSE ROM(0x4391b, int, int)
#define FS_SIZE ROM(0x40b19, int, int, unsigned *)
#define FS_READ ROM(0x41eb7, int, int, void *, unsigned, unsigned *)
#define FS_WRITE ROM(0x3f1a9, int, int, const void *, unsigned, unsigned *)

_Static_assert(sizeof(struct preferences) == 180, "V315 on-device format");
static const u16 names[4][16] = {u"Z:\\@I17W0.DAT", u"Z:\\@I17W1.DAT", u"Z:\\@I17A0.DAT",
                                 u"Z:\\@I17A1.DAT"};

void access_clear(void *dst, unsigned bytes)
{
    volatile u8 *p = dst;
    while (bytes--)
        *p++ = 0;
}

/* Freestanding EABI structure copies, without a vendor C runtime. */
void __aeabi_memcpy(void *dst, const void *src, unsigned bytes)
{
    volatile u8 *out = dst;
    const u8 *in = src;
    while (bytes--)
        *out++ = *in++;
}

u32 access_sum(const void *src, unsigned len)
{
    /* FNV-1a detects accidental corruption. This is not access control. */
    const u8 *p = src;
    u32 h = 2166136261u;
    for (unsigned i = 0; i < len; i++)
        h = (h ^ p[i]) * 16777619u;
    return h;
}

static int valid(const struct preferences *s, unsigned admin)
{
    if (s->magic != (admin ? ADMIN_MAGIC : MAGIC) || s->version != 1 || !s->revision ||
        s->check != access_sum(s, sizeof(*s) - 4) || s->count > MAX_ALLOWED ||
        (s->mode == SELECTED && !s->count))
        return 0;
    if (admin) {
        if (s->mode > SELECTED || s->outgoing)
            return 0;
    } else if (s->mode > CONTACTS || s->outgoing > 1 || s->russian > 1 ||
               (s->mode == ANY && s->outgoing) || s->reserved[0] || s->reserved[1] ||
               s->reserved[2])
        return 0;
    for (unsigned i = 0; i < MAX_ALLOWED; i++) {
        if (i < s->count) {
            char plain[16];
            if (!access_decode(&s->entries[i], plain) || access_index(s, &s->entries[i]) != (int)i)
                return 0;
        } else {
            for (unsigned j = 0; j < 8; j++)
                if (s->entries[i].digit[j])
                    return 0;
        }
    }
    return 1;
}

static int read_one(unsigned slot, struct preferences *s)
{
    int fd = FS_OPEN(names[slot], FS_READ_ONLY);
    if (fd < 0)
        return fd == FS_MISSING ? INITIAL : UNREADABLE;
    unsigned n = 0, actual = 0;
    int result = UNREADABLE;
    if (FS_SIZE(fd, &n) >= 0) {
        if (n != sizeof(*s))
            result = DAMAGED;
        else if (FS_READ(fd, s, n, &actual) >= 0 && actual == n)
            result = valid(s, slot >= 2) ? NORMAL : DAMAGED;
    }
    return FS_CLOSE(fd) < 0 ? UNREADABLE : result;
}

static int defaults(struct preferences *s)
{
    access_clear(s, sizeof(*s));
    s->magic = MAGIC;
    s->version = 1;
    s->russian = 1;
    unsigned n = v315_permissions.count;
    if (!n)
        return INITIAL;
    if (n > MAX_ALLOWED || v315_permissions.domestic_ru > 1 ||
        !wl_valid_list(v315_permissions.trusted, n))
        return DAMAGED;
    s->russian = (u8)v315_permissions.domestic_ru;
    for (unsigned i = 0; i < n; i++) {
        const char *src = v315_permissions.trusted[i].digits;
        unsigned length = 0;
        while (length < 16 && src[length])
            length++;
        if (!access_number(&s->entries[i], src, length, 0) || access_index(s, &s->entries[i]) != -1)
            return DAMAGED;
        s->count++;
    }
    s->mode = SELECTED;
    return INITIAL;
}

static int latest(struct preferences *s, unsigned *next)
{
    struct preferences spare;
    int a = read_one(0, s), b = read_one(1, &spare);
    /* Read the surviving copy if one slot has an I/O error. Never
     * overwrite an unreadable slot: it could contain newer preferences. */
    if (a == UNREADABLE || b == UNREADABLE) {
        if (next || (a != NORMAL && b != NORMAL))
            return UNREADABLE;
    }
    if (next)
        *next = 0;
    if (a == INITIAL && b == INITIAL)
        return defaults(s);
    if (a != NORMAL && b != NORMAL)
        return DAMAGED;
    /* A copied file can have an equal revision. Make slot zero the
     * deterministic winner and replace only slot one on the next save. */
    if (b == NORMAL && (a != NORMAL || spare.revision > s->revision)) {
        const u8 *src = (const u8 *)&spare;
        for (unsigned j = 0; j < sizeof(*s); j++)
            ((u8 *)s)[j] = src[j];
    } else if (next)
        *next = 1;
    return a < 0 || b < 0 ? RECOVERED : NORMAL;
}

int access_load(struct preferences *s)
{
    int r = latest(s, 0);
    if (r < 0)
        access_clear(s, sizeof(*s));
    return r;
}

static int equal(const struct preferences *s, const struct preferences *other)
{
    const u8 *a = (const u8 *)s, *b = (const u8 *)other;
    for (unsigned i = 0; i < sizeof(*s); i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

/* A stale backup must never silently re-authorize a removed administrator.
 * The two independent admin files must both be valid AND identical. */
int admin_load(struct preferences *s)
{
    struct preferences spare;
    int a = read_one(2, s), b = read_one(3, &spare);
    if (a == NORMAL && b == NORMAL && equal(s, &spare))
        return NORMAL;
    access_clear(s, sizeof(*s));
    if (a == INITIAL && b == INITIAL) {
        s->magic = ADMIN_MAGIC;
        s->version = 1;
        return INITIAL;
    }
    return (a == UNREADABLE || b == UNREADABLE) ? UNREADABLE : DAMAGED;
}

static int write_one(unsigned slot, struct preferences *s, struct preferences *old)
{
    int fd = FS_OPEN(names[slot], FS_REPLACE);
    if (fd < 0)
        return 0;
    unsigned n = 0;
    int rc = FS_WRITE(fd, s, sizeof(*s), &n);
    if (FS_CLOSE(fd) < 0 || rc < 0 || n != sizeof(*s))
        return 0;
    return read_one(slot, old) == NORMAL && equal(s, old);
}

static int save(struct preferences *s, int reset, unsigned admin)
{
    struct preferences old;
    unsigned slot = 0;
    int state = admin ? admin_load(&old) : latest(&old, &slot);
    if (state == UNREADABLE)
        return 0;
    if (reset) {
        if (state != DAMAGED)
            return 0;
        access_clear(s, sizeof(*s));
        s->magic = admin ? ADMIN_MAGIC : MAGIC;
        s->version = 1;
        s->russian = !admin;
    } else if (state < 0 || old.revision != s->revision || s->revision == UINT32_MAX)
        return 0;
    ++s->revision;
    s->check = access_sum(s, sizeof(*s) - 4);
    if (!valid(s, admin))
        return 0;
    return admin ? write_one(2, s, &old) && write_one(3, s, &old) : write_one(slot, s, &old);
}

int access_save(struct preferences *s, int reset) { return save(s, reset, 0); }
int admin_save(struct preferences *s, int reset) { return save(s, reset, 1); }
