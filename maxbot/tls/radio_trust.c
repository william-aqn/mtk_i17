/* The radio owner provisions an approved CA per host and fresh
 * single-use randomness on their own microSD. Never use a factory secret,
 * the IMEI, the clock or the platform rand() as a source of entropy.
 * The file is private trusted input. A restored copy would reuse randomness. */
#include "radio.h"
#include <string.h>

#define SEEK ROM(0x5cf5f, int, int, unsigned, unsigned)
#define NONCE 0x31534752u
#define BLOCK (8 + RADIO_SEED)
struct header {
    char magic[8];
    int zone;
    u32 count, sessions, check;
};
struct directory {
    char name[64];
    u32 len, check;
};
struct date {
    u16 year;
    u8 month, day, hour, minute, second, weekday;
};
_Static_assert(sizeof(struct header) == 24 && sizeof(struct directory) == 72, "TLS file ABI");
_Static_assert(offsetof(struct radio_trust, random) == 4104, "Private seed record");
static u32 sum(const void *src, unsigned n)
{
    u32 h = 2166136261u;
    const u8 *p = src;
    while (n--)
        h = (h ^ *p++) * 16777619u;
    return h;
}
u32 local_utc(int zone)
{
    struct date d;
    MMI(0x163749, void, struct date *)(&d);
    static const u8 lengths[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (d.year < 2025 || d.year > 2099 || !d.month || d.month > 12 || !d.day || d.hour >= 24 ||
        d.minute >= 60 || d.second >= 60)
        return 0;
    unsigned y = d.year - 2000;
    unsigned day = 10957 + y * 365 + ((y + 3) >> 2) + d.day - 1;
    for (unsigned m = 1; m <= d.month; m++) {
        unsigned n = lengths[m - 1] + (m == 2 && !(y & 3));
        if (m == d.month) {
            if (d.day > n)
                return 0;
        } else
            day += n;
    }
    return day * 86400 + d.hour * 3600 + d.minute * 60 + d.second - zone * 60;
}
static int read(int fd, void *dst, unsigned len)
{
    u32 n = 0;
    return FS_READ(fd, dst, len, &n) >= 0 && n == len;
}
/* Close before checking. The consumer may not send a byte until this succeeds. */
int burn_block(const u16 *name, int fd, unsigned offset, unsigned size)
{
    static const u8 zeros[256] = {0};
    int ok = SEEK(fd, offset, 0) >= 0;
    for (unsigned k = 0; ok && k < size;) {
        unsigned n = 0, len = size - k > sizeof(zeros) ? sizeof(zeros) : size - k;
        ok = FS_WRITE(fd, zeros, len, &n) >= 0 && n == len;
        k += len;
    }
    if (FS_CLOSE(fd) < 0 || !ok)
        return 0;
    fd = FS_OPEN(name, 0x100);
    if (fd < 0)
        return 0;
    u8 buf[256];
    int good = SEEK(fd, offset, 0) >= 0;
    for (unsigned j = 0; good && j < size;) {
        unsigned n = size - j > sizeof(buf) ? sizeof(buf) : size - j;
        good = read(fd, buf, n);
        if (good)
            for (unsigned k = 0; k < n; k++)
                if (buf[k])
                    good = 0;
        j += n;
    }
    mx_clear(buf, sizeof(buf));
    return FS_CLOSE(fd) >= 0 && good;
}
int radio_prepare(struct radio_trust *t, struct mx_port *p, const char *host)
{
    u16 name[] = u"E:\\I17TLS.DAT";
    name[0] = radio_card();
    if (!name[0])
        return RADIO_CARD;
    int fd = FS_OPEN(name, 0);
    if (fd < 0)
        return RADIO_CARD;
    int rc = RADIO_CARD;
    struct header h;
    u32 n = 0, offset = 0;
    if (!read(fd, &h, sizeof(h)) || memcmp(h.magic, "I17TLS01", 8) || h.zone < -720 ||
        h.zone > 840 || !h.count || h.count > RADIO_LIMIT || !h.sessions || h.sessions > 128 ||
        h.check != sum(&h, sizeof(h) - 4))
        goto out;
    unsigned start = sizeof(h) + h.count * (sizeof(struct directory) + sizeof(t->root));
    if (FS_SIZE(fd, &n) < 0 || n != start + h.sessions * BLOCK)
        goto out;
    p->utc = local_utc(h.zone);
    if (!p->utc) {
        rc = MX_TIME;
        goto out;
    }
    struct directory e;
    for (unsigned i = 0; i < h.count; i++) {
        unsigned pos = sizeof(h) + i * (sizeof(e) + sizeof(t->root));
        if (SEEK(fd, pos, 0) < 0 || !read(fd, &e, sizeof(e)) || e.name[63])
            goto out;
        if (!strcmp(e.name, host)) {
            if (e.len < 128 || e.len > sizeof(t->root) || !read(fd, t->root, e.len) ||
                e.check != sum(t->root, e.len))
                goto out;
            p->root = t->root;
            p->root_len = e.len;
            break;
        }
    }
    if (!p->root_len)
        goto out;
    /* A request may only see the bytes after this whole record is
     * overwritten, closed, reopened and verified. Do not recover old slots. */
    for (unsigned i = 0; i < h.sessions; i++) {
        offset = start + i * BLOCK;
        if (SEEK(fd, offset, 0) < 0 || !read(fd, &t->mark, 8))
            goto out;
        if (!t->mark && !t->check)
            continue;
        if (t->mark != (NONCE ^ i) || !read(fd, t->random, RADIO_SEED) ||
            t->check != sum(t->random, RADIO_SEED))
            goto out;
        unsigned different = 0;
        for (unsigned j = 1; j < RADIO_SEED; j++)
            different |= t->random[j] ^ t->random[0];
        if (!different)
            goto out;
        t->taken = 0;
        rc = MX_OK;
        break;
    }
out:
    if (rc ? FS_CLOSE(fd) < 0 : !burn_block(name, fd, offset, BLOCK))
        rc = RADIO_CARD;
    if (rc)
        mx_clear(t, sizeof(*t));
    return rc;
}
