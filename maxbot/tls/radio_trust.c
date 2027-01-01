/* Radio and MAX share the installed entropy source and Mbed TLS. Their
 * journals, DRBG personalization, and trusted server roots stay separate. */
#include "mobile.h"
#include <psa/crypto.h>
#include <string.h>

struct date {
    u16 year;
    u8 month, day, hour, minute, second, weekday;
};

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

#define STREAM_MAGIC 0x31545249u
static const u16 files[2][16] = {u"Z:\\@I17T0.DAT", u"Z:\\@I17T1.DAT"};
struct stream_state {
    u32 magic, revision;
    u8 installation[8], seed[48], tag[32];
};
_Static_assert(sizeof(struct stream_state) == 96, "Radio TLS journal");

enum { FAILED = -1, EMPTY, CURRENT, BROKEN, PREVIOUS };

/* Never truncate an unrelated file. Distinguish a reinstall with a new
 * per-device seed from damage to the journal of this installation. */
static int read_slot(unsigned i, struct stream_state *r)
{
    int fd = FS_OPEN(files[i], 0x100);
    if (fd < 0)
        return fd == -9 ? EMPTY : FAILED;
    u32 size = 0, got = 0;
    int result = FAILED;
    if (FS_SIZE(fd, &size) >= 0 && size <= sizeof(*r)) {
        if (!size)
            result = BROKEN;
        else if (FS_READ(fd, r, size, &got) >= 0 && got == size && size >= 4 &&
                 r->magic == STREAM_MAGIC) {
            result = BROKEN;
            if (size == sizeof(*r) && r->revision && (r->revision & 1) == i) {
                if (memcmp(r->installation, INITIAL + 48, 8))
                    result = PREVIOUS;
                else if (handset_tag(r, offsetof(struct stream_state, tag), 0))
                    result = CURRENT;
            }
        }
    }
    return FS_CLOSE(fd) < 0 ? FAILED : result;
}

static int save_slot(struct stream_state *r)
{
    if (r->revision == 0xffffffffu)
        return 0;
    unsigned i = ++r->revision & 1;
    if (!handset_tag(r, offsetof(struct stream_state, tag), 1))
        return 0;
    int fd = FS_OPEN(files[i], 0x20000);
    if (fd < 0)
        return 0;
    u32 n = 0;
    int ok = FS_WRITE(fd, r, sizeof(*r), &n) >= 0 && n == sizeof(*r);
    struct stream_state copy;
    ok = FS_CLOSE(fd) >= 0 && ok && read_slot(i, &copy) == CURRENT &&
         !memcmp(r, &copy, sizeof(copy));
    mx_clear(&copy, sizeof(copy));
    return ok;
}

static int reserve(struct radio_trust *t, u32 utc)
{
    struct stream_state a = {0}, b = {0};
    int left = read_slot(0, &a), right = read_slot(1, &b);
    int rc = RADIO_STORAGE;
    if (left == FAILED || right == FAILED)
        goto done;
    if (right == CURRENT && (left != CURRENT || b.revision > a.revision))
        a = b;
    if (left != CURRENT && right != CURRENT) {
        if (left == BROKEN || right == BROKEN)
            goto done;
        mx_clear(&a, sizeof(a));
        a.magic = STREAM_MAGIC;
        memcpy(a.installation, INITIAL + 48, sizeof(a.installation));
    }
    if (!handset_random(t, a.seed, a.revision, STREAM_MAGIC, utc, 0))
        rc = MX_RNG;
    else if (save_slot(&a) && save_slot(&a)) {
        t->taken = 0;
        rc = MX_OK;
    }
done:
    mx_clear(&a, sizeof(a));
    mx_clear(&b, sizeof(b));
    return rc;
}

/* Called on the player's private stack with its own R9 workspace. */
int radio_provision(struct mx_port *p, struct radio_trust *t, int zone)
{
    p->utc = local_utc(zone * 60);
    if (!p->utc)
        return MX_TIME;
    mx_env = p;
    int rc = MX_MEMORY;
    if (psa_crypto_init() == PSA_SUCCESS)
        rc = handset_ready() ? reserve(t, p->utc) : MX_RNG;
    mbedtls_psa_crypto_free();
    if (!rc)
        radio_roots(p);
    mx_env = 0;
    return rc;
}
