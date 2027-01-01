/* V315 GSM only. Use the registration cache feeding SIM Toolkit. No radio
 * state changes, bearer, GNSS emulation, provider requests or location log. */
#include "access.h"

#define CARD_DRIVE ROM(0x5e00d, int, unsigned, unsigned, unsigned)
#define CARD_STATUS ROM(0x444bd, int, int, unsigned)
#define FS_OPEN ROM(0x43911, int, const u16 *, unsigned)
#define FS_CLOSE ROM(0x4391b, int, int)
#define FS_SIZE ROM(0x40b19, int, int, unsigned *)
#define FS_READ ROM(0x41eb7, int, int, void *, unsigned, unsigned *)
#define FS_SEEK ROM(0x5cf5f, int, int, unsigned, unsigned)
#define T(ru, en) (english ? u##en : u##ru)
#define SHORT_GSM 0xf01178a0u

struct key {
    u16 v[4];
};
struct card_head {
    u32 magic, version, date, records, check;
};
struct record {
    struct key cell;
    int32_t lat, lon;
    u32 check;
};
_Static_assert(sizeof(struct record) == 20 && sizeof(struct card_head) == 20, "GSM card format");
enum { NO_CELL = -4, NO_CARD, NO_FILE, BAD_DATA, NO_MATCH, SD_POINT };

static int compare(const struct key *a, const struct key *b)
{
    for (unsigned i = 0; i < 4; i++)
        if (a->v[i] != b->v[i])
            return (int)a->v[i] - (int)b->v[i];
    return 0;
}

/* UI+249B0 selects one of two 0x90-byte contexts, UI+24E94 updates
 * +8..1b and UI+61CC0 encodes the PLMN, LAC, CI and service state.
 * Never use the shared active-slot pointer or the last reported SAT cell. */
static int current(unsigned slot, struct key *key)
{
    if (slot > 1 || !MMI(0x16a319, int, unsigned)(1u << slot))
        return 0;
    const volatile u8 *p = (const volatile u8 *)(SHORT_GSM + slot * 0x90);
    if (p[0x73] != 1 || p[0x89] != slot || p[0x18] > 1 || p[13] != 15)
        return 0;
    unsigned mcc = 0, net = 0;
    for (unsigned i = 8; i < 13; i++) {
        unsigned digit = p[i];
        if (digit > 9)
            return 0;
        if (i < 11)
            mcc = mcc * 10 + digit;
        else
            net = net * 10 + digit;
    }
    unsigned area = ((unsigned)p[14] << 8) | p[15];
    u32 cell = *(const volatile u32 *)(p + 0x14);
    if (!mcc || !area || area >= 65534 || !cell || cell >= 65535)
        return 0;
    key->v[0] = mcc;
    key->v[1] = net;
    key->v[2] = area;
    key->v[3] = cell;
    return p[0x73] == 1;
}

static int read20(int fd, void *p)
{
    u32 actual = 0;
    return FS_READ(fd, p, 20, &actual) == 0 && actual == 20;
}

static int card_find(int fd, const struct key *key, struct record *out)
{
    struct card_head head;
    u32 size = 0;
    if (FS_SIZE(fd, &size) != 0 || !read20(fd, &head) || head.magic != 0x47373149u ||
        head.version != 1 || head.date < 20000101 || head.date > 20991231 || !head.records ||
        head.records > 1000000 || size != 20 + 20 * head.records ||
        access_sum(&head, 16) != head.check)
        return BAD_DATA;
    if (!key)
        return NO_MATCH;
    unsigned lo = 0, hi = head.records;
    while (lo < hi) {
        unsigned mid = (lo + hi) >> 1, pos = 20 + 20 * mid;
        if (FS_SEEK(fd, pos, 0) != (int)pos || !read20(fd, out) ||
            out->check != access_sum(out, 16) || out->lat < -900000 || out->lat > 900000 ||
            out->lon < -1800000 || out->lon > 1800000 || (!out->lat && !out->lon))
            return BAD_DATA;
        int order = compare(key, &out->cell);
        if (!order)
            return SD_POINT;
        if (order < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return NO_MATCH;
}

static int card(const struct key *key, struct record *out)
{
    /* Match UI+1CE4E4, including the removable-drive bit. Never probe
     * unrelated volumes, and never write on the card. */
    int letter = CARD_DRIVE(0x10, 1, 1);
    if (letter < 'A' || letter > 'Z' || CARD_STATUS(letter, 0) < 0)
        return NO_CARD;
    u16 name[16];
    static const u16 tail[] = u":\\I17GSM.BIN";
    name[0] = (u16)letter;
    for (unsigned i = 0; i < sizeof(tail) / 2; i++)
        name[1 + i] = tail[i];
    int fd = FS_OPEN(name, 0x100);
    if (fd < 0)
        return fd == -9 ? NO_FILE : BAD_DATA;
    int result = card_find(fd, key, out);
    return FS_CLOSE(fd) < 0 ? BAD_DATA : result;
}

void admin_alert(int english)
{
    int state = card(0, 0);
    if (state == NO_CARD) {
        /* Same localized stock "Insert memory card" alert as UI+1CE4F8. */
        unsigned type = MMI(0x15840d, unsigned, int)(-26);
        MMI(0x16b7f1, void, unsigned, unsigned, unsigned)(0xea, type & 255, 0);
    } else if (state < 0) {
        const u16 *text = state == NO_FILE ? T("Нужен I17GSM.BIN", "Add I17GSM.BIN")
                                           : T("Ошибка I17GSM.BIN", "Bad I17GSM.BIN");
        MMI(0x16f1b1, void, const u16 *, unsigned, unsigned, unsigned)(text, 3, 5, 0);
    }
}

static u16 *append(u16 *to, const u16 *s)
{
    while (*s)
        *to++ = *s++;
    *to = 0;
    return to;
}

/* E4 fixed point. No libc, floating point or division runtime in this image. */
static u16 *number(u16 *p, int n, int fraction)
{
    if (n < 0) {
        *p++ = '-';
        n = -n;
    }
    static const int powers[] = {1000000, 100000, 10000, 1000, 100, 10, 1};
    unsigned started = 0;
    for (unsigned i = 0; i < 7; i++) {
        unsigned digit = 0;
        while (n >= powers[i]) {
            n -= powers[i];
            digit++;
        }
        if (fraction && i == 3)
            *p++ = '.';
        if (started || digit || i == (fraction ? 2u : 6u)) {
            *p++ = (u16)('0' + digit);
            started = 1;
        }
    }
    *p = 0;
    return p;
}

static int locate(unsigned slot, struct key *key, struct record *out)
{
    struct key stable;
    if (!current(slot, key) || !current(slot, &stable) || compare(key, &stable))
        return NO_CELL;
    int result = card(key, out);
    return current(slot, &stable) && !compare(key, &stable) ? result : NO_CELL;
}

static u16 *link_text(u16 *p, const struct record *pos)
{
    p = append(p, u"https://yandex.ru/maps/?pt=");
    p = number(p, pos->lon, 1);
    *p++ = ',';
    p = number(p, pos->lat, 1);
    return append(p, u"&z=11");
}

/* Check pages have 241 UTF-16 units. No SMS, APN or writes on this path. */
void admin_status(u16 *text, int english, unsigned slot)
{
    struct key key;
    struct record pos;
    int state = locate(slot, &key, &pos);
    u16 *p = append(text, slot ? u"SIM2\n" : u"SIM1\n");
    if (state < 0) {
        if (state == NO_CARD)
            append(p, T("Вставьте карту памяти", "Insert memory card"));
        else if (state == NO_FILE)
            append(p, T("Нужен I17GSM.BIN", "Add I17GSM.BIN"));
        else if (state == BAD_DATA)
            append(p, T("Ошибка I17GSM.BIN", "Bad I17GSM.BIN"));
        else
            append(p, T("Нет текущей соты GSM", "No current GSM cell"));
        return;
    }
    for (unsigned i = 0; i < 4; i++) {
        if (i)
            *p++ = '-';
        if (i == 1 && key.v[1] < 10)
            *p++ = '0';
        p = number(p, key.v[i], 0);
    }
    if (!state) {
        append(p, T("\nСоты нет в базе. Ссылка недоступна.", "\nNo matching cell. No map link."));
        return;
    }
    p = append(p, T("\nКарта памяти", "\nMemory card"));
    p = append(p, T("\nРайон по соте, возможна ошибка в несколько км.\n",
                    "\nGSM area, may be off by several km.\n"));
    link_text(p, &pos);
}

/* <= 68 UTF-16 units even with two minus signs. A failed lookup must
 * never disclose a stale point, raw cell identifiers or a made-up fix. */
int admin_reply(u16 *out, int english, unsigned slot)
{
    struct key key;
    struct record pos;
    int state = locate(slot, &key, &pos);
    if (state != SD_POINT) {
        append(out, T("Не удалось определить район по соте GSM.", "GSM area unavailable."));
        return 0;
    }
    link_text(append(out, T("Примерно по соте\n", "GSM area estimate\n")), &pos);
    return 1;
}
