/* The ROM presets always work without a station file. User changes go
 * only to the owner's removable card, in two alternating records. */
#include "radio.h"
#include <string.h>

#define CATALOG_MAGIC 0x31524449u
static const struct station preset[] = {
    {u"Детское радио", "https://gpm.hostingradio.ru/detifm32.aacp", 0},
    {u"ROCK FM, Москва", "https://nashe1.hostingradio.ru/rock-64.mp3", 0},
};

void radio_defaults(struct catalog *c)
{
    memset(c, 0, sizeof(*c));
    c->magic = CATALOG_MAGIC;
    c->count = sizeof(preset) / sizeof(*preset);
    memcpy(c->item, preset, sizeof(preset));
}
int radio_preset(const char *url)
{
    for (unsigned i = 0; i < sizeof(preset) / sizeof(*preset); ++i)
        if (!strcmp(url, preset[i].url))
            return i + 1;
    return 0;
}
static u32 checksum(const struct catalog *c)
{
    const u8 *p = (const u8 *)c;
    u32 h = 2166136261u;
    for (unsigned i = 0; i < sizeof(*c) - 4; i++)
        h = (h ^ p[i]) * 16777619u;
    return h;
}
int radio_name(text p)
{
    int seen = 0;
    for (unsigned i = 0; i <= RADIO_NAME; i++) {
        unsigned ch = p[i];
        if (!ch)
            return seen;
        if (ch < 32 || ch >= 0xfffe || (ch >= 127 && ch < 160) || (ch >= 0xd800 && ch <= 0xdfff) ||
            (ch >= 0x2028 && ch <= 0x202e) || (ch >= 0x2066 && ch <= 0x2069))
            return 0;
        if (ch != ' ')
            seen = 1;
    }
    return 0;
}
static int valid(const struct catalog *c)
{
    if (c->magic != CATALOG_MAGIC || c->count > RADIO_LIMIT)
        return 0;
    for (unsigned j = 0; j < c->count; ++j) {
        struct endpoint ep;
        if (!radio_name(c->item[j].name) || !radio_url(c->item[j].url, &ep))
            return 0;
    }
    return 1;
}
int radio_card(void)
{
    int l = CARD();
    return l >= 'A' && l <= 'Z' && l != 'Z' && ROM(0x444bd, int, int, unsigned)(l, 0) >= 0 ? l : 0;
}
static int open_list(unsigned i, unsigned mode)
{
    u16 name[] = u"E:\\I17RAD0.DAT";
    name[0] = radio_card();
    name[9] += (u16)i;
    return name[0] ? FS_OPEN(name, mode) : -1;
}
static int slot(unsigned i, struct catalog *c)
{
    int fd = open_list(i, 0x100);
    if (fd < 0)
        return fd == -9 ? 0 : -1;
    u32 n = 0, actual = 0;
    int rc = FS_SIZE(fd, &n) >= 0 && n == sizeof(*c) && FS_READ(fd, c, n, &actual) >= 0 &&
             actual == n && c->check == checksum(c) && c->revision && (c->revision & 1) == i &&
             valid(c);
    return FS_CLOSE(fd) >= 0 && rc ? 1 : -1;
}
int radio_load(struct catalog *c)
{
    struct catalog *temp = ALLOC(sizeof(*c));
    int a = slot(0, c), b = temp ? slot(1, temp) : -1;
    if (b == 1 && (a != 1 || temp->revision > c->revision))
        memcpy(c, temp, sizeof(*c));
    if (temp)
        RELEASE(temp);
    if (a == 1 || b == 1)
        return 1;
    radio_defaults(c);
    return a < 0 || b < 0 ? -1 : 0;
}
int radio_save(struct catalog *c)
{
    if (!valid(c) || c->revision == 0xffffffffu || !radio_card())
        return 0;
    struct catalog *tmp = ALLOC(sizeof(*tmp));
    if (!tmp)
        return 0;
    u32 prev = c->revision, next = prev + 1, i = next & 1;
    int done = 0;
    int a = slot(i, tmp);
    if (a < 0 || (a == 1 && tmp->revision >= prev))
        goto out;
    int b = slot(i ^ 1, tmp);
    if (prev ? (b != 1 || tmp->revision != prev || tmp->check != c->check) : b != 0)
        goto out;
    int fd = open_list(i, a ? 0x20000 : 0x10000);
    if (fd < 0)
        goto out;
    u32 n = 0, old = c->check;
    c->revision = next;
    c->check = checksum(c);
    int rc = FS_WRITE(fd, c, sizeof(*c), &n);
    done = FS_CLOSE(fd) >= 0 && rc >= 0 && n == sizeof(*c) && slot(i, tmp) == 1 &&
           !memcmp(c, tmp, sizeof(*c));
    if (!done) {
        c->revision = prev;
        c->check = old;
    }
out:
    RELEASE(tmp);
    return done;
}
