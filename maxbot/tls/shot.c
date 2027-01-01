/* V315. AT%CUSTOM may read one recent, locally requested frame only.
 * No AT command initiates capture, supplies a path or addresses memory.
 * File API is shared between MMI and the AT task. Never transport GUI
 * pointers between them or hold a display lock across FS or UART calls. */
#include "radio.h"
unsigned local_utc(int zone);
#include <string.h>

#define SNAP_DELAY 0xbd25
#define SNAP_CLEAN 0xbd26
#define WIDTH 160
#define HEIGHT 128
#define BLOCK 80
#define BYTES (WIDTH * HEIGHT * 2)
#define MAGIC 0x31534c49u
#define TTL 120
#define SEEK ROM(0x5cf5f, int, int, unsigned, unsigned)
#define STOP(id) MMI(0xdab4b, void, unsigned)(id)
#define TIMER(id, ms, cb) MMI(0x16ba8d, void, unsigned, unsigned, void (*)(void))(id, ms, cb)
#define POP(t) MMI(0x16f1b1, void, text, unsigned, unsigned, unsigned)(t, 3, 5, 0)
#define LAYER ((volatile const u8 *)0xf00d14e8u)
#define READ16(x) (*(volatile const u16 *)(x))
#define READ32(x) (*(volatile const u32 *)(x))
static const u16 name[] = u"Z:\\@I17LCD.DAT";
struct header {
    u32 magic, when, check, length;
};
struct frame {
    struct header h;
    u8 pixel[BYTES];
};
struct command {
    u16 position, length;
    char value[181];
};
_Static_assert(BYTES / BLOCK == 512 && sizeof(struct frame) == 40976, "V315 RGB565");
static int read(int fd, void *p, unsigned n)
{
    unsigned got = 0;
    return FS_READ(fd, p, n, &got) >= 0 && got == n;
}

/* Return only records previously created by this feature. A partial write
 * may have the magic but no body. A foreign file is never truncated. */
static int reset(u32 expected, int check)
{
    int fd = FS_OPEN(name, 0x100);
    if (fd < 0)
        return !check && fd == -9;
    struct header h;
    unsigned n = 0;
    int ok = FS_SIZE(fd, &n) >= 0 && n <= sizeof(struct frame);
    if (ok && n) {
        ok = n >= 4 && read(fd, &h, n < sizeof(h) ? n : sizeof(h)) && h.magic == MAGIC;
        if (check)
            ok = ok && n == sizeof(struct frame) && h.check == expected;
    }
    if (FS_CLOSE(fd) < 0 || !ok)
        return 0;
    if (!n)
        return !check;
    fd = FS_OPEN(name, 0x20000);
    return fd >= 0 && FS_CLOSE(fd) >= 0;
}
static void expire(void) { (void)reset(0, 0); }

static int take(struct frame *f)
{
    int valid = 0;
    ROM(0x44a29, void, void)();
    u32 ptr = READ32(LAYER + 32);
    if ((LAYER[1] & 1) && READ16(LAYER + 4) == WIDTH && READ16(LAYER + 6) == HEIGHT &&
        LAYER[10] == 16 && !(ptr & 1) && ptr >= 0xf0000000u && ptr <= 0xf0400000u - BYTES) {
        const volatile u16 *pixels = (const volatile u16 *)ptr;
        u16 *out = (u16 *)f->pixel;
        for (unsigned i = 0; i < BYTES / 2; i++)
            out[i] = pixels[i];
        valid = 1;
    }
    ROM(0x44b35, void, void)();
    if (!valid)
        return 0;
    u32 h = 2166136261u;
    for (unsigned i = 0; i < BYTES; i++)
        h = (h ^ f->pixel[i]) * 16777619u;
    f->h.magic = MAGIC;
    f->h.check = h;
    f->h.length = BYTES;
    f->h.when = local_utc(0);
    if (!f->h.when || !reset(0, 0))
        return 0;
    int fd = FS_OPEN(name, 0x20000);
    if (fd < 0)
        return 0;
    unsigned n = 0;
    int ok = FS_WRITE(fd, f, sizeof(*f), &n) >= 0 && n == sizeof(*f);
    if (FS_CLOSE(fd) < 0 || !ok) {
        expire();
        return 0;
    }
    return 1;
}

static void capture(void)
{
    struct frame *f = ALLOC(sizeof(*f));
    if (!f) {
        POP(u"Нет памяти для снимка");
        return;
    }
    int ok = take(f);
    mx_clear(f, sizeof(*f));
    RELEASE(f);
    if (ok)
        TIMER(SNAP_CLEAN, TTL * 1000, expire);
    POP(ok ? u"Снимок готов на 2 мин" : u"Ошибка снимка");
}
static int schedule(void)
{
    STOP(SNAP_DELAY);
    STOP(SNAP_CLEAN);
    if (!reset(0, 0)) {
        POP(u"Ошибка памяти");
        return 0;
    }
    TIMER(SNAP_DELAY, 12000, capture);
    POP(u"Откройте экран за 12 с");
    return 0;
}

static int reply(const char *line)
{
    MMI(0x154a25, void, const char *, unsigned, unsigned)(line, strlen(line), 1);
    return 0;
}
static void hex(char *out, u32 n, unsigned width)
{
    while (width) {
        out[--width] = "0123456789ABCDEF"[n & 15];
        n >>= 4;
    }
}
static int chunk(unsigned i)
{
    int fd = FS_OPEN(name, 0x100);
    if (fd < 0)
        return reply("+I17:WAIT");
    struct header h;
    u8 data[BLOCK];
    u32 n = 0, now = local_utc(0);
    int ok = FS_SIZE(fd, &n) >= 0 && n == sizeof(struct frame) && read(fd, &h, sizeof(h)) &&
             h.magic == MAGIC && h.when && now >= h.when && now - h.when < TTL &&
             h.length == BYTES && SEEK(fd, sizeof(h) + BLOCK * i, 0) >= 0 && read(fd, data, BLOCK);
    if (FS_CLOSE(fd) < 0 || !ok)
        return reply("+I17:WAIT");
    char line[18 + BLOCK * 2 + 1];
    memcpy(line, "+I17:000:00000000:", 18);
    hex(line + 5, i, 3);
    hex(line + 9, h.check, 8);
    for (unsigned j = 0; j < BLOCK; j++)
        hex(line + 18 + 2 * j, data[j], 2);
    line[sizeof(line) - 1] = 0;
    reply(line);
    mx_clear(data, sizeof(data));
    mx_clear(line, sizeof(line));
    return 0;
}
int shot_at(struct command *c)
{
    if (!c)
        return schedule();
    unsigned n = c->length;
    if (c->position != 9 || n > 180 || n < 14 || memcmp(c->value + 9, "=I17", 4))
        return MMI(0x714e1, int, struct command *)(c);
    /* 10 broadcasts to multiple AT clients. Never send a frame there. */
    const volatile u8 *port = *(const volatile u8 *volatile *)0xf01179c8u;
    if (!port || *port == 10)
        return -1;
    while (n && (c->value[n - 1] == '\r' || c->value[n - 1] == '\n'))
        n--;
    if (c->value[13] == 'Q' && n == 14)
        return reply("+I17:LCD1");
    int done = c->value[13] == 'D';
    if ((!done && c->value[13] != 'S') || n != (done ? 22u : 17u))
        return -1;
    u32 value = 0;
    for (unsigned j = 14; j < n; j++) {
        unsigned ch = (u8)c->value[j];
        if (ch >= '0' && ch <= '9')
            ch -= '0';
        else if (ch >= 'A' && ch <= 'F')
            ch -= 'A' - 10;
        else
            return -1;
        value = (value << 4) | ch;
    }
    if (done)
        return reset(value, 1) ? reply("+I17:CLEARED") : -1;
    if (value >= BYTES / BLOCK)
        return -1;
    return chunk(value);
}
