/* V315 MMI runs a bounded producer on its own stack. No network wait
 * holds up the application menu. Each media request holds one buffer
 * until its own completion or an explicit stop of that request. */
#include "mobile.h"
#include <string.h>
#define PROFILE() MMI(0x15a265, unsigned, void)()
#define WORD(a) (*(volatile u32 *)(a))
#define BYTE(a) (*(volatile u8 *)(a))
#define START_TIMER() MMI(0x16ba8d, void, unsigned, unsigned, void (*)(void))(RADIO_TIMER, 45, step)
#define STOP_TIMER() MMI(0xdab4b, void, unsigned)(RADIO_TIMER)
enum { DNS = 0x3c3e, SOCKET = 0x3c3d, TICKS = 670, TARGET = 6144 };
struct flow {
    u32 outside, inside, top;
    struct player *owner;
};
struct player {
    struct mx_port port;
    struct view *bot;
    struct flow flow;
    struct radio_request task;
    struct mx_info info;
    struct radio_trust *trust;
    u8 *stack, *work, *block[2];
    void *waiting;
    unsigned wait_kind, ticks, size, audio_ticks;
    int rc, error, zone;
    u8 index, busy, pending, listening, running, cancel, resumed, done;
};
_Static_assert(offsetof(struct player, port) == 0 && sizeof(struct flow) == 16, "Flow ABI");
extern int radio_resume(struct flow *);
extern void radio_pause(struct flow *);
static void step(void);
void radio_body(struct flow *flow)
{
    struct player *p = flow->owner;
    if (p->bot)
        p->rc = vault_execute(p->work, &p->port, p->bot, &p->info);
    else {
        if (p->trust)
            p->rc = radio_prepare(p->work, &p->port, p->trust, p->zone);
        if (!p->rc)
            p->rc = radio_execute(p->work, &p->port, &p->task, &p->info);
    }
}
static struct radio_view *view(void)
{
    if (!MMI(0x12c238, unsigned, unsigned)(RADIO_GROUP))
        return 0;
    struct radio_view *s = GET_GROUP();
    return s && s->magic == RADIO_MAGIC ? s : 0;
}
static int suspend(struct player *p)
{
    if (!p->cancel)
        radio_pause(&p->flow);
    return p->cancel ? -1 : 0;
}
static int publish(struct player *p)
{
    if (!p->size)
        return 0;
    p->pending = 1;
    return suspend(p);
}
static int io(u32 op, void *buf, u32 n)
{
    struct player *p = (struct player *)mx_env;
    if (op == MX_FREE) {
        if (buf)
            RELEASE(buf);
        return 0;
    }
    if (op == MX_ALLOC) {
        if (p->cancel || !n || n > 98312)
            return 0;
        void *ptr = ALLOC(n);
        if (!ptr)
            p->error = MX_MEMORY;
        return (int)ptr;
    }
    if (p->cancel)
        return -1;
    if (op == MX_RANDOM) {
        struct radio_trust *t = p->trust;
        if (!t || n > RADIO_SEED - t->taken)
            return -1;
        memcpy(buf, t->random + t->taken, n);
        mx_clear(t->random + t->taken, n);
        t->taken += n;
        return n;
    }
    if (op == MX_WAIT_DNS || op == MX_WAIT_SOC) {
        if (!buf || n != (op == MX_WAIT_DNS ? 43u : 8u))
            return -1;
        p->waiting = buf;
        p->wait_kind = op;
        p->resumed = 0;
        p->ticks = 0;
        int rc = suspend(p);
        p->waiting = 0;
        return rc || !p->resumed ? -1 : (int)n;
    }
    if (p->bot)
        return -1;
    if (op == RADIO_PUMP)
        return suspend(p);
    if (op == RADIO_FRAME) {
        if (!buf || !n || n > RADIO_FRAME_MAX)
            return 0;
        if (p->size + n > RADIO_BLOCK && publish(p))
            return -1;
        memcpy(p->block[p->index] + p->size, buf, n);
        p->size += n;
        if (p->size >= TARGET && publish(p))
            return -1;
        return n;
    }
    if (op == RADIO_DRAIN) {
        if (publish(p))
            return -1;
        while (p->busy)
            if (suspend(p))
                return -1;
        return 0;
    }
    return -1;
}

typedef int (*callback)(const u8 *, unsigned, const void *);
static struct view *bot_view(void)
{
    if (!MMI(0x12c238, unsigned, unsigned)(BOT_GROUP))
        return 0;
    struct view *s = MMI(0x12c018, void *, unsigned)(BOT_GROUP);
    return s && s->gid == BOT_GROUP && s->mobile ? s : 0;
}
static int event(const u8 *data, unsigned source, unsigned op, int bot)
{
    if (source != 0x94 || !data)
        return 0;
    struct player *p;
    if (bot) {
        struct view *v = bot_view();
        p = v ? v->mobile->player : 0;
    } else {
        struct radio_view *s = view();
        p = s ? s->player : 0;
    }
    if (!p || p->cancel || !p->waiting || p->wait_kind != op || p->resumed)
        return 0;
    unsigned n = op == MX_WAIT_DNS ? 43 : 8;
    if ((unsigned)(data[2] | data[3] << 8) < n ||
        memcmp(data + 4, (u8 *)p->waiting + 4, op == MX_WAIT_DNS ? 8 : 2))
        return 0;
    if (op == MX_WAIT_DNS && data[37] != 5)
        return 0;
    memcpy(p->waiting, data, n);
    p->resumed = 1;
    return 1;
}
static int dns(const u8 *d, unsigned src, const void *ilm)
{
    (void)ilm;
    return event(d, src, MX_WAIT_DNS, 0);
}
static int socket_event(const u8 *d, unsigned src, const void *ilm)
{
    (void)ilm;
    return event(d, src, MX_WAIT_SOC, 0);
}
static int bot_dns(const u8 *d, unsigned src, const void *ilm)
{
    (void)ilm;
    return event(d, src, MX_WAIT_DNS, 1);
}
static int bot_socket(const u8 *d, unsigned src, const void *ilm)
{
    (void)ilm;
    return event(d, src, MX_WAIT_SOC, 1);
}
static int can_add(unsigned id, callback cb)
{
    callback other = 0;
    u16 next = 0;
    u8 chain = 0;
    unsigned start = 0;
    while (start < 900) {
        int i = MMI(0x16f295, int, unsigned, unsigned, callback *, unsigned, unsigned, u16 *,
                    void *, u8 *)(0, id, &other, start, 1, &next, 0, &chain);
        if (i < 0)
            return 1;
        if (!chain || !other || other == cb || next <= start)
            return 0;
        other = 0;
        start = next;
    }
    return 0;
}
static int subscribe(callback dns, callback socket_event)
{
    if (*(volatile u16 *)0xf00d94ac > 896 || !can_add(DNS, dns) || !can_add(SOCKET, socket_event))
        return 0;
    MMI(0x16f1d7, void, unsigned, callback)(DNS, dns);
    MMI(0x16f1d7, void, unsigned, callback)(SOCKET, socket_event);
    return 1;
}
static void unsubscribe(callback dns, callback socket_event)
{
    MMI(0x168545, void, unsigned, callback)(SOCKET, socket_event);
    MMI(0x168545, void, unsigned, callback)(DNS, dns);
}
static unsigned app_id(unsigned title)
{
    /* One named, reusable CBM registration per boot. Never unregister
     * another app or exhaust the 9 rows on repeated starts. */
    struct registration {
        u16 title, icon;
        u32 zero, kind, extra;
    };
    struct registration req = {title, 0x8981, 0, 6, 0};
    unsigned room = 0;
    for (unsigned i = 0; i < 9; i++) {
        unsigned a = 0xf00c80b8 + 0x280 + 40 * i;
        if (!BYTE(a + 0x24)) {
            room = 1;
            continue;
        }
        if (*(volatile u16 *)(a + 8) == req.title && *(volatile u16 *)(a + 10) == req.icon) {
            return WORD(a) == 6 && !WORD(a + 4) ? BYTE(a + 0x25) : 0;
        }
    }
    u8 id = 0;
    return room && MMI(0xefc19, int, struct registration *, u8 *)(&req, &id) == 0 ? id : 0;
}
static int account(unsigned sim, u32 *sequence, unsigned title, struct mx_port *port)
{
    if (sim < 1 || sim > 2 || !MMI(0x16a319, unsigned, unsigned)(sim))
        return RADIO_PROFILE;
    unsigned status = MMI(0x167b35, unsigned, unsigned)(sim);
    if (status == 3 || status == 11)
        return RADIO_PROFILE;
    unsigned index = sim - 1;
    u32 packed = WORD(0xf019e9e0 + 8 * index);
    if (((packed >> 16) & 15) != index || ((packed >> 8) & 127) != 0x3e || (packed & 127) > 0x34)
        return RADIO_PROFILE;
    unsigned id = app_id(title);
    if (!id)
        return RADIO_BUSY;
    packed = MMI(0x16d28b, u32, u32, unsigned)(packed, id);
    if ((packed & 127) == 0x34 && MMI(0x158221, int, u32, u32 *)(packed, &packed))
        return RADIO_PROFILE;
    if ((packed >> 24) != id || ((packed >> 16) & 15) != index || ((packed >> 8) & 127) != 0x3e ||
        (packed & 127) >= 0x34)
        return RADIO_PROFILE;
    port->account = packed;
    if (!*sequence) {
        u8 now[8];
        MMI(0x163749, void, void *)(now);
        *sequence = 0x31500000u + (now[3] * 86400u + now[4] * 3600u + now[5] * 60u + now[6]) * 16u;
    }
    port->sequence = ++*sequence;
    *sequence += 3; /* MAX pairing opens three separate connections. */
    return MX_OK;
}

static void complete(int rc, void *ctx)
{
    struct radio_view *s = view();
    struct player *p = s ? s->player : 0;
    if (!p || p != ctx || !p->busy)
        return;
    p->busy = 0;
    if (rc && !p->cancel)
        p->error = RADIO_AUD;
}
static int owned(struct player *p)
{
    return BYTE(0xf0132d68) == 3 && WORD(0xf0132d78) == (u32)complete && WORD(0xf0132d88) == (u32)p;
}
static int muted(void)
{
    /* Match V315's native checks for a one-shot memory clip at UI+1e022c. */
    unsigned id = PROFILE();
    return id == 2 || id == 3 || MMI(0x168161, unsigned, void)() || MMI(0x1690c9, unsigned, void)();
}
static int play(struct radio_view *s, struct player *p)
{
    if (BYTE(0xf0132d67) || !p->pending || !p->size)
        return RADIO_BUSY;
    unsigned route = MMI(0x1c2815, unsigned, void)() ? 8 : MMI(0x16a9bd, unsigned, void)() ? 4 : 6;
    p->busy = 1;
    p->audio_ticks = 0;
    int rc = MMI(0x15e881, int, const void *, unsigned, unsigned, unsigned, void (*)(int, void *),
                 void *, unsigned, unsigned)(p->block[p->index], p->size, p->task.codec, 2,
                                             complete, p, 0xc0 | s->stations.volume, route);
    if (rc) {
        p->busy = 0;
        return RADIO_AUD;
    }
    p->index ^= 1;
    p->pending = p->size = 0;
    if (!s->playing)
        radio_report(s, 0);
    return 0;
}
static void release(void *ptr, unsigned n)
{
    if (ptr) {
        mx_clear(ptr, n);
        RELEASE(ptr);
    }
}
void radio_stop(struct radio_view *s)
{
    struct player *p = s->player;
    if (!p)
        return;
    STOP_TIMER();
    p->cancel = 1;
    if (p->busy && owned(p))
        MMI(0x1650cd, void, void)();
    if (p->running && !p->done)
        radio_resume(&p->flow);
    if (p->listening)
        unsubscribe(dns, socket_event);
    s->player = 0;
    s->playing = 0;
    release(p->block[0], RADIO_BLOCK);
    release(p->block[1], RADIO_BLOCK);
    release(p->trust, sizeof(struct radio_trust));
    release(p->stack, RADIO_STACK);
    release(p->work, MX_WORK_BYTES);
    release(p, sizeof(*p));
}
static int foreground(void)
{
    return MMI(0x12c1c0, unsigned, void)() == RADIO_GROUP &&
           MMI(0x12c220, unsigned, void)() == 0xbd16;
}
static void step(void)
{
    struct radio_view *s = view();
    if (!s || !s->player)
        return;
    struct player *p = s->player;
    if (p->cancel)
        return;
    if (!foreground() || muted())
        p->error = RADIO_STOP;
    if (p->busy && (!owned(p) || ++p->audio_ticks > TICKS))
        p->error = RADIO_AUD;
    if (!p->error && p->pending && !p->busy)
        p->error = play(s, p);
    if (!p->error && !p->pending) {
        if (p->waiting && !p->resumed) {
            if (++p->ticks > TICKS)
                p->error = RADIO_STALL;
        } else {
            p->running = 1;
            p->done = !radio_resume(&p->flow);
            if (WORD(p->stack) != RADIO_MAGIC)
                p->error = MX_MEMORY;
        }
    }
    if (!p->done && !p->error) {
        START_TIMER();
        return;
    }
    int rc = p->error ? p->error : p->rc ? p->rc : RADIO_STOP;
    radio_stop(s);
    s->interrupted = 1;
    radio_report(s, rc);
}
int radio_start(struct radio_view *s, const char *url, int plain)
{
    struct endpoint endpoint;
    if (!s || s->player || !foreground() || BYTE(0xf0132d67))
        return RADIO_BUSY;
    if (muted())
        return RADIO_STOP;
    if (!radio_url(url, &endpoint))
        return MX_ADDRESS;
    struct player *p = ALLOC(sizeof(*p));
    if (!p)
        return MX_MEMORY;
    memset(p, 0, sizeof(*p));
    s->player = p;
    int rc = account(s->sim, &s->sequence, RADIO_TITLE, &p->port);
    if (rc)
        goto failed;
    p->port.abi = MX_PORT_ABI;
    p->port.io = io;
    if (plain && endpoint.port == 443) {
        if (!radio_preset(url)) {
            rc = MX_CONFIG;
            goto failed;
        }
        memcpy(p->task.url, "http", 4);
        memcpy(p->task.url + 4, url + 5, strlen(url + 5) + 1);
    } else
        memcpy(p->task.url, url, strlen(url) + 1);
    p->task.allow_http = plain == 1;
    if (!radio_url(p->task.url, &endpoint) || (endpoint.port == 80 && !p->task.allow_http)) {
        rc = MX_ADDRESS;
        goto failed;
    }
    rc = MX_MEMORY;
    if (!(p->work = ALLOC(MX_WORK_BYTES)) || !(p->stack = ALLOC(RADIO_STACK)) ||
        !(p->block[0] = ALLOC(RADIO_BLOCK)) || !(p->block[1] = ALLOC(RADIO_BLOCK)) ||
        ((u32)p->work & 7) || ((u32)p->stack & 7))
        goto failed;
    WORD(p->stack) = RADIO_MAGIC;
    p->flow.top = p->flow.inside = (u32)p->stack + RADIO_STACK;
    p->flow.owner = p;
    if (!subscribe(dns, socket_event)) {
        rc = RADIO_BUSY;
        goto failed;
    }
    p->listening = 1;
    if (endpoint.port == 443) {
        p->trust = ALLOC(sizeof(struct radio_trust));
        if (!p->trust) {
            rc = MX_MEMORY;
            goto failed;
        }
        memset(p->trust, 0, sizeof(*p->trust));
        p->trust->taken = RADIO_SEED;
        p->zone = s->stations.zone;
    }
    START_TIMER();
    return 0;
failed:
    radio_stop(s);
    return rc;
}

/* Same scheduler and MMI services as the radio, independent lifetime,
 * callback identities and account. No audio allocations or radio URL here. */
static void bot_step(void);
static void later(void)
{
    MMI(0x16ba8d, void, unsigned, unsigned, void (*)(void))(BOT_TIMER, 45, bot_step);
}
static int bot_home(void)
{
    return MMI(0x12c1c0, unsigned, void)() == BOT_GROUP &&
           MMI(0x12c220, unsigned, void)() == BOT_HOME;
}
void bot_stop(struct view *s)
{
    struct mobile *m = s->mobile;
    struct player *p = m ? m->player : 0;
    if (!p)
        return;
    MMI(0xdab4b, void, unsigned)(BOT_TIMER);
    p->cancel = 1;
    if (p->running && !p->done)
        radio_resume(&p->flow);
    if (p->listening)
        unsubscribe(bot_dns, bot_socket);
    m->player = 0;
    m->trust = 0;
    m->work = 0;
    release(p->trust, sizeof(struct radio_trust));
    release(p->stack, RADIO_STACK);
    release(p->work, MX_WORK_BYTES);
    release(p, sizeof(*p));
}
static void bot_step(void)
{
    struct view *s = bot_view();
    if (!s || !s->mobile->player)
        return;
    struct player *p = s->mobile->player;
    if (p->cancel)
        return;
    if (!bot_home())
        p->error = BOT_ABORT;
    if (!p->error) {
        if (p->waiting && !p->resumed) {
            if (++p->ticks > TICKS)
                p->error = RADIO_STALL;
        } else {
            p->running = 1;
            p->done = !radio_resume(&p->flow);
            if (WORD(p->stack) != RADIO_MAGIC)
                p->error = MX_MEMORY;
        }
    }
    if (!p->done && !p->error) {
        later();
        return;
    }
    int rc = p->error ? p->error : p->rc;
    bot_stop(s);
    bot_finish(s, rc);
}
int bot_launch(struct view *s)
{
    struct mobile *m = s->mobile;
    if (!m || m->player || !bot_home())
        return RADIO_BUSY;
    struct player *p = ALLOC(sizeof(*p));
    if (!p)
        return MX_MEMORY;
    memset(p, 0, sizeof(*p));
    m->player = p;
    p->bot = s;
    p->port.abi = MX_PORT_ABI;
    p->port.io = io;
    int rc = MX_MEMORY;
    if (!(p->work = ALLOC(MX_WORK_BYTES)) || !(p->stack = ALLOC(RADIO_STACK)) ||
        ((u32)p->work & 7) || ((u32)p->stack & 7))
        goto fail;
    m->work = p->work;
    WORD(p->stack) = RADIO_MAGIC;
    p->flow.top = p->flow.inside = (u32)p->stack + RADIO_STACK;
    p->flow.owner = p;
    if (m->op < UNLOCK || m->op == MX_DISCOVER) {
        p->trust = ALLOC(sizeof(*p->trust));
        if (!p->trust)
            goto fail;
        memset(p->trust, 0, sizeof(*p->trust));
        p->trust->taken = RADIO_SEED;
        m->trust = p->trust;
        if (m->op != MX_NEW_PIN) {
            rc = account(m->sim, &m->sequence, BOT_TITLE, &p->port);
            if (rc)
                goto fail;
            rc = RADIO_BUSY;
            if (!subscribe(bot_dns, bot_socket))
                goto fail;
            p->listening = 1;
        }
    }
    later();
    return MX_OK;
fail:
    bot_stop(s);
    return rc;
}
