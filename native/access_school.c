/* V315 numeric editor, local HHMM and a Monday-first week. A draft can
 * only replace schedule fields, never the active return-profile record. */
#include "quiet.h"
typedef const u16 *text;
typedef void (*action)(void);
struct view {
    struct hours hours;
    u16 group, editor, field, choice, input[5], lines[7][20];
    text rows[8];
    u8 english;
};
struct panel {
    u16 gid, pad, id, reserved;
    struct view *s;
};
struct event {
    u16 id, size;
    struct view *s;
    u16 sender;
};
enum { HOME = 0xbd04, DAYS, TITLE = 0x97db };
#define T(a, b) (s->english ? u##b : u##a)
#define SCREEN() MMI(0x12c220, unsigned, void)()
#define BACK MMI(0x12c208, void, void)
#define POP(msg) MMI(0x16f1b1, void, text, unsigned, unsigned, unsigned)(msg, 3, 5, 0)

static struct view *current(void)
{
    unsigned id = SCREEN();
    if (id != HOME && id != DAYS)
        return 0;
    unsigned gid = MMI(0x12c1c0, unsigned, void)();
    struct view *s = MMI(0x12c018, struct view *, unsigned)(gid);
    return s && s->group == gid && !s->editor ? s : 0;
}
static void highlight(unsigned i)
{
    struct view *s = current();
    if (s && i < 8)
        s->choice = i;
}
static void show(struct panel *);
static void enter(struct view *s, unsigned id)
{
    MMI(0x12c1b8, void, unsigned, unsigned, void (*)(struct panel *), void *)
    (s->group, id, show, s);
}
static u16 *append(u16 *p, text t)
{
    while (*t)
        *p++ = *t++;
    *p = 0;
    return p;
}
static u16 *two(u16 *p, unsigned n)
{
    unsigned t = (n * 205u) >> 11; /* floor(n/10) for an unsigned byte */
    n -= 10 * t;
    *p++ = '0' + t;
    *p++ = '0' + n;
    return p;
}
static void clock_row(u16 *p, const struct wall *v, int colon)
{
    p = two(p, v->hour);
    if (colon)
        *p++ = ':';
    *two(p, v->minute) = 0;
}
static void choose(void);
static void render(struct view *s, unsigned id, void *history)
{
    text title;
    unsigned n;
    if (id == HOME) {
        title = T("Тишина в школе", "Quiet hours");
        s->rows[0] =
            s->hours.enabled ? T("[x] Без звука", "[x] Silent") : T("[ ] Без звука", "[ ] Silent");
        clock_row(append(s->lines[0], T("С ", "From ")), &s->hours.from, 1);
        clock_row(append(s->lines[1], T("До ", "Until ")), &s->hours.to, 1);
        s->rows[1] = s->lines[0];
        s->rows[2] = s->lines[1];
        s->rows[3] = T("Дни недели", "Days of week");
        s->rows[4] = T("Сохранить", "Save");
        n = 5;
    } else {
        static const text names[] = {u"Пн",  u"Вт",  u"Ср",  u"Чт",  u"Пт",  u"Сб",  u"Вс",
                                     u"Mon", u"Tue", u"Wed", u"Thu", u"Fri", u"Sat", u"Sun"};
        title = T("Дни начала", "Start days");
        for (unsigned j = 0; j < 7; j++) {
            u16 *p = s->lines[j];
            append(append(p, (s->hours.days & (1u << j)) ? u"[x] " : u"[ ] "),
                   names[j + (s->english ? 7 : 0)]);
            s->rows[j] = p;
        }
        s->rows[7] = T("Готово", "Done");
        n = 8;
    }
    s->choice = 0;
    MMI(0x1687a5, void, void (*)(unsigned))(highlight);
    MMI(0x165a91, void, text, unsigned, unsigned, unsigned, unsigned, text *, void *, void *,
        unsigned, unsigned, void *)
    (title, 0, 0x96, 0x1d, n, s->rows, 0, 0, 0, 0, history);
    MMI(0x16b01f, void, action, unsigned)(choose, 1);
    MMI(0x16a109, void, action, unsigned)(choose, 1);
    MMI(0x16ae19, void, action, unsigned)(BACK, 1);
}
static void show(struct panel *p)
{
    if (MMI(0x12c308, int, unsigned, unsigned, unsigned, void (*)(struct panel *),
            unsigned)(p->gid, p->id, 0, show, 2))
        render(p->s, p->id, MMI(0x12c1b0, void *, void)());
}
static struct wall *field(struct view *s) { return s->field == 1 ? &s->hours.from : &s->hours.to; }
static void choose(void)
{
    struct view *s = current();
    if (!s)
        return;
    unsigned i = s->choice;
    if (SCREEN() == DAYS) {
        if (i == 7) {
            BACK();
            return;
        }
        if (i < 7)
            s->hours.days ^= 1u << i;
        render(s, DAYS, 0);
    } else if (!i) {
        s->hours.enabled ^= 1;
        render(s, HOME, 0);
    } else if (i == 1 || i == 2) {
        unsigned ed = MMI(0x167951, unsigned, unsigned)(s->group);
        if (!ed) {
            POP(T("Нет редактора", "Editor unavailable"));
            return;
        }
        s->editor = ed;
        s->field = i;
        clock_row(s->input, field(s), 0);
        MMI(0x1679d9, void, unsigned, unsigned, unsigned)(ed, TITLE, 0);
        MMI(0x16795d, void, unsigned, u16 *, unsigned, unsigned)(ed, s->input, sizeof(s->input), 4);
        MMI(0x167a0f, void, unsigned, unsigned, unsigned, unsigned)(ed, 0x20000002, 0, 0);
        MMI(0x161cd9, void, unsigned, unsigned, unsigned)(ed, 0, 0x96);
        MMI(0x161cd9, void, unsigned, unsigned, unsigned)(ed, 2, 0x96);
        MMI(0x167a31, void, unsigned)(ed);
    } else if (i == 3)
        enter(s, DAYS);
    else if (i == 4) {
        if (!s->hours.days) {
            POP(T("Выберите дни", "Select days"));
            return;
        }
        if (s->hours.from.hour == s->hours.to.hour && s->hours.from.minute == s->hours.to.minute) {
            POP(T("Время совпадает", "Times must differ"));
            return;
        }
        int rc = quiet_commit(&s->hours);
        if (!rc) {
            POP(T("Не сохранено", "Not saved"));
            return;
        }
        text msg = rc == 1 ? T("Сохранено", "Saved")
                           : T("Проверьте часы и профиль", "Check clock and profile");
        BACK();
        POP(msg);
    }
}
static int process(struct event *evt)
{
    struct view *s = evt->s;
    if (!s)
        return 0;
    if (evt->id == 15) {
        access_clear(s, sizeof(*s));
        ROM(0x45d31, void, void *, unsigned, unsigned)(s, 0, 0);
    } else if (s->editor && evt->size >= 10 && evt->sender == s->editor &&
               (evt->id == 0x657e || evt->id == 0x6589 || evt->id == 0x657f || evt->id == 0x658a)) {
        unsigned ed = s->editor;
        s->editor = 0;
        if (evt->id == 0x658a)
            return 0;
        int valid = 1;
        if (evt->id != 0x657f) {
            unsigned len =
                MMI(0x167a51, unsigned, unsigned, u16 *, unsigned)(ed, s->input, sizeof(s->input));
            valid = len == 4;
            u16 *p = s->input;
            for (unsigned k = 0; k < 4; k++)
                valid &= p[k] >= '0' && p[k] <= '9';
            unsigned h = 10u * (p[0] - '0') + p[1] - '0', m = 10u * (p[2] - '0') + p[3] - '0';
            if (valid && h < 24 && m < 60) {
                field(s)->hour = h;
                field(s)->minute = m;
            } else
                valid = 0;
        }
        text bad = T("Введите ЧЧММ, 0000–2359", "Use HHMM, 0000-2359");
        MMI(0x167a8d, void, unsigned)(ed);
        if (!valid)
            POP(bad);
    }
    return 0;
}

void quiet_open(unsigned parent)
{
    struct view *s = ROM(0x45d3f, struct view *, unsigned, unsigned, unsigned)(sizeof(*s), 0, 0);
    if (!s)
        return;
    access_clear(s, sizeof(*s));
    text label = MMI(0x12c2f0, text, unsigned)(0x912b);
    s->english = label && *label == 'W';
    if (quiet_load(&s->hours)) {
        s->group = MMI(0x12c188, unsigned, unsigned, unsigned, int (*)(struct event *),
                       void *)(parent, 4, process, s);
        if (s->group) {
            if (MMI(0x12c190, unsigned, unsigned, unsigned)(s->group, 1))
                enter(s, HOME);
            return;
        }
    }
    POP(T("Ошибка чтения", "Cannot read"));
    ROM(0x45d31, void, void *, unsigned, unsigned)(s, 0, 0);
}
