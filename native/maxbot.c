/* V315 MAX Bot. All network commands are dispatched to the private TLS
 * worker on a separate stack. Credentials never enter menu resources. */
#include "../maxbot/tls/bot_view.h"
#define DEVICE(action, s) ((int (*)(unsigned, struct view *))0x100dab09u)(action, s)

typedef unsigned short u16;
typedef unsigned char u8;
typedef void (*action)(void);
typedef const u16 *string;
#define MMI(off, result, ...) ((result(*)(__VA_ARGS__))(0x1023C800u + (off)))
#define POP(text) MMI(0x16F1B1, void, string, unsigned, unsigned, unsigned)(text, 3, 5, 0)
#define TITLE 0xbcf9
enum {
    HOME = 0xbcec,
    SETTINGS = 0xbced,
    READ = 0xbcee,
    VERIFY = 0xbcef,
    QUICK = 0xbcf0,
    GUIDE,
    UNLINK
};
enum { WRITE = 1, ADDRESS };
extern int maxbot_policy(void);

struct event {
    u16 id, size;
    struct view *s;
    u16 sender;
};
struct screen {
    u16 gid, pad, id, spare;
    struct view *s;
};

static void clear(void *data, unsigned n)
{
    volatile u8 *p = data;
    while (n--)
        *p++ = 0;
}

static void copy(u16 *out, string in, unsigned n)
{
    while (n-- && *in)
        *out++ = *in++;
    *out = 0;
}

static void show(struct screen *p);
static void choose(void);
static void open_screen(struct view *s, unsigned id)
{
    MMI(0x12c1b8, void, unsigned, unsigned, void (*)(struct screen *), void *)(s->gid, id, show, s);
}

static struct view *active(void)
{
    unsigned screen = MMI(0x12c220, unsigned, void)();
    if (screen < HOME || screen > UNLINK)
        return 0;
    unsigned gid = MMI(0x12c1c0, unsigned, void)();
    struct view *s = MMI(0x12c018, struct view *, unsigned)(gid);
    return s && s->gid == gid ? s : 0;
}

static void highlight(unsigned index)
{
    struct view *s = active();
    if (s && index < 8)
        s->selected = (u16)index;
}

static void back(void)
{
    struct view *s = active();
    if (!s || s->editor)
        return;
    unsigned screen = MMI(0x12c220, unsigned, void)();
    if (screen == HOME && s->attached != 1 && DEVICE(BOT_BACK, s))
        return;
    if (screen == HOME && s->task.command) {
        POP(u"Проверьте отправку");
        return;
    }
    if (screen == VERIFY && !s->chat.pending)
        maxbot_step(&s->chat, CANCEL, 0);
    MMI(0x12c208, void, void)();
}

static const string answers[] = {u"Да, я дома!", u"Всё хорошо", u"Позвони мне"};
static void render(struct view *s, unsigned id, void *history);
static void redraw(struct view *s) { render(s, HOME, 0); }
static void show(struct screen *p)
{
    if (!MMI(0x12c308, int, unsigned, unsigned, unsigned, void (*)(struct screen *),
             unsigned)(p->gid, p->id, 0, show, 2))
        return;
    render(p->s, p->id, MMI(0x12c1b0, void *, void)());
}
static void render(struct view *s, unsigned id, void *history)
{
    unsigned n = 0;
    string title = u"МАКС БОТ";
    action select = choose;
    MMI(0x16a11b, void, void)();
    if (id == READ || id == VERIFY || id == GUIDE) {
        if (id == GUIDE) {
            copy(s->display,
                 u"Укажите @имя бота. Отправьте код в личный чат с ним за 5 минут и нажмите "
                 u"«Проверить код».",
                 LIMIT);
            select = back;
        } else if (id == READ) {
            s->unread = 0;
            select = back;
            for (unsigned i = 0; i < s->chat.inbox.length; ++i)
                s->display[i] = s->chat.inbox.text[i];
            s->display[s->chat.inbox.length] = 0;
        } else
            copy(s->display, s->draft, LIMIT);
        MMI(0x1692c9, void, unsigned, unsigned, unsigned, unsigned, string, unsigned, void *)
        (TITLE, 0, 0x96, 0x1d, s->display, 97, history);
    } else {
        if (id == HOME && s->attached != 1 && (n = DEVICE(BOT_ROWS, s))) {
            /* Handset setup, automatic local open, retry or progress. */
        } else if (id == HOME && !s->online) {
            s->rows[n++] = *s->address ? s->address : u"Адрес бота";
            if (*s->pin) {
                s->rows[n++] = s->pin;
                s->rows[n++] = u"Проверить код";
            }
            s->rows[n++] = *s->pin ? u"Новый код" : u"Получить код";
            s->rows[n++] = u"Инструкция";
        } else if (id == HOME) {
            s->rows[n++] = s->unread              ? u"Новое сообщение"
                           : s->chat.inbox.length ? u"Прочитать"
                                                  : u"Входящих нет";
            s->rows[n++] = *s->draft ? u"Черновик" : u"Написать";
            s->rows[n++] = u"Быстрые ответы";
            s->rows[n++] = s->chat.pending ? u"Статус отправки" : u"Отправить";
            s->rows[n++] = u"Обновить";
            s->rows[n++] = u"Настройки";
        } else if (id == SETTINGS) {
            title = u"Настройки";
            s->rows[n++] = s->address;
            s->rows[n++] = s->peer;
            int policy = maxbot_policy();
            s->rows[n++] = policy < 0    ? u"Ошибка фильтра"
                           : policy == 2 ? u"Только из книги"
                           : policy      ? u"Белый список вкл."
                                         : u"Белый список выкл.";
            s->rows[n++] = u"Отвязать";
            if (s->attached == 2) {
                s->rows[n++] = (string)DEVICE(BOT_LINE, s);
                s->rows[n++] = u"Настроить заново";
                s->rows[n++] = u"Сертификат MAX";
            }
        } else if (id == UNLINK) {
            title = u"Отвязать бота?";
            s->rows[n++] = u"Назад";
            s->rows[n++] = u"Да, очистить чат";
        } else {
            for (; n < 3; ++n)
                s->rows[n] = answers[n];
        }
        s->selected = 0;
        MMI(0x1687a5, void, void (*)(unsigned))(highlight);
        MMI(0x165a91, void, string, unsigned, unsigned, unsigned, unsigned, string *, void *,
            void *, unsigned, unsigned, void *)
        (title, 0, 0x96, 0x1d, n, s->rows, 0, 0, 0, 0, history);
    }
    MMI(0x16b01f, void, action, unsigned)(select, 1);
    MMI(0x16a109, void, action, unsigned)(select, 1);
    MMI(0x16ae19, void, action, unsigned)(back, 1);
}

static void edit(struct view *s, unsigned field)
{
    unsigned id = MMI(0x167951, unsigned, unsigned)(s->gid);
    if (!id)
        return;
    s->field = field;
    s->editor = id;
    copy(s->edit, field == WRITE ? s->draft : s->address, LIMIT);
    MMI(0x1679d9, void, unsigned, unsigned, unsigned)(id, TITLE, 0);
    MMI(0x16795d, void, unsigned, u16 *, unsigned, unsigned)(id, s->edit, sizeof(s->edit), LIMIT);
    MMI(0x167a0f, void, unsigned, unsigned, unsigned, unsigned)
    (id, field == WRITE ? 0x80 : 0x100, 0, 0);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(id, 0, 0x96);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(id, 2, 0x96);
    MMI(0x167a31, void, unsigned)(id);
}

static void choose(void)
{
    struct view *s = active();
    if (!s || s->editor)
        return;
    unsigned i = s->selected, screen = MMI(0x12c220, unsigned, void)();
    if (screen == HOME && s->attached != 1 && DEVICE(BOT_CHOICE, s))
        return;
    if (s->task.command)
        return;
    if (screen == HOME && !s->online) {
        if (!i)
            edit(s, ADDRESS);
        else if (i == (*s->pin ? 4u : 2u))
            open_screen(s, GUIDE);
        else if (!*s->address)
            edit(s, ADDRESS);
        else if (!s->attached)
            POP(u"Нет связи с модемом");
        else if (*s->pin && i == 1)
            POP(s->pin);
        else
            s->task.command = (*s->pin && i == 2) ? MX_PAIR : MX_NEW_PIN;
    } else if (screen == SETTINGS) {
        if (i == 3)
            open_screen(s, UNLINK);
        else if ((i >= 4 && i <= 6) && s->attached == 2) {
            back();
            DEVICE(i == 4 ? BOT_SWITCH : i == 5 ? BOT_SETUP : BOT_CA, s);
            return;
        } else if (i < 3)
            POP(s->rows[i]);
    } else if (screen == UNLINK) {
        back();
        if (i == 1) {
            unsigned gid = s->gid;
            back();
            if (s->attached != 1) {
                DEVICE(BOT_UNLINK, s);
                return;
            }
            clear(s, sizeof(*s));
            s->gid = gid;
            s->attached = s->chat.visible = 1;
        }
    } else if (screen == VERIFY) {
        if (!s->chat.pending && s->online && maxbot_step(&s->chat, CONFIRM, 0) == 2) {
            copy(s->task.text, s->draft, LIMIT);
            s->task.command = MX_POST;
        }
        back();
    } else if (screen == QUICK) {
        if (i < 3 && !s->chat.pending && !*s->draft)
            copy(s->draft, answers[i], LIMIT);
        back();
    } else if (screen == HOME) {
        if (i == 5)
            open_screen(s, SETTINGS);
        else if (i == 0 && s->chat.inbox.length)
            open_screen(s, READ);
        else if (s->chat.pending)
            POP(u"Проверьте чат у родителя");
        else if (i == 1)
            edit(s, WRITE);
        else if (i == 2 && !*s->draft)
            open_screen(s, QUICK);
        else if (i == 2)
            POP(u"Есть черновик");
        else if (i == 4 && s->unread)
            POP(u"Прочитайте входящее");
        else if (i == 4 || i == 0)
            s->task.command = MX_POLL;
        else if (i == 3) {
            struct note note;
            note.slot = 0;
            unsigned n = 0;
            while (n < LIMIT && s->draft[n]) {
                note.text[n] = s->draft[n];
                ++n;
            }
            note.length = n;
            if (maxbot_step(&s->chat, EDIT, &note))
                open_screen(s, VERIFY);
            else
                POP(u"Проверьте текст");
        }
    }
    if (s->attached == 2 && s->task.command)
        DEVICE(BOT_SEND, s);
}

static int process(struct event *evt)
{
    struct view *s = evt->s;
    if (!s)
        return 0;
    if (evt->id == 15) {
        if (s->mobile)
            DEVICE(BOT_DESTROY, s);
        clear(s, sizeof(*s));
        ((void (*)(void *, unsigned, unsigned))0x10045d31)(s, 0, 0);
    } else if (s->mobile && s->field >= 3 && s->editor && evt->size >= 10 &&
               evt->sender == s->editor &&
               (evt->id == 0x657e || evt->id == 0x6589 || evt->id == 0x657f || evt->id == 0x658a)) {
        DEVICE(evt->id == 0x658a   ? BOT_EDIT_CLOSED
               : evt->id == 0x657f ? BOT_EDIT_CANCEL
                                   : BOT_EDIT_OK,
               s);
    } else if (evt->id == 0x658a && evt->size >= 10 && evt->sender == s->editor) {
        s->editor = 0;
        clear(s->edit, sizeof(s->edit));
    } else if ((evt->id == 0x657e || evt->id == 0x6589 || evt->id == 0x657f) && evt->size >= 10 &&
               s->editor && evt->sender == s->editor) {
        unsigned id = s->editor;
        s->editor = 0;
        if (evt->id != 0x657f) {
            unsigned len =
                MMI(0x167a51, unsigned, unsigned, u16 *, unsigned)(id, s->edit, sizeof(s->edit));
            if (len <= LIMIT) {
                s->edit[len] = 0;
                if (s->field == WRITE) {
                    maxbot_step(&s->chat, CANCEL, 0);
                    copy(s->draft, s->edit, LIMIT);
                } else if (s->field == ADDRESS && !s->online) {
                    clear(&s->task, sizeof(s->task));
                    clear(s->pin, sizeof(s->pin));
                    clear(s->address, sizeof(s->address));
                    string in = s->edit;
                    if (*in == '@')
                        ++in;
                    else {
                        string prefix = u"https://max.ru/";
                        if (*in == 'm')
                            prefix += 8;
                        unsigned i = 0;
                        while (prefix[i] && in[i] == prefix[i])
                            ++i;
                        if (!prefix[i])
                            in += i;
                    }
                    unsigned n = 0;
                    while (n < 64 && in[n]) {
                        unsigned c = in[n];
                        if (c >= 'A' && c <= 'Z')
                            c += 32;
                        if (!((c >= 'a' && c <= 'z') || c == '_' || (c >= '0' && c <= '9')))
                            break;
                        s->task.name[n++] = (char)c;
                    }
                    if (n && (!in[n] || (in[n] == '/' && !in[n + 1]))) {
                        s->address[0] = '@';
                        for (unsigned i = 0; i < n; ++i)
                            s->address[i + 1] = s->task.name[i];
                    } else {
                        clear(s->task.name, sizeof(s->task.name));
                        POP(u"Введите @имя бота");
                    }
                }
            }
        }
        clear(s->edit, sizeof(s->edit));
        MMI(0x167a8d, void, unsigned)(id);
    }
    return 0;
}

/* The OS worker owns the state for this call. No MMI calls or window
 * callbacks may run here. Verify the command matches current menu state. */
int maxbot_exchange(void *work, const struct mx_port *port, struct view *s, struct mx_info *info)
{
    unsigned cmd = s->task.command;
    if (!s->attached || cmd < MX_NEW_PIN || cmd > MX_POST ||
        ((cmd == MX_POST || cmd == MX_POLL) != !!s->online) ||
        ((cmd == MX_POST) != !!s->chat.pending) || (cmd == MX_POLL && s->unread))
        return MX_CONFIG;
    int result = !work ? s->status
                       : ((int (*)(void *, const struct mx_port *, struct mx_task *,
                                   struct mx_info *))0x100daa21u)(work, port, &s->task, info);
    s->task.command = 0;
    s->status = result;
    clear(s->pin, sizeof(s->pin));
    if (cmd == MX_NEW_PIN && !result) {
        for (unsigned i = 0; i < 12; i++)
            s->pin[i] = s->task.code[i];
    } else if (cmd == MX_PAIR && !result) {
        s->online = s->chat.enabled = s->chat.inbox.slot = 1;
        copy(s->peer, u"ID ", 3);
        for (unsigned i = 0; i < 19 && s->task.parent[i]; i++)
            s->peer[3 + i] = s->task.parent[i];
    } else if (cmd == MX_POLL && !result && s->task.text[0]) {
        struct note note;
        unsigned n = 0;
        while (n < LIMIT && s->task.text[n]) {
            note.text[n] = s->task.text[n];
            ++n;
        }
        note.slot = 1;
        note.length = n;
        clear(s->task.text, sizeof(s->task.text));
        if (!maxbot_step(&s->chat, RECEIVE, &note))
            return MX_DATA;
        s->unread = 1;
    } else if (cmd == MX_POST) {
        if (!result && maxbot_step(&s->chat, ACCEPTED, 0))
            clear(s->draft, sizeof(s->draft));
        else if (result && result != MX_UNCERTAIN) {
            maxbot_step(&s->chat, REJECTED, 0);
            maxbot_step(&s->chat, CANCEL, 0);
        }
    }
    return result;
}

void maxbot_enter(void)
{
    struct view *s =
        ((struct view * (*)(unsigned, unsigned, unsigned))0x10045d3f)(sizeof(*s), 0, 0);
    if (!s)
        return;
    clear(s, sizeof(*s));
    s->chat.visible = 1;
    s->exchange = maxbot_exchange;
    s->redraw = redraw;
    s->gid = MMI(0x12c188, unsigned, unsigned, unsigned, int (*)(struct event *),
                 void *)(5, BOT_GROUP, process, s);
    if (!s->gid) {
        ((void (*)(void *, unsigned, unsigned))0x10045d31)(s, 0, 0);
        return;
    }
    if (!MMI(0x12c190, unsigned, unsigned, unsigned)(s->gid, 1))
        return;
    open_screen(s, HOME);
}
