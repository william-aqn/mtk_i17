/* No network side effects on opening, editing or selecting a row.
 * The final dialog explicitly chooses a SIM and shows the transport. */
#include "radio.h"
#include <string.h>

typedef void (*action)(void);
struct event {
    u16 id, size;
    struct radio_view *s;
    u16 sender;
};
struct panel {
    u16 gid, pad, id, reserved;
    struct radio_view *s;
};
enum { HOME = 0xbd10, ACTIONS, EDIT, REMOVE, RESET, SIM, PLAY, GUIDE };
#define T(a, b) (s->english ? u##b : u##a)
#define SCREEN() MMI(0x12c220, unsigned, void)()
#define LEAVE() MMI(0x12c208, void, void)()
#define POP(t) MMI(0x16f1b1, void, text, unsigned, unsigned, unsigned)(t, 3, 5, 0)
static void choose(void);
static void show(struct panel *);
static struct radio_view *active(void)
{
    unsigned id = SCREEN();
    if (id < HOME || id > GUIDE || MMI(0x12c1c0, unsigned, void)() != RADIO_GROUP)
        return 0;
    struct radio_view *s = GET_GROUP();
    return s && s->magic == RADIO_MAGIC && !s->editor ? s : 0;
}
static void enter(struct radio_view *s, unsigned id)
{
    MMI(0x12c1b8, void, unsigned, unsigned, void (*)(struct panel *), void *)
    (RADIO_GROUP, id, show, s);
}
static void highlight(unsigned i)
{
    struct radio_view *s = active();
    if (s && i < s->count)
        s->choice = i;
}
static void back(void)
{
    struct radio_view *s = active();
    if (!s)
        return;
    if (s->player)
        radio_stop(s);
    if (s->settings_changed && SCREEN() == GUIDE) {
        s->settings_changed = 0;
        s->unsaved = !radio_save(&s->stations);
        if (s->unsaved)
            POP(T("До выхода. Нет места", "Session only. Check space"));
    }
    LEAVE();
}
static u16 *append(u16 *p, text q)
{
    while (*q)
        *p++ = *q++;
    *p = 0;
    return p;
}
static void widen(u16 *p, const char *q)
{
    while (*q)
        *p++ = (u8)*q++;
    *p = 0;
}
static void render(struct radio_view *s, unsigned id, void *history)
{
    unsigned n = 0;
    text title = T("Интернет-радио", "Internet radio");
    struct catalog *c = &s->stations;
    struct station *st = &s->draft;
    if (id == HOME) {
        for (; n < c->count; ++n)
            s->rows[n] = c->item[n].name;
        if (n < RADIO_LIMIT)
            s->rows[n++] = T("+ Станция", "+ Station");
        s->rows[n++] = T("Настройки", "Settings");
    } else if (id == ACTIONS) {
        title = st->name;
        s->rows[n++] = st->url[4] == 's' ? T("Слушать HTTPS", "Listen HTTPS")
                                         : T("Слушать HTTP", "Listen HTTP");
        s->rows[n++] = T("Изменить", "Edit");
        s->rows[n++] = T("Удалить", "Delete");
        if (radio_preset(st->url))
            s->rows[n++] = T("Открытый HTTP", "Plain HTTP");
    } else if (id == EDIT) {
        title = T("Станция", "Station");
        s->rows[n++] = *st->name ? st->name : T("Название", "Name");
        widen(s->output, st->url);
        s->rows[n++] = *st->url ? s->output : T("Адрес потока", "Stream URL");
        s->rows[n++] = T("Сохранить", "Save");
    } else if (id == SIM) {
        unsigned rate = radio_preset(st->url);
        u16 *p = append(s->output, s->plain ? T("HTTP открыто", "HTTP public") : u"HTTPS");
        if (rate)
            append(p, rate == 1 ? T(" 32 кбит/с", " 32 kbps") : T(" 64 кбит/с", " 64 kbps"));
        title = s->output;
        s->rows[n++] = T("Отмена", "Cancel");
        s->rows[n++] = T("Трафик SIM 1", "Use data SIM 1");
        s->rows[n++] = T("Трафик SIM 2", "Use data SIM 2");
    } else if (id == PLAY) {
        title = st->name;
        s->rows[n++] = s->interrupted ? T("Остановлено. Назад", "Stopped. Back")
                       : s->playing   ? T("Стоп", "Stop")
                                      : T("Подключение. Стоп", "Connecting. Stop");
    } else if (id == GUIDE) {
        title = T("Настройки", "Settings");
        u16 *p = append(s->output, T("Громкость ", "Volume "));
        *p++ = '0' + c->volume;
        *p = 0;
        s->rows[n++] = s->output;
        s->rows[n++] = T("Вернуть станции", "Restore defaults");
        s->rows[n++] = T("О радио", "Radio help");
        u16 *zone = s->output + 32;
        p = append(zone, T("Часы UTC ", "Time UTC "));
        int h = c->zone;
        *p++ = h < 0 ? '-' : '+';
        if (h < 0)
            h = -h;
        if (h >= 10) {
            *p++ = '1';
            h -= 10;
        }
        *p++ = '0' + h;
        *p = 0;
        s->rows[n++] = zone;
    } else {
        title = id == RESET ? T("Сбросить список?", "Reset stations?")
                            : T("Удалить станцию?", "Delete station?");
        s->rows[n++] = T("Отмена", "Cancel");
        s->rows[n++] = T("Да", "Yes");
    }
    s->choice = 0;
    s->count = n;
    MMI(0x1687a5, void, void (*)(unsigned))(highlight);
    MMI(0x165a91, void, text, unsigned, unsigned, unsigned, unsigned, text *, void *, void *,
        unsigned, unsigned, void *)
    (title, 0, 0x96, 0x1d, n, s->rows, 0, 0, 0, 0, history);
    MMI(0x16b01f, void, action, unsigned)(choose, 1);
    MMI(0x16a109, void, action, unsigned)(choose, 1);
    MMI(0x16ae19, void, action, unsigned)(back, 1);
}
static void show(struct panel *p)
{
    if (MMI(0x12c308, int, unsigned, unsigned, unsigned, void (*)(struct panel *),
            unsigned)(p->gid, p->id, 0, show, 2))
        render(p->s, p->id, MMI(0x12c1b0, void *, void)());
}
void radio_report(struct radio_view *s, int rc)
{
    if (active() != s || SCREEN() != PLAY)
        return;
    if (!rc) {
        s->playing = 1;
        render(s, PLAY, 0);
        return;
    }
    LEAVE();
    text msg = T("Ошибка сети", "Network error");
    if (rc == RADIO_FORMAT || rc == MX_PROTOCOL)
        msg = T("Нужен поток MP3/AAC", "MP3 or AAC required");
    if (rc == MX_MEMORY)
        msg = T("Нет памяти", "Out of memory");
    if (rc == RADIO_AUD || rc == RADIO_BUSY)
        msg = T("Аудио недоступно", "Audio unavailable");
    if (rc == RADIO_PROFILE)
        msg = T("Проверьте SIM и APN", "Check SIM and APN");
    if (rc == MX_TIME)
        msg = T("Проверьте часы", "Check the clock");
    if (rc == RADIO_STORAGE)
        msg = T("Проверьте память", "Check phone storage");
    if (rc == MX_RNG)
        msg = T("Проверьте установку", "Check installation");
    if (rc == MX_TRUST || rc == MX_PEER)
        msg = T("Проверьте часы и сертификат", "Check clock and certificate");
    if (rc == MX_TLS)
        msg = T("Ошибка TLS", "TLS error");
    if (rc == MX_LIMIT)
        msg = T("Лимит данных", "Data limit");
    if (rc == RADIO_STOP)
        msg = T("Остановлено", "Stopped");
    POP(msg);
}

static void editor(struct radio_view *s, unsigned field)
{
    unsigned ed = MMI(0x167951, unsigned, unsigned)(RADIO_GROUP);
    if (!ed)
        return;
    s->editor = ed;
    s->field = field;
    unsigned n = field ? RADIO_URL : RADIO_NAME;
    memset(s->input, 0, sizeof(s->input));
    if (field)
        widen(s->input, s->draft.url);
    else
        append(s->input, s->draft.name);
    MMI(0x1679d9, void, unsigned, unsigned, unsigned)(ed, RADIO_TITLE, 0);
    MMI(0x16795d, void, unsigned, u16 *, unsigned, unsigned)(ed, s->input, (n + 1) * 2, n);
    MMI(0x167a0f, void, unsigned, unsigned, unsigned, unsigned)(ed, field ? 0x100 : 0x80, 0, 0);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(ed, 0, 0x96);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(ed, 2, 0x96);
    MMI(0x167a31, void, unsigned)(ed);
}
static void commit(struct radio_view *s)
{
    s->unsaved = !radio_save(&s->stations);
    text msg = s->unsaved ? T("До выхода. Проверьте память", "Session only. Check space")
                          : T("Сохранено", "Saved");
    LEAVE();
    LEAVE();
    POP(msg);
}
static void choose(void)
{
    struct radio_view *s = active();
    if (!s || s->choice >= s->count)
        return;
    unsigned i = s->choice, id = SCREEN();
    struct catalog *c = &s->stations;
    struct station *st = &s->draft;
    if (id == HOME) {
        s->index = i;
        if (i < c->count) {
            *st = c->item[i];
            enter(s, ACTIONS);
        } else if (i == c->count && i < RADIO_LIMIT) {
            memset(st, 0, sizeof(*st));
            enter(s, EDIT);
        } else
            enter(s, GUIDE);
    } else if (id == ACTIONS) {
        if (i == 1)
            enter(s, EDIT);
        else if (i == 2)
            enter(s, REMOVE);
        else {
            s->plain = i == 3 || st->url[4] != 's';
            enter(s, SIM);
        }
    } else if (id == EDIT) {
        if (i < 2) {
            editor(s, i);
            return;
        }
        struct endpoint ep;
        if (!radio_name(st->name)) {
            POP(T("Введите название", "Enter name"));
            return;
        }
        if (!radio_url(st->url, &ep)) {
            POP(T("Проверьте адрес", "Check URL"));
            return;
        }
        if (s->index >= RADIO_LIMIT)
            return;
        for (unsigned j = 0; j < c->count; j++)
            if (j != s->index && !strcmp(st->url, c->item[j].url)) {
                POP(T("Уже есть", "Already listed"));
                return;
            }
        if (s->index == c->count) {
            ++c->count;
            c->item[s->index] = *st;
            s->unsaved = !radio_save(c);
            LEAVE();
            POP(s->unsaved ? T("До выхода. Проверьте память", "Session only. Check space")
                           : T("Сохранено", "Saved"));
        } else {
            c->item[s->index] = *st;
            commit(s);
        }
    } else if (id == GUIDE) {
        if (i == 0 || i == 3) {
            if (i == 0)
                c->volume = c->volume >= 5 ? 1 : c->volume + 1;
            else
                c->zone = c->zone == 14 ? -12 : c->zone + 1;
            s->settings_changed = 1;
            render(s, GUIDE, 0);
        } else if (i == 1)
            enter(s, RESET);
        else
            POP(T("MP3/AAC. Трафик по тарифу. Проверьте часы.",
                  "MP3/AAC. Data charges apply. Check clock."));
    } else if (id == RESET || id == REMOVE) {
        if (!i) {
            back();
            return;
        }
        if (id == RESET) {
            u32 rev = c->revision, sum = c->check;
            u8 volume = c->volume;
            int zone = c->zone;
            radio_defaults(c);
            c->zone = zone;
            c->volume = volume;
            s->settings_changed = 0;
            c->revision = rev;
            c->check = sum;
        } else if (s->index < c->count) {
            for (unsigned k = s->index; k + 1 < c->count; ++k)
                c->item[k] = c->item[k + 1];
            memset(&c->item[--c->count], 0, sizeof(*st));
        }
        commit(s);
    } else if (id == SIM) {
        if (!i) {
            back();
            return;
        }
        s->sim = i;
        s->playing = s->interrupted = 0;
        LEAVE();
        enter(s, PLAY);
        int rc = radio_start(s, st->url, s->plain);
        if (rc)
            radio_report(s, rc);
    } else if (id == PLAY)
        back();
}
static int process(struct event *evt)
{
    struct radio_view *s = evt->s;
    if (!s || s->magic != RADIO_MAGIC)
        return 0;
    if (evt->id == 15) {
        radio_stop(s);
        mx_clear(s, sizeof(*s));
        RELEASE(s);
        return 0;
    }
    if (!s->editor || evt->size < 10 || evt->sender != s->editor)
        return 0;
    unsigned id = s->editor;
    if (evt->id == 0x658a) {
        s->editor = 0;
        return 0;
    }
    if (evt->id != 0x657e && evt->id != 0x6589 && evt->id != 0x657f)
        return 0;
    s->editor = 0;
    int bad = 0;
    if (evt->id != 0x657f) {
        unsigned limit = s->field ? RADIO_URL : RADIO_NAME;
        unsigned n =
            MMI(0x167a51, unsigned, unsigned, u16 *, unsigned)(id, s->input, 2 * (limit + 1));
        if (!n || n > limit)
            bad = 1;
        else {
            s->input[n] = 0;
            if (!s->field) {
                if (!radio_name(s->input))
                    bad = 1;
                else {
                    memset(s->draft.name, 0, sizeof(s->draft.name));
                    append(s->draft.name, s->input);
                }
            } else {
                char url[RADIO_URL + 1];
                struct endpoint ep;
                for (unsigned j = 0; j < n; j++) {
                    if (s->input[j] < 33 || s->input[j] > 126)
                        bad = 1;
                    url[j] = (char)s->input[j];
                }
                url[n] = 0;
                if (!bad && radio_url(url, &ep)) {
                    memset(s->draft.url, 0, sizeof(s->draft.url));
                    memcpy(s->draft.url, url, n);
                } else
                    bad = 1;
            }
        }
    }
    text msg = s->field ? T("Проверьте адрес", "Check URL") : T("Введите название", "Enter name");
    MMI(0x167a8d, void, unsigned)(id);
    if (bad)
        POP(msg);
    return 0;
}

void radio_enter(void)
{
    if (MMI(0x12c238, unsigned, unsigned)(RADIO_GROUP))
        return;
    struct radio_view *s = ALLOC(sizeof(*s));
    if (!s) {
        POP(u"Нет памяти");
        return;
    }
    memset(s, 0, sizeof(*s));
    s->magic = RADIO_MAGIC;
    text label = MMI(0x12c2f0, text, unsigned)(0x912b);
    s->english = label && *label == 'W';
    radio_load(&s->stations);
    unsigned id = MMI(0x12c188, unsigned, unsigned, unsigned, int (*)(struct event *),
                      void *)(5, RADIO_GROUP, process, s);
    if (!id) {
        RELEASE(s);
        return;
    }
    if (MMI(0x12c190, unsigned, unsigned, unsigned)(id, 1))
        enter(s, HOME);
}
