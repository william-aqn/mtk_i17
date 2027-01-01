/* V315 call settings. Keep the system blacklist and its data intact.
 * The group owns every display, editor and callback buffer. */
#include "access.h"
#include "quiet.h"
#include <stddef.h>

typedef void (*action)(void);
typedef const u16 *string;
#define LABEL 0x912b
#define ADMIN_LABEL 0x12cf
#define ADMIN_ITEM 0x97f7
#define NUM_LIMIT (DIGIT_LIMIT + 1)
#define TEXT_LIMIT 240
#define T(ru, en) (s->english ? u##en : u##ru)
#define POP(text) MMI(0x16f1b1, void, string, unsigned, unsigned, unsigned)(text, 3, 5, 0)
#define CURRENT() MMI(0x12c220, unsigned, void)()
#define GROUP() MMI(0x12c1c0, unsigned, void)()
#define CLOSE() MMI(0x12c208, void, void)()
enum { HOME = 0xbcf4, MODES, NUMBERS, ITEM, REMOVE, RESTRICT, HELP, RESET, CELL1, CELL2 };

struct view {
    u16 gid, editor, picker, english;
    u16 selected, items, editing, admin;
    int status;
    struct preferences prefs;
    string rows[MAX_ALLOWED + 2];
    u16 numbers[MAX_ALLOWED][NUM_LIMIT + 1];
    u16 edit[NUM_LIMIT + 1], display[TEXT_LIMIT + 1], counter[24];
};
struct event {
    u16 id, size;
    struct view *s;
    u16 sender, index;
    string name, number;
    u32 field;
};
struct screen {
    u16 gid, pad, id, spare;
    struct view *s;
};
_Static_assert(sizeof(struct event) == 24, "V315 phonebook event layout");

static void show(struct screen *p);
static void choose(void);
static void open_screen(struct view *s, unsigned id)
{
    MMI(0x12c1b8, void, unsigned, unsigned, void (*)(struct screen *), void *)(s->gid, id, show, s);
}

static struct view *active(void)
{
    unsigned screen = CURRENT();
    if (screen < HOME || screen > CELL2)
        return 0;
    unsigned gid = GROUP();
    struct view *s = MMI(0x12c018, struct view *, unsigned)(gid);
    return s && s->gid == gid && !s->editor && !s->picker ? s : 0;
}

static void highlight(unsigned index)
{
    struct view *s = active();
    if (s && index < s->items)
        s->selected = (u16)index;
}

static void back(void)
{
    if (active())
        CLOSE();
}

static unsigned copy(u16 *to, string from, unsigned max)
{
    unsigned i = 0;
    while (i < max && from[i]) {
        to[i] = from[i];
        ++i;
    }
    to[i] = 0;
    return i;
}

static void number_text(u16 *dst, const struct phone_key *key)
{
    char plain[DIGIT_LIMIT + 1];
    int n = access_decode(key, plain);
    dst[0] = '+';
    for (int i = 0; i < n; ++i)
        dst[i + 1] = (u16)plain[i];
    dst[n + 1] = 0;
}

static string counter(struct view *s)
{
    u16 *p = s->counter;
    unsigned i = copy(p, T("Номера (", "Numbers ("), 12);
    unsigned n = s->prefs.count;
    if (n >= 10) {
        p[i++] = n >= 20 ? '2' : '1';
        n -= n >= 20 ? 20 : 10;
    }
    p[i++] = (u16)('0' + n);
    copy(p + i, u"/20)", 4);
    return p;
}

static string rows(struct view *s, unsigned id)
{
    struct preferences *f = &s->prefs;
    string title =
        s->admin ? T("Администраторы", "Administrators") : T("Белый список", "Whitelist");
    unsigned n = 0;
    if (id == RESET || id == REMOVE) {
        title = id == RESET ? T("Сбросить список?", "Reset list?")
                            : T("Удалить номер?", "Delete number?");
        s->rows[n++] = T("Нет", "No");
        s->rows[n++] =
            id == RESET ? T("Да, сбросить", "Yes, reset") : T("Да, удалить", "Yes, delete");
    } else if (s->status < 0) {
        title = s->status == DAMAGED ? T("Ошибка списка", "Damaged list")
                                     : T("Ошибка памяти", "Read error");
        if (id == HOME) {
            s->rows[n++] = T("Назад", "Back");
            if (s->status == DAMAGED)
                s->rows[n++] = T("Сбросить список", "Reset list");
        } else
            s->rows[n++] = T("Назад", "Back");
    } else if (id == HOME && s->admin) {
        s->rows[n++] = f->mode == SELECTED ? T("[x] Автоответ SMS", "[x] SMS auto-reply")
                                           : T("[ ] Автоответ SMS", "[ ] SMS auto-reply");
        s->rows[n++] = counter(s);
        s->rows[n++] = T("Проверить SIM1", "Check SIM1");
        s->rows[n++] = T("Проверить SIM2", "Check SIM2");
        s->rows[n++] = T("Справка", "Help");
        s->rows[n++] = T("Снимок на ПК", "Screen to PC");
    } else if (id == HOME) {
        s->rows[n++] = f->mode == CONTACTS   ? T("Режим (книга)", "Mode (contacts)")
                       : f->mode == SELECTED ? T("Режим (список)", "Mode (list)")
                                             : T("Режим (выкл.)", "Mode (off)");
        s->rows[n++] = counter(s);
        s->rows[n++] = f->outgoing ? T("[x] Ограничить исходящие", "[x] Restrict outgoing")
                                   : T("[ ] Ограничить исходящие", "[ ] Restrict outgoing");
        s->rows[n++] = T("Справка", "Help");
        if (s->status == RECOVERED)
            s->rows[n++] = T("! Резервная копия", "! Using backup");
    } else if (id == MODES) {
        title = T("Входящие", "Incoming");
        s->rows[n++] = f->mode == ANY ? T("* Выкл.", "* Off") : T("Выкл.", "Off");
        s->rows[n++] = f->mode == SELECTED ? T("* Белый список", "* Whitelist")
                                           : T("Белый список", "Whitelist");
        s->rows[n++] = f->mode == CONTACTS ? T("* Только из книги", "* Contacts only")
                                           : T("Только из книги", "Contacts only");
    } else if (id == NUMBERS) {
        title = counter(s);
        s->rows[n++] = T("+ Ввести номер", "+ Enter number");
        s->rows[n++] = T("+ Из книги", "+ From contacts");
        for (unsigned i = 0; i < f->count; i++) {
            number_text(s->numbers[i], &f->entries[i]);
            s->rows[n++] = s->numbers[i];
        }
    } else if (id == ITEM && s->editing < f->count) {
        number_text(s->numbers[s->editing], &f->entries[s->editing]);
        title = s->numbers[s->editing];
        s->rows[n++] = T("Изменить", "Edit");
        s->rows[n++] = T("Удалить", "Delete");
    } else
        s->rows[n++] = T("Назад", "Back");
    s->items = (u16)n;
    s->selected = 0;
    return title;
}

static int reload(struct view *s)
{
    return s->admin ? admin_load(&s->prefs) : access_load(&s->prefs);
}

static void show(struct screen *p)
{
    if (!MMI(0x12c308, int, unsigned, unsigned, unsigned, void (*)(struct screen *),
             unsigned)(p->gid, p->id, 0, show, 2))
        return;
    struct view *s = p->s;
    void *history = MMI(0x12c1b0, void *, void)();
    action select = choose;
    MMI(0x16a11b, void, void)();
    if (p->id == HELP || p->id == RESTRICT || p->id == CELL1 || p->id == CELL2) {
        string msg = 0;
        if (p->id == CELL1 || p->id == CELL2) {
            admin_status(s->display, s->english, p->id - CELL1);
            select = back;
        } else if (s->admin && p->id == HELP) {
            msg =
                T("SMS «координаты» с номера +код страны. Фильтры действуют. Один ответ за 5 мин. "
                  "Ошибка до многих км. Нужен I17GSM.BIN в корне карты памяти. Если сота не "
                  "найдена, ответ придёт без ссылки. OpenCellID.org, CC BY-SA 4.0.",
                  "Text координаты from a listed +number. Filters apply. One SMS per 5 min. "
                  "GSM may be off by many km. Put I17GSM.BIN in the root of the memory card. "
                  "No match means no link. OpenCellID.org, CC BY-SA 4.0.");
            select = back;
        } else if (s->admin) {
            msg = T("Разрешить этим номерам узнавать примерный район по SMS «координаты» без "
                    "подтверждения? "
                    "Телефон покажет уведомление. Ответ по тарифу SIM. Номер могут "
                    "подменить. OK — включить.",
                    "Let listed numbers request the GSM area by SMS without confirmation? "
                    "A notice will appear. SMS rates apply. Numbers can be spoofed. OK to enable.");
        } else if (p->id == HELP) {
            msg = T("Фильтр звонков и SMS для обеих SIM. Введите номера с кодом страны или "
                    "выберите всю книгу. Чёрный список действует и дальше. Галочка также ограничит "
                    "исходящие. При выключении фильтра она снимается.",
                    "Calls and SMS on both SIMs. Enter numbers with country code or use all "
                    "contacts. The blacklist still applies. Tick the box to limit outgoing calls "
                    "and SMS too. Turning off the filter clears the box.");
            select = back;
        } else if (s->prefs.outgoing) {
            msg = T("Снять ограничение исходящих звонков и SMS? Фильтр входящих останется. OK — "
                    "снять, Назад — отменить.",
                    "Allow outgoing calls and SMS to all numbers? Incoming rules stay on. OK to "
                    "allow or Back to cancel.");
        } else
            msg = T("Разрешить звонки и SMS только на номера выбранного списка или книги? Фильтр "
                    "пропустит экстренные вызовы и SMS на 112. OK — включить, Назад — отменить.",
                    "Only allow outgoing calls and SMS to the selected list or contacts? Emergency "
                    "calls and texts to 112 are exempt. OK to enable or Back to cancel.");
        if (msg)
            copy(s->display, msg, TEXT_LIMIT);
        MMI(0x1692c9, void, unsigned, unsigned, unsigned, unsigned, string, unsigned, void *)
        (s->admin ? ADMIN_LABEL : LABEL, 0, 0x96, 0x1d, s->display, TEXT_LIMIT + 1, history);
    } else {
        /* Re-read after returning from the native editor or picker. */
        if (p->id == HOME)
            s->status = reload(s);
        string title = rows(s, p->id);
        MMI(0x1687a5, void, void (*)(unsigned))(highlight);
        MMI(0x165a91, void, string, unsigned, unsigned, unsigned, unsigned, string *, void *,
            void *, unsigned, unsigned, void *)
        (title, 0, 0x96, 0x1d, s->items, s->rows, 0, 0, 0, 0, history);
    }
    MMI(0x16b01f, void, action, unsigned)(select, 1);
    MMI(0x16a109, void, action, unsigned)(select, 1);
    MMI(0x16ae19, void, action, unsigned)(back, 1);
}

static string commit(struct view *s, int reset)
{
    if (!(s->admin ? admin_save(&s->prefs, reset) : access_save(&s->prefs, reset))) {
        s->status = reload(s);
        return T("Проверьте запись", "Check saved data");
    }
    s->status = NORMAL;
    return T("Сохранено", "Saved");
}

static void edit(struct view *s, unsigned index)
{
    unsigned id = MMI(0x167951, unsigned, unsigned)(s->gid);
    if (!id) {
        POP(T("Ошибка ввода", "Editor unavailable"));
        return;
    }
    s->editing = (u16)index;
    s->editor = (u16)id;
    access_clear(s->edit, sizeof(s->edit));
    if (index < s->prefs.count)
        number_text(s->edit, &s->prefs.entries[index]);
    MMI(0x1679d9, void, unsigned, unsigned, unsigned)(id, s->admin ? ADMIN_LABEL : LABEL, 0);
    MMI(0x16795d, void, unsigned, u16 *, unsigned, unsigned)
    (id, s->edit, sizeof(s->edit), NUM_LIMIT);
    MMI(0x167a0f, void, unsigned, unsigned, unsigned, unsigned)(id, 0x20000002, 0, 0);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(id, 0, 0x96);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(id, 2, 0x96);
    MMI(0x167a31, void, unsigned)(id);
}

static int has_contacts(struct view *s)
{
    int n = access_book_count();
    if (n > 0)
        return 1;
    POP(n < 0 ? T("Книга не готова", "Contacts not ready") : T("Книга пуста", "No contacts"));
    return 0;
}

static void pick(struct view *s)
{
    if (!has_contacts(s))
        return;
    unsigned id = MMI(0x11a279, unsigned, unsigned)(s->gid);
    if (!id) {
        POP(T("Книга занята", "Contacts busy"));
        return;
    }
    s->picker = (u16)id;
    s->editing = s->prefs.count;
    MMI(0x11a255, void, unsigned, unsigned)(id, 4);
    MMI(0x11a231, void, unsigned)(id);
}

static string store_number(struct view *s, struct phone_key *key)
{
    struct preferences *f = &s->prefs;
    unsigned i = s->editing;
    if (i > f->count || i >= MAX_ALLOWED || !key || s->status < 0)
        return T("Проверьте номер", "Check the number");
    int found = access_index(f, key);
    if (found >= 0)
        return (unsigned)found == i ? T("Без изменений", "No changes")
                                    : T("Уже в списке", "Already listed");
    for (unsigned j = 0; j < 8; j++)
        f->entries[i].digit[j] = key->digit[j];
    if (i == f->count)
        ++f->count;
    return commit(s, 0);
}

static void choose(void)
{
    struct view *s = active();
    if (!s)
        return;
    unsigned id = CURRENT(), i = s->selected;
    struct preferences *f = &s->prefs;
    string msg = 0;
    if (id == RESTRICT) {
        if (s->admin && s->status >= 0 && f->count && f->mode == ANY) {
            f->mode = SELECTED;
            msg = commit(s, 0);
        } else if (!s->admin && s->status >= 0 && f->mode != ANY) {
            f->outgoing = !f->outgoing;
            msg = commit(s, 0);
        }
        CLOSE();
    } else if (i >= s->items)
        return;
    else if (id == RESET) {
        if (i == 1 && s->status == DAMAGED)
            msg = commit(s, 1);
        CLOSE();
    } else if (s->status < 0) {
        if (id == HOME && s->status == DAMAGED && i == 1)
            open_screen(s, RESET);
        else
            CLOSE();
    } else if (id == HOME && s->admin) {
        if (!i && f->mode == SELECTED) {
            f->mode = ANY;
            msg = commit(s, 0);
        } else if (!i && !f->count)
            msg = T("Добавьте номер", "Add a number");
        else if (!i)
            open_screen(s, RESTRICT);
        else if (i == 1)
            open_screen(s, NUMBERS);
        else if (i == 2 || i == 3)
            open_screen(s, i == 2 ? CELL1 : CELL2);
        else if (i == 5)
            ((int (*)(void *))0x100dab19u)(0);
        else
            open_screen(s, HELP);
    } else if (id == HOME) {
        if (!i)
            open_screen(s, MODES);
        else if (i == 1)
            open_screen(s, NUMBERS);
        else if (i == 2) {
            if (f->mode == ANY)
                msg = T("Выберите режим", "Select a mode");
            else
                open_screen(s, RESTRICT);
        } else if (i == 3)
            open_screen(s, HELP);
        else
            msg = T("Загружена копия", "Backup in use");
    } else if (id == MODES) {
        if (i == f->mode)
            CLOSE();
        else if (i == SELECTED && !f->count)
            msg = T("Добавьте номер", "Add a number");
        else if (i <= CONTACTS && (i != CONTACTS || has_contacts(s))) {
            f->mode = (u8)i;
            if (i == ANY)
                f->outgoing = 0;
            msg = commit(s, 0);
            CLOSE();
        }
    } else if (id == NUMBERS) {
        if (i < 2 && f->count == MAX_ALLOWED)
            msg = T("Список заполнен", "List full");
        else if (!i)
            edit(s, f->count);
        else if (i == 1)
            pick(s);
        else if (i - 2 < f->count) {
            s->editing = (u16)(i - 2);
            open_screen(s, ITEM);
        }
    } else if (id == ITEM) {
        if (s->editing >= f->count)
            CLOSE();
        else if (i == 0)
            edit(s, s->editing);
        else if (!s->admin && f->mode == SELECTED && f->count == 1)
            msg = T("Смените режим", "Change mode first");
        else
            open_screen(s, REMOVE);
    } else if (id == REMOVE) {
        if (i == 1 && s->editing < f->count && (s->admin || f->mode != SELECTED || f->count != 1)) {
            for (unsigned j = s->editing; j + 1 < f->count; j++)
                for (unsigned k = 0; k < 8; k++)
                    f->entries[j].digit[k] = f->entries[j + 1].digit[k];
            access_clear(&f->entries[--f->count], sizeof(struct phone_key));
            if (s->admin && !f->count)
                f->mode = ANY;
            msg = commit(s, 0);
            CLOSE();
        }
        CLOSE();
    }
    if (msg)
        POP(msg);
}

static int picked_number(const struct event *evt, struct phone_key *out)
{
    if (evt->size < sizeof(*evt) || (evt->field != 0 && evt->field != 4))
        return 0;
    /* A contact-only result supplies the index. If a number was displayed,
     * require it to still match the PHB record when the event arrives. */
    struct phone_key shown;
    if (evt->field == 4 && !access_wide(&shown, evt->number, 42))
        return 0;
    if (!access_from_book(evt->index, out))
        return 0;
    if (evt->field == 4)
        for (unsigned j = 0; j < sizeof(shown.digit); ++j)
            if (shown.digit[j] != out->digit[j])
                return 0;
    return 1;
}

static int process(struct event *evt)
{
    struct view *s = evt->s;
    if (!s)
        return 0;
    if (evt->id == 15) {
        access_clear(s, sizeof(*s));
        ROM(0x45d31, void, void *, unsigned, unsigned)(s, 0, 0);
        return 0;
    }
    if (evt->size < 10 || !evt->sender)
        return 0;
    struct phone_key key;
    string msg = 0;
    if (evt->sender == s->editor) {
        if (evt->id == 0x658a) {
            s->editor = 0;
            access_clear(s->edit, sizeof(s->edit));
            return 0;
        }
        if (evt->id != 0x657e && evt->id != 0x6589 && evt->id != 0x657f)
            return 0;
        unsigned id = s->editor;
        s->editor = 0;
        if (evt->id != 0x657f) {
            unsigned len =
                MMI(0x167a51, unsigned, unsigned, u16 *, unsigned)(id, s->edit, sizeof(s->edit));
            if (len <= NUM_LIMIT)
                s->edit[len] = 0;
            msg = store_number(
                s, len <= NUM_LIMIT && access_wide(&key, s->edit, NUM_LIMIT + 1) ? &key : 0);
        }
        access_clear(s->edit, sizeof(s->edit));
        MMI(0x167a8d, void, unsigned)(id);
    } else if (evt->sender == s->picker && (evt->id == 0x2065 || evt->id == 0x2066)) {
        unsigned id = s->picker;
        s->picker = 0;
        if (evt->id == 0x2065) {
            msg = store_number(s, picked_number(evt, &key) ? &key : 0);
        }
        MMI(0x1559f7, void, unsigned)(id);
    }
    if (msg)
        POP(msg);
    return 0;
}

void access_select(unsigned event)
{
    unsigned parent = GROUP();
    const u16 *menu = MMI(0x12c018, const u16 *, unsigned)(parent);
    if (event == 0x63be && menu && menu[0x14 / 2] == 0x9119 && menu[0x18 / 2] == 0x202d) {
        quiet_open(parent);
        return;
    }
    if (event == 0x63be && menu && menu[0x14 / 2] == 0x9119 && menu[0x18 / 2] == 0x657f) {
        book_open(parent);
        return;
    }
    if (event != 0x63be || !menu || menu[0x14 / 2] != 0x9119 ||
        (menu[0x18 / 2] != 0x9582 && menu[0x18 / 2] != ADMIN_ITEM)) {
        MMI(0x19e431, void, unsigned)(event);
        return;
    }
    struct view *s = ROM(0x45d3f, struct view *, unsigned, unsigned, unsigned)(sizeof(*s), 0, 0);
    if (!s)
        return;
    access_clear(s, sizeof(*s));
    s->admin = menu[0x18 / 2] == ADMIN_ITEM;
    string label = MMI(0x12c2f0, string, unsigned)(LABEL);
    s->english = label && *label == 'W';
    s->gid = MMI(0x12c188, unsigned, unsigned, unsigned, int (*)(struct event *),
                 void *)(parent, 4, process, s);
    if (!s->gid) {
        ROM(0x45d31, void, void *, unsigned, unsigned)(s, 0, 0);
        return;
    }
    if (MMI(0x12c190, unsigned, unsigned, unsigned)(s->gid, 1)) {
        int admin = s->admin, english = s->english;
        open_screen(s, HOME);
        if (admin)
            admin_alert(english);
    }
}
