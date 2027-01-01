/* One-time setup on the handset. Network access and changing the
 * recipient both require an explicit foreground action. */
#include "mobile.h"
#include <string.h>
#define POP(t) MMI(0x16f1b1, void, text, unsigned, unsigned, unsigned)(t, 3, 5, 0)
#define STOP_SMS() MMI(0xdab4b, void, unsigned)(BOT_SMS_TIMER)

static int here(void)
{
    return MMI(0x12c1c0, unsigned, void)() == BOT_GROUP &&
           MMI(0x12c220, unsigned, void)() == BOT_HOME;
}
static struct view *get(void)
{
    if (!MMI(0x12c238, unsigned, unsigned)(BOT_GROUP))
        return 0;
    struct view *s = MMI(0x12c018, void *, unsigned)(BOT_GROUP);
    return s && s->gid == BOT_GROUP && s->mobile ? s : 0;
}

static void reset_setup(struct view *s)
{
    struct mobile *m = s->mobile;
    if (m->mode == SETUP_SMS)
        STOP_SMS();
    m->mode = SETUP_HOME;
    mx_clear(m->proposed, sizeof(m->proposed));
    if (m->ready)
        return;
    mx_clear(&m->setup, sizeof(m->setup));
    mx_clear(&s->task, sizeof(s->task));
    mx_clear(s->address, sizeof(s->address));
    mx_clear(s->peer, sizeof(s->peer));
    s->status = 0;
}

static void lock(struct view *s)
{
    struct mobile *m = s->mobile;
    if (m) {
        bot_stop(s);
        if (m->mode == SETUP_SMS)
            STOP_SMS();
        mx_clear(m, sizeof(*m));
        RELEASE(m);
    }
    mx_clear(s, offsetof(struct view, gid));
    mx_clear(s->draft, offsetof(struct view, exchange) - offsetof(struct view, draft));
    s->chat.visible = 1;
}

static text result(int rc)
{
    switch (rc) {
    case MX_TIME:
        return u"Проверьте часы";
    case MX_AUTH:
        return u"MAX отклонил ключ";
    case MX_ADDRESS:
        return u"Другой ID бота";
    case MX_WEBHOOK:
        return u"У бота есть вебхук";
    case MX_PAIRING:
        return u"Напишите боту в MAX";
    case MX_UNCERTAIN:
        return u"Уточните у родителя";
    case MX_TRUST:
    case MX_PEER:
        return u"Ошибка сертификата";
    case MX_TLS:
        return u"Ошибка TLS";
    case MX_MEMORY:
        return u"Нет памяти";
    case MX_RNG:
    case BOT_SEED:
        return u"Проверьте установку";
    case MX_LIMIT:
        return u"Ответ слишком велик";
    case MX_DATA:
    case MX_PROTOCOL:
        return u"Ошибка ответа";
    case MX_API:
        return u"Ошибка API MAX";
    case BOT_CARD:
        return u"Ошибка файла MAX";
    case BOT_ROOT:
        return u"Нужен I17MAX.CER";
    case BOT_NO_CARD:
    case RADIO_CARD:
        return u"Вставьте карту памяти";
    case BOT_CHANGED:
        return u"Другая запись MAX";
    case BOT_STATE:
    case BOT_SAVED:
        return u"Ошибка сохранения";
    case BOT_ABORT:
        return u"Отменено";
    case RADIO_BUSY:
        return u"Сеть занята";
    case RADIO_PROFILE:
        return u"Проверьте SIM и APN";
    case RADIO_STALL:
        return u"Время ожидания вышло";
    case BOT_INPUT:
        return u"Проверьте ID и ключ";
    default:
        return u"Ошибка соединения";
    }
}

static void label(u16 *to, const char *from)
{
    while (*from)
        *to++ = (u8)*from++;
    *to = 0;
}
static void details(struct view *s)
{
    s->address[0] = '@';
    label(s->address + 1, s->task.name);
    label(s->peer, "ID ");
    label(s->peer + 3, s->task.parent);
}
static void signed_in(struct view *s)
{
    s->attached = 2;
    s->mobile->ready = 1;
    s->mobile->mode = SETUP_HOME;
    mx_clear(&s->mobile->setup, sizeof(s->mobile->setup));
    mx_clear(s->task.text, sizeof(s->task.text));
    details(s);
    s->online = s->chat.enabled = s->chat.inbox.slot = 1;
}
void bot_finish(struct view *s, int rc)
{
    struct mobile *m = s->mobile;
    if (!m)
        return;
    unsigned op = m->op;
    m->op = 0;
    if ((op == MX_POST || op == MX_POLL) && s->task.command) {
        s->status = rc ? rc : MX_CONFIG;
        s->exchange(0, 0, s, 0);
        mx_clear(s->task.text, sizeof(s->task.text));
    }
    if (op == MX_POST && s->chat.pending)
        rc = MX_UNCERTAIN;
    text message = rc ? result(rc) : 0;
    if (op == MX_DISCOVER) {
        s->task.command = 0;
        if (!rc) {
            mx_clear(m->setup.token, sizeof(m->setup.token));
            m->mode = SETUP_CHAT;
            details(s);
        } else {
            mx_clear(&s->task, sizeof(s->task));
            mx_clear(m->setup.key, sizeof(m->setup.key));
            mx_clear(&m->setup.pending, sizeof(m->setup.pending));
            if (rc == BOT_ABORT)
                reset_setup(s);
        }
    }
    if (!rc && op == RESET_LOCAL) {
        reset_setup(s);
        message = u"Сброс MAX выполнен";
    }
    if (op == UNLOCK && rc == BOT_NO_KEY) {
        reset_setup(s);
        message = 0;
    } else if ((op == UNLOCK && rc) || op == UNPAIR || rc == BOT_CHANGED || rc == BOT_STATE ||
               rc == BOT_SAVED || (m->ready && rc == MX_AUTH)) {
        lock(s);
        s->status = rc;
        if (!rc)
            message = u"Привязка удалена";
    } else if (!rc) {
        if (op == READ_CA)
            m->mode = SETUP_HASH;
        if (op == RESET_CA || op == SET_CA) {
            m->mode = SETUP_HOME;
            message = m->custom_root ? u"Сертификат с карты" : u"Встроенный НУЦ";
        }
        if (op == UNLOCK || op == SAVE_DIALOG)
            signed_in(s);
        if (op == CHANGE_SIM)
            message = m->sim == 1 ? u"Интернет SIM 1" : u"Интернет SIM 2";
        if (op == MX_POLL)
            message = s->unread ? u"Новое сообщение" : u"Новых сообщений нет";
        if (op == MX_POST)
            message = u"MAX принял сообщение";
        if (op == SAVE_DIALOG)
            message = u"Чат сохранён";
    }
    if (here()) {
        s->redraw(s);
        if (message)
            POP(message);
    }
}
static void launch(struct view *s, unsigned op)
{
    s->mobile->op = op;
    int rc = bot_launch(s);
    if (rc)
        bot_finish(s, rc);
    else
        s->redraw(s);
}

static void start(struct view *s, int setup)
{
    s->status = MX_MEMORY;
    struct mobile *m = ALLOC(sizeof(*m));
    if (!m)
        return;
    memset(m, 0, sizeof(*m));
    m->zone = 3;
    m->sim = !MMI(0x16a319, unsigned, unsigned)(1) && MMI(0x16a319, unsigned, unsigned)(2) ? 2 : 1;
    s->mobile = m;
    s->status = 0;
    if (!setup) {
        m->op = UNLOCK;
        int rc = bot_launch(s);
        if (rc) {
            lock(s);
            s->status = rc;
        }
    }
}

static int allowed(unsigned c, int id)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')
        return 1;
    return !id && (c == '-' || c == '.' || c == ':' || c == '+' || c == '/' || c == '=');
}

static int input(char *out, const u16 *in, int id)
{
    if (id && *in == '@')
        ++in;
    unsigned n = 0;
    for (; in[n]; n++)
        if (n >= (id ? 64 : TOKEN_MAX) || !allowed(in[n], id))
            return 0;
    if (n < (id ? 1 : 16))
        return 0;
    mx_clear(out, id ? 65 : TOKEN_MAX + 1);
    for (unsigned i = 0; i < n; i++)
        out[i] = (char)in[i];
    return 1;
}

static void edit(struct view *s, unsigned field)
{
    unsigned id = MMI(0x167951, unsigned, unsigned)(s->gid);
    if (!id)
        return;
    struct setup *a = &s->mobile->setup;
    unsigned limit = field == EDIT_ID ? 65 : TOKEN_MAX;
    s->editor = id;
    s->field = field;
    mx_clear(a->edit, sizeof(a->edit));
    if (field == EDIT_ID)
        label(a->edit, a->id);
    MMI(0x1679d9, void, unsigned, unsigned, unsigned)(id, BOT_TITLE, 0);
    MMI(0x16795d, void, unsigned, u16 *, unsigned, unsigned)(id, a->edit, (limit + 1) * 2, limit);
    MMI(0x167a0f, void, unsigned, unsigned, unsigned, unsigned)(id, 0x100, 0, 0);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(id, 0, 0x96);
    MMI(0x161cd9, void, unsigned, unsigned, unsigned)(id, 2, 0x96);
    MMI(0x167a31, void, unsigned)(id);
}
static void finish_edit(struct view *s, unsigned what)
{
    unsigned id = s->editor;
    struct setup *a = &s->mobile->setup;
    int bot = s->field == EDIT_ID;
    s->editor = s->field = 0;
    int invalid = 0;
    if (what == BOT_EDIT_OK) {
        unsigned n =
            MMI(0x167a51, unsigned, unsigned, u16 *, unsigned)(id, a->edit, sizeof(a->edit));
        if (n > TOKEN_MAX)
            invalid = 1;
        else {
            a->edit[n] = 0;
            invalid = !input(bot ? a->id : a->token, a->edit, bot);
        }
    }
    mx_clear(a->edit, sizeof(a->edit));
    if (what != BOT_EDIT_CLOSED)
        MMI(0x167a8d, void, unsigned)(id);
    if (invalid)
        POP(result(BOT_INPUT));
}

static void expired(void)
{
    struct view *s = get();
    if (s && s->mobile->mode == SETUP_SMS) {
        s->mobile->mode = SETUP_HOME;
        if (here()) {
            s->redraw(s);
            POP(u"Приём SMS завершён");
        }
    }
}

/* Only a complete reserved command is consumed. The caller has already
 * enforced the incoming filter, the exact international administrator
 * number, PID, class and encoding. Never echo the credential in the UI. */
int bot_sms_receive(const u8 *p, unsigned admin)
{
    u16 line[161];
    unsigned n = p[0xdc], ucs = p[0x39] == 8;
    if (p[0xdd] || (ucs && (n > 140 || (n & 1))) || n > 160)
        return 0;
    n >>= ucs;
    if (n < 22)
        return 0;
    p += 0xde;
    int consume = 0;
    for (unsigned i = 0; i < n; i++) {
        unsigned c = ucs ? (unsigned)p[i * 2] * 256 + p[i * 2 + 1] : p[i];
        if (!ucs && c == 17)
            c = '_';
        else if (!ucs && c == 0)
            c = '@';
        else if (!ucs && (c == 95 || c == 64))
            c = 0xffff; /* § or ¡, not ASCII */
        if (c < 32 || c > 126)
            goto done;
        line[i] = (u16)c;
    }
    line[n] = 0;
    if (line[0] != 'M' || line[1] != 'A' || line[2] != 'X' || line[3] != ' ')
        goto done;
    unsigned start = 4 + (line[4] == '@'), split = start;
    while (split < n && allowed(line[split], 1)) {
        if (start == 4 && (line[split] < '0' || line[split] > '9'))
            goto done;
        split++;
    }
    if (split == start || line[split] != ' ' || split - start > (start == 4 ? 19 : 64) ||
        n - split <= 16)
        goto done;
    line[split++] = 0;
    for (unsigned i = split; i < n; i++)
        if (!allowed(line[i], 0))
            goto done;
    consume = 1;
    if (!admin)
        goto done;
    struct view *s = get();
    if (!s || !here() || s->editor)
        goto done;
    struct mobile *m = s->mobile;
    if (m->ready || m->op || m->mode != SETUP_SMS)
        goto done;
    if (input(m->setup.id, line + 4, 1) && input(m->setup.token, line + split, 0)) {
        STOP_SMS();
        m->mode = SETUP_REVIEW;
        s->redraw(s);
    }
done:
    mx_clear(line, sizeof(line));
    return consume;
}

static text zone(struct mobile *m)
{
    u16 *v = m->clock;
    label(v, "UTC +");
    int n = m->zone;
    if (n < 0) {
        v[4] = '-';
        n = -n;
    }
    unsigned i = 5;
    if (n >= 10) {
        v[i++] = '1';
        n -= 10;
    }
    v[i++] = '0' + n;
    v[i] = 0;
    return v;
}

static unsigned rows(struct view *s)
{
    if (!s->mobile && !s->status)
        start(s, 0);
    struct mobile *m = s->mobile;
    text *v = s->rows;
    if (!m) {
        v[0] = result(s->status);
        v[1] = u"Повторить";
        v[2] = s->status == BOT_STATE ? u"Сброс MAX" : u"Настроить заново";
        return 3;
    }
    if (m->op) {
        v[0] = m->op == UNLOCK ? u"Открытие чата..." : u"Подождите...";
        v[1] = u"Отменить";
        return 2;
    }
    if (m->ready && m->mode == SETUP_HOME)
        return 0;
    struct setup *a = &m->setup;
    switch (m->mode) {
    case SETUP_RESET:
        v[0] = u"Назад";
        v[1] = u"Забыть чат и ключ";
        return 2;
    case SETUP_CERT:
        v[0] = m->custom_root ? u"Выбран свой корень" : u"Встроенный НУЦ";
        v[1] = u"Обновить с карты";
        v[2] = u"Вернуть встроенный";
        v[3] = u"Как обновить";
        return 4;
    case SETUP_GUIDE:
        v[0] = u"1. Корень НУЦ, DER";
        v[1] = u"2. Имя I17MAX.CER";
        v[2] = u"3. В корень microSD";
        v[3] = u"4. Обновить с карты";
        v[4] = u"5. Сверьте SHA-256";
        v[5] = u"с сайтом издателя";
        v[6] = u"6. Подтвердите";
        v[7] = u"Назад";
        return 8;
    case SETUP_HASH:
        v[0] = u"Сверьте SHA-256";
        for (unsigned j = 0; j < 4; j++) {
            u16 *line = s->display + 17 * j;
            v[j + 1] = line;
            for (unsigned k = 0; k < 8; k++) {
                unsigned c = m->proposed[j * 8 + k];
                line[k * 2] = "0123456789ABCDEF"[c >> 4];
                line[k * 2 + 1] = "0123456789ABCDEF"[c & 15];
            }
            line[16] = 0;
        }
        v[5] = u"Отменить";
        v[6] = u"Доверять для MAX";
        return 7;
    case SETUP_SMS:
        v[0] = u"Жду SMS 2 минуты";
        v[1] = u"MAX ID ключ";
        v[2] = u"Отменить";
        return 3;
    case SETUP_MANUAL:
        label(s->address, a->id);
        v[0] = *a->id ? s->address : u"ID или @имя бота";
        v[1] = *a->token ? u"Ключ введён" : u"Ввести ключ";
        v[2] = u"Продолжить";
        return 3;
    case SETUP_REVIEW:
        label(s->address, a->id);
        v[0] = s->address;
        v[1] = u"Напишите боту в MAX";
        v[2] = u"Проверить";
        v[3] = u"Отменить";
        return 4;
    case SETUP_CHAT: {
        unsigned i = 0;
        s->display[i++] = 0xab;
        while (i <= 24 && s->task.text[i - 1]) {
            s->display[i] = s->task.text[i - 1];
            i++;
        }
        s->display[i++] = 0xbb;
        s->display[i] = 0;
        v[0] = s->address;
        v[1] = s->peer;
        v[2] = s->display;
        v[3] = u"Подтвердить чат";
        v[4] = u"Отменить";
        return 5;
    }
    default:
        v[0] = u"Настроить по SMS";
        v[1] = u"Ввести вручную";
        v[2] = m->sim == 1 ? u"Интернет SIM 1" : u"Интернет SIM 2";
        v[3] = zone(m);
        v[4] = u"Сертификат MAX";
        return 5;
    }
}

static void cancel(struct view *s)
{
    bot_stop(s);
    bot_finish(s, BOT_ABORT);
}

static int choose(struct view *s)
{
    struct mobile *m = s->mobile;
    unsigned i = s->selected;
    if (!m) {
        if (i == 1 || i == 2) {
            unsigned reset = i == 2 && s->status == BOT_STATE;
            start(s, i == 2);
            if (reset && s->mobile)
                s->mobile->mode = SETUP_RESET;
        }
    } else if (m->op) {
        if (i == 1)
            cancel(s);
        return 1;
    } else if (m->ready && m->mode == SETUP_HOME)
        return 0;
    else
        switch (m->mode) {
        case SETUP_RESET:
            if (i == 1) {
                launch(s, RESET_LOCAL);
                return 1;
            }
            lock(s);
            s->status = BOT_STATE;
            break;
        case SETUP_GUIDE:
            if (i == 7)
                m->mode = SETUP_CERT;
            else if (i < 7)
                POP(s->rows[i]);
            break;
        case SETUP_CERT:
            if (i == 3)
                m->mode = SETUP_GUIDE;
            if (i == 1 || i == 2) {
                launch(s, i == 1 ? READ_CA : RESET_CA);
                return 1;
            }
            break;
        case SETUP_HASH:
            if (i == 6) {
                launch(s, SET_CA);
                return 1;
            }
            if (i == 5)
                reset_setup(s);
            else if (i < 5)
                POP(s->rows[i]);
            break;
        case SETUP_SMS:
            if (i == 2)
                reset_setup(s);
            else
                POP(u"Только от администратора");
            break;
        case SETUP_MANUAL:
            if (i < 2) {
                edit(s, i ? EDIT_KEY : EDIT_ID);
                return 1;
            }
            if (!*m->setup.id || !*m->setup.token) {
                POP(result(BOT_INPUT));
                return 1;
            }
            m->mode = SETUP_REVIEW;
            break;
        case SETUP_REVIEW:
            if (i == 2) {
                launch(s, MX_DISCOVER);
                return 1;
            }
            if (i == 3)
                reset_setup(s);
            else
                POP(i ? u"Личное сообщение до 24 знаков" : s->address);
            break;
        case SETUP_CHAT:
            if (i == 3) {
                launch(s, SAVE_DIALOG);
                return 1;
            }
            if (i == 4)
                reset_setup(s);
            else if (i < 3)
                POP(s->rows[i]);
            break;
        default:
            if (i <= 1 && !radio_card()) {
                POP(result(BOT_NO_CARD));
                return 1;
            }
            if (i == 0) {
                m->mode = SETUP_SMS;
                MMI(0x16ba8d, void, unsigned, unsigned, void (*)(void))
                (BOT_SMS_TIMER, 120000, expired);
            } else if (i == 1)
                m->mode = SETUP_MANUAL;
            else if (i == 2)
                m->sim = 3 - m->sim;
            else if (i == 3)
                m->zone = m->zone == 14 ? -12 : m->zone + 1;
            else if (i == 4)
                m->mode = SETUP_CERT;
        }
    s->redraw(s);
    return 1;
}

int bot_dispatch(unsigned what, struct view *s)
{
    struct mobile *m = s->mobile;
    switch (what) {
    case BOT_ROWS:
        return rows(s);
    case BOT_LINE:
        return (int)(m && m->sim == 2 ? u"SIM 2. Сменить на 1" : u"SIM 1. Сменить на 2");
    case BOT_SWITCH:
        if (m && !m->op)
            launch(s, CHANGE_SIM);
        break;
    case BOT_CHOICE:
        return choose(s);
    case BOT_SEND:
        if (m && !m->op)
            launch(s, s->task.command);
        break;
    case BOT_UNLINK:
        if (m && !m->op)
            launch(s, UNPAIR);
        break;
    case BOT_CA:
        if (m && m->ready && !m->op) {
            m->mode = SETUP_CERT;
            s->redraw(s);
        }
        break;
    case BOT_SETUP:
        if (m && !m->op) {
            unsigned sim = m->sim, custom = m->custom_root;
            int timezone = m->zone;
            lock(s);
            start(s, 1);
            if (s->mobile) {
                s->mobile->custom_root = custom;
                s->mobile->sim = sim;
                s->mobile->zone = timezone;
            }
            s->redraw(s);
        }
        break;
    case BOT_EDIT_OK:
    case BOT_EDIT_CANCEL:
    case BOT_EDIT_CLOSED:
        if (m && m->mode == SETUP_MANUAL && s->editor)
            finish_edit(s, what);
        break;
    case BOT_DESTROY:
        lock(s);
        break;
    case BOT_BACK:
        if (!m)
            return 0;
        if (m->op)
            cancel(s);
        else if (m->mode != SETUP_HOME) {
            if (m->mode == SETUP_RESET) {
                lock(s);
                s->status = BOT_STATE;
            } else if (m->mode == SETUP_GUIDE)
                m->mode = SETUP_CERT;
            else
                reset_setup(s);
            s->redraw(s);
        } else
            return 0;
        return 1;
    }
    return 0;
}
