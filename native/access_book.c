/* V315 phone contacts. The removable drive is the only file destination.
 * Saving a new phone record is exclusively the stock interactive PHB CUI. */
#include "access.h"

typedef const u16 *text;
typedef void (*action)(void);
#define T(ru, en) (s->english ? u##en : u##ru)
#define OPEN ROM(0x43911, int, text, unsigned)
#define CLOSE ROM(0x4391b, int, int)
#define SIZE ROM(0x40b19, int, int, unsigned *)
#define SEEK ROM(0x5cf5f, int, int, unsigned, unsigned)
#define READ ROM(0x41eb7, int, int, void *, unsigned, unsigned *)
#define WRITE ROM(0x3f1a9, int, int, const void *, unsigned, unsigned *)
#define READ_ONLY 0x100
#define CREATE 0x10000
#define NOT_FOUND (-9)
#define LIMIT 500
#define FLAGS(id) MMI(0x104e39, unsigned, unsigned)(id)
#define NAME(id) MMI(0x23d655, text, unsigned)(id)
#define PHONE(id) MMI(0x10f4b9, const char *, unsigned, unsigned, void *)(id, 0, 0)
#define GROUP() MMI(0x12c1c0, unsigned, void)()
#define SCREEN() MMI(0x12c220, unsigned, void)()
#define LEAVE() MMI(0x12c208, void, void)()
#define ROW_SIZE 256
#define HEADER "BEGIN:VCARD\r\nVERSION:3.0\r\nN:"
#define TEL "TEL;TYPE=CELL:"
#define END "END:VCARD\r\n"
enum { HOME = 0xbd00, EXPORT, PREVIEW, INFO };
enum {
    DONE,
    NEXT,
    NO_CARD,
    MISSING,
    IO_ERROR,
    INVALID,
    NOT_READY,
    NO_SPACE,
    EMPTY,
    FILE_LIMIT,
    EDIT_ERROR,
    BAD_CONTACT,
    EXPORTED,
    GUIDE
};

struct book {
    u16 gid, english, editor, selection, count, advance;
    unsigned status, length, offset, done, total, saved, skipped, digest;
    u16 path[16], title[42], name[21], phone[42], display[241];
    text rows[6];
    u8 wire[ROW_SIZE], check[ROW_SIZE];
};
struct panel {
    u16 gid, pad, id, spare;
    struct book *s;
};
struct event {
    u16 id, size;
    struct book *s;
    u16 sender, pad;
    int result;
    u16 index, field;
};
_Static_assert(sizeof(struct book) < 2048 && sizeof(struct event) == 20, "V315 contact UI layout");

static u16 *put(u16 *to, text src)
{
    while (*src)
        *to++ = *src++;
    *to = 0;
    return to;
}

/* Keep these bounded subtract loops on ARMv5TE without a division runtime. */
static u16 *decimal(u16 *p, volatile unsigned n)
{
    unsigned h = 0, t = 0;
    while (n >= 100) {
        n -= 100;
        ++h;
    }
    while (n >= 10) {
        n -= 10;
        ++t;
    }
    if (h)
        *p++ = '0' + h;
    if (h || t)
        *p++ = '0' + t;
    *p++ = '0' + n;
    *p = 0;
    return p;
}

static int printable(unsigned c)
{
    return c >= 32 && c < 0xfffe && (c < 127 || c > 159) && (c < 0xd800 || c >= 0xe000) &&
           (c < 0x2028 || c > 0x202e) && (c < 0x2066 || c > 0x2069);
}

static int valid(const struct book *s)
{
    if (!s->name[0] && !s->phone[0])
        return 0;
    for (unsigned i = 0; s->name[i]; ++i)
        if (i >= 20 || !printable(s->name[i]))
            return 0;
    if (s->phone[0]) {
        unsigned first = s->phone[0] == '+';
        if (!s->phone[first])
            return 0;
        for (unsigned i = first; s->phone[i]; ++i) {
            unsigned c = s->phone[i];
            if (i - first >= 40 || ((c < '0' || c > '9') && c != '*' && c != '#' && c != 'p' &&
                                    c != 'P' && c != 'w' && c != 'W'))
                return 0;
        }
    }
    return 1;
}

static u8 *bytes(u8 *p, const char *src)
{
    while (*src)
        *p++ = (u8)*src++;
    return p;
}

static u8 *escaped(u8 *p, text str)
{
    while (*str) {
        unsigned c = *str++;
        if (c < 128) {
            if (c == ',' || c == ';' || c == '\\')
                *p++ = '\\';
            *p++ = c;
        } else {
            if (c < 2048)
                *p++ = 192 | (c >> 6);
            else {
                *p++ = 224 | (c >> 12);
                *p++ = 128 | ((c >> 6) & 63);
            }
            *p++ = 128 | (c & 63);
        }
    }
    return p;
}

static u8 *hex8(u8 *p, unsigned n)
{
    for (int j = 28; j >= 0; j -= 4)
        *p++ = "0123456789ABCDEF"[(n >> j) & 15];
    return p;
}

/* 251 bytes at most. N and FN can each occupy 60 UTF-8 bytes.
 * X-I17 binds a record to its ordinal and the expected number of cards. */
static unsigned encode(struct book *s, u8 *buf, unsigned index)
{
    if (!valid(s))
        return 0;
    u8 *p = escaped(bytes(buf, HEADER), s->name);
    p = escaped(bytes(p, ";;;;\r\nFN:"), s->name[0] ? s->name : s->phone);
    if (s->phone[0])
        p = escaped(bytes(p, "\r\n" TEL), s->phone);
    p = hex8(bytes(p, "\r\nX-I17:"), (s->total << 16) | index);
    p = hex8(p, access_sum(buf, p - buf));
    return bytes(p, "\r\n" END) - buf;
}

static int parse(struct book *s, unsigned size, unsigned index)
{
    const u8 *p = s->wire + sizeof(HEADER) - 1, *end = s->wire + size;
    unsigned n = 0;
    while (p < end && *p != ';') {
        if (n == 20)
            return 0;
        unsigned c = *p++;
        if (c == '\\') {
            if (p >= end)
                return 0;
            c = *p++;
        } else if (c >= 128) {
            if (c < 194 || c >= 240)
                return 0;
            unsigned k = c >= 224 ? 2 : 1;
            c &= k == 2 ? 15 : 31;
            while (k--) {
                if (p >= end || (*p & 192) != 128)
                    return 0;
                c = (c << 6) | (*p++ & 63);
            }
        }
        if (!printable(c))
            return 0;
        s->name[n++] = c;
    }
    s->name[n] = 0;
    for (unsigned j = 0; j < 2; j++) {
        while (p < end && *p != '\n')
            ++p;
        if (p == end)
            return 0;
        ++p;
    }
    n = 0;
    if (p < end && *p == 'T') {
        if ((unsigned)(end - p) < sizeof(TEL))
            return 0;
        p += sizeof(TEL) - 1;
        while (p < end && *p != '\r') {
            if (n >= 41 || !*p)
                return 0;
            s->phone[n++] = *p++;
        }
    }
    s->phone[n] = 0;
    if (index == 1) {
        unsigned total = 0;
        /* 24-byte X-I17 line immediately before END:VCARD. */
        const u8 *h = end - (sizeof(END) - 1) - 18;
        for (unsigned j = 0; j < 4; j++) {
            unsigned c = h[j];
            if (c >= '0' && c <= '9')
                c -= '0';
            else if (c >= 'A' && c <= 'F')
                c = c - 'A' + 10;
            else
                return 0;
            total = total * 16 + c;
        }
        if (!total || total > LIMIT)
            return 0;
        s->total = total;
    }
    if (index > s->total || encode(s, s->check, index) != size)
        return 0;
    for (unsigned j = 0; j < size; ++j)
        if (s->check[j] != s->wire[j])
            return 0;
    return 1;
}

static int drive(struct book *s)
{
    int letter = ROM(0x5e00d, int, unsigned, unsigned, unsigned)(0x10, 1, 1);
    if (letter < 'A' || letter > 'Z' || ROM(0x444bd, int, int, unsigned)(letter, 0) < 0)
        return 0;
    s->path[0] = letter;
    return 1;
}

static int filename(struct book *s, int backup, int create)
{
    if (!drive(s))
        return NO_CARD;
    if (!backup) {
        put(s->path + 1, u":\\IMPORT.VCF");
        return DONE;
    }
    put(s->path + 1, u":\\BOOK00.VCF");
    for (unsigned num = 99; num; --num) {
        unsigned hi = 0;
        volatile unsigned lo = num;
        while (lo >= 10) {
            lo -= 10;
            ++hi;
        }
        s->path[7] = '0' + hi;
        s->path[8] = '0' + lo;
        int fd = OPEN(s->path, READ_ONLY);
        if (fd == NOT_FOUND)
            continue;
        if (fd < 0 || CLOSE(fd) < 0)
            return IO_ERROR;
        if (!create)
            return DONE;
        if (num == 99)
            return FILE_LIMIT;
        if (++s->path[8] > '9') {
            s->path[8] = '0';
            ++s->path[7];
        }
        return DONE;
    }
    return create ? DONE : MISSING;
}

static int duplicate(struct book *s)
{
    struct phone_key key;
    if (access_wide(&key, s->phone, 42))
        return book_duplicate(&key);
    /* Name-only contacts and short/service numbers have no ordinary key. */
    for (unsigned id = 0; id < LIMIT; ++id) {
        unsigned fields = FLAGS(id);
        if (!(fields & 1))
            continue;
        if (!s->phone[0] && (fields & 10) == 2) {
            text v = NAME(id);
            unsigned k = 0;
            while (k < 20 && v[k] && v[k] == s->name[k])
                ++k;
            if (!v[k] && !s->name[k])
                return 1;
        } else if (s->phone[0] && (fields & 8)) {
            const char *v = PHONE(id);
            if (!v)
                continue;
            unsigned k = 0;
            while (k < 41 && v[k] && v[k] == s->phone[k])
                ++k;
            if (!v[k] && !s->phone[k])
                return 1;
        }
    }
    return 0;
}

static unsigned one(struct book *s, int fd)
{
    unsigned n = s->length - s->offset, actual = 0;
    if (n > ROW_SIZE)
        n = ROW_SIZE;
    if (SEEK(fd, s->offset, 0) != (int)s->offset || READ(fd, s->wire, n, &actual) != 0 ||
        actual != n)
        return IO_ERROR;
    static const char end[] = "\n" END;
    for (unsigned j = 80; j <= n; ++j) {
        unsigned k = 0;
        while (k < sizeof(end) - 1 && s->wire[j - (sizeof(end) - 1) + k] == end[k])
            ++k;
        if (k != sizeof(end) - 1)
            continue;
        if (!parse(s, j, s->done + 1))
            return INVALID;
        s->offset += j;
        ++s->done;
        s->digest = s->digest * 16777619u ^ access_sum(s->wire, j);
        return DONE;
    }
    return INVALID;
}

/* Validate all records before any editor opens. No open file handles
 * across user decisions. Revalidate each preview on a fresh read. */
int book_read(struct book *s, int verify)
{
    unsigned letter = s->path[0];
    if (!drive(s) || letter != s->path[0])
        return NO_CARD;
    if (!access_book_ready())
        return NOT_READY;
    int fd = OPEN(s->path, READ_ONLY);
    if (fd < 0)
        return fd == NOT_FOUND ? MISSING : IO_ERROR;
    unsigned length = 0;
    int state = DONE;
    if (SIZE(fd, &length) < 0)
        state = IO_ERROR;
    else if (!length || length > LIMIT * ROW_SIZE || (!verify && length != s->length))
        state = INVALID;
    else if (verify) {
        s->length = length;
        s->done = s->offset = s->total = s->digest = 0;
    }
    while (state == DONE && s->offset < length) {
        state = one(s, fd);
        if (!verify && state == DONE) {
            if (duplicate(s))
                ++s->skipped;
            else
                state = NEXT;
        }
    }
    if (CLOSE(fd) < 0)
        return IO_ERROR;
    if (state == DONE && (s->offset != length || s->done != s->total))
        return INVALID;
    if (!access_book_ready())
        return NOT_READY;
    return state;
}

static int phone_contact(struct book *s, unsigned id)
{
    unsigned flags = FLAGS(id);
    if (!(flags & 1))
        return 0;
    unsigned n = 0;
    if (flags & 2) {
        text name = NAME(id);
        while (n < 20 && name[n]) {
            s->name[n] = name[n];
            ++n;
        }
        if (!n || name[n])
            return -1;
    }
    s->name[n] = 0;
    n = 0;
    if (flags & 8) {
        const char *number = PHONE(id);
        if (!number)
            return -1;
        while (n < 41 && number[n]) {
            s->phone[n] = (u8)number[n];
            ++n;
        }
        if (!n || number[n])
            return -1;
    }
    s->phone[n] = 0;
    return valid(s) ? 1 : -1;
}

int book_export(struct book *s)
{
    if (!access_book_ready())
        return NOT_READY;
    unsigned total = MMI(0x24ec15, unsigned, void)();
    if (!total)
        return EMPTY;
    if (total > LIMIT)
        return NOT_READY;
    int status = filename(s, 1, 1);
    if (status)
        return status;
    int fd = OPEN(s->path, READ_ONLY);
    if (fd >= 0) {
        CLOSE(fd);
        return IO_ERROR;
    }
    if (fd != NOT_FOUND)
        return IO_ERROR;
    /* CREATE, never CREATE_ALWAYS. Do not truncate a pre-existing backup. */
    fd = OPEN(s->path, CREATE);
    if (fd < 0)
        return IO_ERROR;
    unsigned size = 0, count = 0, digest = 0;
    if (SIZE(fd, &size) < 0 || size)
        status = IO_ERROR;
    s->total = total;
    for (unsigned id = 0; id < LIMIT && !status; ++id) {
        int result = phone_contact(s, id);
        if (!result)
            continue;
        if (result < 0 || ++count > total) {
            status = BAD_CONTACT;
            break;
        }
        unsigned len = encode(s, s->wire, count), actual = 0;
        if (!len || WRITE(fd, s->wire, len, &actual) != 0 || actual != len)
            status = IO_ERROR;
        digest = digest * 16777619u ^ access_sum(s->wire, len);
    }
    if (CLOSE(fd) < 0)
        return IO_ERROR;
    if (status)
        return status;
    if (count != total || !access_book_ready())
        return NOT_READY;
    status = book_read(s, 1);
    if (status || total != s->total || s->digest != digest)
        return IO_ERROR;
    return EXPORTED;
}

static int begin(struct book *s, int backup)
{
    int status = filename(s, backup, 0);
    if (status)
        return status;
    status = book_read(s, 1);
    if (status)
        return status;
    s->offset = s->done = s->saved = s->skipped = s->digest = 0;
    return book_read(s, 0);
}

static int edit(struct book *s)
{
    /* V315 has one save CUI slot (0x20a7). Its allocator may close an
     * existing group to reuse it. Never take over another editor. */
    if (!access_book_ready() || !MMI(0x168085, int, unsigned)(0) ||
        *(const volatile u32 *)0xf016ce9cu)
        return NOT_READY;
    if (duplicate(s)) {
        ++s->skipped;
        return book_read(s, 0);
    }
    if (MMI(0x24ec15, unsigned, void)() >= LIMIT)
        return NO_SPACE;
    /* Same create / prefill / run sequence as UI+24F7B0. Only a fresh
     * ADD context is accepted. 1 = phone, 2/3 = SIM, 7 = choose storage. */
    unsigned id = MMI(0x139341, unsigned, unsigned)(s->gid);
    if (!id)
        return EDIT_ERROR;
    unsigned slot = MMI(0x1291dd, unsigned, unsigned)(id);
    u8 *ctx = slot < 30 ? MMI(0x129201, u8 *, unsigned)(slot) : 0;
    if (!ctx || *(u16 *)ctx != id || *(u16 *)(ctx + 2) != s->gid ||
        *(u16 *)(ctx + 0x1a) != 0xffff || ctx[0x30] != 7 || ctx[0x31] != 1 ||
        !*(u32 *)(ctx + 0x2c)) {
        MMI(0x13638d, void, unsigned)(id);
        return EDIT_ERROR;
    }
    ctx[0x30] = 1;
    s->editor = id;
    if (s->name[0])
        MMI(0x24fad1, void, unsigned, u16 *, unsigned)(id, s->name, 0);
    if (s->phone[0])
        MMI(0x125221, void, unsigned, u16 *)(id, s->phone);
    MMI(0x1393f1, void, unsigned)(id);
    return NEXT;
}

static void show(struct panel *p);
static void choose(void);
static void open_screen(struct book *s, unsigned id)
{
    MMI(0x12c1b8, void, unsigned, unsigned, void (*)(struct panel *), void *)(s->gid, id, show, s);
}

static struct book *active(void)
{
    unsigned id = SCREEN(), gid = GROUP();
    if (id < HOME || id > INFO)
        return 0;
    struct book *s = MMI(0x12c018, struct book *, unsigned)(gid);
    return s && s->gid == gid && !s->editor ? s : 0;
}

static void highlight(unsigned n)
{
    struct book *s = active();
    if (s && n < s->count)
        s->selection = n;
}

static void back(void)
{
    if (active())
        LEAVE();
}

static void description(struct book *s, unsigned id)
{
    u16 *p = s->display;
    if (id == EXPORT) {
        put(p, T("Сохранить имена и номера из памяти телефона на карту? Файл VCF смогут прочитать "
                 "другие. Контакты SIM не копируются. OK — сохранить.",
                 "Save phone names and numbers to the card? Others can read this VCF. SIM contacts "
                 "are excluded. OK to save."));
        return;
    }
    text msg;
    switch (s->status) {
    case DONE:
        p = decimal(put(p, T("Сохранено: ", "Saved: ")), s->saved);
        decimal(put(p, T("\nПропущено: ", "\nSkipped: ")), s->skipped);
        return;
    case EXPORTED:
        p = decimal(put(p, T("Сохранено: ", "Saved: ")), s->total);
        put(put(p, u"\n"), s->path + 3);
        return;
    case NO_CARD:
        msg = T("Вставьте карту памяти", "Insert memory card");
        break;
    case MISSING:
        msg = T("Нет файла на карте", "File not found");
        break;
    case INVALID:
        msg = T("Ошибка VCF. Подготовьте файл на ПК.", "Invalid VCF. Use the PC tool.");
        break;
    case NOT_READY:
        msg = T("Книга не готова", "Phonebook not ready");
        break;
    case EMPTY:
        msg = T("В телефоне нет контактов", "No phone contacts");
        break;
    case NO_SPACE:
        msg = T("Память телефона заполнена", "Phonebook full");
        break;
    case FILE_LIMIT:
        msg = T("Уже есть BOOK99.VCF", "BOOK99.VCF exists");
        break;
    case EDIT_ERROR:
        msg = T("Ошибка редактора", "Editor unavailable");
        break;
    case BAD_CONTACT:
        msg = T("Ошибка чтения контакта", "Cannot read contact");
        break;
    case GUIDE:
        msg = T("Экспорт: BOOK01.VCF и далее. Импорт: IMPORT.VCF с ПК или копия i17. Сохраняйте по "
                "одному. В режиме «Только из книги» новые номера тоже разрешены.",
                "Export to BOOK01.VCF and up. Import IMPORT.VCF from PC or an i17 backup. Save one "
                "by one. Contacts-only mode allows new numbers.");
        break;
    default:
        msg = T("Проверьте карту и файл", "Check card and file");
        break;
    }
    p = put(p, msg);
    if (s->status == MISSING)
        put(put(p, u"\n"), s->path + 3);
}

static void render(struct book *s, unsigned id, void *history)
{
    MMI(0x16a11b, void, void)();
    s->selection = 0;
    s->count = 0;
    action run = choose;
    if (id == HOME || (id == PREVIEW && s->status == NEXT)) {
        if (id == HOME) {
            put(s->title, T("Контакты", "Contacts"));
            s->rows[0] = T("Экспорт на карту", "Export to card");
            s->rows[1] = T("Импорт с карты", "Import from card");
            s->rows[2] = T("Из копии i17", "Last i17 backup");
            s->rows[3] = T("Справка", "Help");
            s->count = 4;
        } else {
            u16 *p = decimal(s->title, s->done);
            decimal(put(p, u"/"), s->total);
            s->rows[0] = s->name[0] ? s->name : T("Без имени", "No name");
            s->rows[1] = s->phone[0] ? s->phone : T("Без номера", "No number");
            s->rows[2] = T("Новый контакт", "New contact");
            s->rows[3] = T("Пропустить", "Skip");
            s->rows[4] = T("Завершить", "Finish");
            s->count = 5;
        }
        MMI(0x1687a5, void, void (*)(unsigned))(highlight);
        MMI(0x165a91, void, text, unsigned, unsigned, unsigned, unsigned, text *, void *, void *,
            unsigned, unsigned, void *)
        (s->title, 0, 0x96, 0x1d, s->count, s->rows, 0, 0, 0, 0, history);
    } else {
        description(s, id);
        if (id != EXPORT)
            run = back;
        MMI(0x1692c9, void, unsigned, unsigned, unsigned, unsigned, text, unsigned, void *)
        (0x6e01, 0, 0x96, 0x1d, s->display, 241, history);
    }
    MMI(0x16b01f, void, action, unsigned)(run, 1);
    MMI(0x16a109, void, action, unsigned)(run, 1);
    MMI(0x16ae19, void, action, unsigned)(back, 1);
}

static void show(struct panel *p)
{
    if (!MMI(0x12c308, int, unsigned, unsigned, unsigned, void (*)(struct panel *),
             unsigned)(p->gid, p->id, 0, show, 2))
        return;
    struct book *s = p->s;
    void *history = MMI(0x12c1b0, void *, void)();
    if (p->id == PREVIEW && s->advance) {
        s->advance = 0;
        s->status = book_read(s, 0);
        history = 0;
    }
    render(s, p->id, history);
}

static void choose(void)
{
    struct book *s = active();
    if (!s)
        return;
    unsigned id = SCREEN(), i = s->selection;
    if (id == EXPORT) {
        s->status = book_export(s);
        LEAVE();
        open_screen(s, INFO);
    } else if (i >= s->count)
        return;
    else if (id == HOME) {
        if (!i) {
            open_screen(s, EXPORT);
            return;
        }
        s->advance = 0;
        s->status = i == 3 ? GUIDE : begin(s, i == 2);
        open_screen(s, s->status == NEXT ? PREVIEW : INFO);
    } else if (id == PREVIEW && s->status == NEXT) {
        if (i == 4) {
            LEAVE();
            return;
        }
        if (i == 3) {
            ++s->skipped;
            s->status = book_read(s, 0);
        } else {
            int rc = edit(s);
            if (s->editor)
                return;
            s->status = rc;
        }
        render(s, id, 0);
    }
}

static int process(struct event *evt)
{
    struct book *s = evt->s;
    if (!s)
        return 0;
    if (evt->id == 15) {
        access_clear(s, sizeof(*s));
        ROM(0x45d31, void, void *, unsigned, unsigned)(s, 0, 0);
    } else if (evt->size >= sizeof(*evt) && s->editor && evt->sender == s->editor &&
               (evt->id == 0x2063 || evt->id == 0x2064)) {
        unsigned id = s->editor;
        s->editor = 0;
        if (evt->id == 0x2063 && !evt->result && evt->index < LIMIT) {
            ++s->saved;
            s->advance = 1;
        }
        MMI(0x13638d, void, unsigned)(id);
    }
    return 0;
}

void book_open(unsigned parent)
{
    struct book *s = ROM(0x45d3f, struct book *, unsigned, unsigned, unsigned)(sizeof(*s), 0, 0);
    if (!s)
        return;
    access_clear(s, sizeof(*s));
    text label = MMI(0x12c2f0, text, unsigned)(0x912b);
    s->english = label && *label == 'W';
    s->gid = MMI(0x12c188, unsigned, unsigned, unsigned, int (*)(struct event *),
                 void *)(parent, 4, process, s);
    if (!s->gid) {
        ROM(0x45d31, void, void *, unsigned, unsigned)(s, 0, 0);
    } else if (MMI(0x12c190, unsigned, unsigned, unsigned)(s->gid, 1)) {
        open_screen(s, HOME);
    }
}
