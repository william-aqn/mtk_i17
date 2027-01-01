/* V315 incoming rules. A phonebook suffix is only an index key. Every
 * candidate is checked against the complete stored number before allowing. */
#include "access.h"

int access_number(struct phone_key *out, const char *digits, unsigned length, int local)
{
    if (!digits || length < 8 || length > 15 || digits[0] == '0')
        return 0;
    for (unsigned i = 0; i < 8; i++)
        out->digit[i] = 0xff;
    for (unsigned i = 0; i < length; i++) {
        unsigned digit = (unsigned)(digits[i] - '0');
        if (digit > 9)
            return 0;
        if (!i && local && length == 11 && digit == 8)
            digit = 7;
        if (i & 1)
            out->digit[i >> 1] = (u8)((out->digit[i >> 1] & 0xf0) | digit);
        else
            out->digit[i >> 1] = (u8)((digit << 4) | 15);
    }
    return 1;
}

/* Only a single leading '+' and decimal digits. Do not silently drop
 * service codes, pause sequences, extensions or a truncated last digit. */
int access_wide(struct phone_key *out, const u16 *text, unsigned capacity)
{
    char digits[DIGIT_LIMIT];
    if (!text || !capacity)
        return 0;
    unsigned plus = text[0] == '+';
    for (unsigned i = plus; i < capacity; i++) {
        if (!text[i])
            return access_number(out, digits, i - plus, !plus);
        if (i - plus >= DIGIT_LIMIT || text[i] < '0' || text[i] > '9')
            return 0;
        digits[i - plus] = (char)text[i];
    }
    return 0;
}

int access_decode(const struct phone_key *key, char *plain)
{
    unsigned n = 0;
    for (unsigned i = 0; i < 16; i++) {
        unsigned digit = key->digit[i >> 1];
        digit = (i & 1) ? (digit & 15) : (digit >> 4);
        if (digit == 15)
            continue;
        if (n != i || digit > 9 || (!i && !digit) || i == 15)
            return 0;
        plain[n++] = (char)('0' + digit);
    }
    plain[n] = 0;
    return n >= 8 ? (int)n : 0;
}

static int same(const struct phone_key *a, const struct phone_key *b)
{
    for (unsigned j = 0; j < 8; j++)
        if (a->digit[j] != b->digit[j])
            return 0;
    return 1;
}

int access_index(const struct preferences *s, const struct phone_key *key)
{
    if (s->count <= MAX_ALLOWED)
        for (unsigned i = 0; i < s->count; i++)
            if (same(&s->entries[i], key))
                return (int)i;
    return -1;
}

struct row {
    u16 id, unused;
    u32 suffix;
};
struct directory {
    u8 ready, state, digits, unused;
    u16 count, names;
};
#define DIRECTORY ((const volatile struct directory *)0xf01885f8u)
#define INDEX ((const volatile struct row *)0xf01869d8u)
#define MAX_CONTACTS 900
_Static_assert(sizeof(struct row) == 8, "Phonebook index");

int access_book_ready(void)
{
    /* This is also the initialization mask checked by UI+11e0a4. */
    return MMI(0x165c19, unsigned, void)() && DIRECTORY->ready &&
           (*(const volatile u8 *)0xf0172598u & 7) == 7 && DIRECTORY->count <= MAX_CONTACTS;
}
int access_book_count(void)
{
    unsigned n = DIRECTORY->count;
    return n <= MAX_CONTACTS && access_book_ready() ? (int)n : -1;
}

int access_from_book(unsigned id, struct phone_key *out)
{
    if (id >= MAX_CONTACTS || !access_book_ready() ||
        !MMI(0x11e0a5, int, unsigned, unsigned)(id, 8))
        return 0;
    /* Use the device's own PHB service for both phone and SIM entries.
     * The SIM path reuses its buffer, so consume it before making any calls. */
    const char *src = MMI(0x10f4b9, const char *, unsigned, unsigned, void *)(id, 0, 0);
    if (!src)
        return 0;
    unsigned plus = src[0] == '+', n = 0;
    char digits[16];
    for (unsigned i = plus; i < 42; i++) {
        char c = src[i];
        if (!c)
            return access_number(out, digits, n, !plus);
        if (c == ' ' || c == '-' || c == '(' || c == ')')
            continue;
        if (n == 15 || c < '0' || c > '9')
            return 0;
        digits[n++] = c;
    }
    return 0;
}

static int listed(const struct phone_key *key, int only_phone)
{
    int count = access_book_count();
    if (count <= 0)
        return 0;
    /* Stock key generation uses at most nine trailing digits. For +7/8
     * those digits are identical. Never decide from a name or key alone. */
    char digits[16];
    if (!access_decode(key, digits))
        return 0;
    u32 suffix = MMI(0x161429, u32, const char *)(digits);
    if (suffix >= 1000000000u)
        return 0;
    for (int i = 0; i < count; i++) {
        if (INDEX[i].suffix != suffix)
            continue;
        unsigned id = INDEX[i].id;
        if (only_phone && id >= 500)
            continue;
        struct phone_key contact;
        if (access_from_book(id, &contact) && same(&contact, key) && DIRECTORY->ready &&
            DIRECTORY->count == count && INDEX[i].id == id && INDEX[i].suffix == suffix)
            return 1;
    }
    return 0;
}

int book_duplicate(const struct phone_key *key) { return listed(key, 1); }

int access_matches(const struct preferences *s, const struct phone_key *key)
{
    if (s->mode == CONTACTS)
        return listed(key, 0);
    return s->mode == SELECTED && access_index(s, key) >= 0;
}

static int check_origin(const struct preferences *s, const u8 *origin)
{
    if (!origin)
        return 0;
    u8 toa = origin[0], count = origin[1];
    if (!count || count > DIGIT_LIMIT)
        return 0;
    int local = toa == 0xa1 && s->russian && count == 11 && origin[2] == '8';
    struct phone_key number;
    return (toa == 0x91 || local) &&
           access_number(&number, (const char *)origin + 2, count, local) &&
           access_matches(s, &number);
}

int access_voice(const u8 *origin, const u8 *wide, unsigned units)
{
    struct preferences s;
    if (access_load(&s) < 0)
        return 1;
    if (s.mode == ANY)
        return 0;
    if (!origin || !wide || !units || units > 16)
        return 1;
    unsigned plus = wide[0] == '+';
    if (origin[1] != units - plus || origin[1] > 15 || wide[2 * units] || wide[2 * units + 1] ||
        (plus && origin[0] != 0x91) || origin[origin[1] + 2])
        return 1;
    for (unsigned i = 0; i < units; i++) {
        if (wide[2 * i + 1] || (i >= plus && wide[2 * i] != origin[2 + i - plus]))
            return 1;
    }
    return !check_origin(&s, origin);
}

int access_sms(const u8 *origin)
{
    struct preferences s;
    if (access_load(&s) < 0)
        return 1;
    return s.mode != ANY && !check_origin(&s, origin);
}

int maxbot_policy(void)
{
    struct preferences s;
    return access_load(&s) < 0 ? -1 : (int)s.mode;
}
