/* Only a single complete JSON object may be used. String comparison is on
 * decoded data. Reject duplicate keys, including escaped forms. */
#include "json.h"
#include <string.h>

static int digit(unsigned c) { return c >= '0' && c <= '9'; }

static void space(struct mx_doc *d)
{
    for (;;) {
        char c = d->body[d->cursor];
        if (c != ' ' && c != '\n' && c != '\r' && c != '\t')
            return;
        d->cursor++;
    }
}

/* Decode strictly, rejecting overlong, surrogate and out-of-range values. */
static unsigned utf8(const char *s, unsigned *index)
{
    unsigned c = (unsigned char)s[(*index)++];
    if (c < 128)
        return c;
    if (c < 194 || c > 244)
        return 0;
    unsigned more = c < 224 ? 1 : c < 240 ? 2 : 3;
    c &= 63u >> more;
    for (unsigned j = 0; j < more; j++) {
        unsigned b = (unsigned char)s[(*index)++];
        if ((b & 192) != 128)
            return 0;
        c = (c << 6) + (b & 63);
    }
    if ((more == 2 && c < 2048) || (more == 3 && c < 65536) || (c >= 0xd800 && c < 0xe000) ||
        c > 0x10ffff)
        return 0;
    return c;
}

static unsigned unit(const char *s, unsigned *index)
{
    unsigned value = 0;
    for (unsigned k = 0; k < 4; k++) {
        unsigned c = (unsigned char)s[(*index)++];
        if (digit(c))
            c -= '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f')
            c = (c | 32) - 'a' + 10;
        else
            return 0;
        value = 16 * value + c;
    }
    return value;
}

static int string(struct mx_doc *d, struct mx_item *item)
{
    char *s = d->body;
    unsigned r = ++d->cursor, w = r;
    item->pos = r;
    while (s[r] != '"') {
        unsigned c = (unsigned char)s[r];
        if (c < 32)
            return 0;
        if (c == '\\') {
            c = (unsigned char)s[++r];
            ++r;
            if (c == 'u') {
                c = unit(s, &r);
                if (!c || (c >= 0xdc00 && c < 0xe000))
                    return 0;
                if (c >= 0xd800 && c < 0xdc00) {
                    if (s[r++] != '\\' || s[r++] != 'u')
                        return 0;
                    unsigned lo = unit(s, &r);
                    if (lo < 0xdc00 || lo >= 0xe000)
                        return 0;
                    c = 65536 + ((c - 0xd800) << 10) + (lo - 0xdc00);
                }
            } else {
                const char *keys = "\"\\/bfnrt";
                const char *k = strchr(keys, c);
                if (!c || !k)
                    return 0;
                c = "\"\\/\b\f\n\r\t"[k - keys];
            }
        } else {
            c = utf8(s, &r);
            if (!c)
                return 0;
        }
        if (c >= 65536) {
            s[w++] = (char)(240 | (c >> 18));
            s[w++] = (char)(128 | ((c >> 12) & 63));
        } else if (c >= 2048)
            s[w++] = (char)(224 | (c >> 12));
        if (c >= 128) {
            s[w++] = (char)((c < 2048 ? 192 : 128) | ((c >> 6) & 63));
            s[w++] = (char)(128 | (c & 63));
        } else
            s[w++] = (char)c;
    }
    item->size = w - item->pos;
    s[w] = 0;
    d->cursor = r + 1;
    return 1;
}

static int scalar(struct mx_doc *d)
{
    char *p = d->body + d->cursor, *start = p;
    if (*p == 't' || *p == 'f' || *p == 'n') {
        const char *word = *p == 't' ? "true" : *p == 'f' ? "false" : "null";
        while (*word)
            if (*p++ != *word++)
                return 0;
    } else {
        if (*p == '-')
            ++p;
        if (!digit(*p))
            return 0;
        if (*p == '0')
            ++p;
        else
            while (digit(*p))
                ++p;
        if (*p == '.') {
            if (!digit(*++p))
                return 0;
            while (digit(*p))
                ++p;
        }
        if (*p == 'e' || *p == 'E') {
            ++p;
            if (*p == '+' || *p == '-')
                ++p;
            if (!digit(*p))
                return 0;
            while (digit(*p))
                ++p;
        }
    }
    d->cursor += (unsigned)(p - start);
    return 1;
}

static unsigned value(struct mx_doc *d, unsigned depth)
{
    if (depth > 16 || d->count >= 2048)
        return 0;
    unsigned id = ++d->count;
    struct mx_item *it = d->item + id;
    space(d);
    it->pos = d->cursor;
    unsigned c = it->kind = (unsigned char)d->body[d->cursor];
    if (c == '"') {
        if (!string(d, it))
            return 0;
    } else if (c == '{' || c == '[') {
        char end = c == '{' ? '}' : ']';
        ++d->cursor;
        space(d);
        unsigned n = 0;
        if (d->body[d->cursor] != end)
            for (;;) {
                if (c == '{') {
                    if (n >= 96 || d->body[d->cursor] != '"')
                        return 0;
                    unsigned key = value(d, depth + 1);
                    if (!key)
                        return 0;
                    const char *name = d->body + d->item[key].pos;
                    for (unsigned i = id + 1; i < key; i = d->item[i + 1].next)
                        if (j_eq(d, i, name))
                            return 0;
                    space(d);
                    if (d->body[d->cursor++] != ':')
                        return 0;
                }
                if (!value(d, depth + 1))
                    return 0;
                ++n;
                space(d);
                if (d->body[d->cursor] == end)
                    break;
                if (d->body[d->cursor++] != ',')
                    return 0;
                space(d);
            }
        d->cursor++;
        it->size = n;
    } else {
        if (!scalar(d))
            return 0;
        it->size = d->cursor - it->pos;
    }
    it->next = d->count + 1;
    return id;
}

int j_parse(struct mx_doc *d)
{
    d->cursor = d->count = 0;
    memset(d->item, 0, sizeof(d->item[0]));
    d->body[MX_RESPONSE_MAX] = 0;
    if (!value(d, 0))
        return 0;
    space(d);
    return d->item[1].kind == '{' && !d->body[d->cursor];
}

int j_eq(const struct mx_doc *d, unsigned id, const char *text)
{
    const struct mx_item *it = d->item + id;
    return it->kind == '"' && it->size == strlen(text) &&
           !memcmp(d->body + it->pos, text, it->size);
}

unsigned j_get(const struct mx_doc *d, unsigned id, const char *key)
{
    if (d->item[id].kind == '{')
        for (unsigned i = id + 1; i < d->item[id].next; i = d->item[i + 1].next)
            if (j_eq(d, i, key))
                return i + 1;
    return 0;
}

int j_ascii(const struct mx_doc *d, unsigned id, char *out, unsigned capacity)
{
    const struct mx_item *it = d->item + id;
    if (it->kind != '"' || !it->size || it->size >= capacity)
        return 0;
    const char *s = d->body + it->pos;
    for (unsigned j = 0; j < it->size; j++)
        if ((unsigned char)s[j] < 33 || (unsigned char)s[j] > 126)
            return 0;
    memcpy(out, s, it->size + 1);
    return 1;
}

/* Signed 64-bit cursor or strictly positive user ID. Never round through
 * double or a 32-bit V315 long, never append arbitrary input to a URL. */
int j_decimal(const struct mx_doc *d, unsigned id, char *out, int positive_id)
{
    const struct mx_item *it = d->item + id;
    const char *s = d->body + it->pos;
    unsigned neg = it->kind == '-';
    if (!neg && !digit(it->kind))
        return 0;
    unsigned n = it->size - neg;
    if ((positive_id && (neg || *s == '0')) || !n || n > 19)
        return 0;
    for (unsigned j = neg; j < it->size; j++)
        if (!digit(s[j]))
            return 0;
    if (n == 19 && memcmp(s + neg, neg ? "9223372036854775808" : "9223372036854775807", 19) > 0)
        return 0;
    memcpy(out, s, it->size);
    out[it->size] = 0;
    return 1;
}

int j_text(const struct mx_doc *d, unsigned id, uint16_t out[97])
{
    const struct mx_item *it = d->item + id;
    if (it->kind != '"' || !it->size)
        return 0;
    const char *s = d->body + it->pos;
    unsigned n = 0;
    for (unsigned index = 0; index < it->size;) {
        unsigned c = utf8(s, &index);
        if (!c || n == 96 || c >= 65536)
            return 0;
        out[n++] = (uint16_t)c;
    }
    out[n] = 0;
    return 1;
}
