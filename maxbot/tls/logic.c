/* Direct MAX Bot API. Only a verified private dialog. The network endpoint
 * is constant. A public bot name is compared with /me, never used as a URL. */
#include "json.h"
#include <stdlib.h>
#include <string.h>

static int same(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int id_valid(const char *s, int marker)
{
    unsigned neg = marker && *s == '-';
    s += neg;
    if (*s == '0')
        return marker && !s[1];
    unsigned n = 0;
    while (n < 19 && s[n] >= '0' && s[n] <= '9')
        ++n;
    return n && !s[n] &&
           (n < 19 || memcmp(s, neg ? "9223372036854775808" : "9223372036854775807", 19) <= 0);
}

static int name_ok(char *name)
{
    unsigned n = 0;
    while (n < 64 && name[n]) {
        unsigned c = (unsigned char)name[n];
        if (c >= 'A' && c <= 'Z')
            name[n] = (char)(c += 32);
        if (!((c >= 'a' && c <= 'z') || c == '_' || (c >= '0' && c <= '9')))
            return 0;
        n++;
    }
    return n && !name[n];
}

static int pin_ok(const char code[13])
{
    for (unsigned i = 0; i < 12; i++)
        if (code[i] < '0' || code[i] > '9')
            return 0;
    return !code[12];
}

static void forget_pin(struct mx_task *t)
{
    mx_clear(t->code, sizeof(t->code));
    t->expires = 0;
}

static int make_pin(struct mx_task *t)
{
    forget_pin(t);
    if (!name_ok(t->name) || t->bot[0] || t->parent[0])
        return MX_ADDRESS;
    unsigned char buf[32];
    int result = MX_RNG;
    if (mx_env->io(MX_RANDOM, buf, sizeof(buf)) == (int)sizeof(buf)) {
        unsigned digits = 0;
        for (unsigned i = 0; i < sizeof(buf) && digits < 12; i++)
            if (buf[i] < 250)
                t->code[digits++] = (char)('0' + buf[i] % 10);
        if (digits == 12) {
            t->expires = mx_env->utc + 300;
            result = MX_OK;
        }
    }
    mx_clear(buf, sizeof(buf));
    if (result)
        forget_pin(t);
    return result;
}

static int usable(const uint16_t *text, int incoming)
{
    unsigned n = 0, first = 97, last = 0;
    while (n <= 96 && text[n]) {
        unsigned c = text[n];
        if (!((c >= 32 && c <= 126) || (c >= 0x410 && c <= 0x44f) || c == 0x401 || c == 0x451 ||
              c == 0xa3 || c == 0xa4 || c == 0xa5 || c == 0xa7 || c == 0x20ac || c == 10))
            return 0;
        if (c != 10 && c != 32) {
            if (first == 97)
                first = n;
            last = n;
        }
        ++n;
    }
    if (n > 96 || first == 97)
        return 0;
    if (!incoming)
        return 1;
    if (text[first] == '/')
        return 0;
    if (last - first != 11)
        return 1;
    for (unsigned i = first; i <= last; i++)
        if (text[i] < '0' || text[i] > '9')
            return 1;
    return 0; /* Never show pairing codes in chat. */
}

static char *append(char *dest, const char *p)
{
    while (*p)
        *dest++ = *p++;
    *dest = 0;
    return dest;
}

static int request(struct mx_doc *d, const char *path, const char *body, struct mx_info *info)
{
    /* TLS and JSON parsing do not overlap. Release the preceding index
     * before opening a fresh TLS connection, including during pairing. */
    free(d->item);
    d->item = NULL;
    int code = mx_request(path, body, d->body, info);
    if (code)
        return code;
    d->item = calloc(2049, sizeof(*d->item));
    if (!d->item)
        return MX_MEMORY;
    return j_parse(d) ? MX_OK : MX_DATA;
}

static int absent(const struct mx_doc *d, unsigned id) { return !id || d->item[id].kind == 'n'; }
static int is_array(const struct mx_doc *d, unsigned id, unsigned max)
{
    return d->item[id].kind == '[' && d->item[id].size <= max;
}

struct direct {
    char sender[20], mid[257];
    unsigned text;
};

static int message(const struct mx_doc *d, unsigned msg, int outgoing, const char *to,
                   struct direct *m)
{
    unsigned src = j_get(d, msg, "sender"), dest = j_get(d, msg, "recipient");
    unsigned body = j_get(d, msg, "body"), uid = j_get(d, dest, "user_id");
    unsigned files = j_get(d, body, "attachments");
    char user[20];
    m->text = j_get(d, body, "text");
    return j_decimal(d, j_get(d, src, "user_id"), m->sender, 1) &&
           d->item[j_get(d, src, "is_bot")].kind == (outgoing ? 't' : 'f') &&
           j_eq(d, j_get(d, dest, "chat_type"), "dialog") && absent(d, j_get(d, dest, "post_id")) &&
           absent(d, j_get(d, msg, "link")) &&
           ((!outgoing && absent(d, uid)) || (j_decimal(d, uid, user, 1) && same(user, to))) &&
           (absent(d, files) || is_array(d, files, 0)) &&
           j_ascii(d, j_get(d, body, "mid"), m->mid, sizeof(m->mid));
}

/* A fresh, short personal message is shown for local consent. Discovery
 * never authorizes or persists a sender on its own. MAX timestamps are ms. */
static int recent(const struct mx_doc *d, unsigned msg, unsigned text, struct mx_task *t)
{
    char ms[20];
    if (!j_decimal(d, j_get(d, msg, "timestamp"), ms, 1) || strlen(ms) != 13 ||
        memcmp(ms, "4294967295", 10) > 0 || !j_text(d, text, t->text) || !usable(t->text, 1))
        return 0;
    uint32_t when = 0, now = mx_env->utc;
    for (unsigned i = 0; i < 10; i++)
        when = when * 10 + (ms[i] - '0');
    for (unsigned i = 0; t->text[i]; i++)
        if (i >= 24 || t->text[i] < 32)
            return 0;
    return when >= now - 600 && when <= now + 300;
}

/* The initial page must end in the current one-time challenge. No old chat
 * history, forwarded posts, groups, bots, attachments or commands displayed. */
static int updates(struct mx_doc *d, struct mx_task *t, struct mx_info *info, const char *pair_bot)
{
    char path[128], marker[21] = {0};
    int discovery = t->command == MX_DISCOVER;
    char *end = append(path, pair_bot && !discovery ? "/updates?limit=25" : "/updates?limit=1");
    end = append(end, "&timeout=0&types=message_created");
    if (!pair_bot)
        append(append(end, "&marker="), t->marker);
    int err = request(d, path, NULL, info);
    if (err)
        return err;
    unsigned events = j_get(d, 1, "updates"), cursor = j_get(d, 1, "marker");
    if (!is_array(d, events, pair_bot && !discovery ? 25 : 1))
        return MX_DATA;
    unsigned count = d->item[events].size;
    if (!j_decimal(d, cursor, marker, 0) && (count || !absent(d, cursor)))
        return MX_DATA;
    if (count) {
        unsigned event = events + 1;
        for (unsigned i = 1; i < count; i++)
            event = d->item[event].next;
        struct direct m = {0};
        int valid = j_eq(d, j_get(d, event, "update_type"), "message_created") &&
                    message(d, j_get(d, event, "message"), 0, pair_bot ? pair_bot : t->bot, &m);
        if (pair_bot) {
            if (!valid || same(m.sender, pair_bot) ||
                !(discovery ? recent(d, j_get(d, event, "message"), m.text, t)
                            : j_eq(d, m.text, t->code)))
                return MX_PAIRING;
            memset(t->seen, 0, sizeof(t->seen));
            t->head = 0;
            append(t->bot, pair_bot);
            append(t->parent, m.sender);
        } else {
            valid = valid && same(m.sender, t->parent);
            if (valid)
                for (unsigned j = 0; j < 8; j++)
                    if (!memcmp(t->seen[j], m.mid, sizeof(m.mid)))
                        valid = 0;
            if (valid && (!j_text(d, m.text, t->text) || !usable(t->text, 1)))
                mx_clear(t->text, sizeof(t->text));
        }
        if (valid) {
            memcpy(t->seen[t->head & 7], m.mid, sizeof(m.mid));
            t->head = (t->head + 1) & 7;
        }
    } else if (pair_bot)
        return MX_PAIRING;
    if (*marker)
        memcpy(t->marker, marker, sizeof(marker));
    return MX_OK;
}

static int pair(struct mx_doc *d, struct mx_task *t, struct mx_info *info)
{
    int discovery = t->command == MX_DISCOVER;
    if ((!discovery &&
         (!pin_ok(t->code) || t->expires <= mx_env->utc || t->expires - mx_env->utc > 300)) ||
        t->parent[0] || t->bot[0])
        return MX_PAIRING;
    if (!name_ok(t->name))
        return MX_ADDRESS;
    char bot[20], name[65];
    int err = request(d, "/me", NULL, info);
    if (err)
        return err;
    if (!j_decimal(d, j_get(d, 1, "user_id"), bot, 1) || d->item[j_get(d, 1, "is_bot")].kind != 't')
        return MX_DATA;
    unsigned username = j_get(d, 1, "username");
    if (absent(d, username))
        append(name, bot);
    else if (!j_ascii(d, username, name, sizeof(name)) || !name_ok(name))
        return MX_ADDRESS;
    if (discovery && id_valid(t->name, 0)) {
        if (!same(t->name, bot))
            return MX_ADDRESS;
        memset(t->name, 0, sizeof(t->name));
        append(t->name, name);
    } else if (!same(t->name, name))
        return MX_ADDRESS;
    if ((err = request(d, "/subscriptions", NULL, info)))
        return err;
    if (!is_array(d, j_get(d, 1, "subscriptions"), 0))
        return MX_WEBHOOK;
    return updates(d, t, info, bot);
}

static int post(struct mx_doc *d, struct mx_task *t, struct mx_info *info)
{
    if (!usable(t->text, 0))
        return MX_DATA;
    char path[96], body[600];
    append(append(append(path, "/messages?user_id="), t->parent), "&disable_link_preview=true");
    char *out = append(body, "{\"text\":\"");
    for (unsigned i = 0; t->text[i]; i++) {
        unsigned c = t->text[i];
        *out++ = '\\';
        *out++ = 'u';
        for (int j = 12; j >= 0; j -= 4)
            *out++ = "0123456789abcdef"[(c >> j) & 15];
    }
    append(out, "\"}");
    int err = request(d, path, body, info);
    mx_clear(body, sizeof(body));
    if (err) {
        switch (info->status) {
        case 400:
        case 401:
        case 403:
        case 404:
        case 413:
        case 422:
        case 429:
            return err;
        }
        /* A transport failure may happen after a partial or complete POST. */
        return info->sent || err == MX_SEND ? MX_UNCERTAIN : err;
    }
    struct direct m;
    uint16_t echo[97];
    if (!message(d, j_get(d, 1, "message"), 1, t->parent, &m) || !same(m.sender, t->bot) ||
        !j_text(d, m.text, echo))
        return MX_UNCERTAIN;
    for (unsigned i = 0; i <= 96; i++) {
        if (echo[i] != t->text[i])
            return MX_UNCERTAIN;
        if (!echo[i])
            return MX_OK;
    }
    return MX_UNCERTAIN;
}

int mx_run(const struct mx_port *p, void *operation, struct mx_info *info)
{
    struct mx_task *t = operation;
    if (!t || !info || !p || p->abi != MX_PORT_ABI || !p->io)
        return MX_PORT;
    memset(info, 0, sizeof(*info));
    info->verify = UINT32_MAX;
    mx_env = p;
    int err = MX_CONFIG;
    if (t->command != MX_POST)
        mx_clear(t->text, sizeof(t->text));
    if (p->utc < 1735689600u || p->utc > UINT32_MAX - 300)
        err = MX_TIME;
    else if (t->command == MX_NEW_PIN)
        err = make_pin(t);
    else if (t->command == MX_PAIR || t->command == MX_DISCOVER || t->command == MX_POST ||
             t->command == MX_POLL) {
        if (t->command != MX_PAIR && t->command != MX_DISCOVER &&
            (!id_valid(t->bot, 0) || !id_valid(t->parent, 0) || same(t->bot, t->parent) ||
             !id_valid(t->marker, 1)))
            err = MX_PAIRING;
        else {
            struct mx_doc *d = calloc(1, sizeof(*d));
            if (!d)
                err = MX_MEMORY;
            else {
                if (t->command == MX_PAIR || t->command == MX_DISCOVER)
                    err = pair(d, t, info);
                else if (t->command == MX_POST)
                    err = post(d, t, info);
                else
                    err = updates(d, t, info, NULL);
                free(d->item);
                free(d);
            }
        }
    }
    if (t->command != MX_NEW_PIN || err)
        forget_pin(t);
    if (t->command == MX_POST)
        mx_clear(t->text, sizeof(t->text));
    t->command = 0;
    mx_env = NULL;
    return err;
}
