/* Strict HTTP/1.1 subset. One authenticated request, no redirect, cookies,
 * proxy, compression, cleartext fallback or automatic retry. */
#include "max.h"
#include <mbedtls/ssl.h>
#include <stdlib.h>
#include <string.h>

struct stream {
    mbedtls_ssl_context *ssl;
    unsigned pos, end, overhead;
    unsigned char cache[1024];
};

static int pull(struct stream *s)
{
    if (s->pos == s->end) {
        int n = mbedtls_ssl_read(s->ssl, s->cache, sizeof(s->cache));
        if (n <= 0)
            return -1;
        s->pos = 0;
        s->end = (unsigned)n;
    }
    return s->cache[s->pos++];
}

static int line(struct stream *s, char *buf, unsigned limit)
{
    unsigned used = 0;
    for (;;) {
        int c = pull(s);
        if (c < 0)
            return MX_RECEIVE;
        if (++s->overhead > 8192 || used + 1 >= limit)
            return MX_LIMIT;
        if (c == '\r') {
            if (pull(s) != '\n')
                return MX_PROTOCOL;
            buf[used] = 0;
            return 0;
        }
        if ((c < ' ' && c != '\t') || c > 126)
            return MX_PROTOCOL;
        buf[used++] = (char)c;
    }
}

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 'a' - 'A' : c; }

static int same(const char *key, const char *word)
{
    while (*word && lower(*key) == *word) {
        ++key;
        ++word;
    }
    return !*key && !*word;
}

static int number(const char *p, unsigned base, unsigned *out)
{
    unsigned n = 0;
    if (!*p)
        return MX_PROTOCOL;
    for (; *p; ++p) {
        int c = lower(*p);
        unsigned digit;
        if (c >= '0' && c <= '9')
            digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            digit = (unsigned)(c - 'a' + 10);
        else
            return MX_PROTOCOL;
        if (digit >= base)
            return MX_PROTOCOL;
        if (n > (MX_RESPONSE_MAX - digit) / base)
            return MX_LIMIT;
        n = n * base + digit;
    }
    *out = n;
    return MX_OK;
}

static int read_reply(struct stream *s, char *body, struct mx_info *info)
{
    char field[1024];
    unsigned declared = 0, used = 0;
    int chunked = 0, length = 0, json = 0;
    int err = line(s, field, sizeof(field));
    if (err)
        return err;
    if (strlen(field) < 12 || memcmp(field, "HTTP/1.", 7) || (field[7] != '0' && field[7] != '1') ||
        field[8] != ' ' || (field[12] && field[12] != ' '))
        return MX_PROTOCOL;
    for (unsigned j = 9; j < 12; ++j) {
        if (field[j] < '0' || field[j] > '9')
            return MX_PROTOCOL;
        info->status = 10 * info->status + (unsigned)(field[j] - '0');
    }
    if (info->status != 200)
        return info->status == 401 ? MX_AUTH : MX_API;
    for (;;) {
        err = line(s, field, sizeof(field));
        if (err)
            return err;
        if (!*field)
            break;
        char *v = strchr(field, ':');
        if (!v || v == field)
            return MX_PROTOCOL;
        *v++ = 0;
        for (const char *k = field; *k; ++k)
            if (*k == ' ' || *k == '\t')
                return MX_PROTOCOL;
        while (*v == ' ' || *v == '\t')
            ++v;
        size_t len = strlen(v);
        while (len && (v[len - 1] == ' ' || v[len - 1] == '\t'))
            v[--len] = 0;
        if (same(field, "content-length")) {
            if (length || chunked)
                return MX_PROTOCOL;
            if ((err = number(v, 10, &declared)))
                return err;
            length = 1;
        } else if (same(field, "transfer-encoding")) {
            if (chunked || length || !same(v, "chunked"))
                return MX_PROTOCOL;
            chunked = 1;
        } else if (same(field, "content-type")) {
            char *semi = strchr(v, ';');
            if (semi)
                *semi = 0;
            if (json || !same(v, "application/json"))
                return MX_PROTOCOL;
            json = 1;
        } else if (same(field, "content-encoding") && !same(v, "identity")) {
            return MX_PROTOCOL;
        }
    }
    if (!json || (!chunked && !length))
        return MX_PROTOCOL;
    do {
        unsigned n = declared;
        if (chunked) {
            if ((err = line(s, field, sizeof(field))))
                return err;
            char *semi = strchr(field, ';');
            if (semi)
                *semi = 0;
            if ((err = number(field, 16, &n)))
                return err;
            if (!n) {
                if ((err = line(s, field, sizeof(field))))
                    return err;
                if (*field)
                    return MX_PROTOCOL;
                break;
            }
        }
        if (n > MX_RESPONSE_MAX - used)
            return MX_LIMIT;
        while (n--) {
            int c = pull(s);
            if (c < 0)
                return MX_RECEIVE;
            if (!c)
                return MX_DATA;
            body[used++] = (char)c;
        }
        if (chunked && (pull(s) != '\r' || pull(s) != '\n'))
            return MX_PROTOCOL;
    } while (chunked);
    body[used] = 0;
    info->received = used;
    return used ? MX_OK : MX_DATA;
}

static int put(mbedtls_ssl_context *ssl, const char *p, unsigned size, struct mx_info *info)
{
    while (size) {
        int n = mbedtls_ssl_write(ssl, (const unsigned char *)p, size);
        if (n <= 0 || (unsigned)n > size)
            return MX_SEND;
        info->sent += (unsigned)n;
        size -= (unsigned)n;
        p += n;
    }
    return 0;
}

static int submit(mbedtls_ssl_context *ssl, void *data, struct mx_info *info)
{
    const struct mx_request *req = data;
    unsigned n = 0;
    const struct mx_port *p = mx_env;
    const char *method = req->body ? "POST " : "GET ";
    const char *head[] = {method, req->path,
                          " HTTP/1.1\r\nHost: " MAX_HOST "\r\nAccept: application/json\r\n"
                          "Accept-Encoding: identity\r\nConnection: close\r\nCache-Control: "
                          "no-store\r\nAuthorization: "};
    unsigned capacity = 384 + p->token_len;
    char *request = calloc(1, capacity);
    if (!request)
        return MX_MEMORY;
    for (unsigned j = 0; j < 3; j++) {
        unsigned len = strlen(head[j]);
        if (len > capacity - n) {
            free(request);
            return MX_LIMIT;
        }
        memcpy(request + n, head[j], len);
        n += len;
    }
    if (n + 128 + p->token_len > capacity) {
        free(request);
        return MX_LIMIT;
    }
    memcpy(request + n, p->token, p->token_len);
    n += p->token_len;
    unsigned body_len = 0;
    if (req->body) {
        static const char content[] = "\r\nContent-Type: application/json\r\nContent-Length: ";
        memcpy(request + n, content, sizeof(content) - 1);
        n += sizeof(content) - 1;
        unsigned v = body_len = strlen(req->body), digits = 0;
        char length[10];
        do {
            length[digits++] = (char)('0' + v % 10);
            v /= 10;
        } while (v);
        while (digits)
            request[n++] = length[--digits];
    }
    memcpy(request + n, "\r\n\r\n", 4);
    int err = put(ssl, request, n + 4, info);
    free(request);
    if (!err && req->body)
        err = put(ssl, req->body, body_len, info);
    if (err)
        return err;
    struct stream s = {.ssl = ssl};
    err = read_reply(&s, req->result, info);
    mx_clear(&s, sizeof(s));
    return err;
}

int mx_request(const char *path, const char *body, char *out, struct mx_info *info)
{
    const struct mx_port *p = mx_env;
    if (!p || !p->token || !p->token_len || p->token_len > 4096)
        return MX_AUTH;
    for (unsigned j = 0; j < p->token_len; j++)
        if ((unsigned char)p->token[j] < 33 || (unsigned char)p->token[j] > 126)
            return MX_AUTH;
    struct mx_request request = {path, body, out};
    return mx_https(info, submit, &request);
}
