/* Direct public streams. No authentication, redirects, cookies, playlists,
 * disk cache or URL inferred from server text. A protected connection never
 * retries in the clear. Whole Layer III / ADTS frames only reach the sink. */
#include "radio.h"
#include <mbedtls/ssl.h>
#include <string.h>

static int prefix(const char *s, const char *t)
{
    while (*t)
        if (*s++ != *t++)
            return 0;
    return 1;
}
static int digit(unsigned c) { return c >= '0' && c <= '9'; }
static int alpha(unsigned c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
int radio_url(const char *u, struct endpoint *out)
{
    if (!u || !out)
        return 0;
    unsigned n = 0;
    while (n <= RADIO_URL && u[n])
        n++;
    if (n > RADIO_URL)
        return 0;
    if (prefix(u, "https://")) {
        out->port = 443;
        u += 8;
    } else if (prefix(u, "http://")) {
        out->port = 80;
        u += 7;
    } else
        return 0;
    unsigned l = 0, k = 0, dots = 0;
    while (*u && *u != '/') {
        unsigned c = (u8)*u++;
        if (l >= sizeof(out->host) - 1)
            return 0;
        if (c == '.') {
            if (!k || out->host[l - 1] == '-')
                return 0;
            k = 0;
            dots++;
        } else {
            if (!alpha(c) && !digit(c) && !(c == '-' && k))
                return 0;
            k++;
        }
        out->host[l++] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
    }
    out->host[l] = 0;
    if (!dots || k < 2 || !alpha((u8)out->host[l - 1]) || *u != '/' || !strcmp(out->host, MAX_HOST))
        return 0;
    out->path = u;
    while (*u) {
        unsigned c = (u8)*u++;
        if (!alpha(c) && !digit(c) && !strchr("/.-_~!$&'()*+,;=:%?", c))
            return 0;
        if (c == '%' && (!u[0] || !u[1] || !strchr("0123456789abcdefABCDEF", u[0]) ||
                         !strchr("0123456789abcdefABCDEF", u[1])))
            return 0;
    }
    return 1;
}

struct stream {
    struct radio_request *task;
    struct endpoint endpoint;
    mbedtls_ssl_context *ssl;
    struct mx_info *info;
    unsigned pos, end, quota, chunked, chunk, need_crlf, meta, to_meta, type, moved, clean_end;
    int error;
    u8 cache[1024], frame[RADIO_FRAME_MAX + 7];
};
static int send_all(struct stream *s, const char *p)
{
    unsigned n = strlen(p);
    while (n) {
        int r =
            s->ssl ? mbedtls_ssl_write(s->ssl, (const u8 *)p, n) : mx_socket(MX_TX, (void *)p, n);
        if (r <= 0 || (unsigned)r > n)
            return 0;
        s->info->sent += r;
        p += r;
        n -= r;
    }
    return 1;
}

static int fill(struct stream *s)
{
    if (s->pos < s->end)
        return 1;
    if (mx_env->io(RADIO_PUMP, 0, 0) < 0) {
        s->error = RADIO_STOP;
        return 0;
    }
    int n = s->ssl ? mbedtls_ssl_read(s->ssl, s->cache, sizeof(s->cache))
                   : mx_socket(MX_RX, s->cache, sizeof(s->cache));
    if (n <= 0 || (unsigned)n > sizeof(s->cache)) {
        s->error = MX_RECEIVE;
        return 0;
    }
    s->info->received += n;
    if (s->info->received > 32u * 1024 * 1024) {
        s->error = MX_LIMIT;
        return 0;
    }
    s->pos = 0;
    s->end = n;
    return 1;
}
static int byte(struct stream *s) { return fill(s) ? s->cache[s->pos++] : -1; }
static int line(struct stream *s, char *p, unsigned limit)
{
    unsigned n = 0;
    while (n < limit - 1) {
        int c = byte(s);
        if (c == '\r') {
            p[n] = 0;
            return byte(s) == '\n';
        }
        if (c == '\n') {
            p[n] = 0;
            return 1;
        }
        if (c < 0 || (c < 32 && c != 9) || c > 126)
            return 0;
        p[n++] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
    }
    s->error = MX_LIMIT;
    return 0;
}
static int number(const char *p, unsigned base, unsigned *out)
{
    unsigned n = 0, k = 0;
    while (*p && *p != ' ' && *p != '\t' && !(base == 16 && *p == ';')) {
        unsigned d = digit(*p) ? *p - '0' : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : 99;
        if (d >= base || n > 0x0fffffffu)
            return 0;
        n = n * base + d;
        ++p;
        ++k;
    }
    while (*p == ' ' || *p == '\t')
        p++;
    *out = n;
    return k && (!*p || (base == 16 && *p == ';'));
}
static int headers(struct stream *s)
{
    char buf[512];
    if (!line(s, buf, sizeof(buf)))
        return 0;
    const char *code;
    if (prefix(buf, "http/1.1 ") || prefix(buf, "http/1.0 "))
        code = buf + 9;
    else if (prefix(buf, "icy "))
        code = buf + 4;
    else
        return 0;
    if (!prefix(code, "200") || (code[3] && code[3] != ' '))
        return 0;
    s->info->status = 200;
    unsigned has_length = 0;
    s->quota = 0xffffffff;
    for (unsigned i = 0; i < 60 && s->info->received <= 8192; i++) {
        if (!line(s, buf, sizeof(buf)))
            return 0;
        if (!buf[0])
            return !(has_length && s->chunked);
        char *p = strchr(buf, ':');
        if (!p || p == buf)
            return 0;
        *p++ = 0;
        while (*p == ' ' || *p == '\t')
            p++;
        unsigned end = strlen(p);
        while (end && (p[end - 1] == ' ' || p[end - 1] == '\t'))
            p[--end] = 0;
        if (!strcmp(buf, "icy-metaint")) {
            if (s->meta || !number(p, 10, &s->meta) || !s->meta || s->meta > 0x1000000)
                return 0;
            s->to_meta = s->meta;
        } else if (!strcmp(buf, "content-type")) {
            if (s->type)
                return 0;
            char *endtype = strchr(p, ';');
            if (endtype)
                *endtype = 0;
            if (!strcmp(p, "audio/mpeg") || !strcmp(p, "audio/mp3"))
                s->type = RADIO_MP3;
            else if (!strcmp(p, "audio/aac") || !strcmp(p, "audio/aacp") ||
                     !strcmp(p, "audio/x-aac"))
                s->type = RADIO_AAC;
            else if (!strcmp(p, "application/octet-stream"))
                s->type = 1;
            else
                return 0;
        } else if (!strcmp(buf, "content-length")) {
            if (has_length++ || !number(p, 10, &s->quota) || !s->quota)
                return 0;
        } else if (!strcmp(buf, "transfer-encoding")) {
            if (s->chunked++ || strcmp(p, "chunked"))
                return 0;
        } else if (!strcmp(buf, "content-encoding") && strcmp(p, "identity"))
            return 0;
    }
    s->error = MX_LIMIT;
    return 0;
}
static int transfer(struct stream *s, u8 *dst, unsigned n)
{
    while (n) {
        if (!s->quota) {
            s->clean_end = 1;
            s->error = MX_RECEIVE;
            return 0;
        }
        if (s->chunked && !s->chunk) {
            char chunk[64];
            if (s->need_crlf && (byte(s) != '\r' || byte(s) != '\n'))
                return 0;
            if (!line(s, chunk, sizeof(chunk)) || !number(chunk, 16, &s->chunk))
                return 0;
            if (!s->chunk) {
                if (!line(s, chunk, sizeof(chunk)) || *chunk)
                    return 0;
                s->clean_end = 1;
                s->quota = 0;
                s->error = MX_RECEIVE;
                return 0;
            }
            s->need_crlf = 1;
        }
        if (!fill(s))
            return 0;
        unsigned k = s->end - s->pos;
        if (k > n)
            k = n;
        if (k > s->quota)
            k = s->quota;
        if (s->chunked) {
            if (k > s->chunk)
                k = s->chunk;
            s->chunk -= k;
        }
        if (dst) {
            memcpy(dst, s->cache + s->pos, k);
            dst += k;
        }
        s->pos += k;
        s->quota -= k;
        n -= k;
        s->moved += k;
    }
    return 1;
}
static int audio(struct stream *s, u8 *dst, unsigned n)
{
    while (n) {
        if (s->meta && !s->to_meta) {
            u8 k;
            if (!transfer(s, &k, 1) || !transfer(s, 0, k * 16u))
                return 0;
            s->to_meta = s->meta;
        }
        unsigned k = s->meta && s->to_meta < n ? s->to_meta : n;
        if (!transfer(s, dst, k))
            return 0;
        if (s->meta)
            s->to_meta -= k;
        if (dst)
            dst += k;
        n -= k;
    }
    return 1;
}
static unsigned frame_size(const u8 *p, unsigned *format)
{
    if (p[0] != 0xff || (p[1] & 0xe0) != 0xe0)
        return 0;
    if ((p[1] & 0xf6) == 0xf0) {
        unsigned rate = (p[2] >> 2) & 15;
        if (rate > 12 || (p[2] >> 6) == 3)
            return 0;
        unsigned channels = ((p[2] & 1) << 2) | (p[3] >> 6);
        if (!channels || channels > 2)
            return 0;
        unsigned n = ((p[3] & 3) << 11) | (p[4] << 3) | (p[5] >> 5);
        *format = RADIO_AAC;
        return n > (p[1] & 1 ? 7u : 9u) ? n : 0;
    }
    if ((p[1] & 6) != 2)
        return 0;
    unsigned version = (p[1] >> 3) & 3, rate = (p[2] >> 2) & 3, index = p[2] >> 4;
    if (version == 1 || rate == 3 || !index || index == 15 || (p[3] & 3) == 2)
        return 0;
    static const u16 base[] = {44100, 48000, 32000};
    static const u16 kbps[][15] = {
        {0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160},
        {0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}};
    unsigned hz = base[rate] >> (version == 3 ? 0 : version == 2 ? 1 : 2);
    *format = RADIO_MP3;
    return (version == 3 ? 144000u : 72000u) * kbps[version == 3][index] / hz + ((p[2] >> 1) & 1);
}
static int listen(mbedtls_ssl_context *ssl, void *data, struct mx_info *info)
{
    struct stream *s = data;
    s->ssl = ssl;
    s->info = info;
    s->error = MX_PROTOCOL;
    /* Return to the UI after the handshake, before requesting a stream. */
    if (mx_env->io(RADIO_PUMP, 0, 0) < 0)
        return RADIO_STOP;
    if (!send_all(s, "GET ") || !send_all(s, s->endpoint.path) ||
        !send_all(s, " HTTP/1.1\r\nHost: ") || !send_all(s, s->endpoint.host) ||
        !send_all(s, "\r\nAccept: audio/mpeg, audio/aac, audio/aacp\r\nIcy-MetaData: "
                     "0\r\nConnection: close\r\n\r\n"))
        return MX_SEND;
    if (!headers(s))
        return s->error;
    struct radio_request *t = s->task;
    u8 *frame = s->frame;
    if (!audio(s, frame, 7))
        return s->error;
    if (!memcmp(frame, "ID3", 3)) {
        if (!audio(s, frame + 7, 3))
            return s->error;
        unsigned size = 0;
        for (unsigned j = 6; j < 10; j++) {
            if (frame[j] & 128)
                return RADIO_FORMAT;
            size = (size << 7) | frame[j];
        }
        if (size > 65536)
            return MX_LIMIT;
        if (!audio(s, 0, size) || !audio(s, frame, 7))
            return s->error;
    }
    /* Find two consistent frame headers before handing a live stream to
     * the decoder. Keep bytes already read past a false sync. Only a
     * complete final frame may end at a declared end-of-entity. */
    unsigned skipped = 0, have = 7;
    for (;;) {
        unsigned format = 0, n = frame_size(frame, &format);
        int valid = n >= 8 && n <= RADIO_FRAME_MAX && (s->type <= 1 || format == s->type) &&
                    (!t->codec || t->codec == format);
        if (valid) {
            if (have < n) {
                if (!audio(s, frame + have, n - have))
                    return s->error;
                have = n;
            }
            if (!t->frames && have < n + 7 && s->quota) {
                unsigned before = s->moved;
                if (audio(s, frame + have, n + 7 - have))
                    have = n + 7;
                else if (!s->clean_end || before != s->moved || have != n)
                    return s->error;
            }
            if (!t->frames && have > n) {
                unsigned next = 0;
                unsigned size = have >= n + 7 ? frame_size(frame + n, &next) : 0;
                valid = size >= 8 && size <= RADIO_FRAME_MAX && format == next;
            }
        }
        if (!valid) {
            if (t->frames || ++skipped > RADIO_FRAME_MAX)
                return RADIO_FORMAT;
            --have;
            memmove(frame, frame + 1, have);
        } else {
            t->codec = format;
            int result = mx_env->io(RADIO_FRAME, frame, n);
            if (result != (int)n)
                return result < 0 ? RADIO_STOP : RADIO_AUD;
            t->frames++;
            t->bytes += n;
            have -= n;
            if (have)
                memmove(frame, frame + n, have);
            if (!have && !s->quota)
                break;
        }
        if (have < 7) {
            unsigned before = s->moved;
            if (!audio(s, frame + have, 7 - have)) {
                if (!have && t->frames && s->clean_end && before == s->moved)
                    break;
                return s->error;
            }
            have = 7;
        }
    }
    return mx_env->io(RADIO_DRAIN, 0, 0) == 0 ? MX_OK : RADIO_STOP;
}

int radio_run(const struct mx_port *p, struct radio_request *t, struct mx_info *info)
{
    if (!p || !t || !info || !p->io || p->abi != MX_PORT_ABI || p->token || p->token_len)
        return MX_PORT;
    struct stream stream;
    memset(info, 0, sizeof(*info));
    memset(&stream, 0, sizeof(stream));
    stream.task = t;
    t->bytes = t->frames = t->codec = 0;
    if (!radio_url(t->url, &stream.endpoint))
        return MX_ADDRESS;
    mx_env = p;
    int rc;
    if (stream.endpoint.port == 443)
        rc = mx_tls_host(stream.endpoint.host, info, listen, &stream);
    else if (t->allow_http != 1)
        rc = MX_CONFIG;
    else if (mx_socket(MX_OPEN, stream.endpoint.host, 80))
        rc = MX_CONNECT;
    else {
        rc = listen(0, &stream, info);
        mx_socket(MX_CLOSE, 0, 0);
    }
    mx_env = 0;
    return rc;
}
