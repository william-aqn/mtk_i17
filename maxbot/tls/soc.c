/* V315 socket interface. Only use this from a dedicated worker with a
 * registered data account. The platform owns the MMI queue and must copy
 * just this worker's events from module SOC, with a bounded wait. Never
 * replace another application's event callbacks or wait on the UI thread.
 *
 * The V315 veneers below are ARM code. The resulting pointers use Thumb
 * interworking to call the original SOC routines relocated in main. */
#include "port.h"
#include <string.h>

#define V315(offset, ...) ((int (*)(__VA_ARGS__))(0x1023C800u + (offset)))
#define SOC_SOCKET V315(0x12a1c4, unsigned, unsigned, unsigned, unsigned, unsigned)
#define SOC_DNS                                                                                    \
    V315(0x12a1ec, unsigned, unsigned, unsigned, const char *, void *, void *, unsigned, unsigned)
#define SOC_SET V315(0x12c250, int, unsigned, const void *, unsigned)
#define SOC_CONNECT V315(0x12a1e4, int, const void *)
#define SOC_SEND V315(0x12ba58, int, const void *, unsigned, unsigned)
#define SOC_RECV V315(0x12ae24, int, void *, unsigned, unsigned)
#define SOC_CLOSE V315(0x12ba20, int)
enum { MMI = 0x91, WOULD_BLOCK = -2, READABLE = 1, WRITABLE = 2, CONNECTED = 8 };
/* Private to one worker invocation (R9), no global RAM reservation. */
static unsigned handle, serial;

struct dns_event {
    uint32_t header, request, account;
    uint8_t reserved[24], success, slot, length, ip[4];
};
struct soc_event {
    uint32_t header;
    uint8_t fd, event, success, error;
};
struct destination {
    uint16_t type, length, port;
    uint8_t ip[28];
};
_Static_assert(offsetof(struct dns_event, ip) == 39, "MMI 0x3c3e");
_Static_assert(sizeof(struct soc_event) == 8, "MMI 0x3c3d");
_Static_assert(sizeof(struct destination) == 34, "V315 sockaddr");

static int resolve(const char *name, uint8_t *ip)
{
    const struct mx_port *p = mx_env;
    uint32_t seq = p->sequence + serial++;
    uint32_t len = 0;
    if (!seq)
        return -1;
    int r = SOC_DNS(0, MMI, seq, name, ip, &len, 5, p->account);
    if (!r)
        return (len & 255) == 4 ? 0 : -1;
    if (r != WOULD_BLOCK)
        return -1;
    struct dns_event evt = {.request = seq, .account = p->account};
    if (p->io(MX_WAIT_DNS, &evt, 43) != 43 || evt.request != seq || evt.account != p->account ||
        evt.success != 1 || evt.slot != 5 || evt.length != 4)
        return -1;
    memcpy(ip, evt.ip, 4);
    return 0;
}

static int enable(int fd, unsigned key, uint8_t n) { return SOC_SET(fd, key, &n, 1); }

static int wait_event(int fd, unsigned event)
{
    struct soc_event evt = {.fd = (uint8_t)fd, .event = (uint8_t)event};
    if (mx_env->io(MX_WAIT_SOC, &evt, 8) != 8 || evt.fd != fd || evt.event != event ||
        evt.success != 1 || evt.error)
        return -1;
    return 0;
}

static int open_api(const char *host, unsigned port)
{
    struct destination addr = {.length = 4, .port = (uint16_t)port};
    if (!host || (port != 80 && port != 443) ||
        ((mx_env->token || mx_env->token_len) && (port != 443 || strcmp(host, MAX_HOST))) ||
        handle || !mx_env->sequence || !(mx_env->account >> 24) || resolve(host, addr.ip))
        return -1;
    if (!mx_env->token && !mx_env->token_len) {
        /* No connecting the public station editor to a local network. */
        unsigned a = addr.ip[0], b = addr.ip[1];
        if (!a || a == 10 || a == 127 || a >= 224 || (a == 169 && b == 254) ||
            (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) ||
            (a == 100 && b >= 64 && b < 128))
            return -1;
    }
    int fd = SOC_SOCKET(0, 0, 0, MMI, mx_env->account);
    if (fd < 0)
        return -1;
    if (fd < 14 && !enable(fd, 4, 1) && !enable(fd, 8, 0x1c)) {
        int r = SOC_CONNECT(fd, &addr);
        if (!r || (r == WOULD_BLOCK && !wait_event(fd, CONNECTED))) {
            handle = (unsigned)fd + 1;
            return 0;
        }
    }
    SOC_CLOSE(fd);
    return -1;
}

int mx_socket(unsigned op, void *data, unsigned length)
{
    const struct mx_port *p = mx_env;
    if (!p->account && !p->sequence)
        return p->io(op, data, length);
    if (op == MX_OPEN)
        return open_api(data, length);
    if (!handle)
        return -1;
    int fd = (int)handle - 1;
    if (op == MX_CLOSE) {
        handle = 0;
        return SOC_CLOSE(fd);
    }
    if (op != MX_TX && op != MX_RX)
        return -1;
    if (length > 1460)
        length = 1460;
    for (unsigned attempt = 0; attempt < 4; attempt++) {
        int r = op == MX_TX ? SOC_SEND(fd, data, length, 0) : SOC_RECV(fd, data, length, 0);
        if (r != WOULD_BLOCK)
            return r;
        unsigned bit = op == MX_TX ? WRITABLE : READABLE;
        if (enable(fd, 8, (uint8_t)(0x1c | bit)) || wait_event(fd, bit))
            break;
    }
    return -1;
}
