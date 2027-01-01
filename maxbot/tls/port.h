/* MAX BOT controlled transport interface, ARMv5TE, 32-bit little endian.
 * The embedding OS provides secure random bytes, UTC, the trusted root(s)
 * selected by the owner, a volatile credential, bounded RAM and a TCP socket.
 * No DNS name, trust policy or extra HTTP headers come from chat data. */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define MAX_HOST "platform-api2.max.ru"
#define MX_WORK_BYTES 1024
#define MX_RESPONSE_MAX 16384
#define MX_PORT_ABI 0x4d580102u
enum mx_op {
    MX_RANDOM = 1,
    MX_ALLOC,
    MX_FREE,
    MX_OPEN,
    MX_TX,
    MX_RX,
    MX_CLOSE,
    MX_WAIT_DNS,
    MX_WAIT_SOC
};
typedef int (*mx_callback)(uint32_t operation, void *buffer, uint32_t size);
struct mx_port {
    uint32_t abi;
    mx_callback io;
    uint32_t utc;
    const unsigned char *root;
    uint32_t root_len;
    const char *token;
    uint32_t token_len;
    /* A registered PS account and a unique request sequence enable the
     * V315 socket API. Both zero select the lab TCP interface. */
    uint32_t account, sequence;
};
enum mx_err {
    MX_OK = 0,
    MX_PORT,
    MX_TIME,
    MX_TRUST,
    MX_RNG,
    MX_MEMORY,
    MX_CONFIG,
    MX_CONNECT,
    MX_TLS,
    MX_PEER,
    MX_SEND,
    MX_RECEIVE,
    MX_PROTOCOL,
    MX_LIMIT,
    MX_AUTH,
    MX_API,
    MX_DATA,
    MX_ADDRESS,
    MX_WEBHOOK,
    MX_PAIRING,
    MX_UNCERTAIN
};
struct mx_info {
    uint32_t version, verify, status, received, sent;
    int32_t detail;
};
extern const struct mx_port *mx_env;
int mx_socket(unsigned op, void *data, unsigned length);
struct mbedtls_ssl_context;
typedef int (*mx_action)(struct mbedtls_ssl_context *, void *, struct mx_info *);
int mx_https(struct mx_info *info, mx_action action, void *data);
int mx_tls_host(const char *host, struct mx_info *info, mx_action action, void *data);
int mx_run(const struct mx_port *port, void *command, struct mx_info *info);
void mx_clear(void *, size_t);
