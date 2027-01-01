/* Native, direct MAX bot protocol. One private dialog per session.
 * The embedding code only gets encrypted network bytes and status codes. */
#pragma once
#include "port.h"

enum mx_command { MX_NEW_PIN = 1, MX_PAIR, MX_POLL, MX_POST, MX_DISCOVER = 8 };
struct mx_task {
    uint32_t command, expires;
    char code[13], bot[20], parent[20], marker[21], name[65];
    uint8_t head;
    char seen[8][257];
    uint16_t text[97];
};
_Static_assert(offsetof(struct mx_task, text) == 2204, "MAX task ABI");
_Static_assert(sizeof(struct mx_task) == 2400, "MAX command size");

struct mx_request {
    const char *path, *body;
    char *result; /* allocated by the caller, MX_RESPONSE_MAX+1 bytes */
};
int mx_request(const char *path, const char *body, char *out, struct mx_info *info);
