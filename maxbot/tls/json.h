/* Bounded, in-place JSON reader. Index 0 is "absent", the root is 1. */
#pragma once
#include "max.h"

struct mx_item {
    uint16_t pos, size, next;
    unsigned char kind;
};
struct mx_doc {
    char body[MX_RESPONSE_MAX + 1];
    struct mx_item *item;
    unsigned count, cursor;
};

int j_parse(struct mx_doc *d);
unsigned j_get(const struct mx_doc *d, unsigned id, const char *key);
int j_eq(const struct mx_doc *d, unsigned id, const char *text);
int j_ascii(const struct mx_doc *d, unsigned id, char *out, unsigned capacity);
int j_decimal(const struct mx_doc *d, unsigned id, char *out, int positive_id);
int j_text(const struct mx_doc *d, unsigned id, uint16_t out[97]);
