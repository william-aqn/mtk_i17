#ifndef I17_QUIET_H
#define I17_QUIET_H
#include "access.h"

struct wall {
    u8 hour, minute;
};
struct hours {
    struct wall from, to;
    u8 days, enabled;
};
int quiet_load(struct hours *out);
int quiet_commit(const struct hours *in);
void quiet_tick(void);
void quiet_open(unsigned parent);
#endif
