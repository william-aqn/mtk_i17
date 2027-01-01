#pragma once
#define LIMIT 96
#define RECEIVE 1
#define EDIT 2
#define CONFIRM 3
#define CANCEL 4
#define ACCEPTED 5
#define CLOSE 6
#define REJECTED 7

struct note {
    unsigned short slot, length, text[LIMIT];
};
struct terminal {
    unsigned short enabled, editing, pending;
    struct note inbox, reply;
    unsigned short visible;
};

int maxbot_step(struct terminal *, unsigned, const struct note *);
