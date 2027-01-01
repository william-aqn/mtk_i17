/* Lifetime of the handset adapter is at most that of its MMI group. */
#pragma once
#include "radio.h"
#include "bot_view.h"
#define BOT_MAGIC 0x33584d49u
#define TOKEN_MAX 256
#define BOT_SMS_TIMER 0xbd24
enum {
    SETUP_HOME,
    SETUP_SMS,
    SETUP_MANUAL,
    SETUP_REVIEW,
    SETUP_CHAT,
    SETUP_CERT,
    SETUP_HASH,
    SETUP_GUIDE,
    SETUP_RESET
};
enum { EDIT_ID = 3, EDIT_KEY };
struct link {
    u8 identity[12], seed[48];
    char bot[20], parent[20], marker[21];
    u8 sim, slot;
    signed char zone;
};
struct local {
    u32 magic, revision;
    u8 key[32];
    struct link link;
    u8 root_hash[32];
    u32 root_slot;
    u8 tag[32];
};
struct credentials {
    char name[65], token[TOKEN_MAX + 1];
};
struct envelope {
    u32 magic;
    u8 iv[12], data[sizeof(struct credentials) + 16];
    u8 pad[2];
};
struct setup {
    char id[65], token[TOKEN_MAX + 1];
    u16 edit[TOKEN_MAX + 1];
    u8 key[32];
    struct envelope pending;
    u32 revision;
};
struct mobile {
    struct player *player;
    void *work;
    struct radio_trust *trust;
    u32 sequence;
    struct local disk;
    struct setup setup;
    u8 sim, op, ready, mode;
    signed char zone;
    u16 clock[16];
    u8 proposed[32], custom_root;
};
int bot_launch(struct view *);
void bot_stop(struct view *);
void bot_finish(struct view *, int);
int bot_sms_receive(const u8 *, unsigned);
int vault_execute(void *, struct mx_port *, struct view *, struct mx_info *);
#define INITIAL ((const u8 *)0x1010af10u)
int handset_ready(void);
int handset_tag(void *, unsigned, int);
int handset_random(struct radio_trust *, u8 *, u32, u32, u32, struct setup *);
