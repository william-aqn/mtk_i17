/* i17 V315. Data saved by the MMI is separate from factory contacts, from
 * the blacklist, and from the optional, read-only first-run template. */
#ifndef I17_ACCESS_H
#define I17_ACCESS_H

#include <stdint.h>
#include "../whitelist.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define MMI(off, result, ...) ((result(*)(__VA_ARGS__))(0x1023C800u + (off)))
#define ROM(off, result, ...) ((result(*)(__VA_ARGS__))(0x10000000u + (off)))
#define MAX_ALLOWED 20
#define DIGIT_LIMIT 15
enum { ANY, SELECTED, CONTACTS };
enum { UNREADABLE = -2, DAMAGED = -1, INITIAL = 0, NORMAL = 1, RECOVERED = 2 };

/* Each digit consumes a nibble. 0xf terminates and pads every entry. */
struct phone_key {
    u8 digit[8];
};
struct preferences {
    u32 magic, revision;
    u8 version, mode, outgoing, count;
    u8 russian, reserved[3];
    struct phone_key entries[MAX_ALLOWED];
    u32 check;
};
struct permissions {
    unsigned count;
    unsigned domestic_ru;
    wl_number trusted[MAX_ALLOWED];
};
extern const struct permissions v315_permissions;

void access_clear(void *dst, unsigned bytes);
int access_load(struct preferences *s);
int access_save(struct preferences *s, int reset);
int admin_load(struct preferences *s);
int admin_save(struct preferences *s, int reset);
u32 access_sum(const void *src, unsigned len);
void admin_alert(int english);
int admin_reply(u16 *out, int english, unsigned slot);
void admin_status(u16 *text, int english, unsigned slot);
struct handle;
void access_send_sms(struct handle *, void (*callback)(void *), void *user);
int access_number(struct phone_key *out, const char *digits, unsigned length, int local);
int access_wide(struct phone_key *out, const u16 *text, unsigned capacity);
int access_decode(const struct phone_key *key, char *out);
int access_index(const struct preferences *s, const struct phone_key *key);
int access_book_ready(void);
int access_book_count(void);
void book_open(unsigned parent);
int book_duplicate(const struct phone_key *key);
int access_from_book(unsigned id, struct phone_key *out);
int access_matches(const struct preferences *s, const struct phone_key *key);
int access_voice(const u8 *origin, const u8 *wide, unsigned length);
int access_sms(const u8 *origin);
int maxbot_policy(void);

#endif
