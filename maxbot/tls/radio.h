/* V315 Internet radio. The station port is always separate from the MAX port. */
#pragma once
#include "port.h"

#define RADIO_URL 96
#define RADIO_NAME 24
#define RADIO_LIMIT 10
#define RADIO_FRAME_MAX 2048
#define RADIO_BLOCK 8192
#define RADIO_TITLE 0xbcf8
#define RADIO_GROUP 0xbd20
#define RADIO_MAGIC 0x3176524du
#define RADIO_TIMER 0xbd21
#define RADIO_SEED 4096
#define RADIO_STACK 16384
typedef uint16_t u16;
typedef uint8_t u8;
typedef uint32_t u32;
typedef const u16 *text;
#define MMI(off, result, ...) ((result(*)(__VA_ARGS__))(0x1023c800u + (off)))
#define ROM(off, result, ...) ((result(*)(__VA_ARGS__))(0x10000000u + (off)))
/* The OS control buffers (ROM+45d3e) assert beyond 4096 bytes. Use the
 * nonfatal application heap, generic owner 14f1, including for its UI. */
#define ALLOC(n)                                                                                   \
    MMI(0x12b878, void *, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned)              \
    (0x14f1, n, 0, 0, __LINE__, 0)
#define RELEASE(p) MMI(0x12bd38, void, void *, unsigned, unsigned, unsigned)(p, 0, __LINE__, 0)
#define GET_GROUP() MMI(0x12c018, void *, unsigned)(RADIO_GROUP)
#define CARD() ROM(0x5e00d, int, unsigned, unsigned, unsigned)(16, 1, 1)
#define FS_OPEN ROM(0x43911, int, text, unsigned)
#define FS_CLOSE ROM(0x4391b, int, int)
#define FS_SIZE ROM(0x40b19, int, int, unsigned *)
#define FS_READ ROM(0x41eb7, int, int, void *, unsigned, unsigned *)
#define FS_WRITE ROM(0x3f1a9, int, int, const void *, unsigned, unsigned *)

enum { RADIO_PUMP = 10, RADIO_FRAME, RADIO_DRAIN };
enum {
    RADIO_STOP = 30,
    RADIO_AUD,
    RADIO_FORMAT,
    RADIO_BUSY,
    RADIO_PROFILE,
    RADIO_STORAGE,
    RADIO_STALL
};
enum { RADIO_MP3 = 5, RADIO_AAC = 6 };
struct station {
    u16 name[RADIO_NAME + 1];
    char url[RADIO_URL + 1];
    u8 reserved;
};
struct catalog {
    u32 magic, revision;
    u8 count, volume;
    signed char zone;
    u8 reserved;
    struct station item[RADIO_LIMIT];
    u32 check;
};
struct radio_request {
    char url[RADIO_URL + 1];
    u8 allow_http, codec, reserved;
    u32 bytes, frames;
};
_Static_assert(sizeof(struct radio_request) == 108, "Radio request ABI");
struct endpoint {
    char host[64];
    unsigned port;
    const char *path;
};
struct radio_trust {
    u8 root[4096];
    u8 random[RADIO_SEED];
    unsigned taken;
};
unsigned local_utc(int zone);
void radio_roots(struct mx_port *);
int radio_prepare(void *, struct mx_port *, struct radio_trust *, int);
struct player;
struct radio_view {
    u32 magic, sequence;
    struct player *player;
    u16 choice, editor, field, index;
    u8 english, count, sim, unsaved, settings_changed, plain, playing, interrupted;
    struct catalog stations;
    struct station draft;
    u16 input[RADIO_URL + 1], output[161];
    text rows[RADIO_LIMIT + 2];
};

int radio_url(const char *url, struct endpoint *out);
int radio_run(const struct mx_port *, struct radio_request *, struct mx_info *);
int radio_execute(void *, const struct mx_port *, struct radio_request *, struct mx_info *);
int radio_start(struct radio_view *, const char *, int);
void radio_stop(struct radio_view *);
void radio_report(struct radio_view *, int);
int radio_load(struct catalog *);
int radio_card(void);
int radio_preset(const char *url);
int radio_name(text s);
int radio_save(struct catalog *);
void radio_defaults(struct catalog *);
void radio_enter(void);
