/* Stock V315 factory importer extension. No radio, SIM or NVRAM operations
 * here. The original task owns the temporary record and account registry. */
#include <stddef.h>
#include <stdint.h>

#define UI(x) (0x1023c801u + (x))
#define NEXT ((const void *(*)(unsigned))UI(0xeafdc))
#define REFRESH ((unsigned (*)(void))UI(0xe7c04))
#define COUNT ((unsigned (*)(unsigned))UI(0x190b2c))
#define ADD ((unsigned (*)(const struct input *, unsigned *))UI(0x188b4c))

struct carrier {
    char plmn[6];
    const unsigned short *title;
    const char *apn;
    const char *login; /* Public APN settings only. Same value in both fields. */
};

/* Exact SIM codes, never a guess from an MSISDN or a visited network.
 * Names are displayed in the same UTF-16 format as the 74 stock records.
 * 25050 is Sber's own code. 25020 alone cannot distinguish a hosted MVNO.
 * Do not map the discontinued 25039 to current Rostelecom MVNO settings. */
static const struct carrier providers[] __attribute__((section(".ps.catalog"))) = {
    {"25001", u"МТС",        "internet.mts.ru",     "mts"},
    {"25002", u"МегаФон",    "internet",            0},
    {"25011", u"Yota",       "internet.yota",       0},
    {"25020", u"t2",         "internet",            0},
    {"25026", u"ВТБ Мобайл", "vtb",                 0},
    {"25027", u"Летай",      "internet.letai.ru",   0},
    {"25032", u"Win Mobile", "internet",            0},
    {"25035", u"МОТИВ",      "inet.ycc.ru",         "motiv"},
    {"25047", u"NEXT",       "next",                0},
    {"25050", u"СберМобайл", "internet.sberbank-tele.com", 0},
    {"25060", u"Волна",      "internet",            "internet"},
    {"25062", u"Т-Мобайл",   "m.tinkoff",           0},
    {"25099", u"билайн",     "internet.beeline.ru", "beeline"},
};
_Static_assert(sizeof(struct carrier) == 20, "Unexpected carrier layout");

struct ps {
    uint8_t reserved[2], source, sim;
    const unsigned short *title;
    uint8_t homepage[257], auth;
    char user[32], password[32];
    uint8_t proxy, connection;
    uint8_t rest[0x210 - 0x14c];
    uint32_t flags, flags_hi;
    const char *plmn;
    uint32_t unused;
    const char *apn;
    uint32_t end;
};

struct input {
    struct ps *profile;
    uint32_t mask;
    uint8_t type; /* 2 for a PS account, independent of the source. */
};

_Static_assert(sizeof(struct ps) == 0x228 && offsetof(struct ps, user) == 0x10a &&
               offsetof(struct ps, password) == 0x12a && offsetof(struct ps, proxy) == 0x14a &&
               offsetof(struct ps, plmn) == 0x218 && offsetof(struct ps, apn) == 0x220,
               "Unexpected V315 PS record layout");
_Static_assert(offsetof(struct input, type) == 8, "Unexpected account argument");

/* REFRESH reads the home PLMN into a seven-byte buffer per slot. The
 * original "changed" flags are zero on an unchanged SIM and are also used
 * for cleanup by the stock task. Do not set those flags to force a refresh. */
static const struct carrier *missing(unsigned slot)
{
    const volatile char *sim = (const volatile char *)0xf00f2ba8u + 7 * slot;
    if (!sim[0] || COUNT(slot + 1))
        return 0;
    for (unsigned i = 0; i < sizeof(providers) / sizeof(*providers); ++i) {
        const struct carrier *p = &providers[i];
        unsigned j = 0;
        while (j < 6 && p->plmn[j] == sim[j])
            ++j;
        if (j == 6)
            return p;
    }
    return 0;
}

unsigned v315_profile_refresh(void)
{
    return REFRESH() || missing(0) || missing(1);
}

/* The shim passes the caller's existing 0x228-byte scratch record. Only reuse
 * it once NEXT has returned its end marker. The caller still receives NULL. */
const void *v315_operator_profile(unsigned type, struct ps *row)
{
    const void *stock = NEXT(type);
    if (stock || type != 2)
        return stock;
    for (unsigned slot = 0; slot < 2; ++slot) {
        const struct carrier *p = missing(slot);
        if (p) {
            unsigned j;
            for (j = 0; j < sizeof(*row); ++j)
                ((uint8_t *)row)[j] = 0;
            row->source = 2; /* Operator profile. The manual editor uses 0. */
            row->sim = slot + 1;
            row->title = p->title;
            row->connection = 7;
            row->flags = 1; /* Default only for a previously empty slot. */
            row->plmn = p->plmn;
            row->apn = p->apn;
            if (p->login)
                for (j = 0; j + 1 < sizeof(row->user) && p->login[j]; ++j)
                    row->user[j] = row->password[j] = p->login[j];
            const struct input args = {row, UINT32_MAX, 2};
            unsigned index = 0;
            ADD(&args, &index);
        }
    }
    return 0;
}
