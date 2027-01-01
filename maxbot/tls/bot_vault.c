/* Per-install entropy belongs to the handset. The microSD carries only
 * an AES-GCM envelope. An authenticated journal keeps its active key, the
 * last confirmed dialog and the next DRBG seed in internal storage. */
#include "mobile.h"
#include <psa/crypto.h>
#include <mbedtls/x509_crt.h>
#include "max_ca.h"
#include <mbedtls/private/hmac_drbg.h>
#include <stdlib.h>
#include <string.h>

#define ALG PSA_ALG_HMAC(PSA_ALG_SHA_256)
static const u16 paths[2][16] = {u"Z:\\@I17M0.DAT", u"Z:\\@I17M1.DAT"};

_Static_assert(sizeof(struct link) == 124 && sizeof(struct local) == 232 &&
                   sizeof(struct envelope) == 356,
               "MAX storage ABI");
static int read_exact(int fd, void *p, unsigned n)
{
    unsigned got = 0, size = 0;
    return FS_SIZE(fd, &size) >= 0 && size == n && FS_READ(fd, p, n, &got) >= 0 && got == n;
}

static int nonzero(const void *p, unsigned n)
{
    const u8 *b = p;
    unsigned v = 0;
    while (n--)
        v |= *b++;
    return v != 0;
}

static int key_start(psa_key_id_t *id, const u8 *data, int mac)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, mac ? PSA_KEY_TYPE_HMAC : PSA_KEY_TYPE_AES);
    psa_set_key_algorithm(&a, mac ? ALG : PSA_ALG_GCM);
    psa_set_key_usage_flags(&a, mac ? PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE
                                    : PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_ENCRYPT);
    psa_status_t rc = psa_import_key(&a, data, 32, id);
    psa_reset_key_attributes(&a);
    return rc == PSA_SUCCESS;
}
/* Each record has a distinct magic and a trailing HMAC-SHA-256. */
int handset_tag(void *record, unsigned len, int save)
{
    psa_key_id_t key = 0;
    if (!key_start(&key, INITIAL, 1))
        return 0;
    size_t n = 0;
    u8 *raw = record;
    u8 *tag = raw + len;
    int ok = save ? psa_mac_compute(key, ALG, raw, len, tag, 32, &n) == PSA_SUCCESS && n == 32
                  : psa_mac_verify(key, ALG, raw, len, tag, 32) == PSA_SUCCESS;
    psa_destroy_key(key);
    return ok;
}
static int authenticate(struct local *s, int save)
{
    return handset_tag(s, offsetof(struct local, tag), save);
}
static int load(unsigned i, struct local *s)
{
    int fd = FS_OPEN(paths[i], 0x100);
    if (fd < 0)
        return fd == -9 ? 0 : -1;
    int ok = read_exact(fd, s, sizeof(*s)) && s->magic == BOT_MAGIC && s->revision &&
             (s->revision & 1) == i && s->link.sim <= 2 && s->link.slot <= 1 && s->root_slot <= 1 &&
             s->link.zone >= -12 && s->link.zone <= 14 && authenticate(s, 0);
    return FS_CLOSE(fd) < 0 ? -1 : ok ? 1 : 2;
}

static int store(struct local *s)
{
    if (s->revision == 0xffffffffu)
        return 0;
    s->magic = BOT_MAGIC;
    unsigned i = ++s->revision & 1;
    if (!authenticate(s, 1))
        return 0;
    int fd = FS_OPEN(paths[i], 0x20000);
    if (fd < 0)
        return 0;
    unsigned n = 0;
    int ok = FS_WRITE(fd, s, sizeof(*s), &n) >= 0 && n == sizeof(*s);
    struct local t;
    ok = FS_CLOSE(fd) >= 0 && ok && load(i, &t) == 1 && !memcmp(&t, s, sizeof(t));
    mx_clear(&t, sizeof(t));
    return ok;
}

int handset_ready(void)
{
    return nonzero(INITIAL, 48) &&
           psa_hash_compare(PSA_ALG_SHA_256, INITIAL, 48, INITIAL + 48, 32) == PSA_SUCCESS;
}
static int begin(struct mobile *m)
{
    if (!handset_ready())
        return BOT_SEED;
    struct local other;
    int a = load(0, &m->disk), b = load(1, &other);
    if (b == 1 && (a != 1 || other.revision > m->disk.revision))
        m->disk = other;
    mx_clear(&other, sizeof(other));
    if (a < 0 || b < 0)
        return BOT_STATE;
    if (a != 1 && b != 1) {
        if (a || b)
            return BOT_STATE;
        mx_clear(&m->disk, sizeof(m->disk));
    }
    return MX_OK;
}
static int crypt(struct envelope *e, struct credentials *c, const u8 *secret, int encrypt)
{
    psa_key_id_t key = 0;
    if (!key_start(&key, secret, 0))
        return 0;
    size_t n = 0;
    int ok = encrypt ? psa_aead_encrypt(key, PSA_ALG_GCM, e->iv, sizeof(e->iv), (u8 *)e, 4, (u8 *)c,
                                        sizeof(*c), e->data, sizeof(e->data), &n) == PSA_SUCCESS &&
                           n == sizeof(e->data)
                     : psa_aead_decrypt(key, PSA_ALG_GCM, e->iv, sizeof(e->iv), (u8 *)e, 4, e->data,
                                        sizeof(e->data), (u8 *)c, sizeof(*c), &n) == PSA_SUCCESS &&
                           n == sizeof(*c);
    psa_destroy_key(key);
    return ok;
}

static int card(struct envelope *e, unsigned slot, int write)
{
    u16 name[] = u"E:\\I17MAX0.DAT";
    name[0] = radio_card();
    if (!name[0])
        return BOT_NO_CARD;
    name[9] += slot;
    int fd = FS_OPEN(name, 0x100);
    struct envelope copy;
    if (!write) {
        if (fd < 0)
            return BOT_CARD;
        int ok = read_exact(fd, e, sizeof(*e)) && e->magic == BOT_MAGIC &&
                 !nonzero(e->pad, sizeof(e->pad));
        return FS_CLOSE(fd) >= 0 && ok ? MX_OK : BOT_CARD;
    }
    if (fd >= 0) {
        /* Only reuse the inactive file of this format. A prior interrupted
         * write can leave just the magic and a prefix of the ciphertext. */
        u32 magic, got = 0, size = 0;
        int ok = FS_SIZE(fd, &size) >= 0 && size <= sizeof(copy) &&
                 (!size || (FS_READ(fd, &magic, 4, &got) >= 0 && got == 4 && magic == BOT_MAGIC));
        if (FS_CLOSE(fd) < 0 || !ok)
            return BOT_CARD;
    } else if (fd != -9)
        return BOT_CARD;
    fd = FS_OPEN(name, fd < 0 ? 0x10000 : 0x20000);
    if (fd < 0)
        return BOT_CARD;
    unsigned n = 0;
    int ok = FS_WRITE(fd, e, sizeof(*e), &n) >= 0 && n == sizeof(*e);
    if (FS_CLOSE(fd) < 0 || !ok)
        return BOT_CARD;
    fd = FS_OPEN(name, 0x100);
    if (fd < 0)
        return BOT_CARD;
    ok = read_exact(fd, &copy, sizeof(copy)) && !memcmp(&copy, e, sizeof(copy));
    return FS_CLOSE(fd) >= 0 && ok ? MX_OK : BOT_CARD;
}

/* A file merely present on the card cannot override the built-in root.
 * The SHA-256 shown on the phone and explicitly confirmed is remembered
 * in the authenticated internal record. Every connection checks it again. */
static const u16 ca_files[2][16] = {u"Z:\\@I17C0.CER", u"Z:\\@I17C1.CER"};
static int read_ca(u8 *out, unsigned *n, unsigned slot)
{
    u16 name[] = u"E:\\I17MAX.CER";
    if (slot > 1) {
        name[0] = radio_card();
        if (!name[0])
            return BOT_NO_CARD;
    }
    int fd = FS_OPEN(slot > 1 ? name : ca_files[slot], 0x100);
    if (fd < 0)
        return BOT_ROOT;
    int ok = FS_SIZE(fd, n) >= 0 && *n >= 128 && *n <= 4096 && read_exact(fd, out, *n);
    return FS_CLOSE(fd) >= 0 && ok ? MX_OK : BOT_ROOT;
}

static int install_ca(struct mobile *m, u8 *buf, unsigned n)
{
    /* Never overwrite the active trust anchor. Commit the new slot only
     * after a complete readback and a second fingerprint check. */
    unsigned slot = 1 - m->disk.root_slot;
    int fd = FS_OPEN(ca_files[slot], 0x20000);
    if (fd < 0)
        return BOT_STATE;
    unsigned got = 0;
    int ok = FS_WRITE(fd, buf, n, &got) >= 0 && got == n;
    if (FS_CLOSE(fd) < 0 || !ok)
        return BOT_STATE;
    mx_clear(buf, 4096);
    if (read_ca(buf, &got, slot) != MX_OK || got != n ||
        psa_hash_compare(PSA_ALG_SHA_256, buf, n, m->proposed, 32) != PSA_SUCCESS)
        return BOT_STATE;
    m->disk.root_slot = slot;
    return MX_OK;
}
static int choose_ca(struct mobile *m, struct mx_port *p)
{
    struct local *d = &m->disk;
    if (m->op == RESET_CA) {
        if (m->mode != SETUP_CERT)
            return MX_CONFIG;
        if (!m->custom_root)
            return MX_OK;
        mx_clear(d->root_hash, 32);
    } else {
        u8 *buf = calloc(1, 4096);
        if (!buf)
            return MX_MEMORY;
        unsigned n = 0;
        int rc = read_ca(buf, &n, 2);
        p->utc = local_utc(m->zone * 60);
        if (!p->utc)
            rc = MX_TIME;
        if (!rc && m->op == READ_CA && m->mode == SETUP_CERT) {
            mx_clear(m->proposed, 32);
            mbedtls_x509_crt cert;
            mbedtls_x509_crt_init(&cert);
            size_t len = 0;
            if (mbedtls_x509_crt_parse_der_nocopy(&cert, buf, n) || cert.raw.len != n ||
                !mbedtls_x509_crt_get_ca_istrue(&cert) ||
                mbedtls_x509_crt_check_key_usage(&cert, MBEDTLS_X509_KU_KEY_CERT_SIGN) ||
                mbedtls_x509_time_is_past(&cert.valid_to) ||
                mbedtls_x509_time_is_future(&cert.valid_from) ||
                cert.issuer_raw.len != cert.subject_raw.len ||
                memcmp(cert.issuer_raw.p, cert.subject_raw.p, cert.issuer_raw.len) ||
                psa_hash_compute(PSA_ALG_SHA_256, buf, n, m->proposed, 32, &len) != PSA_SUCCESS ||
                len != 32)
                rc = BOT_ROOT;
            mbedtls_x509_crt_free(&cert);
            free(buf);
            return rc;
        }
        if (!rc && (m->op != SET_CA || m->mode != SETUP_HASH || !nonzero(m->proposed, 32) ||
                    psa_hash_compare(PSA_ALG_SHA_256, buf, n, m->proposed, 32) != PSA_SUCCESS))
            rc = BOT_ROOT;
        if (!rc)
            rc = install_ca(m, buf, n);
        free(buf);
        if (rc)
            return rc;
        memcpy(d->root_hash, m->proposed, 32);
    }
    if (!store(d) || !store(d))
        return BOT_STATE;
    m->custom_root = m->op == SET_CA;
    return MX_OK;
}

static int root(struct mobile *m, struct mx_port *p)
{
    if (!m->custom_root) {
        p->root = max_ca;
        p->root_len = sizeof(max_ca);
        return MX_OK;
    }
    unsigned n = 0;
    int rc = read_ca(m->trust->root, &n, m->disk.root_slot);
    if (rc)
        return rc;
    if (psa_hash_compare(PSA_ALG_SHA_256, m->trust->root, n, m->disk.root_hash, 32) != PSA_SUCCESS)
        return BOT_ROOT;
    p->root = m->trust->root;
    p->root_len = n;
    return MX_OK;
}

/* Advance both copies before exposing any output. The installed seed is
 * random per phone. UTC personalizes the stream across restores but is not
 * used as entropy. A public/unpersonalized template cannot authorize TLS. */
int handset_random(struct radio_trust *t, u8 *seed, u32 revision, u32 purpose, u32 utc,
                   struct setup *pair)
{
    mbedtls_hmac_drbg_context gen;
    mbedtls_hmac_drbg_init(&gen);
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    struct {
        u8 seed[48];
        u32 utc, revision, purpose;
    } source;
    memcpy(source.seed, nonzero(seed, 48) ? seed : INITIAL, 48);
    source.utc = utc;
    source.revision = revision;
    source.purpose = purpose;
    int ok = md && nonzero(source.seed, 48) &&
             !mbedtls_hmac_drbg_seed_buf(&gen, md, (u8 *)&source, sizeof(source)) &&
             !mbedtls_hmac_drbg_random(&gen, seed, 48);
    mx_clear(&source, sizeof(source));
    if (ok && pair)
        ok = !mbedtls_hmac_drbg_random(&gen, pair->key, 32) &&
             !mbedtls_hmac_drbg_random(&gen, pair->pending.iv, 12);
    for (unsigned i = 0; ok && i < RADIO_SEED; i += 1024)
        ok = !mbedtls_hmac_drbg_random(&gen, t->random + i, 1024);
    mbedtls_hmac_drbg_free(&gen);
    return ok;
}
static int reserve(struct mobile *m, struct mx_port *p)
{
    p->utc = local_utc(m->zone * 60);
    if (!p->utc)
        return MX_TIME;
    int rc = root(m, p);
    if (rc)
        return rc;
    if (!handset_random(m->trust, m->disk.link.seed, m->disk.revision, BOT_MAGIC, p->utc,
                        m->op == MX_DISCOVER ? &m->setup : 0))
        return MX_RNG;
    if (!store(&m->disk) || !store(&m->disk))
        return BOT_STATE;
    m->trust->taken = 0;
    return MX_OK;
}

static int save_dialog(struct view *s)
{
    struct mobile *m = s->mobile;
    struct setup *a = &m->setup;
    struct local *d = &m->disk;
    struct link *l = &d->link;
    if (m->mode != SETUP_CHAT || !*s->task.parent || !*s->task.bot || !*s->task.marker ||
        a->revision != d->revision || a->pending.magic != BOT_MAGIC || !nonzero(a->key, 32))
        return BOT_CHANGED;
    unsigned slot = l->sim ? 1 - l->slot : 0;
    int rc = card(&a->pending, slot, 1);
    if (rc)
        return rc;
    memcpy(d->key, a->key, 32);
    memcpy(l->identity, a->pending.iv, 12);
    memcpy(l->bot, s->task.bot, sizeof(l->bot));
    memcpy(l->parent, s->task.parent, sizeof(l->parent));
    memcpy(l->marker, s->task.marker, sizeof(l->marker));
    l->sim = m->sim;
    l->zone = m->zone;
    l->slot = slot;
    return store(d) && store(d) ? MX_OK : BOT_STATE;
}

static int prepare(struct view *s, struct credentials *c, struct mx_port *p)
{
    struct mobile *m = s->mobile;
    struct local *d = &m->disk;
    struct link *l = &d->link;
    int rc = begin(m);
    if (m->op == RESET_LOCAL && m->mode == SETUP_RESET && !m->ready) {
        /* Only after explicit local confirmation. A changed installation
         * key can invalidate old state without damaging the card itself. */
        if (rc != BOT_STATE)
            return rc ? rc : BOT_CHANGED;
        mx_clear(d, sizeof(*d));
        return store(d) && store(d) ? MX_OK : BOT_STATE;
    }
    if (rc)
        return rc;
    m->custom_root = nonzero(d->root_hash, 32);
    if (m->op == READ_CA || m->op == SET_CA || m->op == RESET_CA)
        return choose_ca(m, p);
    if (m->op == UNPAIR) {
        mx_clear(d->key, sizeof(d->key));
        mx_clear(l->identity, sizeof(l->identity));
        mx_clear(l->bot, sizeof(*l) - offsetof(struct link, bot));
        return d->revision && store(d) && store(d) ? MX_OK : BOT_STATE;
    }
    if (m->op == SAVE_DIALOG)
        return save_dialog(s);
    if (m->op == MX_DISCOVER) {
        struct setup *a = &m->setup;
        if (m->ready || m->mode != SETUP_REVIEW || !*a->id || !*a->token)
            return BOT_INPUT;
        mx_clear(&s->task, sizeof(s->task));
        memcpy(s->task.name, a->id, sizeof(a->id));
        memcpy(c->token, a->token, sizeof(c->token));
    } else {
        if (!l->sim)
            return BOT_NO_KEY;
        struct envelope e;
        rc = card(&e, l->slot, 0);
        if (rc)
            return rc;
        if (memcmp(e.iv, l->identity, sizeof(e.iv)) || !crypt(&e, c, d->key, 0) || !c->name[0] ||
            c->name[64] || !c->token[0] || c->token[TOKEN_MAX])
            return BOT_CHANGED;
        if (m->op == UNLOCK) {
            m->sim = l->sim;
            m->zone = l->zone;
            memcpy(s->task.name, c->name, sizeof(c->name));
            memcpy(s->task.bot, l->bot, sizeof(l->bot));
            memcpy(s->task.parent, l->parent, sizeof(l->parent));
            memcpy(s->task.marker, l->marker, sizeof(l->marker));
            return MX_OK;
        }
        if (!m->ready || m->sim != l->sim || m->zone != l->zone ||
            memcmp(s->task.name, c->name, sizeof(c->name)) ||
            memcmp(s->task.bot, l->bot, sizeof(l->bot)) ||
            memcmp(s->task.parent, l->parent, sizeof(l->parent)) ||
            memcmp(s->task.marker, l->marker, sizeof(l->marker)))
            return BOT_CHANGED;
        if (m->op == CHANGE_SIM) {
            l->sim = 3 - l->sim;
            if (!store(d))
                return BOT_STATE;
            m->sim = l->sim;
            return MX_OK;
        }
        if (m->op != MX_POST && m->op != MX_POLL)
            return MX_CONFIG;
    }
    p->token = c->token;
    p->token_len = strlen(c->token);
    return reserve(m, p);
}

int vault_run(struct mx_port *p, struct view *s, struct mx_info *info)
{
    struct mobile *m = s->mobile;
    mx_env = p;
    int rc = MX_MEMORY;
    struct credentials *c = calloc(1, sizeof(*c));
    if (c && psa_crypto_init() == PSA_SUCCESS)
        rc = prepare(s, c, p);
    mbedtls_psa_crypto_free();
    if (!rc && m->op == MX_DISCOVER) {
        struct setup *a = &m->setup;
        s->task.command = MX_DISCOVER;
        rc = mx_run(p, &s->task, info);
        mx_env = p;
        if (!rc) {
            a->pending.magic = BOT_MAGIC;
            a->revision = m->disk.revision;
            memcpy(c->name, s->task.name, sizeof(c->name));
            if (psa_crypto_init() != PSA_SUCCESS || !crypt(&a->pending, c, a->key, 1))
                rc = MX_MEMORY;
            mbedtls_psa_crypto_free();
        }
    } else if (!rc && (m->op == MX_POLL || m->op == MX_POST)) {
        rc = s->exchange(m->work, p, s, info);
        mx_env = p;
        if (!rc && m->op == MX_POLL) {
            struct link *link = &m->disk.link;
            if (memcmp(link->marker, s->task.marker, sizeof(link->marker))) {
                memcpy(link->marker, s->task.marker, sizeof(link->marker));
                if (psa_crypto_init() != PSA_SUCCESS || !store(&m->disk))
                    rc = BOT_SAVED;
                mbedtls_psa_crypto_free();
            }
        }
    }
    p->token = 0;
    p->token_len = 0;
    mx_clear(&m->disk, sizeof(m->disk));
    free(c);
    mx_env = 0;
    return rc;
}
