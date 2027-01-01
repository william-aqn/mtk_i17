/* One TLS implementation. MAX always uses the fixed API host. The radio
 * port accepts no credentials, and its hostname also goes through SNI,
 * the certificate chain, time and DNS name checks. */
#include "port.h"
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#include <string.h>
#include "radio_ca.h"

void radio_roots(struct mx_port *p)
{
    p->root = radio_ca;
    p->root_len = sizeof(radio_ca);
}

static int send_record(void *context, const unsigned char *buf, size_t count)
{
    (void)context;
    int n = mx_socket(MX_TX, (void *)buf, count);
    return n > 0 && (size_t)n <= count ? n : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}
static int read_record(void *context, unsigned char *buf, size_t count)
{
    (void)context;
    int n = mx_socket(MX_RX, buf, count);
    return n >= 0 && (size_t)n <= count ? n : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

int mx_https(struct mx_info *info, mx_action action, void *data)
{
    return mx_tls_host(MAX_HOST, info, action, data);
}

int mx_tls_host(const char *host, struct mx_info *info, mx_action action, void *data)
{
    const struct mx_port *p = mx_env;
    int result = MX_CONFIG, ret = 0, connected = 0;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config cfg;
    mbedtls_x509_crt ca;
    if (!p || !p->io || !info || !action || p->abi != MX_PORT_ABI || !host || !*host ||
        ((p->token || p->token_len) && strcmp(host, MAX_HOST)))
        return MX_PORT;
    memset(info, 0, sizeof(*info));
    info->verify = UINT32_MAX;
    if (p->utc < 1735689600u)
        return MX_TIME;
    if (!p->root || p->root_len < 128 || p->root_len > 4096)
        return MX_TRUST;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&cfg);
    mbedtls_x509_crt_init(&ca);
    if ((ret = psa_crypto_init()) != PSA_SUCCESS)
        goto done;
    unsigned char probe[16];
    ret = psa_generate_random(probe, sizeof(probe));
    mx_clear(probe, sizeof(probe));
    if (ret != PSA_SUCCESS) {
        result = MX_RNG;
        goto done;
    }
    /* Only the radio's built-in table has multiple anchors. A MAX import
     * remains a single certificate, isolated from the radio trust store. */
    if (p->root == radio_ca) {
        if (p->token || !strcmp(host, MAX_HOST) || p->root_len != sizeof(radio_ca)) {
            result = MX_TRUST;
            goto done;
        }
        const unsigned char *ptr = radio_ca;
        for (unsigned i = 0; i < sizeof(radio_sizes) / sizeof(*radio_sizes); ++i) {
            ret = mbedtls_x509_crt_parse_der_nocopy(&ca, ptr, radio_sizes[i]);
            if (ret)
                break;
            ptr += radio_sizes[i];
        }
    } else {
        ret = mbedtls_x509_crt_parse_der_nocopy(&ca, p->root, p->root_len);
        if (!ret && ca.raw.len != p->root_len) {
            result = MX_TRUST;
            goto done;
        }
    }
    for (const mbedtls_x509_crt *c = &ca; c; c = c->next)
        if (ret || !mbedtls_x509_crt_get_ca_istrue(c) ||
            mbedtls_x509_crt_check_key_usage(c, MBEDTLS_X509_KU_KEY_CERT_SIGN)) {
            result = MX_TRUST;
            goto done;
        }
    ret = mbedtls_ssl_config_defaults(&cfg, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret)
        goto done;
    mbedtls_ssl_conf_min_tls_version(&cfg, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&cfg, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&cfg, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&cfg, &ca, NULL);
    if ((ret = mbedtls_ssl_setup(&ssl, &cfg)) || (ret = mbedtls_ssl_set_hostname(&ssl, host)))
        goto done;
    mbedtls_ssl_set_bio(&ssl, (void *)p, send_record, read_record, NULL);
    if (mx_socket(MX_OPEN, (void *)host, 443) != 0) {
        result = MX_CONNECT;
        goto done;
    }
    connected = 1;
    ret = mbedtls_ssl_handshake(&ssl);
    info->verify = mbedtls_ssl_get_verify_result(&ssl);
    if (ret || info->verify) {
        result = (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || !ret) ? MX_PEER : MX_TLS;
        goto done;
    }
    info->version = mbedtls_ssl_get_version_number(&ssl);
    if (info->version != MBEDTLS_SSL_VERSION_TLS1_2 &&
        info->version != MBEDTLS_SSL_VERSION_TLS1_3) {
        result = MX_TLS;
        goto done;
    }
    result = action(&ssl, data, info);
    (void)mbedtls_ssl_close_notify(&ssl);
done:
    if (connected)
        mx_socket(MX_CLOSE, NULL, 0);
    info->detail = ret;
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&cfg);
    mbedtls_x509_crt_free(&ca);
    mbedtls_psa_crypto_free();
    return result;
}
