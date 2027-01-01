/* Freestanding platform services only. Cryptography, TLS and validation
 * are provided by Mbed TLS and TF-PSA-Crypto. See maxbot_build.py for the
 * two additional X.509 NumericString attributes recognized by this build. */
#include "port.h"
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const struct mx_port *mx_env;

void mx_clear(void *ptr, size_t n)
{
    volatile unsigned char *p = ptr;
    while (n--)
        *p++ = 0;
}
void *memset(void *dst, int c, size_t n)
{
    unsigned char *d = dst;
    while (n--)
        *d++ = (unsigned char)c;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}
void *memmove(void *dst, const void *src, size_t n)
{
    if ((uintptr_t)dst <= (uintptr_t)src)
        return memcpy(dst, src, n);
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n) {
        --n;
        d[n] = s[n];
    }
    return dst;
}
int memcmp(const void *p, const void *q, size_t n)
{
    const unsigned char *a = p, *b = q;
    while (n--) {
        int r = *a++ - *b++;
        if (r)
            return r;
    }
    return 0;
}
size_t strlen(const char *s)
{
    const char *p = s;
    while (*p)
        ++p;
    return (size_t)(p - s);
}
int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return (unsigned char)*a - (unsigned char)*b;
}
char *strchr(const char *s, int x)
{
    do {
        if ((unsigned char)*s == (unsigned char)x)
            return (char *)s;
    } while (*s++);
    return NULL;
}
void *calloc(size_t count, size_t size)
{
    if (!count || !size || count > 98304u / size)
        return NULL;
    size_t n = count * size;
    int address = mx_env->io(MX_ALLOC, NULL, n + 8);
    if (!address || address == -1)
        return NULL;
    uint32_t *p = (void *)(uintptr_t)address;
    if ((uintptr_t)p & 7) {
        mx_env->io(MX_FREE, p, n + 8);
        return NULL;
    }
    p[0] = n;
    return memset(p + 2, 0, n);
}
void free(void *ptr)
{
    if (ptr) {
        uint32_t *p = (uint32_t *)ptr - 2;
        uint32_t n = p[0] + 8;
        mx_clear(p, n);
        mx_env->io(MX_FREE, p, n);
    }
}
psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *output, size_t size, size_t *written)
{
    (void)context;
    *written = 0;
    if (!mx_env || size > 65536 || mx_env->io(MX_RANDOM, output, size) != (int)size)
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *written = size;
    return PSA_SUCCESS;
}
time_t time(time_t *out)
{
    time_t now = mx_env ? (time_t)mx_env->utc : (time_t)-1;
    if (out)
        *out = now;
    return now;
}
mbedtls_ms_time_t mbedtls_ms_time(void) { return time(NULL) * 1000; }

struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *value, struct tm *out)
{
    static const unsigned short days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (!out || !value || *value < 0 || *value > UINT32_MAX)
        return NULL;
    unsigned t = (unsigned)*value, day = t / 86400, y = 1970, leap, month = 0;
    out->tm_sec = t % 60;
    out->tm_min = t / 60 % 60;
    out->tm_hour = t / 3600 % 24;
    out->tm_isdst = 0;
    out->tm_wday = (day + 4) % 7;
    for (;;) {
        leap = (y % 4 == 0 && (y % 100 || y % 400 == 0));
        if (day < 365 + leap)
            break;
        day -= 365 + leap;
        ++y;
    }
    out->tm_year = (int)y - 1900;
    out->tm_yday = (int)day;
    while (month < 12) {
        unsigned n = days[month] + (month == 1 && leap);
        if (day < n)
            break;
        day -= n;
        ++month;
    }
    out->tm_mon = (int)month;
    out->tm_mday = (int)day + 1;
    return out;
}
