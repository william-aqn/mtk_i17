#ifndef I17_V315_H
#define I17_V315_H

#include "whitelist.h"

/* Offline adapters for the V315 fields, not device entry points.
 * The caller must bound the arrays and distinguish ordinary incoming
 * traffic from system events. Both functions return 1 to allow. */
int wl_v315_call(const wl_number *list, unsigned count,
                 const unsigned char *ucs2, unsigned units,
                 unsigned capacity_bytes, enum wl_source source);

/* field is the already decoded originator, not raw TPDU data, SMSC,
 * display name or message text. 'ru' is explicit domestic context. */
int wl_v315_sms(const wl_number *list, unsigned count,
                const unsigned char *field, unsigned capacity_bytes,
                int ru);

#endif
