#ifndef I17_WHITELIST_H
#define I17_WHITELIST_H

/* Pure C, no platform headers. These inputs are decoded by the phone's
 * telephony stack. Never infer the address type from the display name. */
enum wl_event {
    WL_INCOMING_CALL = 1,
    WL_INCOMING_SMS
};

enum wl_source {
    WL_UNAVAILABLE = 0, /* missing, withheld or still pending */
    WL_INTERNATIONAL,   /* country code + number, optional leading '+' */
    WL_RU_DOMESTIC,     /* only for a confirmed Russian domestic address */
    WL_ALPHANUMERIC
};

/* A trusted entry contains 8..15 international digits, without '+'.
 * The fixed size bounds reads even if a stored entry is malformed. */
typedef struct {
    char digits[16];
} wl_number;

/* Check the new list before activation. Keep the last working list on error.
 * count must describe the actual, allocated array, not untrusted flash data. */
int wl_valid_list(const wl_number *list, unsigned count);

/* Only for ordinary incoming calls and person-to-person SMS, on either SIM.
 * Pass the entire decoded address and its byte length, excluding any trailing
 * terminator. Retry pending caller ID before making a final decision.
 * 1 = allow. 0 = suppress. No access to outgoing calls or system alerts. */
int wl_allow(const wl_number *list, unsigned count, enum wl_event event,
             enum wl_source source, const char *address, unsigned length);

#endif
