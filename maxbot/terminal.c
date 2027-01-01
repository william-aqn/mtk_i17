/* One small, text-only MAX terminal with a pending-send guard. */
#include "terminal.h"

static void clear_note(struct note *n)
{
    unsigned i;
    n->slot = n->length = 0;
    for (i = 0; i < LIMIT; ++i)
        n->text[i] = 0;
}

static int valid(const struct note *n)
{
    unsigned i, nonspace = 0;
    if (!n || !n->length || n->length > LIMIT)
        return 0;
    for (i = 0; i < n->length; ++i) {
        unsigned c = n->text[i];
        if (!((c >= 32 && c <= 126) || (c >= 0x410 && c <= 0x44f) || c == 0x401 || c == 0x451 ||
              c == 0xa3 || c == 0xa4 || c == 0xa5 || c == 0xa7 || c == 0x20ac || c == 10))
            return 0;
        if (c != 32 && c != 10)
            nonspace = 1;
    }
    return nonspace != 0;
}

/* Caller supplies complete, disjoint structs. Only CONFIRM returns 2,
 * meaning a reply is ready. This routine never transmits data itself. */
int maxbot_step(struct terminal *s, unsigned event, const struct note *input)
{
    struct note *dst;
    unsigned slot, i;
    if (!s)
        return 0;
    if (event == CLOSE) {
        if (s->pending)
            return 0;
        s->editing = s->visible = 0;
        clear_note(&s->reply);
        return 1;
    }
    if (event == REJECTED) {
        /* Only for a definite rejection. A lost response is ambiguous:
         * leave pending set until the transport can reconcile the send. */
        if (!s->pending)
            return 0;
        s->pending = 0;
        s->editing = 1;
        return 1;
    }
    if (!s->visible && event != RECEIVE && event != ACCEPTED)
        return 0;
    if (event == ACCEPTED || event == CANCEL) {
        if ((event == ACCEPTED && !s->pending) || (event == CANCEL && s->pending))
            return 0;
        s->editing = s->pending = 0;
        clear_note(&s->reply);
        return 1;
    }
    if (s->pending)
        return 0;
    slot = (event == RECEIVE && input) ? input->slot : s->inbox.slot;
    if (slot < 1 || slot > 8 || !(s->enabled & (1u << (slot - 1))))
        return 0;
    if (event == CONFIRM) {
        if (!s->editing || s->reply.slot != slot || !valid(&s->reply))
            return 0;
        s->editing = 0;
        s->pending = 1;
        return 2;
    }
    if (!valid(input))
        return 0;
    if (event == RECEIVE && !s->editing)
        dst = &s->inbox;
    else if (event == EDIT && !input->slot) {
        dst = &s->reply;
        s->editing = 1;
    } else
        return 0;
    clear_note(dst);
    dst->slot = (unsigned short)slot;
    dst->length = input->length;
    for (i = 0; i < input->length; ++i)
        dst->text[i] = input->text[i];
    return 1;
}
