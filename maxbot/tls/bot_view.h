/* One session. The dialog layout through mx_task is also used by the PC harness. */
#pragma once
#include "../terminal.h"
#include "max.h"

#define BOT_GROUP 0xbd22
#define BOT_TIMER 0xbd23
#define BOT_TITLE 0xbcf9
#define BOT_HOME 0xbcec
#define BOT_LAST 0xbcf2
enum bot_action {
    BOT_ROWS = 1,
    BOT_LINE,
    BOT_SWITCH,
    BOT_CHOICE,
    BOT_SEND,
    BOT_BACK,
    BOT_DESTROY,
    BOT_UNLINK,
    BOT_SETUP,
    BOT_CA,
    BOT_EDIT_OK,
    BOT_EDIT_CANCEL,
    BOT_EDIT_CLOSED
};
enum { UNLOCK = 5, UNPAIR, CHANGE_SIM, SAVE_DIALOG = 9, READ_CA, SET_CA, RESET_CA, RESET_LOCAL };
enum {
    BOT_CARD = 40,
    BOT_SAVED,
    BOT_CHANGED,
    BOT_STATE,
    BOT_NO_KEY,
    BOT_CONFIRM,
    BOT_ABORT,
    BOT_SEED,
    BOT_ROOT,
    BOT_INPUT,
    BOT_NO_CARD
};
struct mobile;
struct view;
typedef int (*exchange_fn)(void *, const struct mx_port *, struct view *, struct mx_info *);
struct view {
    struct terminal chat;
    uint16_t attached, online, unread, status;
    uint16_t address[97], pin[13], peer[24];
    uint16_t gid, editor, field, selected;
    uint16_t draft[97], edit[97], display[97];
    const uint16_t *rows[8];
    struct mx_task task;
    struct mobile *mobile;
    exchange_fn exchange;
    void (*redraw)(struct view *);
};
_Static_assert(offsetof(struct view, attached) == 400, "terminal ABI");
_Static_assert(offsetof(struct view, draft) == 684, "draft ABI");
_Static_assert(offsetof(struct view, task) == 1300, "task ABI");
_Static_assert(sizeof(struct view) == 3712, "screen ABI");

int bot_dispatch(unsigned, struct view *);
int maxbot_exchange(void *, const struct mx_port *, struct view *, struct mx_info *);
