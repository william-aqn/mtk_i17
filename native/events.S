/* Interface between the two V315 callers and the freestanding C module. */
.syntax unified
.arch armv5te
.thumb
.section .text.events, "ax"
.balign 4
/* Fixed entry offsets keep the edited ALICE halves at their original
 * byte lengths. The external string table and block directory stay in place. */
.org 4
.global maxbot_open
.thumb_func
maxbot_open:
    ldr r3, .Lmaxbot
    bx r3
.Lmaxbot:
    .word maxbot_enter

.org 0x0c
.global call_initial
.thumb_func
call_initial:
    ldr r3, [sp, #108]
    push {r4, lr}
    movs r4, #0
    b call_common

.global call_update
.thumb_func
call_update:
    movs r3, r4
    push {r4, lr}
    movs r4, #1
call_common:
    sub sp, #8
    str r4, [sp]
    bl v315_block
    add sp, #8
    pop {r4, pc}

.org 0x30
.global sms_delivery
.thumb_func
sms_delivery:
    push {r4, lr}
    movs r0, r5
    /* UI+E0554 saved the original SIM selector at SP+0x3c.
     * Our push moved SP down another eight bytes. */
    ldr r1, [sp, #68]
    bl v315_quiet
    cmp r0, #1
    pop {r4, pc}

.section .seed, "a"
.balign 4
.global v315_permissions
v315_permissions:
    .space 328

/* UI+0xe7b9c. The caller has already reserved and aligned the factory
 * record at SP. Preserve its LR and the argument in r0. */
.section .apn.entry, "ax"
.balign 4
.global v315_next_profile
.thumb_func
v315_next_profile:
    mov r1, sp
    b v315_operator_profile

/* UI+0xe7d20. Revisit an unchanged SIM only if a known slot is empty. */
.global v315_check_profiles
.thumb_func
v315_check_profiles:
    b v315_profile_refresh

/* Original ALICE halves have fixed encoded lengths. The three entry
 * points remain stable even if the C implementation grows. */
.section .access.entry, "ax"
.balign 4
.global v315_access_menu
.thumb_func
v315_access_menu:
    ldr r3, .Lselect
    bx r3

/* Replaces only the second getter at UI+16629c. r4 holds the MMI
 * request. On refusal use exactly the early exit of UI+1664fe. */
.org 4
.global v315_out_call
.thumb_func
v315_out_call:
    push {r0, lr}
    movs r0, r4
    bl access_call_denied
    cmp r0, #0
    bne .Ldeclined
    pop {r0, r1}
    mov lr, r1
    ldr r3, .Lgetter
    bx r3
.Ldeclined:
    add sp, #8
    movs r0, #0
    add sp, #0x5c
    pop {r4,r5,r6,r7,pc}
.balign 4
.Lgetter:
    .word 0x1023c800 + 0x12bdb0
.Lselect:
    .word access_select

.org 0x40
.global v315_out_sms
.thumb_func
v315_out_sms:
    ldr r3, .Lsendsms
    bx r3
.Lsendsms:
    .word access_send_sms

.org 0x48
.global v315_sim_label
.thumb_func
v315_sim_label:
    ldr r3, .Lsim_label
    bx r3
.Lsim_label:
    .word sim_label

.org 0x50
.global v315_sim_icon
.thumb_func
v315_sim_icon:
    ldr r3, .Lsim_icon
    bx r3
.Lsim_icon:
    .word sim_icon

/* Original empty V315 calendar notification at three callers. */
.org 0x74
.global v315_quiet_tick
.thumb_func
v315_quiet_tick:
    ldr r3, .Lquiet_tick
    bx r3
.Lquiet_tick:
    .word quiet_tick
