/* Each request owns a fresh, aligned RWPI area and a separate stack.
 * All persistent storage lives outside it. Code and trust data are read-only.
 * r0: 1024-byte workspace, r1: port, r2: operation, r3: status. */
.syntax unified
.arch armv5te
.thumb
.section .mx.entry, "ax"
.balign 4
.macro worker symbol, target
.global \symbol
.thumb_func
\symbol:
    push {r4,r5,r6,lr}
    mov r4, r9
    movs r5, r0
    cmp r5, #0
    beq 3f
    movs r6, #7
    tst r5, r6
    bne 3f
    mov r9, r5
    bl 2f
    movs r0, r1
    movs r1, r2
    movs r2, r3
    bl \target
    movs r6, r0
    bl 2f
    movs r0, r6
    mov r9, r4
    pop {r4,r5,r6,pc}
2:
    movs r5, #1
    lsls r5, r5, #10
    push {r3}
    movs r3, #0
    mov r0, r9
1:
    subs r5, #4
    str r3, [r0,r5]
    bne 1b
    pop {r3}
    bx lr
3:
    movs r0, #1
    pop {r4,r5,r6,pc}
.endm
worker max_execute, mx_run

.org 0x60
worker radio_execute, radio_run

/* Preserve the literal's packed length at UI+189d5c. */
.org 0xe0
.global radio_open
.thumb_func
radio_open:
    ldr r3, .Lradio
    bx r3
.Lradio:
    .word radio_enter

.org 0xe8
.global mobile_entry
.thumb_func
mobile_entry:
    ldr r3, .Lmobile
    bx r3
.Lmobile:
    .word bot_dispatch

.org 0xf0
.global mobile_sms
.thumb_func
mobile_sms:
    ldr r3, .Lsms
    bx r3
.Lsms:
    .word bot_sms_receive

.org 0xf8
.global lcd_entry
.thumb_func
lcd_entry:
    ldr r3, .Lshot
    bx r3
.Lshot:
    .word shot_at

.org 0x100
worker vault_execute, vault_run
worker radio_prepare, radio_provision
