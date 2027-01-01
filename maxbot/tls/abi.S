/* Freestanding ARM EABI helpers. The Android compiler runtime targets a
 * later CPU generation. Keep the entire linked module ARM926 compatible. */
.syntax unified
.arch armv5te

.macro function name
    .global \name
    .type \name, %function
    .balign 4
\name:
.endm

.arm
function __clzsi2
    clz r0, r0
    bx lr

function __aeabi_lmul
    mul ip, r1, r2
    mla r3, r0, r3, ip
    umull ip, r1, r0, r2
    add r1, r1, r3
    mov r0, ip
    bx lr

function __aeabi_idiv
    push {r4,lr}
    eor r4,r0,r1
    cmp r0,#0
    rsblt r0,r0,#0
    cmp r1,#0
    rsblt r1,r1,#0
    bl __aeabi_uidiv
    cmp r4,#0
    rsblt r0,r0,#0
    pop {r4,pc}

/* AAPCS unsigned division returns the quotient in r0 and remainder in r1. */
function __aeabi_uidiv
function __aeabi_uidivmod
    mov r2,#0
    mov r3,#32
1:
    adds r0,r0,r0
    adcs r2,r2,r2
    cmpcc r2,r1
    subcs r2,r2,r1
    adc r0,r0,#0
    subs r3,r3,#1
    bne 1b
    mov r1,r2
    bx lr

/* Two-word quotient r0:r1 and remainder r2:r3, low word first. */
function __aeabi_uldivmod
    push {r4,r5,r6,lr}
    mov r4,#0
    mov r5,#0
    mov r6,#64
1:
    adds r0,r0,r0
    adcs r1,r1,r1
    adcs r4,r4,r4
    adcs r5,r5,r5
    bcs 2f
    cmp r5,r3
    cmpeq r4,r2
    blo 3f
2:
    subs r4,r4,r2
    sbc r5,r5,r3
    orr r0,r0,#1
3:
    subs r6,r6,#1
    bne 1b
    mov r2,r4
    mov r3,r5
    pop {r4,r5,r6,pc}

.thumb
.macro memfunc name
    .global \name
    .type \name, %function
    .thumb_func
\name:
.endm
memfunc __aeabi_memcpy
memfunc __aeabi_memcpy4
memfunc __aeabi_memcpy8
    b memcpy
memfunc __aeabi_memclr
memfunc __aeabi_memclr4
memfunc __aeabi_memclr8
    movs r2,r1
    movs r1,#0
    b memset
