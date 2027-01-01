/* Two cooperative contexts on the MMI task. All callee-saved registers,
 * including the TLS module's R9, belong to the suspended context. */
.syntax unified
.arch armv5te
.arm
.section .text.radio_resume,"ax",%progbits
.balign 4
.global radio_resume
.type radio_resume,%function
radio_resume:
    stmdb sp!, {r3-r11,lr}
    str sp, [r0]
    ldr sp, [r0,#4]
    ldr r1, [r0,#8]
    cmp sp, r1
    bne 1f
    mov r4, r0
    blx radio_body
    ldr sp, [r4]
    mov r0, #0
1:  ldmia sp!, {r3-r11,pc}
.size radio_resume, .-radio_resume

.global radio_pause
.type radio_pause,%function
radio_pause:
    stmdb sp!, {r3-r11,lr}
    str sp, [r0,#4]
    ldr sp, [r0]
    mov r0, #1
    ldmia sp!, {r3-r11,pc}
.size radio_pause, .-radio_pause
