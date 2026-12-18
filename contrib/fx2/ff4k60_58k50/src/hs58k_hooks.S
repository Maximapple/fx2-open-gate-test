.syntax unified
.arch armv7-a
.thumb
.section .text.k58_hooks,"ax",%progbits

/* Alias only descriptor-template lookup/default factors. The real request,
 * imager key, sensor history and generated inline configurations stay 0882. */
.global k58_main_descriptor_bridge
.type k58_main_descriptor_bridge,%function
.thumb_func
k58_main_descriptor_bridge:
    ldr r1,[r0]
    movw r2,#0x882
    cmp r1,r2
    it eq
    moveq.w r1,#0x880
    movw r2,#0x501f
    ldr pc,=0x27ab6b
.size k58_main_descriptor_bridge,.-k58_main_descriptor_bridge

.global k58_defaults_bridge
.type k58_defaults_bridge,%function
.thumb_func
k58_defaults_bridge:
    movw r1,#0x882
    cmp r0,r1
    it eq
    moveq.w r0,#0x880
    movw r1,#0x501f
    ldr pc,=0x27b451
.size k58_defaults_bridge,.-k58_defaults_bridge

/* Original logging-only flags table has thirty-two entries. Map the appended
 * index 32 to its 0880 parent (9) before replaying the original pointer load. */
.global k58_log_index_bridge
.type k58_log_index_bridge,%function
.thumb_func
k58_log_index_bridge:
    cmp r0,#32
    it eq
    moveq r0,#9
    ldr r1,=0x0131a540
    ldr pc,=0xa115a5
.size k58_log_index_bridge,.-k58_log_index_bridge

/* Serve the dynamically built 624-byte ZafSgcTable for 0x0882 (flip=[0,0])
 * at cp_LookupZafSgcTable (0x27B07C) so both CamCore and ZpdPre accept 0x0882. */
.global k58_zaf_table_bridge
.type k58_zaf_table_bridge,%function
.thumb_func
k58_zaf_table_bridge:
    ldr r1,[r0]
    movw r2,#0x882
    cmp r1,r2
    beq 1f
    movw r2,#0x501f
    ldr pc,=0x27b083
1:  ldrb r2,[r0,#8]
    ldrb r3,[r0,#9]
    orrs r2,r2,r3
    beq 2f
    movs r0,#0
    bx lr
2:  b.w k58_zaf_sgc_table_ptr
.size k58_zaf_table_bridge,.-k58_zaf_table_bridge

/* 0882 has full-width 7008 readout with r01=03. Restore only the native
 * 0880 correlator profile; no geometry, AF threshold or OSD modification. */
.global k58_zpd_range_bridge
.type k58_zpd_range_bridge,%function
.thumb_func
k58_zpd_range_bridge:
    movw r12,#0x882
    cmp r0,r12
    it eq
    moveq.w r0,#0x880
    push {r4,r5,r7,lr}
    add r7,sp,#8
    ldr pc,=0xad2063
.size k58_zpd_range_bridge,.-k58_zpd_range_bridge

/* Only mode classification is aliased; the original encoded mode is not
 * stored by these native functions. Keep the caller's dimensions intact. */
.macro k58_e3_alias name,continuation
.global \name
.type \name,%function
.thumb_func
\name:
    movw r12,#0x882
    cmp r1,r12
    it eq
    moveq.w r1,#0x880
    push {r4-r7,lr}
    add r7,sp,#12
    ldr pc,=\continuation
.size \name,.-\name
.endm
k58_e3_alias k58_upm_mode_bridge,0x534c51
k58_e3_alias k58_upm_check_bridge,0xbcb7f9

/* 0x0882 ARFOCUS Focus Map window: align to native 4K [3,2,74,41] inset and
 * spatially matched ZPD sub-grid (also fixes left=448 right-edge overflow).
 * Only touches ARFOCUS DSP descriptor; AF/D_AF/RT:ZPD/Z73 are untouched. */
.global k58_arfocus_window_bridge
.type k58_arfocus_window_bridge,%function
.thumb_func
k58_arfocus_window_bridge:
    b.w k58_arfocus_window_impl
.size k58_arfocus_window_bridge,.-k58_arfocus_window_bridge

.global k58_arfocus_orig_call
.type k58_arfocus_orig_call,%function
.thumb_func
k58_arfocus_orig_call:
    push {r4-r7,lr}
    add r7,sp,#12
    ldr pc,=0xadc5c5
.size k58_arfocus_orig_call,.-k58_arfocus_orig_call

/* 0x0882 SLVS-EC ESD safeguard at 0x3CFCA4: in active 0x0882 only, skip
 * synchronous backup stall (0x644EC4) and ESD null-deref crash (0x3CFCA8) so
 * cumulative H=420 RX0 (~0.06/chk) never trips reboot on long recordings (>75s)
 * when g_slvsec_esd_crash_en==1. All other modes run stock path untouched. */
.global k58_slvsec_policy_bridge
.type k58_slvsec_policy_bridge,%function
.thumb_func
k58_slvsec_policy_bridge:
    ldr r0,=0x015cf4a4
    ldr r0,[r0]
    movw r1,#0x882
    cmp r0,r1
    beq 1f
    ldr r0,=0x644ec4
    blx r0
    ldr pc,=0x3cfca9
1:  ldr pc,=0x3cfcb1
.size k58_slvsec_policy_bridge,.-k58_slvsec_policy_bridge
.ltorg

.global k58_zpd_scale_orig_call
.type k58_zpd_scale_orig_call,%function
.thumb_func
k58_zpd_scale_orig_call:
    push {r4,r5,r7,lr}
    add r7,sp,#8
k58_zpd_scale_cont:
    ldr pc,=0x00a913c9
.size k58_zpd_scale_orig_call,.-k58_zpd_scale_orig_call

/* 0x0882 PDAF off-center crop translation at 0x00A913C4 (cp_ZpdScaleRectAroundCenter).
 * Fast-paths all non-0x0882 modes straight into 0x00A913C9 with zero extra stack frame. */
.arch_extension idiv
.section .text.k58_stream,"ax",%progbits
.global k58_zpd_scale_bridge
.type k58_zpd_scale_bridge,%function
.thumb_func
k58_zpd_scale_bridge:
    push {r4,r5,r7,lr}
    add r7,sp,#8
    ldr r5,=0x015cf4a4
    ldr r4,[r5]
    sub.w r4,r4,#0x880
    cmp r4,#2
    bne 1f
    ldr r4,[r7,#8]
    cmp r4,#4096
    bne 1f
    push {r4,r6}                @ [sp]=4096 (arg4), [sp,#4]=saved r6, 8B aligned
    addw r6, r5, #0x964         @ 0x015cfe08 (rc_sensor)
    mov r5,r0                   @ box
    mov r4,r1                   @ center
    bl k58_zpd_scale_orig_call
    movs r7,#4
2:  adds r1,r6,r7
    ldr r0,[r1]                 @ pos
    ldr r1,[r1,#8]              @ len
    ldr r2,[r4,r7]              @ c
    cbz r1,3f
    adds r1,r0,r1               @ pos + len
    movw r3,#7032
    cbz r7,4f
    movw r3,#4688
    subs r0,r0,#8               @ Y guard delta: +24 - 8 = +16 (2*8)
4:  cmp r1,r3
    bhi 3f
    adds r0,r0,r1               @ 2*pos + len (or -8 for Y)
    subs r1,r2,#1
    lsrs r1,r1,#16
    bne 3f                      @ !(1 <= c <= 65536)
    adds r0,r0,#24              @ +24 (X) / +16 (Y)
    subs r0,r0,r3               @ - full
    lsrs r1,r3,#1
    muls r0,r2,r0               @ sets N flag for sign of p
    it mi
    negmi r1,r1
    adds r0,r0,r1
    sdiv r0,r0,r3
    adds r2,r5,r7
    ldr r1,[r2]
    adds r1,r1,r0
    str r1,[r2]
    ldr r1,[r2,#8]
    adds r1,r1,r0
    str r1,[r2,#8]
3:  subs r7,r7,#4
    bpl 2b
    pop {r4,r6}
    adds r0,r5,#12
    pop {r4,r5,r7,pc}
1:  b.w k58_zpd_scale_cont
.size k58_zpd_scale_bridge,.-k58_zpd_scale_bridge
.ltorg

.section .text.k58_hooks,"ax",%progbits
