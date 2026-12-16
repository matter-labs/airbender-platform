# Keccak-f[1600], FIPS 202 sections 3.2 and 3.3. Lane index is x + 5*y.
# The bare guest has no asynchronous code. Restore gp and tp before returning.
.option push
.option norvc
.option norelax
.section .rodata.keccak_rv64,"a",@progbits
.balign 8
.Lkeccak_rc:
    .quad 0x0000000000000001
    .quad 0x0000000000008082
    .quad 0x800000000000808a
    .quad 0x8000000080008000
    .quad 0x000000000000808b
    .quad 0x0000000080000001
    .quad 0x8000000080008081
    .quad 0x8000000000008009
    .quad 0x000000000000008a
    .quad 0x0000000000000088
    .quad 0x0000000080008009
    .quad 0x000000008000000a
    .quad 0x000000008000808b
    .quad 0x800000000000008b
    .quad 0x8000000000008089
    .quad 0x8000000000008003
    .quad 0x8000000000008002
    .quad 0x8000000000000080
    .quad 0x000000000000800a
    .quad 0x800000008000000a
    .quad 0x8000000080008081
    .quad 0x8000000000008080
    .quad 0x0000000080000001
    .quad 0x8000000080008008

.section .text.keccak_rv64,"ax",@progbits
.macro parity out, a, b, c, d, e
    xor \out, \a, \b
    xor \out, \out, \c
    xor \out, \out, \d
    xor \out, \out, \e
.endm

# RAX1 computes D[x]. XRI rotates the XOR right by (64 - rho) mod 64.
.macro column tmp, left, right, a, b, c, d, e, r0, r1, r2, r3, r4
    .insn r 0x2b, 6, 0, \tmp, \left, \right
    .insn r 0x2b, 0, \r0, \a, \a, \tmp
    .insn r 0x2b, 0, \r1, \b, \b, \tmp
    .insn r 0x2b, 0, \r2, \c, \c, \tmp
    .insn r 0x2b, 0, \r3, \d, \d, \tmp
    .insn r 0x2b, 0, \r4, \e, \e, \tmp
.endm

# Preserve the two wraparound ANDN terms before overwriting a and b.
.macro chi a, b, c, d, e
    .insn r 0x33, 7, 0x20, a0, \a, \e
    .insn r 0x33, 7, 0x20, a1, \b, \a
    .insn r 0x33, 7, 0x20, a2, \c, \b
    xor \a, \a, a2
    .insn r 0x33, 7, 0x20, a2, \d, \c
    xor \b, \b, a2
    .insn r 0x33, 7, 0x20, a2, \e, \d
    xor \c, \c, a2
    xor \d, \d, a0
    xor \e, \e, a1
.endm

# Visiting columns 0,2,4,1,3 lets each D after the first replace a dead parity.
# Pi only renames the lanes for chi and the next round.
.macro keccak_round offset, v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20, v21, v22, v23, v24
    parity a0, \v0, \v5, \v10, \v15, \v20
    parity a1, \v1, \v6, \v11, \v16, \v21
    parity a4, \v4, \v9, \v14, \v19, \v24
    column a2, a4, a1, \v0, \v5, \v10, \v15, \v20, 0, 28, 61, 23, 46
    parity a2, \v2, \v7, \v12, \v17, \v22
    parity a3, \v3, \v8, \v13, \v18, \v23
    column a1, a1, a3, \v2, \v7, \v12, \v17, \v22, 2, 58, 21, 49, 3
    column a3, a3, a0, \v4, \v9, \v14, \v19, \v24, 37, 44, 25, 56, 50
    column a0, a0, a2, \v1, \v6, \v11, \v16, \v21, 63, 20, 54, 19, 62
    column a2, a2, a4, \v3, \v8, \v13, \v18, \v23, 36, 9, 39, 43, 8
    chi \v0, \v6, \v12, \v18, \v24
    chi \v3, \v9, \v10, \v16, \v22
    chi \v1, \v7, \v13, \v19, \v20
    chi \v4, \v5, \v11, \v17, \v23
    chi \v2, \v8, \v14, \v15, \v21
1:
    auipc a0, %pcrel_hi(.Lkeccak_rc + \offset)
    ld a0, %pcrel_lo(1b)(a0)
    xor \v0, \v0, a0
.endm

.globl airbender_keccak_rv64
.type airbender_keccak_rv64,@function
airbender_keccak_rv64:
    addi sp, sp, -128
    sd a0, 0(sp)
    sd ra, 8(sp)
    sd gp, 16(sp)
    sd tp, 24(sp)
    sd s0, 32(sp)
    sd s1, 40(sp)
    sd s2, 48(sp)
    sd s3, 56(sp)
    sd s4, 64(sp)
    sd s5, 72(sp)
    sd s6, 80(sp)
    sd s7, 88(sp)
    sd s8, 96(sp)
    sd s9, 104(sp)
    sd s10, 112(sp)
    sd s11, 120(sp)
    ld x1, 0(a0)
    ld x3, 8(a0)
    ld x4, 16(a0)
    ld x5, 24(a0)
    ld x6, 32(a0)
    ld x7, 40(a0)
    ld x8, 48(a0)
    ld x9, 56(a0)
    ld x15, 64(a0)
    ld x16, 72(a0)
    ld x17, 80(a0)
    ld x18, 88(a0)
    ld x19, 96(a0)
    ld x20, 104(a0)
    ld x21, 112(a0)
    ld x22, 120(a0)
    ld x23, 128(a0)
    ld x24, 136(a0)
    ld x25, 144(a0)
    ld x26, 152(a0)
    ld x27, 160(a0)
    ld x28, 168(a0)
    ld x29, 176(a0)
    ld x30, 184(a0)
    ld x31, 192(a0)
    keccak_round 0, x1, x3, x4, x5, x6, x7, x8, x9, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, x31
    keccak_round 8, x1, x8, x19, x25, x31, x5, x16, x17, x23, x29, x3, x9, x20, x26, x27, x6, x7, x18, x24, x30, x4, x15, x21, x22, x28
    keccak_round 16, x1, x16, x20, x24, x28, x25, x29, x3, x7, x21, x8, x17, x26, x30, x4, x31, x5, x9, x18, x22, x19, x23, x27, x6, x15
    keccak_round 24, x1, x29, x26, x18, x15, x24, x21, x8, x5, x27, x16, x3, x30, x22, x19, x28, x25, x17, x9, x6, x20, x7, x4, x31, x23
    keccak_round 32, x1, x21, x30, x9, x23, x18, x27, x16, x25, x4, x29, x8, x22, x6, x20, x15, x24, x3, x17, x31, x26, x5, x19, x28, x7
    keccak_round 40, x1, x27, x22, x17, x7, x9, x4, x29, x24, x19, x21, x16, x6, x31, x26, x23, x18, x8, x3, x28, x30, x25, x20, x15, x5
    keccak_round 48, x1, x4, x6, x3, x5, x17, x19, x21, x18, x20, x27, x29, x31, x28, x30, x7, x9, x16, x8, x15, x22, x24, x26, x23, x25
    keccak_round 56, x1, x19, x31, x8, x25, x3, x20, x27, x9, x26, x4, x21, x28, x15, x22, x5, x17, x29, x16, x23, x6, x18, x30, x7, x24
    keccak_round 64, x1, x20, x28, x16, x24, x8, x26, x4, x17, x30, x19, x27, x15, x23, x6, x25, x3, x21, x29, x7, x31, x9, x22, x5, x18
    keccak_round 72, x1, x26, x15, x29, x18, x16, x30, x19, x3, x22, x20, x4, x23, x7, x31, x24, x8, x27, x21, x5, x28, x17, x6, x25, x9
    keccak_round 80, x1, x30, x23, x21, x9, x29, x22, x20, x8, x6, x26, x19, x7, x5, x28, x18, x16, x4, x27, x25, x15, x3, x31, x24, x17
    keccak_round 88, x1, x22, x7, x27, x17, x21, x6, x26, x16, x31, x30, x20, x5, x25, x15, x9, x29, x19, x4, x24, x23, x8, x28, x18, x3
    keccak_round 96, x1, x6, x5, x4, x3, x27, x31, x30, x29, x28, x22, x26, x25, x24, x23, x17, x21, x20, x19, x18, x7, x16, x15, x9, x8
    keccak_round 104, x1, x31, x25, x19, x8, x4, x28, x22, x21, x15, x6, x30, x24, x18, x7, x3, x27, x26, x20, x9, x5, x29, x23, x17, x16
    keccak_round 112, x1, x28, x24, x20, x16, x19, x15, x6, x27, x23, x31, x22, x18, x9, x5, x8, x4, x30, x26, x17, x25, x21, x7, x3, x29
    keccak_round 120, x1, x15, x18, x26, x29, x20, x23, x31, x4, x7, x28, x6, x9, x17, x25, x16, x19, x22, x30, x3, x24, x27, x5, x8, x21
    keccak_round 128, x1, x23, x9, x30, x21, x26, x7, x28, x19, x5, x15, x31, x17, x3, x24, x29, x20, x6, x22, x8, x18, x4, x25, x16, x27
    keccak_round 136, x1, x7, x17, x22, x27, x30, x5, x15, x20, x25, x23, x28, x3, x8, x18, x21, x26, x31, x6, x16, x9, x19, x24, x29, x4
    keccak_round 144, x1, x5, x3, x6, x4, x22, x25, x23, x26, x24, x7, x15, x8, x16, x9, x27, x30, x28, x31, x29, x17, x20, x18, x21, x19
    keccak_round 152, x1, x25, x8, x31, x19, x6, x24, x7, x30, x18, x5, x23, x16, x29, x17, x4, x22, x15, x28, x21, x3, x26, x9, x27, x20
    keccak_round 160, x1, x24, x16, x28, x20, x31, x18, x5, x22, x9, x25, x7, x29, x21, x3, x19, x6, x23, x15, x27, x8, x30, x17, x4, x26
    keccak_round 168, x1, x18, x29, x15, x26, x28, x9, x25, x6, x17, x24, x5, x21, x27, x8, x20, x31, x7, x23, x4, x16, x22, x3, x19, x30
    keccak_round 176, x1, x9, x21, x23, x30, x15, x17, x24, x31, x3, x18, x25, x27, x4, x16, x26, x28, x5, x7, x19, x29, x6, x8, x20, x22
    keccak_round 184, x1, x17, x27, x7, x22, x23, x3, x18, x28, x8, x9, x24, x4, x19, x29, x30, x15, x25, x5, x20, x21, x31, x16, x26, x6
    ld a0, 0(sp)
    sd x1, 0(a0)
    sd x3, 8(a0)
    sd x4, 16(a0)
    sd x5, 24(a0)
    sd x6, 32(a0)
    sd x7, 40(a0)
    sd x8, 48(a0)
    sd x9, 56(a0)
    sd x15, 64(a0)
    sd x16, 72(a0)
    sd x17, 80(a0)
    sd x18, 88(a0)
    sd x19, 96(a0)
    sd x20, 104(a0)
    sd x21, 112(a0)
    sd x22, 120(a0)
    sd x23, 128(a0)
    sd x24, 136(a0)
    sd x25, 144(a0)
    sd x26, 152(a0)
    sd x27, 160(a0)
    sd x28, 168(a0)
    sd x29, 176(a0)
    sd x30, 184(a0)
    sd x31, 192(a0)
    ld ra, 8(sp)
    ld gp, 16(sp)
    ld tp, 24(sp)
    ld s0, 32(sp)
    ld s1, 40(sp)
    ld s2, 48(sp)
    ld s3, 56(sp)
    ld s4, 64(sp)
    ld s5, 72(sp)
    ld s6, 80(sp)
    ld s7, 88(sp)
    ld s8, 96(sp)
    ld s9, 104(sp)
    ld s10, 112(sp)
    ld s11, 120(sp)
    addi sp, sp, 128
    ret
.size airbender_keccak_rv64, .-airbender_keccak_rv64
.option pop
