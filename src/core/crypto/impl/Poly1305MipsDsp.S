/*
 * Poly1305 26-bit limb multiplication for MIPS DSP ASE r2 (for example MIPS 34Kc).
 *
 * Do not enable this on MediaTek MT7621: its 1004Kc implements DSP ASE r1 only, and the
 * three-operand MULTU/MADDU with an explicit $ac register used below are r2 instructions that trap
 * as reserved instructions there.
 *
 * A plain MIPS32 part has one HI/LO pair, so the five limb products of every output word serialise
 * on `maddu`. DSP ASE r2 provides four independent 64-bit accumulators ($ac0..$ac3), which lets the
 * five outputs be computed with almost no accumulator dependency:
 *
 *   d0 = h0*r0 + h1*s4 + h2*s3 + h3*s2 + h4*s1   -> $ac0
 *   d1 = h0*r1 + h1*r0 + h2*s4 + h3*s3 + h4*s2   -> $ac1
 *   d2 = h0*r2 + h1*r1 + h2*r0 + h3*s4 + h4*s3   -> $ac2
 *   d3 = h0*r3 + h1*r2 + h2*r1 + h3*r0 + h4*s4   -> $ac3
 *   d4 = h0*r4 + h1*r3 + h2*r2 + h3*r1 + h4*r0   -> $ac0 (after d0 has been read back)
 *
 * Every product is 32x32 -> 64 and every partial sum stays below 2^55, so the accumulators never
 * overflow. Carry propagation is left to the C caller, which keeps the kernel's result identical to
 * the portable 32-bit limb implementation.
 *
 * void TailgatePoly1305DspMultiply(const std::uint32_t h[5], const std::uint32_t r[5],
 *                                  const std::uint32_t s[5], std::uint64_t d[5]);
 *   a0 = h, a1 = r, a2 = s (s[i] = 5 * r[i], s[0] unused), a3 = d
 */

	.set	noreorder
	.set	nomacro

	.text
	.globl	TailgatePoly1305DspMultiply
	.ent	TailgatePoly1305DspMultiply
	.type	TailgatePoly1305DspMultiply, @function

TailgatePoly1305DspMultiply:
	addiu	$sp, $sp, -16
	sw	$s0, 0($sp)
	sw	$s1, 4($sp)
	sw	$s2, 8($sp)

	lw	$t0, 0($a0)		/* h0 */
	lw	$t1, 4($a0)		/* h1 */
	lw	$t2, 8($a0)		/* h2 */
	lw	$t3, 12($a0)		/* h3 */
	lw	$t4, 16($a0)		/* h4 */
	lw	$t5, 0($a1)		/* r0 */
	lw	$t6, 4($a1)		/* r1 */
	lw	$t7, 8($a1)		/* r2 */
	lw	$t8, 12($a1)		/* r3 */
	lw	$t9, 16($a1)		/* r4 */
	lw	$v0, 4($a2)		/* s1 */
	lw	$v1, 8($a2)		/* s2 */
	lw	$s0, 12($a2)		/* s3 */
	lw	$s1, 16($a2)		/* s4 */

	multu	$ac0, $t0, $t5
	maddu	$ac0, $t1, $s1
	maddu	$ac0, $t2, $s0
	maddu	$ac0, $t3, $v1
	maddu	$ac0, $t4, $v0

	multu	$ac1, $t0, $t6
	maddu	$ac1, $t1, $t5
	maddu	$ac1, $t2, $s1
	maddu	$ac1, $t3, $s0
	maddu	$ac1, $t4, $v1

	multu	$ac2, $t0, $t7
	maddu	$ac2, $t1, $t6
	maddu	$ac2, $t2, $t5
	maddu	$ac2, $t3, $s1
	maddu	$ac2, $t4, $s0

	multu	$ac3, $t0, $t8
	maddu	$ac3, $t1, $t7
	maddu	$ac3, $t2, $t6
	maddu	$ac3, $t3, $t5
	maddu	$ac3, $t4, $s1

	/* d0 is complete, so $ac0 can be reused for d4. */
	mfhi	$a0, $ac0
	mflo	$a1, $ac0
	sw	$a1, 0($a3)
	sw	$a0, 4($a3)

	multu	$ac0, $t0, $t9
	maddu	$ac0, $t1, $t8
	maddu	$ac0, $t2, $t7
	maddu	$ac0, $t3, $t6
	maddu	$ac0, $t4, $t5

	mfhi	$a0, $ac1
	mflo	$a1, $ac1
	sw	$a1, 8($a3)
	sw	$a0, 12($a3)

	mfhi	$a0, $ac2
	mflo	$a1, $ac2
	sw	$a1, 16($a3)
	sw	$a0, 20($a3)

	mfhi	$a0, $ac3
	mflo	$a1, $ac3
	sw	$a1, 24($a3)
	sw	$a0, 28($a3)

	mfhi	$a0, $ac0
	mflo	$a1, $ac0
	sw	$a1, 32($a3)
	sw	$a0, 36($a3)

	lw	$s0, 0($sp)
	lw	$s1, 4($sp)
	lw	$s2, 8($sp)
	jr	$ra
	addiu	$sp, $sp, 16

	.size	TailgatePoly1305DspMultiply, .-TailgatePoly1305DspMultiply
	.end	TailgatePoly1305DspMultiply
