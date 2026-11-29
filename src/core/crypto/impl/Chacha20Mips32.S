/*
 * Scalar ChaCha20 block kernel for MIPS32r2 (T-Head/MediaTek 24Kc, 1004Kc, 34Kc ...).
 *
 * MIPS32r2 has a single-cycle ROTR, so the ARX quarter round needs no funnel shifts. The 20 rounds
 * are unrolled with .rept/.endr so the assembler can fill the load/store delay slots and pair
 * independent instructions on the dual-issue 1004Kc core instead of emitting a loop branch every
 * double round.
 *
 * void TailgateChacha20Mips32(std::uint8_t* output, const std::uint32_t state[16]);
 *   a0 = output (64 bytes), a1 = state (x0..x15, x12 already holds this block's counter)
 *
 * Register map: x0..x7 = s0..s7, x8..x15 = t0..t7. The sixteen original state words are kept on
 * the stack and reloaded for the final feed-forward, which frees the callee-saved registers the
 * working set needs.
 */

	.set	noreorder
	.set	nomacro

	.text
	.globl	TailgateChacha20Mips32
	.ent	TailgateChacha20Mips32
	.type	TailgateChacha20Mips32, @function

/* One ChaCha20 quarter round on four working words. */
	.macro	QR a, b, c, d
	addu	\a, \a, \b
	xor	\d, \d, \a
	rotr	\d, \d, 16		/* rotl 16 */
	addu	\c, \c, \d
	xor	\b, \b, \c
	rotr	\b, \b, 20		/* rotl 12 */
	addu	\a, \a, \b
	xor	\d, \d, \a
	rotr	\d, \d, 24		/* rotl 8 */
	addu	\c, \c, \d
	xor	\b, \b, \c
	rotr	\b, \b, 25		/* rotl 7 */
	.endm

/* Copies state[off/4] to the stack copy and into its working register. */
	.macro	LOAD_WORD off, reg
	lw	$t8, \off($a1)
	sw	$t8, 32+\off($sp)
	move	\reg, $t8
	.endm

/* Adds the original word back and stores the keystream word. */
	.macro	ADD_STORE off, reg
	lw	$v0, 32+\off($sp)
	addu	\reg, \reg, $v0
	sw	\reg, \off($a0)
	.endm

TailgateChacha20Mips32:
	addiu	$sp, $sp, -96
	sw	$s0, 0($sp)
	sw	$s1, 4($sp)
	sw	$s2, 8($sp)
	sw	$s3, 12($sp)
	sw	$s4, 16($sp)
	sw	$s5, 20($sp)
	sw	$s6, 24($sp)
	sw	$s7, 28($sp)

	LOAD_WORD 0, $s0
	LOAD_WORD 4, $s1
	LOAD_WORD 8, $s2
	LOAD_WORD 12, $s3
	LOAD_WORD 16, $s4
	LOAD_WORD 20, $s5
	LOAD_WORD 24, $s6
	LOAD_WORD 28, $s7
	LOAD_WORD 32, $t0
	LOAD_WORD 36, $t1
	LOAD_WORD 40, $t2
	LOAD_WORD 44, $t3
	LOAD_WORD 48, $t4
	LOAD_WORD 52, $t5
	LOAD_WORD 56, $t6
	LOAD_WORD 60, $t7

	/* Ten column/diagonal double rounds. */
	.rept	10
	QR	$s0, $s4, $t0, $t4
	QR	$s1, $s5, $t1, $t5
	QR	$s2, $s6, $t2, $t6
	QR	$s3, $s7, $t3, $t7
	QR	$s0, $s5, $t2, $t7
	QR	$s1, $s6, $t3, $t4
	QR	$s2, $s7, $t0, $t5
	QR	$s3, $s4, $t1, $t6
	.endr

	ADD_STORE 0, $s0
	ADD_STORE 4, $s1
	ADD_STORE 8, $s2
	ADD_STORE 12, $s3
	ADD_STORE 16, $s4
	ADD_STORE 20, $s5
	ADD_STORE 24, $s6
	ADD_STORE 28, $s7
	ADD_STORE 32, $t0
	ADD_STORE 36, $t1
	ADD_STORE 40, $t2
	ADD_STORE 44, $t3
	ADD_STORE 48, $t4
	ADD_STORE 52, $t5
	ADD_STORE 56, $t6
	ADD_STORE 60, $t7

	lw	$s0, 0($sp)
	lw	$s1, 4($sp)
	lw	$s2, 8($sp)
	lw	$s3, 12($sp)
	lw	$s4, 16($sp)
	lw	$s5, 20($sp)
	lw	$s6, 24($sp)
	lw	$s7, 28($sp)
	jr	$ra
	addiu	$sp, $sp, 96

	.size	TailgateChacha20Mips32, .-TailgateChacha20Mips32
	.end	TailgateChacha20Mips32
