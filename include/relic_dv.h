/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2009 RELIC Authors
 *
 * This file is part of RELIC. RELIC is legal property of its developers,
 * whose names are not listed here. Please refer to the COPYRIGHT file
 * for contact information.
 *
 * RELIC is free software; you can redistribute it and/or modify it under the
 * terms of the version 2.1 (or later) of the GNU Lesser General Public License
 * as published by the Free Software Foundation; or version 2.0 of the Apache
 * License as published by the Apache Software Foundation. See the LICENSE files
 * for more details.
 *
 * RELIC is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the LICENSE files for more details.
 *
 * You should have received a copy of the GNU Lesser General Public or the
 * Apache License along with RELIC. If not, see <https://www.gnu.org/licenses/>
 * or <https://www.apache.org/licenses/>.
 */

/**
 * @defgroup dv Digit vector handling
 */

/**
 * @file
 *
 * Interface of the module for manipulating temporary double-precision digit
 * vectors.
 *
 * @ingroup dv
 */

#ifndef RLC_DV_H
#define RLC_DV_H

#include "relic_bn.h"
#include "relic_conf.h"
#include "relic_types.h"
#include "relic_util.h"
#include "relic_label.h"

/*============================================================================*/
/* Constant definitions                                                       */
/*============================================================================*/

/**
 * Size in bits of a product of the largest field elements.
 */
#ifdef WITH_FP

#ifdef WITH_FB
#define RLC_DV_MAX		((size_t)(2 * RLC_MAX(FP_PRIME, FB_POLYN)))
#else /* !WITH_FB */
#define RLC_DV_MAX		((size_t)(2 * FP_PRIME))
#endif

#else /* !WITH_FP */

#ifdef WITH_FB
#define RLC_DV_MAX		((size_t)(2 * FB_POLYN))
#else /* !WITH_FB */
#define RLC_DV_MAX		(0)
#endif

#endif /* WITH_FP */

/**
 * Size in digits of a temporary vector.
 *
 * A temporary vector has enough size to store a multiplication/squaring result
 * produced by any module, plus one digit for the carry of Montgomery reduction.
 */
#define RLC_DV_DIGS		(RLC_MAX(RLC_CEIL(RLC_DV_MAX, RLC_DIG) + 1, RLC_BN_SIZE))

/**
 * Size in bytes of a temporary vector.
 */
#define RLC_DV_BYTES	(RLC_DV_DIGS * (RLC_DIG / 8))

/*============================================================================*/
/* Type definitions                                                           */
/*============================================================================*/

/**
 * Represents a temporary double-precision digit vector.
 */
#if RLC_ALLOC == RLC_AUTO
typedef rlc_align dig_t dv_t[RLC_DV_DIGS + RLC_PAD(RLC_DV_BYTES)/(RLC_DIG / 8)];
#else
typedef dig_t *dv_t;
#endif

/*============================================================================*/
/* Macro definitions                                                          */
/*============================================================================*/

/**
 * Initializes a digit vector with a null value.
 *
 * @param[out] A			- the digit vector to initialize.
 */
#if RLC_ALLOC == RLC_AUTO
#define dv_null(A)			/* empty */
#else
#define dv_null(A)			A = NULL;
#endif

/**
 * Calls a function to allocate a temporary double-precision digit vector.
 *
 * @param[out] A			- the double-precision result.
 */
#if RLC_ALLOC == RLC_DYNAMIC
#define dv_new(A)			dv_new_dynam(&(A), RLC_DV_DIGS)
#elif RLC_ALLOC == RLC_AUTO
#define dv_new(A)			/* empty */
#endif

/**
 * Calls a function to clean and free a temporary double-precision digit vector.
 *
 * @param[out] A			- the temporary digit vector to clean and free.
 */
#if RLC_ALLOC == RLC_DYNAMIC
#define dv_free(A)			dv_free_dynam(&(A))
#elif RLC_ALLOC == RLC_AUTO
#define dv_free(A)			(void)A
#endif

/**
 * Initializes, allocates or frees up to sixteen digit vectors at once, in
 * order.
 *
 * @param[in,out] ...		- the digit vectors.
 */
/** @{ */
#define dv_null_all(...)	RLC_EACH(dv_null, __VA_ARGS__)
#define dv_new_all(...)		RLC_EACH(dv_new, __VA_ARGS__)
#define dv_free_all(...)	RLC_EACH(dv_free, __VA_ARGS__)
/** @} */

/*============================================================================*/
/* Function prototypes                                                        */
/*============================================================================*/

/**
 * Prints a temporary digit vector.
 *
 * @param[in] a				- the temporary digit vector to print.
 * @param[in] digits		- the number of digits to print.
 */
void dv_print(const dig_t *a, size_t digits);

/**
 * Assigns zero to a temporary double-precision digit vector.
 *
 * @param[out] a			- the temporary digit vector to assign.
 * @param[in] digits		- the number of words to initialize with zero.
 */
void dv_zero(dig_t *a, size_t digits);

/**
 * Returns whether a digit vector is zero, in constant time for a fixed number
 * of digits. The call is inlined, as it often runs on short vectors inside
 * loops.
 *
 * @param[in] a				- the digit vector to test.
 * @param[in] digits		- the number of words to test.
 * @return 1 if every word is zero, 0 otherwise.
 */
static inline int dv_is_zero(const dig_t *a, size_t digits) {
	dig_t t = 0;

	for (size_t i = 0; i < digits; i++) {
		t |= a[i];
	}
	return (int)(1 ^ RLC_NZ(t));
}

/**
 * Returns the bit length of a digit vector, in constant time for a fixed
 * number of digits. The count of leading zeros takes the same time for every
 * input on the processors with an instruction for it, and the portable version
 * selects with masks. The call is inlined, as it often runs on short vectors
 * inside loops.
 *
 * @param[in] a				- the digit vector.
 * @param[in] digits		- the number of digits.
 * @return the position of the highest bit set plus one, or 0 for zero.
 */
static inline size_t dv_bits(const dig_t *a, size_t digits) {
	dig_t l = 0, b, t;

	for (size_t i = 0; i < digits; i++) {
#if defined(__GNUC__) && RLC_DIG == 64
		/* a[i] | 1 keeps the count defined; zero digits are skipped below. */
		b = (dig_t)(RLC_DIG - __builtin_clzll(a[i] | 1));
#else
		/* Move to the upper half when it is nonzero, by constant shifts. */
		b = 0;
		t = a[i];
		for (int k = RLC_DIG_LOG - 1; k >= 0; k--) {
			dig_t s = RLC_NZ(t >> (1 << k));
			b += s << k;
			t ^= RLC_COND(s) & (t ^ (t >> (1 << k)));
		}
		b += RLC_NZ(t);
#endif
		t = (dig_t)i * RLC_DIG + b;
		l ^= RLC_COND(RLC_NZ(a[i])) & (l ^ t);
	}
	return (size_t)l;
}

/**
 * Copies some digits from a digit vector to another digit vector.
 *
 * @param[out] c			- the destination.
 * @param[in] a				- the source.
 * @param[in] digits		- the number of digits to copy.
 */
void dv_copy(dig_t *c, const dig_t *a, size_t digits);

/**
 * Conditionally copies some digits from a digit vector to another digit vector.
 * The call is inlined, as it often runs on short vectors inside loops.
 *
 * @param[out] c			- the destination.
 * @param[in] a				- the source.
 * @param[in] digits		- the number of digits to copy.
 * @param[in] bit			- the condition bit, 0 or 1.
 */
static inline void dv_copy_sec(dig_t *c, const dig_t *a, size_t digits,
		dig_t bit) {
	dig_t mask = RLC_COND(bit), t;

	for (size_t i = 0; i < digits; i++) {
		t = (a[i] ^ c[i]) & mask;
		c[i] ^= t;
	}
}

/**
 * Conditionally swap two digit vectors. The call is inlined, as it often runs
 * on short vectors inside loops.
 *
 * @param[in,out] c			- the destination.
 * @param[in,out] a			- the source.
 * @param[in] digits		- the number of digits to swap.
 * @param[in] bit			- the condition bit, 0 or 1.
 */
static inline void dv_swap_sec(dig_t *c, dig_t *a, size_t digits, dig_t bit) {
	dig_t mask = RLC_COND(bit), t;

	for (size_t i = 0; i < digits; i++) {
		t = (a[i] ^ c[i]) & mask;
		a[i] ^= t;
		c[i] ^= t;
	}
}

/**
 * Returns the result of a comparison between two digit vectors.
 *
 * @param[in] a				- the first digit vector.
 * @param[in] b				- the second digit vector.
 * @param[in] size			- the length in digits of the vectors.
 * @return RLC_LT if a < b, RLC_EQ if a == b and RLC_GT if a > b.
 */
int dv_cmp(const dig_t *a, const dig_t *b, size_t size);

/**
 * Compares two digit vectors in constant time.
 *
 * @param[in] a				- the first digit vector.
 * @param[in] b				- the second digit vector.
 * @param[in] size			- the length in digits of the vectors.
 * @return RLC_LT if a < b, RLC_EQ if a == b and RLC_GT if a > b.
 */
int dv_cmp_sec(const dig_t *a, const dig_t *b, size_t size);

/**
 * Returns the result of a equality test between two digit vectors.
 *
 * @param[in] a				- the first digit vector.
 * @param[in] b				- the second digit vector.
 * @param[in] size			- the length in digits of the vectors.
 * @return RLC_EQ if a == b and RLC_NE otherwise.
 */
int dv_equ(const dig_t *a, const dig_t *b, size_t size);

/**
 * Tests two digit vectors for equality in constant time.
 *
 * @param[in] a				- the first digit vector.
 * @param[in] b				- the second digit vector.
 * @param[in] size			- the length in digits of the vectors.
 * @return RLC_EQ if they are equal and RLC_NE otherwise.
 */
int dv_equ_sec(const dig_t *a, const dig_t *b, size_t size);

/**
 * Allocates and initializes a temporary double-precision digit vector.
 *
 * @param[out] a			- the new temporary digit vector.
 * @param[in] digits		- the required precision in digits.
 * @throw ERR_NO_MEMORY		- if there is no available memory.
 * @throw ERR_PRECISION		- if the required precision cannot be represented
 * 							by the library.
 */
#if RLC_ALLOC == RLC_DYNAMIC
void dv_new_dynam(dv_t *a, size_t digits);
#endif

/**
 * Cleans and frees a temporary double-precision digit vector.
 *
 * @param[out] a			- the temporary digit vector to clean and free.
 */
#if RLC_ALLOC == RLC_DYNAMIC
void dv_free_dynam(dv_t *a);
#endif

/**
 * Shifts a digit vector to the left by some digits. Shifting by size digits or
 * more gives zero.
 * Computes c = a << (digits * RLC_DIG).
 *
 * @param[out] c			- the result.
 * @param[in] a				- the digit vector to shift.
 * @param[in] size			- the length of the vectors in digits.
 * @param[in] digits		- the shift amount in digits.
 */
void dv_lshd(dig_t *c, const dig_t *a, size_t size, uint_t digits);

/**
 * Shifts a digit vector to the right by some digits. Shifting by size digits or
 * more gives zero.
 * Computes c = a >> (digits * RLC_DIG).
 *
 * @param[out] c			- the result.
 * @param[in] a				- the digit vector to shift.
 * @param[in] size			- the length of the vectors in digits.
 * @param[in] digits		- the shift amount in digits.
 */
void dv_rshd(dig_t *c, const dig_t *a, size_t size, uint_t digits);

#endif /* !RLC_DV_H */
