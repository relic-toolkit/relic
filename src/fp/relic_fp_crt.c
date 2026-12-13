/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2023 RELIC Authors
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
 * @file
 *
 * Implementation of the cube root function.
 *
 * @ingroup bn
 */

#include "relic_core.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

#if FP_PRIME == 377
/**
 * Computes a^((p + 2)/9) for BLS12-377 using a straight-line constant-time
 * addition chain (372 squarings + 56 multiplications;
 * doi:10.5281/zenodo.25050178).
 *
 * @param[out] c			- the result (may alias a).
 * @param[in] a				- the prime field element to exponentiate.
 */
static void fp_exp_bls377_crt(fp_t c, const fp_t a) {
	static const uint8_t steps[42][2] = {
		{  5,  0 }, {  5,  7 }, { 15,  4 }, { 15,  8 }, {  5,  4 },
		{  7,  6 }, {  5,  8 }, { 12,  9 }, { 12,  1 }, { 14,  5 },
		{  5,  3 }, {  9,  4 }, {  6, 11 }, {  3,  7 }, {  4,  4 },
		{  6,  9 }, { 11,  8 }, { 10,  7 }, {  4,  0 }, { 11,  8 },
		{  3,  2 }, {  8,  4 }, { 14, 11 }, { 14,  9 }, {  2,  7 },
		{  5,  6 }, {  9,  0 }, {  5,  0 }, { 26,  5 }, {  4,  7 },
		{  6,  2 }, {  5,  4 }, { 16,  6 }, { 10,  6 }, { 11,  7 },
		{  9,  3 }, {  6,  7 }, {  5,  6 }, { 10,  6 }, { 10,  6 },
		{ 10,  6 }, { 11,  7 }
	};
	fp_t t[12], r;

	fp_null(r);
	for (size_t i = 0; i < 12; i++) {
		fp_null(t[i]);
	}

	RLC_TRY {
		fp_new(r);
		for (size_t i = 0; i < 12; i++) {
			fp_new(t[i]);
		}

		fp_copy(t[0], a);
		fp_sqr(r, t[0]);			/* t1  = a^2 */
		fp_mul(t[1], r, t[0]);		/* t2  = a^3 */
		fp_sqr(t[2], t[1]);
		fp_sqr(t[2], t[2]);
		fp_sqr(t[2], t[2]);
		fp_sqr(t[2], t[2]);
		fp_mul(t[2], t[2], t[1]);	/* t3  = a^51 */
		fp_mul(t[4], t[2], r);		/* t4  = a^53 */
		fp_mul(t[3], t[4], r);		/* t5  = a^55 */
		fp_mul(r, t[3], t[1]);		/* t6  = a^58 */
		fp_sqr(t[9], r);			/* t7  = a^116 */
		fp_mul(t[4], t[4], t[9]);	/* t8  = a^169 */
		fp_mul(t[5], t[4], t[9]);	/* t9  = a^285 */
		fp_mul(r, t[3], t[5]);		/* t10 = a^340 */
		fp_mul(t[6], t[0], r);		/* t11 = a^341 */
		fp_sqr(t[7], t[6]);
		fp_mul(t[7], t[7], t[0]);	/* t12 = a^683 */
		fp_sqr(r, r);				/* t13 = a^680 */
		fp_mul(t[8], r, t[5]);		/* t14 = a^965 */
		fp_mul(t[9], t[9], t[7]);	/* t15 = a^799 */
		fp_sqr(t[10], r);			/* t16 = a^1360 */
		fp_mul(t[11], t[6], t[10]);	/* t17 = a^1701 */

		fp_mul(r, t[10], t[4]);		/* a1  = a^1529 */
		for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
			for (uint8_t j = 0; j < steps[i][0]; j++) {
				fp_sqr(r, r);
			}
			fp_mul(r, r, t[steps[i][1]]);
		}

		fp_copy(c, r);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp_free(r);
		for (size_t i = 0; i < 12; i++) {
			fp_free(t[i]);
		}
	}
}
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int fp_is_cub(const fp_t a) {
	/* Zero is a cube, with symbol -1. */
	return fp_smb3(a) <= 0;
}

int fp_crt(fp_t c, const fp_t a) {
	bn_t e;
	fp_t t0, t1, t2, t3, t4, t5;
	int f = 0, r = 0;

	bn_null(e);
	fp_null_all(t0, t1, t2, t3, t4, t5);

	if (fp_is_zero(a)) {
		fp_zero(c);
		return 1;
	}

	RLC_TRY {
		fp_new_all(t0, t1, t2, t3, t4, t5);

#if FP_PRIME == 377
		if (fp_param_get() == B12_377) {
			fp_exp_bls377_crt(t0, a);
			fp_sqr(t1, t0);
			fp_mul(t1, t1, t0);
			r = (fp_cmp(t1, a) == RLC_EQ);
			fp_copy(c, t0);
		} else
#endif
		{
			bn_new(e);

			/* Make e = p. */
			e->used = RLC_FP_DIGS;
			dv_copy(e->dp, fp_prime_get(), RLC_FP_DIGS);

		/* Special cases and algorithm taken from "New Cube Root Algorithm Based
		 * on Third Order Linear Recurrence Relation in Finite Field"
		 * https://eprint.iacr.org/2013/024.pdf
		 */
		if (fp_prime_get_mod18() % 3 == 2) {
			/* Easy case, compute a^((2q - 1)/3). */
			bn_dbl(e, e);
			bn_sub_dig(e, e, 1);
			bn_div_dig(e, e, 3);

			fp_exp(t0, a, e);
			fp_sqr(t1, t0);
			fp_mul(t1, t1, t0);
			r = (fp_cmp(t1, a) == RLC_EQ);
			fp_copy(c, t0);
		} else if (fp_prime_get_mod18() % 9 == 4) {
			/* Easy case, compute a^((2q + 1)/9). */
			bn_dbl(e, e);
			bn_add_dig(e, e, 1);
			bn_div_dig(e, e, 9);

			fp_exp(t0, a, e);
			fp_sqr(t1, t0);
			fp_mul(t1, t1, t0);
			r = (fp_cmp(t1, a) == RLC_EQ);
			fp_copy(c, t0);
		} else if (fp_prime_get_mod18() % 9 == 7) {
			/* Easy case, compute a^((q + 2)/9). */
			bn_add_dig(e, e, 2);
			bn_div_dig(e, e, 9);

			fp_exp(t0, a, e);
			fp_sqr(t1, t0);
			fp_mul(t1, t1, t0);
			r = (fp_cmp(t1, a) == RLC_EQ);
			fp_copy(c, t0);
		} else {
			dig_t rem;

			/* First check that a is a cube. */
			r = fp_is_cub(a);

			/* Compute progenitor as x^(p-1-3^f)/3^(f+1) where 3^f|(p-1). */

			/* Write p - 1 as (e * 3^f), with e = 3l \pm 1. */
			bn_sub_dig(e, e, 1);
			bn_mod_dig(&rem, e, 3);
			while (rem == 0) {
				bn_div_dig(e, e, 3);
				bn_mod_dig(&rem, e, 3);
				f++;
			}

			/* Make it e = (p - 1 - 3^f)/3^(f + 1), compute t0 = a^e. */
			bn_mod_dig(&rem, e, 3);
			bn_div_dig(e, e, 3);
			fp_exp(t0, a, e);

			/* Recover 3^f-root of unity, and continue algorithm. */
			fp_copy(t3, (dig_t *)fp_prime_get_crt());

			fp_copy(t5, t3);
			for (int i = 0; i < f - 1; i++) {
				fp_sqr(t4, t5);
				fp_mul(t5, t5, t4);
			}
			fp_sqr(t1, t0);
			fp_mul(t1, t1, t0);
			fp_mul(t1, t1, a);
			if (rem == 2) {
				fp_mul(t0, t0, a);
				fp_mul(t1, t1, a);
			}
			fp_copy(c, t5);
			fp_set_dig(t5, 1);
			for (int j = f; j > 1; j--) {
				fp_copy(t2, t1);
				for (int i = 1; i < j - 1; i++) {
					fp_sqr(t4, t2);
					fp_mul(t2, t2, t4);
				}
				if (fp_cmp(t2, c) == RLC_EQ) {
					fp_sqr(t4, t3);
					fp_mul(t5, t5, t4);
					fp_mul(t4, t4, t3);
					fp_sqr(t4, t4);
					fp_mul(t1, t1, t4);
				} else if (fp_cmp_dig(t2, 1) != RLC_EQ) {
					fp_mul(t5, t5, t3);
					fp_sqr(t4, t3);
					fp_mul(t4, t4, t3);
					fp_mul(t1, t1, t4);
				}
				fp_sqr(t4, t3);
				fp_mul(t3, t3, t4);
			}

			fp_mul(c, t0, t5);
			if (rem == 1) {
				fp_inv(c, c);
			}
		}
		}
	}
	RLC_CATCH_ANY {
		r = 0;
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(e);
		fp_free_all(t0, t1, t2, t3, t4, t5);
	}
	return r;
}
