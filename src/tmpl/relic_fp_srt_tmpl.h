/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2026 RELIC Authors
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
 * Constant-time addition-chain exponentiation helper for BLS12-381 square roots
 * in Fp and Fp2.
 *
 * @ingroup tmpl
 */

#ifndef RLC_FP_SRT_TMPL_H
#define RLC_FP_SRT_TMPL_H

#include "relic_core.h"

#if FP_PRIME == 381

/**
 * Computes a^((p + 1)/4) (inv == 0) or a^((p - 3)/4) (inv != 0) for BLS12-381
 * using straight-line constant-time addition chains (375 squarings + 62
 * multiplications each; doi:10.5281/zenodo.25039706). Both exponents share the
 * same 47-step prefix and differ only in the final two multiplications.
 *
 * @param[out] c			- the result (may alias a).
 * @param[in] a				- the prime field element to exponentiate.
 * @param[in] inv			- 0 for (p + 1)/4, nonzero for (p - 3)/4.
 */
static void fp_exp_bls381_srt(fp_t c, const fp_t a, int inv) {
	static const uint8_t steps[47][2] = {
		{  5, 10 }, {  6,  5 }, {  5,  3 }, { 14, 11 }, {  6,  9 },
		{  9,  7 }, {  7,  7 }, {  4,  1 }, {  9,  4 }, {  6, 11 },
		{  9,  7 }, {  3,  7 }, { 16,  7 }, {  4,  7 }, {  3,  7 },
		{  8, 10 }, { 10, 11 }, {  7,  3 }, {  5,  5 }, {  7,  3 },
		{  6,  6 }, {  8,  0 }, {  6,  7 }, { 10,  8 }, {  4,  6 },
		{ 11,  9 }, {  9,  5 }, {  5,  5 }, { 10,  5 }, {  6, 10 },
		{ 11,  6 }, { 11,  6 }, {  8,  6 }, {  6,  1 }, {  9,  4 },
		{  8,  4 }, {  6,  2 }, {  8,  1 }, { 10,  4 }, {  3,  0 },
		{  8,  4 }, {  4,  0 }, { 10,  4 }, {  9,  4 }, {  8,  4 },
		{  8,  4 }, {  8,  4 }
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

		fp_sqr(t[10], a);
		fp_mul(t[10], t[10], a);	/* t1  = a^3 */
		fp_sqr(t[5], t[10]);		/* t2  = a^6 */
		fp_mul(t[0], a, t[5]);		/* t3  = a^7 */
		fp_sqr(r, t[0]);			/* t4  = a^14 */
		fp_mul(t[1], t[0], r);		/* t5  = a^21 */
		fp_sqr(t[9], t[1]);			/* t6  = a^42 */
		fp_mul(t[2], a, t[9]);		/* t7  = a^43 */
		fp_mul(t[3], t[9], t[2]);	/* t8  = a^85 */
		fp_sqr(r, t[3]);			/* t14 = a^170 */
		fp_mul(t[4], r, t[3]);		/* t9  = a^255 */
		fp_mul(t[5], t[5], t[4]);	/* t10 = a^261 */
		fp_sqr(t[6], t[5]);
		fp_mul(t[6], t[6], t[5]);	/* t11 = a^783 */
		fp_sqr(t[11], t[6]);		/* t12 = a^1566 */
		fp_sqr(t[7], t[11]);
		fp_mul(t[7], t[7], t[1]);	/* t13 = a^3153 */
		fp_mul(t[8], t[7], r);		/* t15 = a^3323 */
		fp_mul(t[9], t[9], t[6]);	/* t16 = a^825 */
		fp_mul(t[10], t[10], r);	/* t17 = a^173 */
		fp_mul(t[11], t[11], t[5]);	/* t18 = a^1827 */

		fp_copy(r, t[8]);
		for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
			for (uint8_t j = 0; j < steps[i][0]; j++) {
				fp_sqr(r, r);
			}
			fp_mul(r, r, t[steps[i][1]]);
		}

		if (inv) {
			for (int j = 0; j < 5; j++) {
				fp_sqr(r, r);
			}
			fp_mul(r, r, t[1]);
			for (int j = 0; j < 8; j++) {
				fp_sqr(r, r);
			}
			fp_mul(r, r, t[3]);
			fp_sqr(r, r);
		} else {
			for (int j = 0; j < 7; j++) {
				fp_sqr(r, r);
			}
			fp_mul(r, r, t[3]);
			for (int j = 0; j < 7; j++) {
				fp_sqr(r, r);
			}
			fp_mul(r, r, t[2]);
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

#endif /* FP_PRIME == 381 */

#endif /* !RLC_FP_SRT_TMPL_H */
