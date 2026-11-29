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
 * Implementation of the final exponentiation for curves of embedding degree 42.
 *
 * @ingroup pp
 */

#include "relic_core.h"
#include "relic_pp.h"
#include "relic_util.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void pp_exp_k42(fp42_t c, fp42_t a) {
	/* Coefficients of x^11 down to x in Phi_42(x) = x^12 + x^11 - x^9 - x^8 +
	 * x^6 - x^4 - x^3 + x + 1. */
	const int phi[11] = { 1, 0, -1, -1, 0, 1, 0, -1, -1, 0, 1 };
	bn_t x;
	const int *b;
	fp42_t t0, t1, t2, t3;
	int l;

	fp42_null(t0);
	fp42_null(t1);
	fp42_null(t2);
	fp42_null(t3);
	bn_null(x);

	RLC_TRY {
		fp42_new(t0);
		fp42_new(t1);
		fp42_new(t2);
		fp42_new(t3);
		bn_new(x);

		fp_prime_get_par(x);
		b = fp_prime_get_par_sps(&l);
		/* First, compute m^(p^21 - 1)(p^7 + 1)(p^2 - p + 1). */
		fp42_conv_cyc(c, a);
		fp42_frb(t0, c, 2);
		fp42_mul(t0, t0, c);
		fp42_frb(t1, c, 1);
		fp42_inv_cyc(t1, t1);
		fp42_mul(c, t0, t1);

		/*
		 * Now compute m^(3 * Phi_42(p) / r). Since p = (x - 1)^2(x^2 - x + 1)
		 * * r/3 + x and Phi_42(x) = r, the exponent is 3 + (x - 1)^2(x^2 - x
		 * + 1) * (k0 + k1 * p + ... + k11 * p^11), with k11 = 1 and ki =
		 * x * k(i+1) + c(i+1) for the coefficients ci of Phi_42.
		 */

		/* t0 = c^((x - 1)^2). */
		fp42_exp_cyc_sps(t0, c, b, l, bn_sign(x));
		fp42_inv_cyc(t1, c);
		fp42_mul(t0, t0, t1);
		fp42_exp_cyc_sps(t1, t0, b, l, bn_sign(x));
		fp42_inv_cyc(t0, t0);
		fp42_mul(t0, t1, t0);
		/* t2 = c^((x - 1)^2(x^2 - x + 1)), as x^2 - x + 1 = x(x - 1) + 1. */
		fp42_exp_cyc_sps(t1, t0, b, l, bn_sign(x));
		fp42_inv_cyc(t2, t0);
		fp42_mul(t1, t1, t2);
		fp42_exp_cyc_sps(t1, t1, b, l, bn_sign(x));
		fp42_mul(t2, t1, t0);

		/* Horner's rule in p: t3 accumulates the terms from k11 down, t0
		 * holds t2^k(i+1) and t1 holds t2^-1. */
		fp42_copy(t0, t2);
		fp42_copy(t3, t2);
		fp42_inv_cyc(t1, t2);
		for (int i = 10; i >= 0; i--) {
			fp42_exp_cyc_sps(t0, t0, b, l, bn_sign(x));
			if (phi[10 - i] > 0) {
				fp42_mul(t0, t0, t2);
			} else if (phi[10 - i] < 0) {
				fp42_mul(t0, t0, t1);
			}
			fp42_frb(t3, t3, 1);
			fp42_mul(t3, t3, t0);
		}

		/* c = c^3 * t3, which completes the exponent. */
		fp42_sqr_cyc(t0, c);
		fp42_mul(c, c, t0);
		fp42_mul(c, c, t3);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp42_free(t0);
		fp42_free(t1);
		fp42_free(t2);
		fp42_free(t3);
		bn_free(x);
	}
}
