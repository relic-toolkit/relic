/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2012 RELIC Authors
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
 * Implementation of point multiplication on prime elliptic curves over
 * a quadratic extension field.
 *
 * @ingroup epx
 */

#include "relic_core.h"
#include "relic_ep_mul_tmpl.h"
#include "relic_md.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Multiplies a point by the cofactor in a Barreto-Naehrig curve.
 *
 * @param[out] r			- the result.
 * @param[in] p				- the point to multiply.
 */
static void ep2_mul_cof_bn(ep2_t r, const ep2_t p) {
	bn_t x;
	ep2_t t0, t1, t2;

	ep2_null(t0);
	ep2_null(t1);
	ep2_null(t2);
	bn_null(x);

	RLC_TRY {
		ep2_new(t0);
		ep2_new(t1);
		ep2_new(t2);
		bn_new(x);

		fp_prime_get_par(x);

		/* Compute t0 = xP. */
		ep2_mul_basic(t0, p, x);

		/* Compute t1 = \psi(3xP). */
		ep2_dbl(t1, t0);
		ep2_add(t1, t1, t0);
		ep2_norm(t1, t1);
		ep2_frb(t1, t1, 1);

		/* Compute t2 = \psi^3(P) + t0 + t1 + \psi^2(xP). */
		ep2_frb(t2, p, 2);
		ep2_frb(t2, t2, 1);
		ep2_add(t2, t2, t0);
		ep2_add(t2, t2, t1);
		ep2_frb(t1, t0, 2);
		ep2_add(t2, t2, t1);

		ep2_norm(r, t2);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		ep2_free(t0);
		ep2_free(t1);
		ep2_free(t2);
		bn_free(x);
	}
}

/**
 * Multiplies a point by the cofactor in a Barreto-Lynn-Scott curve.
 *
 * @param[out] r			- the result.
 * @param[in] p				- the point to multiply.
 */
static void ep2_mul_cof_b12(ep2_t r, const ep2_t p) {
	bn_t x;
	ep2_t t0, t1, t2, t3;

	ep2_null(t0);
	ep2_null(t1);
	ep2_null(t2);
	ep2_null(t3);
	bn_null(x);

	RLC_TRY {
		ep2_new(t0);
		ep2_new(t1);
		ep2_new(t2);
		ep2_new(t3);
		bn_new(x);

		fp_prime_get_par(x);

		/* Compute t0 = xP. */
		ep2_mul_basic(t0, p, x);
		/* Compute t1 = [x^2]P. */
		ep2_mul_basic(t1, t0, x);

		/* t2 = (x^2 - x - 1)P = x^2P - x*P - P. */
		ep2_sub(t2, t1, t0);
		ep2_sub(t2, t2, p);
		/* t3 = \psi(x - 1)P. */
		ep2_sub(t3, t0, p);
		ep2_frb(t3, t3, 1);
		ep2_add(t2, t2, t3);
		/* t3 = \psi^2(2P). */
		ep2_dbl(t3, p);
		ep2_frb(t3, t3, 2);
		ep2_add(t2, t2, t3);
		ep2_norm(r, t2);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		ep2_free(t0);
		ep2_free(t1);
		ep2_free(t2);
		ep2_free(t3);
		bn_free(x);
	}
}

#if FP_PRIME == 1023
/**
 * Coefficients c_0, ..., c_3 of a short polynomial sum c_i x^i of degree
 * below twice the degree of the twist field, such that sum c_i psi^i lies in
 * the ideal of Z[w] that annihilates the points of order dividing the
 * cofactor of the twist of the Cocks-Pinch curve CP12-1023, but not in the
 * ideal of G_2.
 * As psi^2 acts on the twist as a sixth root of unity, the n terms
 * reach the dimension of the lattice of such polynomials.
 */
#define CP12_P1023_COF	"1A4292E9B089DE27E0D6F0BEC5CE28FCF5DE1F03619AABC6213C04DBA8EE43883DD91183DAF1115174AEF5FD9B48CDB9;-32D9E50A9C1820F724CB6D50D5D0F0DB0ABCA6B9AC49D16A8FAC66FE809E9D0F0059D762C441A0D957B38677149CE9C9;12941861D5766C754575B9B842497E0C96822CB7C849857310F49D81A36EB1402B4222825B739E04EBC5DF84B404C9F0F;1CD2228008131D66C982FF9F6AB8BA8FD3E270BE47B97506BC51B8635BA28D5E7885CA17303EE52034EDA82C566C36A"

/* Multiplication by a polynomial in psi, for points outside G_2. */
TMPL_EC_MUL_FRB_PLAIN(ep2, cof);
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_EPX_MUL(ep2, fp2, 4, 1, WNAF);

#if FP_PRIME == 1023
/**
 * Multiplies a point of the twist of the Cocks-Pinch curve CP12-1023 by a
 * short polynomial in psi whose coefficients are about 1/4 of the cofactor,
 * which maps it into G_2.
 *
 * @param[out] r			- the result.
 * @param[in] p				- the point to multiply.
 */
static void ep2_mul_cof_cp12(ep2_t r, const ep2_t p) {
	const char *s = CP12_P1023_COF, *t;
	bn_t c[4];

	for (int i = 0; i < 4; i++) {
		bn_null(c[i]);
	}

	RLC_TRY {
		for (int i = 0; i < 4; i++) {
			bn_new(c[i]);
			t = strchr(s, ';');
			if (t == NULL) {
				t = s + strlen(s);
			}
			bn_read_str(c[i], s, t - s, 16);
			s = t + 1;
		}
		ep2_mul_frb_cof(r, p, (const bn_t *)c, 4);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		for (int i = 0; i < 4; i++) {
			bn_free(c[i]);
		}
	}
}
#endif

void ep2_mul_cof(ep2_t r, const ep2_t p) {
	bn_t k;

	bn_null(k);

	RLC_TRY {
		bn_new(k);

		switch (ep_curve_is_pairf()) {
			case EP_BN:
				ep2_mul_cof_bn(r, p);
				break;
			case EP_B12:
				ep2_mul_cof_b12(r, p);
				break;
#if FP_PRIME == 1023
			case EP_CP12:
				if (ep_param_get() == CP12_P1023) {
					ep2_mul_cof_cp12(r, p);
					break;
				}
				ep2_curve_get_cof(k);
				ep2_mul_big(r, p, k);
				break;
#endif
			default:
				/* Now, multiply by cofactor to get the correct group. */
				ep2_curve_get_cof(k);
				ep2_mul_big(r, p, k);
				break;
		}		
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(k);
	}
}
