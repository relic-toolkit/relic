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
 * Coefficients (a, b) of a short element a + b * w of the ideal of Z[w] that
 * annihilates the points of order dividing the cofactor of the twist of the
 * Cocks-Pinch curve CP12-1023, for the endomorphism w(x, y) = (beta * x, y).
 */
#define CP12_P1023_COF	"-1572B767E8E029C0C13533F8CDE052C873EF775C05EA972F6995BE94299BE482CB5A6AC8998042F213790574DAEE70CE7C2FB26D6DF873EC06BEC8488E3D872E4321E87635CA7AB3B4B66C1B8C0D286FF79BC11EC637CBF9A10EED51C42FCFBC0;3596E911E484A824ECCA606F2F28FCF30494C1F91CAD77587604A290F26B16C4806AE6C820634F5F05FE296F4EA3C2C8AA50C20D3A6DD93E4AD635EB86D890E4E2F87FAB10BC2503FC09AD25EFB3C6CB3759832CC7419397BBEB0EABF278E172"
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_EPX_MUL(ep2, fp2, 4, 1, WNAF);

#if FP_PRIME == 1023
/**
 * Multiplies a point of the twist of the Cocks-Pinch curve CP12-1023 by an
 * element a + b * w of Z[w] about half as long as the cofactor, which maps
 * it into G_2. It interleaves both multiplications, as the decompositions
 * with the endomorphisms assume a point of G_2.
 *
 * @param[out] r			- the result.
 * @param[in] p				- the point to multiply.
 */
static void ep2_mul_cof_cp12(ep2_t r, const ep2_t p) {
	const char *s = strchr(CP12_P1023_COF, ';');
	bn_t a, b;
	ep2_t q;

	bn_null_all(a, b);
	ep2_null(q);

	RLC_TRY {
		bn_new_all(a, b);
		ep2_new(q);

		bn_read_str(a, CP12_P1023_COF, s - CP12_P1023_COF, 16);
		bn_read_str(b, s + 1, strlen(s + 1), 16);
		/* q = w(p) = (beta * x, y), also in projective coordinates. */
		ep2_copy(q, p);
		fp_mul(q->x[0], q->x[0], ep_curve_get_beta());
		fp_mul(q->x[1], q->x[1], ep_curve_get_beta());
		ep2_mul_sim_plain(r, p, a, q, b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free_all(a, b);
		ep2_free(q);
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
