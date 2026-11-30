/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2022 RELIC Authors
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
 * Implementation of point multiplication of a prime elliptic curve by the
 * curve cofactor.
 *
 * @ingroup epx
 */

#include "relic_core.h"
#include "relic_md.h"
#include "relic_ec_mul_tmpl.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

#if FP_PRIME == 1023 || FP_PRIME == 1381
/**
 * Coefficients (a, b) of a short element a + b * w of the ideal of Z[w] that
 * annihilates the points of order dividing the cofactor of the Cocks-Pinch
 * curves, for the endomorphism w(x, y) = (beta * x, y), but not those of order
 * r, about half as long as the cofactor.
 */
/** @{ */
#if FP_PRIME == 1023
#define CP_COF			"-1ADE0DC88378980BE8FC87E2A8F15A55EB3778DE28FB7515293174EC43652F12A;CEF715F3433B5EA526CA6B2B8EC8515EB3BBA1B9A425DF0914936FC8BB81C4CD"
#define CP_PARAM		CP12_P1023
#else
#define CP_COF			"-B504123875A2F6A48A2658942ED3EE06D2C831F930800FE4E61E7A86AB07DEBD0856AD3A97746695976300;445AAB404DE47F5EB948FDC29B8FE1021BC4D4DD88BC1B273BF17D476520DD499498552FA0CF6C0DE72095A"
#define CP_PARAM		CP24_P1381
#endif
/** @} */

/* Simultaneous multiplication that, unlike those with a decomposition by an
 * endomorphism, holds for points outside the subgroup of order r. */
TMPL_EC_MUL_SIM_PLAIN(ep, RLC_FP_BITS, cof);
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void ep_mul_cof(ep_t r, const ep_t p) {
	ep_t u, v;
	bn_t k, l;

	bn_null(k);
	bn_null(l);
	ep_null(u);
	ep_null(v);

	RLC_TRY {
		bn_new(k);
		bn_new(l);
		ep_new(u);
		ep_new(v);

		fp_prime_get_par(k);

		switch (ep_curve_is_pairf()) {
			case EP_BN:
				/* h = 1 */
				ep_copy(r, p);
				break;
			case EP_B12:
			case EP_B24:
			case EP_B48:
				/* Multiply by (1-x) to get the correct group, as proven in
				 * Piellard. https://eprint.iacr.org/2022/352.pdf */
				bn_neg(k, k);
				bn_add_dig(k, k, 1);
				ep_mul_basic(r, p, k);
				break;
			case EP_B42:
				/* The cofactor (x - 1)^2 * (x^2 - x + 1) / 3 is cleared by
				 * (x - 1)(x + psi), which is nonzero modulo r: compute
				 * [x]Q + psi(Q) for Q = [x - 1]P. */
				bn_sub_dig(l, k, 1);
				ep_mul_basic(u, p, l);
				ep_mul_basic(r, u, k);
				ep_psi(v, u);
				ep_add(r, r, v);
				ep_norm(r, r);
				break;
			case EP_AFG16:
				/* if (u % 2) == 0, compute = (u * (u**3+1)/2)*P
    			 * else Compute (u * (u**3+1))*P */
				bn_sqr(l, k);
				bn_mul(l, l, k);
				bn_add_dig(l, l, 1);
				bn_mul(k, l, k);
				if (bn_is_even(k)) {
					bn_hlv(k, k);
				}
				ep_mul_basic(r, p, k);
				break;
			case EP_FM16:
				/* Compute (u/2)*P + [u^3]*phi([u/2]P) */
				bn_sqr(l, k);
				bn_mul(l, l, k);
				if (bn_is_even(k)) {
					bn_hlv(k, k);
				}
				ep_mul_basic(r, p, k);
				ep_psi(v, r);
				ep_mul_basic(v, v, l);
				ep_add(r, r, v);
				ep_norm(r, r);
				break;
			case EP_K16:
				/* Compute 1250*(P + [(u+1)/2]phi(P)) */
				bn_add_dig(k, k, 1);
				bn_hlv(k, k);
				ep_dbl(r, p);
				ep_norm(r, r);
				ep_psi(v, r);
				ep_neg(v, v);
				ep_mul_dig(v, v, 182);
				ep_add(r, r, v);
				ep_norm(r, r);
				ep_psi(v, r);
				ep_neg(v, v);
				ep_mul_basic(v, v, k);
				ep_add(r, r, v);
				ep_norm(r, r);
				break;
			case EP_K18:
				/* Compute 343*(P + [u+3]psi(P)). */
				bn_add_dig(k, k, 3);
				ep_psi(v, p);
				ep_mul_basic(v, v, k);
				ep_add(v, v, p);
				ep_norm(r, v);
				ep_mul_dig(r, r, 49);
				ep_mul_dig(r, r, 7);
				break;
			case EP_FM18:
				/* Compute S = [(u-1)/3]P, P - 2\phi(S) + [(u^2+u+1)*3 - 1]*S */
				bn_sqr(l, k);
				bn_add(l, l, k);
				bn_add_dig(l, l, 1);
				bn_mul_dig(l, l, 3);
				bn_sub_dig(l, l, 1);
				bn_sub_dig(k, k, 1);
				bn_div_dig(k, k, 3);
				ep_mul_basic(v, p, k);
				ep_psi(u, v);
				ep_dbl(u, u);
				ep_sub(r, p, u);
				ep_mul_basic(v, v, l);
				ep_add(r, r, v);
				ep_norm(r, r);
				break;
			case EP_SG18:
				/* Compute [3u^2-1]P. */
				ep_mul_basic(v, p, k);
				bn_mul_dig(k, k, 3);
				ep_mul_basic(v, v, k);
				ep_sub(v, v, p);
				ep_norm(r, v);
				break;
#if FP_PRIME == 1023 || FP_PRIME == 1381
			case EP_CP12:
			case EP_CP24:
				/* Multiply by a + b * w, with w(P) = (beta * x, y). */
				if (ep_param_get() == CP_PARAM) {
					const char *s = strchr(CP_COF, ';');
					bn_read_str(k, CP_COF, s - CP_COF, 16);
					bn_read_str(l, s + 1, strlen(s + 1), 16);
					ep_psi(v, p);
					ep_mul_sim_cof(r, p, k, v, l);
					break;
				}
				/* Fall through. */
#endif
			default:
				(void)u;
				(void)v;
				/* multiply by cofactor to get the correct group. */
				ep_curve_get_cof(k);
				ep_mul_big(r, p, k);
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(k);
		bn_free(l);
		ep_free(u);
		ep_free(v);
	}
}
