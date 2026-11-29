/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2019 RELIC Authors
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
 * Implementation of the line functions and pairings for curves with embedding
 * degree 12.
 *
 * @ingroup pp
 */

#include "relic_core.h"
#include "relic_pp_tmpl.h"
#include "relic_pp.h"
#include "relic_fp_low.h"
#include "relic_fpx_low.h"
#include "relic_util.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

TMPL_PP_MIL(12, ep2);

TMPL_PP_MIL_LIT(12, ep2);

/**
 * Compute the final lines for optimal ate pairings.
 *
 * @param[out] r			- the result.
 * @param[out] t			- the resulting point.
 * @param[in] q				- the first point of the pairing, in G_2.
 * @param[in] p				- the second point of the pairing, in G_1.
 */
static void pp_fin_k12_oatep(fp12_t r, ep2_t t, const ep2_t q, const ep_t p) {
	ep2_t q1, q2;
	fp12_t tmp;

	fp12_null(tmp);
	ep2_null(q1);
	ep2_null(q2);

	RLC_TRY {
		ep2_new(q1);
		ep2_new(q2);
		fp12_new(tmp);
		fp12_zero(tmp);

		fp2_set_dig(q1->z, 1);
		fp2_set_dig(q2->z, 1);

		ep2_frb(q1, q, 1);
		ep2_frb(q2, q, 2);
		ep2_neg(q2, q2);

		pp_add_k12(tmp, t, q1, p);
		fp12_mul_dxs(r, r, tmp);
		pp_add_k12(tmp, t, q2, p);
		fp12_mul_dxs(r, r, tmp);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp12_free(tmp);
		ep2_free(q1);
		ep2_free(q2);
	}
}

TMPL_PP_LIN(12, fp2);

#if FP_PRIME == 1023
/**
 * Coefficients of a short vector (c_0, c_1, c_2, c_3) with
 * c_0 + c_1 p + c_2 p^2 + c_3 p^3 = 0 mod r for the Cocks-Pinch curve
 * CP12-1023, found by lattice reduction, as the curve has no family.
 */
/** @{ */
#define CP12_P1023_C0	"11FA23CB4EAE70DAB5E62328CFFD501A"
#define CP12_P1023_C1	"74D8F71333486622C3C8491C853614F2"
#define CP12_P1023_C2	"7951700DD345E8F76407E6BCBD5CC08"
#define CP12_P1023_C3	"289E346B241A93C53FFC5BC3715207BF"
/** @} */
#endif

/**
 * Sets the parameters of the Miller loop: 6x + 2 for BN curves, the seed x
 * for BLS12 curves and the four coefficients of a short vector of the
 * lattice of the optimal ate pairing for Cocks-Pinch curves.
 *
 * @param[in,out] a			- the parameters, with the seed on input.
 * @param[out] n			- the number of parameters.
 */
static void pp_par_k12(bn_t *a, int *n) {
	switch (ep_curve_is_pairf()) {
		case EP_BN:
			bn_mul_dig(a[0], a[0], 6);
			bn_add_dig(a[0], a[0], 2);
			break;
		case EP_CP12:
#if FP_PRIME == 1023
			if (ep_param_get() == CP12_P1023) {
				bn_read_str(a[0], CP12_P1023_C0, strlen(CP12_P1023_C0), 16);
				bn_read_str(a[1], CP12_P1023_C1, strlen(CP12_P1023_C1), 16);
				bn_read_str(a[2], CP12_P1023_C2, strlen(CP12_P1023_C2), 16);
				bn_read_str(a[3], CP12_P1023_C3, strlen(CP12_P1023_C3), 16);
				*n = 4;
				break;
			}
#endif
			RLC_THROW(ERR_NO_VALID);
			break;
	}
}

/**
 * Multiplies by the final lines of the optimal ate pairing over Cocks-Pinch
 * curves, which join the chains T_k = c_k Frob^k(Q) from the last one, at P.
 * The sum of all chains is the point at infinity, so the line through the
 * sum of the last three and T_0 is vertical and the final exponentiation
 * removes it.
 *
 * @param[in,out] r			- the result.
 * @param[in] t				- the four chains of the pair.
 * @param[in] p				- the point at which to evaluate the lines.
 * @param[in] f				- the flag to record lines instead of multiplying.
 * @param[out] u			- the table of lines, if recording.
 * @param[out] y			- the coefficients of y_P, if recording.
 * @param[in,out] j			- the number of lines in the table, if recording.
 */
static void pp_fin_k12_lat(fp12_t r, const ep2_t *t, const ep_t p, int f,
		fp2_t *u, fp2_t *y, int *j) {
	ep2_t s, v;
	fp12_t l;

	ep2_null_all(s, v);
	fp12_null(l);

	RLC_TRY {
		ep2_new_all(s, v);
		fp12_new(l);

		ep2_copy(s, t[3]);
		for (int k = 2; k >= 1; k--) {
			ep2_norm(v, t[k]);
			fp12_zero(l);
			pp_add_k12(l, s, v, p);
			if (f) {
				pp_rec_k12(u, y, j, l);
			} else {
				fp12_mul_dxs(r, r, l);
			}
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		ep2_free_all(s, v);
		fp12_free(l);
	}
}

/**
 * Multiplies by the final lines of the optimal ate pairing over BN and
 * Cocks-Pinch curves, for m pairs, after the Miller loop of pp_mil_k12().
 *
 * @param[in,out] r			- the result.
 * @param[in,out] t			- the resulting points, as many per pair as chains.
 * @param[in] q				- the points of G_2.
 * @param[in] p				- the points of G_1.
 * @param[in] m				- the number of pairs.
 */
static void pp_fin_k12(fp12_t r, ep2_t *t, ep2_t *q, ep_t *p, int m) {
	switch (ep_curve_is_pairf()) {
		case EP_BN:
			for (int i = 0; i < m; i++) {
				pp_fin_k12_oatep(r, t[i], q[i], p[i]);
			}
			break;
		case EP_CP12:
			for (int i = 0; i < m; i++) {
				pp_fin_k12_lat(r, (const ep2_t *)t + 4 * i, p[i], 0, NULL,
						NULL, NULL);
			}
			break;
	}
}

/**
 * Records the final lines of the optimal ate pairing at the point (1, 1):
 * through T and Frob(Q) and then -Frob^2(Q) over BN curves, and those of
 * pp_fin_k12_lat() over Cocks-Pinch curves.
 *
 * @param[out] t			- the table of lines.
 * @param[out] y			- the coefficients of y_P.
 * @param[in,out] j			- the number of lines in the table.
 * @param[out] l			- a scratch line.
 * @param[in,out] r			- the chains, the multiples of Q.
 * @param[in] q				- the fixed point of G_2.
 * @param[in] e				- the point (1, 1).
 */
static void pp_pre_fin_k12(fp2_t *t, fp2_t *y, int *j, fp12_t l, ep2_t *r,
		const ep2_t q, const ep_t e) {
	ep2_t q1, q2;

	if (ep_curve_is_pairf() == EP_CP12) {
		pp_fin_k12_lat(l, (const ep2_t *)r, e, 1, t, y, j);
		return;
	}
	if (ep_curve_is_pairf() != EP_BN) {
		return;
	}

	ep2_null_all(q1, q2);

	RLC_TRY {
		ep2_new_all(q1, q2);

		fp2_set_dig(q1->z, 1);
		fp2_set_dig(q2->z, 1);
		ep2_frb(q1, q, 1);
		ep2_frb(q2, q, 2);
		ep2_neg(q2, q2);

		fp12_zero(l);
		pp_add_k12(l, r[0], q1, e);
		pp_rec_k12(t, y, j, l);
		fp12_zero(l);
		pp_add_k12(l, r[0], q2, e);
		pp_rec_k12(t, y, j, l);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		ep2_free_all(q1, q2);
	}
}

/**
 * Multiplies by the final lines of the optimal ate pairing over BN and
 * Cocks-Pinch curves, two for each, stored by pp_pre_fin_k12().
 *
 * @param[in,out] r			- the result.
 * @param[out] l			- a scratch line.
 * @param[in] t				- the table of lines.
 * @param[in,out] j			- the next line in the table.
 * @param[in] p				- the point of G_1.
 */
static void pp_fix_fin_k12(fp12_t r, fp12_t l, const fp2_t *t, int *j,
		const ep_t p) {
	if (ep_curve_is_pairf() == EP_BN || ep_curve_is_pairf() == EP_CP12) {
		pp_lin_k12(l, t, j, p);
		fp12_mul_dxs(r, r, l);
		pp_lin_k12(l, t, j, p);
		fp12_mul_dxs(r, r, l);
	}
}

/**
 * Hooks of the pairing: the loop parameters and the final lines of BN and
 * Cocks-Pinch curves.
 */
/** @{ */
#define TMPL_PP_FIN_12(R, T, Q, P, M)	pp_fin_k12(R, T, Q, P, M);
#define TMPL_PP_PAR_12(A, N)	pp_par_k12(A, &N);
#define TMPL_PP_PRE_FIN_12(T, Y, J, L, R, Q, E)								\
	pp_pre_fin_k12(T, Y, J, L, R, Q, E);
#define TMPL_PP_FIX_FIN_12(R, L, T, J, P, D, G)							\
	pp_fix_fin_k12(R, L, T, J, P);
/** @} */

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_PP_ADD_BASIC(12, ep2, fp2);

TMPL_PP_ADD_PROJC(12, ep2, fp2);

TMPL_PP_ADD_LAZYR(12, ep2, fp2, dv2);

TMPL_PP_ADD_LIT(12, ep2, fp2);

TMPL_PP_DBL_BASIC(12, ep2, fp2);

TMPL_PP_DBL_PROJC(12, ep2, fp2);

TMPL_PP_DBL_LAZYR(12, ep2, fp2, dv2);

TMPL_PP_DBL_LIT(12, ep2, fp2);

TMPL_PP_NORM(12, ep2, fp2);

TMPL_PP_MAP_TATEP(12, ep2);

TMPL_PP_MAP_SIM_TATEP(12, ep2);

TMPL_PP_MAP_WEILP(12, ep2);

TMPL_PP_MAP_SIM_WEILP(12, ep2);

TMPL_PP_MAP_OATEP(12, ep2);

TMPL_PP_MAP_SIM_OATEP(12, ep2);

TMPL_PP_MAP_PRE(12, ep2, fp2);

TMPL_PP_MAP_FIX(12, fp2);

TMPL_PP_MAP_SIM_FIX(12, ep2, fp2);
