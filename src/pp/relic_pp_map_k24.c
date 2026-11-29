/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2021 RELIC Authors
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
 * degree 24.
 *
 * @ingroup pp
 */

#include "relic_core.h"
#include "relic_pp_tmpl.h"
#include "relic_pp.h"
#include "relic_util.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

TMPL_PP_MIL(24, ep4);

TMPL_PP_MIL_LIT(24, ep4);

TMPL_PP_LIN(24, fp4);

TMPL_PP_FIN_LAT(24, ep4, fp4);

/**
 * Sets the parameters of the Miller loop: the seed x for BLS24 curves and,
 * for Cocks-Pinch curves, the eight coefficients of a short vector (c_i) with
 * sum c_i p^i = 0 mod r, the first row of the basis of the lattice of
 * Frobenius decompositions.
 *
 * @param[in,out] a			- the parameters, with the seed on input.
 * @param[out] n			- the number of parameters.
 */
static void pp_par_k24(bn_t *a, int *n) {
	if (ep_curve_is_pairf() == EP_CP24) {
		if (ep_curve_get_lat() == NULL || RLC_PP_CHAINS < 8) {
			RLC_THROW(ERR_NO_VALID);
			return;
		}
		for (int i = 0; i < 8; i++) {
			const bn_st *c = &ep_curve_get_lat()[8 + i];
			bn_read_raw(a[i], c->dp, c->used);
			if (c->sign == RLC_NEG) {
				bn_neg(a[i], a[i]);
			}
		}
		*n = 8;
	}
}

/**
 * Multiplies by the final lines of the optimal ate pairing over Cocks-Pinch
 * curves, for m pairs, after the Miller loop of pp_mil_k24().
 *
 * @param[in,out] r			- the result.
 * @param[in,out] t			- the resulting points, eight per pair.
 * @param[in] p				- the points of G_1.
 * @param[in] m				- the number of pairs.
 */
static void pp_fin_k24(fp24_t r, ep4_t *t, ep_t *p, int m) {
	if (ep_curve_is_pairf() == EP_CP24) {
		for (int i = 0; i < m; i++) {
			pp_fin_k24_lat(r, (const ep4_t *)t + 8 * i, p[i], 8, NULL, NULL,
					NULL);
		}
	}
}

/**
 * Multiplies by the six final lines of the optimal ate pairing over
 * Cocks-Pinch curves, stored by pp_fin_k24_lat().
 *
 * @param[in,out] r			- the result.
 * @param[out] l			- a scratch line.
 * @param[in] t				- the table of lines.
 * @param[in,out] j			- the next line in the table.
 * @param[in] p				- the point of G_1.
 */
static void pp_fix_fin_k24(fp24_t r, fp24_t l, const fp4_t *t, int *j,
		const ep_t p) {
	if (ep_curve_is_pairf() == EP_CP24) {
		for (int i = 0; i < 6; i++) {
			pp_lin_k24(l, t, j, p);
			fp24_mul_dxs(r, r, l);
		}
	}
}

/**
 * Hooks of the pairing: the loop runs over the parameter itself for BLS24
 * curves, without final lines, and over the chains of a short vector of the
 * lattice for Cocks-Pinch curves, joined by final lines.
 */
/** @{ */
#define TMPL_PP_FIN_24(R, T, Q, P, M)	pp_fin_k24(R, T, P, M);
#define TMPL_PP_PAR_24(A, N)	pp_par_k24(A, &N);
#define TMPL_PP_PRE_FIN_24(T, Y, J, L, R, Q, E)								\
	if (ep_curve_is_pairf() == EP_CP24) {									\
		pp_fin_k24_lat(L, (const ep4_t *)R, E, 8, T, Y, J);					\
	}
#define TMPL_PP_FIX_FIN_24(R, L, T, J, P, D, G)								\
	pp_fix_fin_k24(R, L, T, J, P);
/** @} */

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_PP_ADD_BASIC(24, ep4, fp4);

TMPL_PP_ADD_PROJC(24, ep4, fp4);

TMPL_PP_ADD_LAZYR(24, ep4, fp4, dv4);

TMPL_PP_ADD_LIT(24, ep4, fp4);

TMPL_PP_DBL_BASIC(24, ep4, fp4);

TMPL_PP_DBL_PROJC(24, ep4, fp4);

TMPL_PP_DBL_LAZYR(24, ep4, fp4, dv4);

TMPL_PP_DBL_LIT(24, ep4, fp4);

TMPL_PP_NORM(24, ep4, fp4);

TMPL_PP_MAP_TATEP(24, ep4);

TMPL_PP_MAP_SIM_TATEP(24, ep4);

TMPL_PP_MAP_WEILP(24, ep4);

TMPL_PP_MAP_SIM_WEILP(24, ep4);

TMPL_PP_MAP_OATEP(24, ep4);

TMPL_PP_MAP_SIM_OATEP(24, ep4);

TMPL_PP_MAP_PRE(24, ep4, fp4);

TMPL_PP_MAP_FIX(24, fp4);

TMPL_PP_MAP_SIM_FIX(24, ep4, fp4);
