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
 * Implementation of arithmetic in the extension of degree 42 of a prime field,
 * built as a quadratic extension of the extension of degree 21.
 *
 * @ingroup fpx
 */

#include "relic_core.h"
#include "relic_fp_low.h"
#include "relic_fpx_low.h"
#include "relic_fpx_cyc_tmpl.h"
#include "relic_fpx_mul_tmpl.h"
#include "relic_fpx_sqr_tmpl.h"
#include "relic_fpx_util_tmpl.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

inline static void fp21_mul_dxs_unr_lazyr(dv21_t c, const fp21_t a, const fp21_t b) {
	dv7_t u0, u1, u2, u3;
	fp7_t t0, t1;

	dv7_null_all(u0, u1, u2, u3);
	fp7_null_all(t0, t1);

	RLC_TRY {
		dv7_new_all(u0, u1, u2, u3);
		fp7_new_all(t0, t1);

		fp7_muln_low(u0, a[0], b[0]);
		fp7_muln_low(u1, a[1], b[1]);
		fp7_addm_low(t0, a[0], a[1]);
		fp7_addm_low(t1, b[0], b[1]);

		/* c_1 = (a_0 + a_1)(b_0 + b_1) - a_0b_0 - a_1b_1 */
		fp7_muln_low(u2, t0, t1);
		fp7_subc_low(u2, u2, u0);
		fp7_subc_low(c[1], u2, u1);

		/* c_0 = a_0b_0 + E a_2b_1 */
		fp7_muln_low(u2, a[2], b[1]);
		fp7_nord_low(c[0], u2);
		fp7_addc_low(c[0], u0, c[0]);

		/* c_2 = a_0b_2 + a_1b_1 */
		fp7_muln_low(u2, a[2], b[0]);
		fp7_addc_low(c[2], u1, u2);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		dv7_free_all(u0, u1, u2, u3);
		fp7_free_all(t0, t1);
	}
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_FPX_BASE(fp42, fp21, 2);

TMPL_FPX_BIN_QC(fp42, fp21, fp7, 42);

TMPL_FPX_MUL_QUAD(fp42, fp21, fp21_mul_art);

void fp42_mul_dxs_basic(fp42_t c, const fp42_t a, const fp42_t b) {
	fp21_t t0, t1, t2;
	int s = 1;

	fp21_null_all(t0, t1, t2);

	RLC_TRY {
		fp21_new_all(t0, t1, t2);

		/* Karatsuba algorithm. */

		/* t0 = a_0 * b_0. */
		fp21_mul_dxs(t0, a[0], b[0]);
		/* Lines with their y-coefficient in the prime field are cheaper. */
		for (int j = 1; j < 7; j++) {
			s &= fp_is_zero(b[1][1][j]);
		}
		if (s) {
			/* t1 = a_1 * b_1. */
			for (int i = 0; i < 7; i++) {
				fp_mul(t2[0][i], a[1][2][i], b[1][1][0]);
				fp_mul(t1[1][i], a[1][0][i], b[1][1][0]);
				fp_mul(t1[2][i], a[1][1][i], b[1][1][0]);
			}
			fp7_mul_art(t1[0], t2[0]);
			/* t2 = b_0 + b_1. */
			fp7_copy(t2[0], b[0][0]);
			fp7_copy(t2[1], b[0][1]);
			fp_add(t2[1][0], t2[1][0], b[1][1][0]);
		} else {
			/* t1 = a_1 * b_1. */
			fp7_mul(t2[0], a[1][2], b[1][1]);
			fp7_mul_art(t1[0], t2[0]);
			fp7_mul(t1[1], a[1][0], b[1][1]);
			fp7_mul(t1[2], a[1][1], b[1][1]);
			/* t2 = b_0 + b_1. */
			fp7_copy(t2[0], b[0][0]);
			fp7_add(t2[1], b[0][1], b[1][1]);
		}
		/* c_1 = a_0 + a_1. */
		fp21_add(c[1], a[0], a[1]);

		/* c_1 = (a_0 + a_1) * (b_0 + b_1) - a_0 * b_0 - a_1 * b_1. */
		fp21_mul_dxs(c[1], c[1], t2);
		fp21_sub(c[1], c[1], t0);
		fp21_sub(c[1], c[1], t1);

		/* c_0 = a_0b_0 + v * a_1b_1. */
		fp21_mul_art(t1, t1);
		fp21_add(c[0], t0, t1);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp21_free_all(t0, t1, t2);
	}
}

TMPL_FPX_MUL_UNR_QUAD(fp42, fp21, dv42, dv21, fp7, dv7, 3, 1, fp21_mul_unr);

TMPL_FPX_MUL_LAZYR(fp42, dv42, fp7, dv7, 6);

void fp42_mul_dxs_lazyr(fp42_t c, const fp42_t a, const fp42_t b) {
	fp21_t t0;
	dv21_t u0, u1, u2;
	int s = 1;

	fp21_null(t0);
	dv21_null_all(u0, u1, u2);

	RLC_TRY {
		fp21_new(t0);
		dv21_new_all(u0, u1, u2);

		if (ep7_curve_is_twist() == RLC_EP_DTYPE) {
			/* Lines with their y-coefficient in the prime field are cheaper. */
			for (int j = 1; j < 7; j++) {
				s &= fp_is_zero(b[0][0][j]);
			}
			if (s) {
				/* t0 = a_0 * b_0. */
				for (int i = 0; i < 7; i++) {
					fp_muln_low(u0[0][i], a[0][0][i], b[0][0][0]);
					fp_muln_low(u0[1][i], a[0][1][i], b[0][0][0]);
					fp_muln_low(u0[2][i], a[0][2][i], b[0][0][0]);
				}
				/* t2 = b_0 + b_1. */
				fp7_copy(t0[0], b[1][0]);
				fp_add(t0[0][0], t0[0][0], b[0][0][0]);
				fp7_copy(t0[1], b[1][1]);
			} else {
				/* t0 = a_0 * b_0. */
				fp7_muln_low(u0[0], a[0][0], b[0][0]);
				fp7_muln_low(u0[1], a[0][1], b[0][0]);
				fp7_muln_low(u0[2], a[0][2], b[0][0]);
				/* t2 = b_0 + b_1. */
				fp7_add(t0[0], b[0][0], b[1][0]);
				fp7_copy(t0[1], b[1][1]);
			}
			/* t1 = a_1 * b_1. */
			fp21_mul_dxs_unr_lazyr(u1, a[1], b[1]);
		} else {
			/* t0 = a_0 * b_0. */
			fp21_mul_dxs_unr_lazyr(u0, a[0], b[0]);
			/* Lines with their y-coefficient in the prime field are cheaper. */
			for (int j = 1; j < 7; j++) {
				s &= fp_is_zero(b[1][1][j]);
			}
			if (s) {
				/* t1 = a_1 * b_1. */
				for (int i = 0; i < 7; i++) {
					fp_muln_low(u1[1][i], a[1][2][i], b[1][1][0]);
				}
				fp7_nord_low(u1[0], u1[1]);
				for (int i = 0; i < 7; i++) {
					fp_muln_low(u1[1][i], a[1][0][i], b[1][1][0]);
					fp_muln_low(u1[2][i], a[1][1][i], b[1][1][0]);
				}
				/* t2 = b_0 + b_1. */
				fp7_copy(t0[0], b[0][0]);
				fp7_copy(t0[1], b[0][1]);
				fp_add(t0[1][0], t0[1][0], b[1][1][0]);
			} else {
				/* t1 = a_1 * b_1. */
				fp7_muln_low(u1[1], a[1][2], b[1][1]);
				fp7_nord_low(u1[0], u1[1]);
				fp7_muln_low(u1[1], a[1][0], b[1][1]);
				fp7_muln_low(u1[2], a[1][1], b[1][1]);
				/* t2 = b_0 + b_1. */
				fp7_copy(t0[0], b[0][0]);
				fp7_add(t0[1], b[0][1], b[1][1]);
			}
		}
		/* c_1 = a_0 + a_1. */
		fp21_add(c[1], a[0], a[1]);
		/* c_1 = (a_0 + a_1) * (b_0 + b_1) */
		fp21_mul_dxs_unr_lazyr(u2, c[1], t0);
		for (int i = 0; i < 3; i++) {
			fp7_subc_low(u2[i], u2[i], u0[i]);
			fp7_subc_low(u2[i], u2[i], u1[i]);
		}
		fp7_rdcn_low(c[1][0], u2[0]);
		fp7_rdcn_low(c[1][1], u2[1]);
		fp7_rdcn_low(c[1][2], u2[2]);

		fp7_nord_low(u2[0], u1[2]);
		fp7_addc_low(u0[0], u0[0], u2[0]);
		fp7_addc_low(u0[1], u0[1], u1[0]);
		fp7_addc_low(u0[2], u0[2], u1[1]);
		/* c_0 = a_0b_0 + v * a_1b_1. */
		fp7_rdcn_low(c[0][0], u0[0]);
		fp7_rdcn_low(c[0][1], u0[1]);
		fp7_rdcn_low(c[0][2], u0[2]);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp21_free(t0);
		dv21_free_all(u0, u1, u2);
	}
}

TMPL_FPX_MUL_ART_QUAD(fp42, fp21, fp21_mul_art);

TMPL_FPX_SQR_QUAD(fp42, fp21, fp21_mul_art);

TMPL_SQR_CYC_QC(fp42, fp7, fp7_mul_art);

TMPL_SQR_PCK_QC(fp42, fp7, fp7_mul_art);

TMPL_FPX_SQR_UNR_QUAD(fp42, fp21, dv42, dv21, fp7, dv7, 3, 1, fp21_sqr_unr);

TMPL_FPX_SQR_LAZYR(fp42, dv42, fp7, dv7, 6);

TMPL_SQR_PCK_LAZYR_QC(fp42, fp7, dv7, fp7, dv7, 1, 1, fp7_sqrn_low,
		fp7_mul_art);

TMPL_SQR_CYC_LAZYR_QC(fp42, fp7, dv7, fp7, dv7, 1, 1, fp7_sqrn_low);

TMPL_FPX_CUB_CYC_LAZYR_QC(fp42, fp7, dv7, fp7, dv7, 1, 1, fp7_muln_low,
		fp7_sqrn_low);

TMPL_FPX_CYC(fp42, fp21, fp7, fp7_mul_art, QC);

void fp42_frb(fp42_t c, const fp42_t a, int i) {
	fp_t z, t;

	fp_null_all(z, t);

	RLC_TRY {
		fp_new_all(z, t);

		/* With w^2 = t, t^3 = v and v^7 = E, the basis element w^m t^k v^l
		 * is w^j for j = m + 2k + 6l, which the i-th power of Frobenius
		 * multiplies by z^j for z = E^(i(p - 1)/42). */
		fp7_field_get_frb(z, i);
		fp_set_dig(t, 1);
		for (int j = 0; j < 42; j++) {
			fp_mul(c[j % 2][(j / 2) % 3][j / 6], a[j % 2][(j / 2) % 3][j / 6],
					t);
			fp_mul(t, t, z);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp_free_all(z, t);
	}
}
