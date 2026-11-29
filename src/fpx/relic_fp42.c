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

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_FPX_BASE(fp42, fp21, 2);

TMPL_FPX_BIN_QC(fp42, fp21, fp7, 42);

TMPL_FPX_MUL_QUAD(fp42, fp21, fp21_mul_art);

TMPL_FPX_MUL_UNR_QUAD(fp42, fp21, dv42, dv21, fp7, dv7, 3, 1, fp21_mul_unr);

TMPL_FPX_MUL_LAZYR(fp42, dv42, fp7, dv7, 6);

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
