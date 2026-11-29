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
 * Implementation of arithmetic in the extension of degree 21 of a prime field,
 * built as a cubic extension of the septic extension.
 *
 * @ingroup fpx
 */

#include "relic_core.h"
#include "relic_fp_low.h"
#include "relic_fpx_low.h"
#include "relic_fpx_mul_tmpl.h"
#include "relic_fpx_util_tmpl.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_FPX_BASE(fp21, fp7, 3);

TMPL_FPX_BIN(fp21, fp7, 3, 21);

TMPL_FPX_ASM_DIG(fp21, fp7, 3);

TMPL_FPX_MUL_CUBIC(fp21, fp7, fp7_mul_art);

TMPL_FPX_MUL_UNR_CUBIC(fp21, fp7, dv21, dv7, fp7, dv7, 1, 1, fp7_muln_low);

TMPL_FPX_MUL_LAZYR(fp21, dv21, fp7, dv7, 3);

void fp21_mul_dxs(fp21_t c, const fp21_t a, const fp21_t b) {
	fp7_t v0, v1, t0, t1, t2;

	fp7_null_all(v0, v1, t0, t1, t2);

	RLC_TRY {
		fp7_new_all(v0, v1, t0, t1, t2);

		/* v0 = a_0b_0 */
		fp7_mul(v0, a[0], b[0]);

		/* v1 = a_1b_1 */
		fp7_mul(v1, a[1], b[1]);

		/* v2 = a_2b_2 = 0 */

		/* t2 (c0) = v0 + E((a_1 + a_2)(b_1 + b_2) - v1 - v2) */
		fp7_add(t0, a[1], a[2]);
		fp7_mul(t0, t0, b[1]);
		fp7_sub(t0, t0, v1);
		fp7_mul_art(t2, t0);
		fp7_add(t2, t2, v0);

		/* c1 = (a_0 + a_1)(b_0 + b_1) - v0 - v1 + Ev2 */
		fp7_add(t0, a[0], a[1]);
		fp7_add(t1, b[0], b[1]);
		fp7_mul(c[1], t0, t1);
		fp7_sub(c[1], c[1], v0);
		fp7_sub(c[1], c[1], v1);

		/* c2 = (a_0 + a_2)(b_0 + b_2) - v0 + v1 - v2 */
		fp7_add(t0, a[0], a[2]);
		fp7_mul(c[2], t0, b[0]);
		fp7_sub(c[2], c[2], v0);
		fp7_add(c[2], c[2], v1);

		/* c0 = t2 */
		fp7_copy(c[0], t2);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp7_free_all(v0, v1, t0, t1, t2);
	}
}

TMPL_FPX_MUL_ART_CUBIC(fp21, fp7, fp7_mul_art);

TMPL_FPX_SQR_CUBIC(fp21, fp7, fp7_mul_art, 7);

TMPL_FPX_SQR_UNR_CUBIC(fp21, fp7, dv21, dv7, fp7, dv7, 1, 1, fp7_sqrn_low,
		fp7_muln_low, 7);

TMPL_FPX_SQR_LAZYR(fp21, dv21, fp7, dv7, 3);

TMPL_FPX_INV_CUBIC(fp21, fp7, fp7_mul_art);

TMPL_FPX_INV_SIM(fp21);

TMPL_FPX_EXP(fp21);

void fp21_frb(fp21_t c, const fp21_t a, int i) {
	fp_t z, t;

	fp_null_all(z, t);

	RLC_TRY {
		fp_new_all(z, t);

		/* With t^3 = v and v^7 = E, the basis element t^k v^l is w^(2k + 6l)
		 * for w^42 = E, which the i-th power of Frobenius multiplies by z^j
		 * for z = E^(i(p - 1)/42) and j = 2k + 6l. */
		fp7_field_get_frb(z, i);
		fp_set_dig(t, 1);
		for (int j = 0; j < 42; j += 2) {
			fp_mul(c[(j / 2) % 3][j / 6], a[(j / 2) % 3][j / 6], t);
			fp_mul(t, t, z);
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
