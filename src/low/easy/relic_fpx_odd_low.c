/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2014 RELIC Authors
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
 * Implementation of the low-level arithmetic of the extensions of odd prime
 * degree, built as binomial extensions of the prime field. Backends without
 * their own version of this file take this one.
 *
 * @ingroup fpx
 */

#include "relic_core.h"
#include "relic_fp_low.h"
#include "relic_fpx_low.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void fp7_addn_low(fp7_t c, const fp7_t a, const fp7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_addn_low(c[i], a[i], b[i]);
	}
}

void fp7_addm_low(fp7_t c, const fp7_t a, const fp7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_addm_low(c[i], a[i], b[i]);
	}
}

void fp7_subn_low(fp7_t c, const fp7_t a, const fp7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_subn_low(c[i], a[i], b[i]);
	}
}

void fp7_subm_low(fp7_t c, const fp7_t a, const fp7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_subm_low(c[i], a[i], b[i]);
	}
}

void fp7_addd_low(dv7_t c, dv7_t a, dv7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_addd_low(c[i], a[i], b[i]);
	}
}

void fp7_addc_low(dv7_t c, dv7_t a, dv7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_addc_low(c[i], a[i], b[i]);
	}
}

void fp7_subd_low(dv7_t c, dv7_t a, dv7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_subd_low(c[i], a[i], b[i]);
	}
}

void fp7_subc_low(dv7_t c, dv7_t a, dv7_t b) {
	for (int i = 0; i < 7; i++) {
		fp_subc_low(c[i], a[i], b[i]);
	}
}

void fp7_nord_low(dv7_t c, dv7_t a) {
	rlc_align dig_t t[2 * RLC_FP_DIGS], u[2 * RLC_FP_DIGS];
	int e = fp7_field_get_qnr();

	/* t = a_6 * E modulo p * R, by doubling and adding over the bits of the
	 * public constant E, before the shift overwrites a_6. */
	dv_copy(u, a[6], 2 * RLC_FP_DIGS);
	dv_zero(t, 2 * RLC_FP_DIGS);
	for (int i = util_bits_dig(e) - 1; i >= 0; i--) {
		fp_addc_low(t, t, t);
		if ((e >> i) & 1) {
			fp_addc_low(t, t, u);
		}
	}
	for (int i = 6; i > 0; i--) {
		dv_copy(c[i], a[i - 1], 2 * RLC_FP_DIGS);
	}
	dv_copy(c[0], t, 2 * RLC_FP_DIGS);
}

void fp7_muln_low(dv7_t c, const fp7_t a, const fp7_t b) {
	rlc_align dig_t t[2 * RLC_FP_DIGS], e[7][RLC_FP_DIGS];

	/* Fold the reduction by v^7 = E into the second operand: the product
	 * a_i * b_j with i + j >= 7 is a_i * (E * b_j) at power i + j - 7. Each
	 * coefficient is a sum of 7 products below p^2, so below p * R. */
	for (int j = 1; j < 7; j++) {
		fp_mul_dig(e[j], b[j], fp7_field_get_qnr());
	}
	for (int k = 0; k < 7; k++) {
		fp_muln_low(c[k], a[k], b[0]);
		for (int i = 0; i < k; i++) {
			fp_muln_low(t, a[i], b[k - i]);
			fp_addc_low(c[k], c[k], t);
		}
		for (int i = k + 1; i < 7; i++) {
			fp_muln_low(t, a[i], e[k + 7 - i]);
			fp_addc_low(c[k], c[k], t);
		}
	}
}

void fp7_mulm_low(fp7_t c, const fp7_t a, const fp7_t b) {
	dv7_t t;

	dv7_null(t);

	RLC_TRY {
		dv7_new(t);
		fp7_muln_low(t, a, b);
		fp7_rdcn_low(c, t);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		dv7_free(t);
	}
}

void fp7_sqrn_low(dv7_t c, const fp7_t a) {
	rlc_align dig_t t[2 * RLC_FP_DIGS], d[7][RLC_FP_DIGS], e[7][RLC_FP_DIGS];

	/* With d_i = 2 * a_i and e_j = E * a_j, coefficient k gathers a_i^2 for
	 * 2i = k, d_i * a_j for i < j and i + j = k, and the same with e_j and
	 * the power k + 7. Each one is a sum of at most 4 products below p^2. */
	for (int i = 0; i < 7; i++) {
		fp_dbl(d[i], a[i]);
		fp_mul_dig(e[i], a[i], fp7_field_get_qnr());
	}
	for (int k = 0; k < 7; k++) {
		dv_zero(c[k], 2 * RLC_FP_DIGS);
		for (int i = 0; i < 7; i++) {
			for (int j = i; j < 7; j++) {
				if (i + j == k) {
					fp_muln_low(t, (i == j ? a[i] : d[i]), a[j]);
					fp_addc_low(c[k], c[k], t);
				} else if (i + j == k + 7) {
					/* E * (a_i^2 or 2 * a_i * a_j). */
					fp_muln_low(t, (i == j ? a[i] : d[i]), e[j]);
					fp_addc_low(c[k], c[k], t);
				}
			}
		}
	}
}

void fp7_sqrm_low(fp7_t c, const fp7_t a) {
	dv7_t t;

	dv7_null(t);

	RLC_TRY {
		dv7_new(t);
		fp7_sqrn_low(t, a);
		fp7_rdcn_low(c, t);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		dv7_free(t);
	}
}

void fp7_rdcn_low(fp7_t c, dv7_t a) {
	for (int i = 0; i < 7; i++) {
#if FP_RDC == FP_MONTY
		fp_rdcn_low(c[i], a[i]);
#else
		fp_rdc(c[i], a[i]);
#endif
	}
}
