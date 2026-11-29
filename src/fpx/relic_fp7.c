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
 * Implementation of arithmetic in the septic extension of a prime field,
 * built as a binomial extension Fp[v]/(v^7 - E).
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

TMPL_FPX_BASE(fp7, fp, 7);

TMPL_FPX_ASM_DIG(fp7, fp, 7);

int fp7_size_bin(const fp7_t a, int pack) {
	(void)a;
	(void)pack;
	return 7 * RLC_FP_BYTES;
}

int fp7_read_bin(fp7_t a, const uint8_t *bin, size_t len) {
	if (len != 7 * RLC_FP_BYTES) {
		RLC_THROW(ERR_NO_BUFFER);
		return RLC_ERR;
	}
	for (int i = 0; i < 7; i++) {
		if (fp_read_bin(a[i], bin + i * RLC_FP_BYTES, RLC_FP_BYTES) != RLC_OK) {
			return RLC_ERR;
		}
	}
	return RLC_OK;
}

void fp7_write_bin(uint8_t *bin, size_t len, const fp7_t a, int pack) {
	(void)pack;
	if (len != 7 * RLC_FP_BYTES) {
		RLC_THROW(ERR_NO_BUFFER);
		return;
	}
	for (int i = 0; i < 7; i++) {
		fp_write_bin(bin + i * RLC_FP_BYTES, RLC_FP_BYTES, a[i]);
	}
}

void fp7_mul(fp7_t c, const fp7_t a, const fp7_t b) {
	fp7_mulm_low(c, a, b);
}

void fp7_mul_art(fp7_t c, const fp7_t a) {
	fp_t t;

	fp_null(t);

	RLC_TRY {
		fp_new(t);

		/* (a_0 + ... + a_6 v^6) * v = E a_6 + a_0 v + ... + a_5 v^6. */
		fp_mul_dig(t, a[6], fp7_field_get_qnr());
		for (int i = 6; i > 0; i--) {
			fp_copy(c[i], a[i - 1]);
		}
		fp_copy(c[0], t);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp_free(t);
	}
}

void fp7_sqr(fp7_t c, const fp7_t a) {
	fp7_sqrm_low(c, a);
}

void fp7_inv(fp7_t c, const fp7_t a) {
	fp7_t t, u;

	fp7_null_all(t, u);

	RLC_TRY {
		fp7_new_all(t, u);

		/* With t = a^(p + ... + p^6) by an Itoh-Tsujii chain, the norm
		 * a * t lies in the prime field and 1/a = t / (a * t). */
		fp7_frb(t, a, 1);
		fp7_frb(u, t, 1);
		fp7_mul(t, t, u);
		fp7_frb(u, t, 2);
		fp7_mul(u, t, u);
		fp7_frb(t, t, 4);
		fp7_mul(t, t, u);
		fp7_mul(u, a, t);
		fp_inv(u[0], u[0]);
		fp7_mul_fp(c, t, u[0]);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp7_free_all(t, u);
	}
}

TMPL_FPX_INV_SIM(fp7);

TMPL_FPX_EXP(fp7);

void fp7_frb(fp7_t c, const fp7_t a, int i) {
	ctx_t *ctx = core_get();

	/* (a_j v^j)^(p^i) = a_j v^j * (E^((p - 1)/7))^(i * j), with the powers of
	 * the seventh root of unity E^((p - 1)/7) stored in the context. */
	fp_copy(c[0], a[0]);
	for (int j = 1; j < 7; j++) {
		fp_mul(c[j], a[j], ctx->fp7_p[(i * j) % 7]);
	}
}

TMPL_FPX_IS_SQR(fp7, 7);

int fp7_srt(fp7_t c, const fp7_t a) {
	fp7_t t, u, v;
	fp_t n;
	bn_t e;
	int r = 0;

	fp7_null_all(t, u, v);
	fp_null(n);
	bn_null(e);

	if (fp7_is_zero(a)) {
		fp7_zero(c);
		return 1;
	}

	RLC_TRY {
		fp7_new_all(t, u, v);
		fp_new(n);
		bn_new(e);

		/* For s = 1 + p + ... + p^6, which is odd, a^s = N(a) lies in the
		 * prime field and (a^((s + 1)/2))^2 = a * N(a), so that a^((s + 1)/2)
		 * divided by a square root of N(a) is a square root of a. The
		 * exponent is 1 + T with T = p * ((p + 1)/2) * (1 + p^2 + p^4). */
		e->used = RLC_FP_DIGS;
		dv_copy(e->dp, fp_prime_get(), RLC_FP_DIGS);
		bn_add_dig(e, e, 1);
		bn_hlv(e, e);
		fp7_frb(t, a, 1);
		fp7_exp(t, t, e);
		fp7_frb(u, t, 2);
		fp7_mul(u, u, t);
		fp7_frb(u, u, 2);
		fp7_mul(t, t, u);
		fp7_mul(t, t, a);
		/* t = a^((s + 1)/2), and the norm is t^2 / a. */
		fp7_sqr(u, t);
		fp7_inv(v, a);
		fp7_mul(u, u, v);
		r = fp_srt(n, u[0]);
		fp_inv(n, n);
		fp7_mul_fp(u, t, n);
		fp7_sqr(t, u);
		r &= (fp7_cmp(t, a) == RLC_EQ);
		fp7_copy(c, u);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp7_free_all(t, u, v);
		fp_free(n);
		bn_free(e);
	}
	return r;
}
