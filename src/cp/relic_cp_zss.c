/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2015 RELIC Authors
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
 * Implementation of the Zhang-Safavi-Naini-Susilo short signature protocol.
 *
 * @ingroup cp
 */

#include "relic.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Reads a message as an integer modulo n. A message that is not hashed must be
 * an integer smaller than n, not longer than n, so that each integer has a
 * single encoding.
 *
 * @param[out] m			- the integer, or zero if the message is rejected.
 * @param[in] msg			- the message.
 * @param[in] len			- the message length in bytes.
 * @param[in] hash			- the flag to indicate the message format.
 * @param[in] n				- the modulus.
 * @return 1 if the message is accepted, 0 otherwise.
 */
static int zss_read(bn_t m, const uint8_t *msg, size_t len, int hash,
		const bn_t n) {
	uint8_t h[RLC_MD_LEN];

	bn_zero(m);
	if (!hash) {
		md_map(h, msg, len);
		bn_read_bin(m, h, RLC_MD_LEN);
		bn_mod(m, m, n);
		return 1;
	}
	if (len > bn_size_bin(n)) {
		return 0;
	}
	bn_read_bin(m, msg, len);
	if (bn_cmp(m, n) != RLC_LT) {
		bn_zero(m);
		return 0;
	}
	return 1;
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int cp_zss_gen(bn_t d, g1_t q, gt_t z) {
	bn_t n;
	int result = RLC_OK;

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		/* z = e(g1, g2). */
		gt_get_gen(z);

		pc_get_ord(n);

		bn_rand_mod(d, n);
		g1_mul_gen(q, d);
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free(n);
	}
	return result;
}

int cp_zss_sig(g2_t s, const uint8_t *msg, size_t len, int hash, const bn_t d) {
	bn_t m, n, r, t;
	int result = RLC_OK;

	bn_null(m);
	bn_null(n);
	bn_null(r);
	bn_null(t);

	RLC_TRY {
		bn_new(m);
		bn_new(n);
		bn_new(r);
		bn_new(t);

		pc_get_ord(n);

		/* m = H(msg), or msg itself if already hashed. */
		if (!zss_read(m, msg, len, hash, n)) {
			RLC_THROW(ERR_NO_VALID);
		} else {
			/* Compute (H(m) + d) and invert. */
			bn_add(t, m, d);
			/* Blind the secret, as inversion takes variable time. */
			bn_rand_mod(r, n);
			bn_mul(t, t, r);
			bn_mod(t, t, n);
			bn_mod_inv(t, t, n);
			bn_mul(t, t, r);
			bn_mod(t, t, n);

			/* Compute the signature. */
			g2_mul_gen(s, t);
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free(m);
		bn_free(n);
		bn_free(r);
		bn_free(t);
	}
	return result;
}

int cp_zss_ver(const g2_t s, const uint8_t *msg, size_t len, int hash,
		const g1_t q, const gt_t z) {
	bn_t m, n;
	g1_t g;
	gt_t e;
	int result = 0;

	bn_null(m);
	bn_null(n);
	g1_null(g);
	gt_null(e);

	/* The key at infinity would let anyone produce valid signatures. */
	if (!g2_is_valid(s) || !g1_is_valid(q)) {
		return result;
	}

	RLC_TRY {
		bn_new(m);
		bn_new(n);
		g1_new(g);
		gt_new(e);

		pc_get_ord(n);

		/* m = H(msg), or msg itself if already hashed. */
		if (zss_read(m, msg, len, hash, n)) {
			g1_mul_gen(g, m);
			g1_add(g, g, q);
			g1_norm(g, g);

			pc_map(e, g, s);

			if (gt_cmp(e, z) == RLC_EQ) {
				result = 1;
			}
		}
	}
	RLC_CATCH_ANY {
		result = 0;
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(m);
		bn_free(n);
		g1_free(g);
		gt_free(e);
	}
	return result;
}
