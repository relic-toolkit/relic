/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2010 RELIC Authors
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
 * Implementation of the Boneh-Boyen short signature protocol.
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
static int bbs_read(bn_t m, const uint8_t *msg, size_t len, int hash,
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

int cp_bbs_gen(bn_t d, g2_t q, gt_t z) {
	bn_t n;
	int result = RLC_OK;

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		/* z = e(g1, g2). */
		gt_get_gen(z);

		pc_get_ord(n);

		/* Use short scalars. */
		do {
			bn_rand(d, RLC_POS, 2 * pc_param_level());
			bn_mod(d, d, n);
		} while (bn_is_zero(d));

		/* q = d * g2. */
		g2_mul_gen(q, d);
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free(n);
	}
	return result;
}

int cp_bbs_sig(g1_t s, const uint8_t *msg, size_t len, int hash, const bn_t d) {
	bn_t m, n, r;
	int result = RLC_OK;

	bn_null(m);
	bn_null(n);
	bn_null(r);

	RLC_TRY {
		bn_new(m);
		bn_new(n);
		bn_new(r);

		pc_get_ord(n);

		/* m = H(msg), or msg itself if already hashed. */
		if (!bbs_read(m, msg, len, hash, n)) {
			RLC_THROW(ERR_NO_VALID);
		} else {
			/* m = 1/(m + d) mod n. */
			bn_add(m, m, d);
			/* Blind the secret, as inversion takes variable time. */
			bn_rand_mod(r, n);
			bn_mul(m, m, r);
			bn_mod(m, m, n);
			bn_mod_inv(m, m, n);
			bn_mul(m, m, r);
			bn_mod(m, m, n);
			/* s = 1/(m+d) * g1. */
			g1_mul_gen(s, m);
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free(m);
		bn_free(n);
		bn_free(r);
	}
	return result;
}

int cp_bbs_ver(g1_t s, const uint8_t *msg, size_t len, int hash, const g2_t q,
		const gt_t z) {
	bn_t m, n;
	g2_t g;
	gt_t e;
	int result = 0;

	bn_null(m);
	bn_null(n);
	g2_null(g);
	gt_null(e);

	/* The key at infinity would let anyone produce valid signatures. */
	if (!g1_is_valid(s) || !g2_is_valid(q)) {
		return result;
	}

	RLC_TRY {
		bn_new(m);
		bn_new(n);
		g2_new(g);
		gt_new(e);

		pc_get_ord(n);

		/* m = H(msg), or msg itself if already hashed. */
		if (bbs_read(m, msg, len, hash, n)) {
			g2_mul_gen(g, m);
			g2_add(g, g, q);
			g2_norm(g, g);

			pc_map(e, s, g);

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
		g2_free(g);
		gt_free(e);
	}
	return result;
}
