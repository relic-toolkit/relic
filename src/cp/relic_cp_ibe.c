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
 * Implementation of the Boneh-Franklin indentity-based encryption.
 *
 * @ingroup cp
 */

#include "relic.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int cp_ibe_gen(bn_t master, g1_t pub) {
	bn_t n;
	int result = RLC_OK;

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		pc_get_ord(n);
		bn_rand_mod(master, n);

		/* K_pub = sG. */
		g1_mul_gen(pub, master);
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free(n);
	}
	return result;
}

int cp_ibe_gen_prv(g2_t prv, const char *id, const bn_t master) {
	g2_map(prv, (uint8_t *)id, strlen(id));
	g2_mul_sec(prv, prv, master);
	return RLC_OK;
}

int cp_ibe_enc(uint8_t *out, size_t *out_len, const uint8_t *in, size_t in_len,
		const char *id, const g1_t pub) {
	int result = RLC_OK;
	size_t l;
	uint8_t *buf, h[RLC_MD_LEN];
	bn_t n;
	bn_t r;
	g1_t p;
	g2_t q;
	gt_t e;

	bn_null(n);
	bn_null(r);
	g1_null(p);
	g2_null(q);
	gt_null(e);

	if (pub == NULL || in_len <= 0 || in_len > RLC_MD_LEN ||
			!g1_is_valid(pub)) {
		return RLC_ERR;
	}

	l = RLC_G1_BYTES;
	if (*out_len < (in_len + l)) {
		return RLC_ERR;
	}

	/* Room for an element of G_T in uncompressed form. */
	buf = RLC_ALLOCA(uint8_t, RLC_GT_EMBED * RLC_FP_BYTES);

	RLC_TRY {
		bn_new(n);
		bn_new(r);
		g1_new(p);
		g2_new(q);
		gt_new(e);

		l = gt_size_bin(e, 0);
		pc_get_ord(n);

		/* q = H_1(ID). */
		g2_map(q, (uint8_t *)id, strlen(id));

		/* e = e(K_pub, q)^r = e([r]K_pub, q), as a multiplication in G_1
		 * costs less than an exponentiation in G_T. */
		bn_rand_mod(r, n);
		g1_mul_sec(p, pub, r);
		pc_map(e, p, q);

		/* h = H_2(e). */
		gt_write_bin(buf, l, e, 0);
		md_map(h, buf, l);

		/* P = [k]G. */
		g1_mul_gen(p, r);
		g1_write_bin(out, *out_len, p, 0);

		for (l = 0; l < RLC_MIN(in_len, RLC_MD_LEN); l++) {
			out[l + RLC_G1_BYTES] = in[l] ^ h[l];
		}

		*out_len = in_len + RLC_G1_BYTES;
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		/* Erase the scalar, the pairing value and the mask they give. */
		util_zero(buf, RLC_GT_EMBED * RLC_FP_BYTES);
		util_zero(h, sizeof(h));
		util_zero(r->dp, r->alloc * sizeof(dig_t));
		for (size_t i = 0; i < RLC_GT_EMBED; i++) {
			util_zero(((fp_t *)&e)[i], RLC_FP_DIGS * sizeof(dig_t));
		}
		bn_free(n);
		bn_free(r);
		g1_free(p);
		g2_free(q);
		gt_free(e);
		RLC_FREE(buf);
	}
	return result;
}

int cp_ibe_dec(uint8_t *out, size_t *out_len, const uint8_t *in, size_t in_len,
		const g2_t prv) {
	int result = RLC_OK;
	size_t l;
	uint8_t *buf, h[RLC_MD_LEN];
	g1_t p;
	gt_t e;

	g1_null(p);
	gt_null(e);

	l = RLC_G1_BYTES;
	if (prv == NULL || in_len <= l || in_len > (RLC_MD_LEN + l)) {
		return RLC_ERR;
	}

	if (*out_len < (in_len - l)) {
		return RLC_ERR;
	}

	/* Room for an element of G_T in uncompressed form. */
	buf = RLC_ALLOCA(uint8_t, RLC_GT_EMBED * RLC_FP_BYTES);

	RLC_TRY {
		g1_new(p);
		gt_new(e);

		if (g1_read_bin(p, in, l) != RLC_OK || g1_is_infty(p)) {
			result = RLC_ERR;
		} else {
			pc_map(e, p, prv);

			l = gt_size_bin(e, 0);
			gt_write_bin(buf, l, e, 0);
			md_map(h, buf, l);

			in_len -= RLC_G1_BYTES;
			for (l = 0; l < RLC_MIN(in_len, RLC_MD_LEN); l++) {
				out[l] = in[l + RLC_G1_BYTES] ^ h[l];
			}

			*out_len = in_len;
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		/* Erase the pairing value and the mask derived from it. */
		util_zero(buf, RLC_GT_EMBED * RLC_FP_BYTES);
		util_zero(h, sizeof(h));
		for (size_t i = 0; i < RLC_GT_EMBED; i++) {
			util_zero(((fp_t *)&e)[i], RLC_FP_DIGS * sizeof(dig_t));
		}
		g1_free(p);
		gt_free(e);
		RLC_FREE(buf);
	}

	return result;
}
