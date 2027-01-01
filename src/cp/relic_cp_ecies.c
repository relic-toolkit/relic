/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2013 RELIC Authors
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
 * Implementation of the ECIES cryptosystem.
 *
 * @ingroup cp
 */

#include "relic.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int cp_ecies_gen(bn_t d, ec_t q) {
	bn_t n;
	int result = RLC_OK;

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		ec_curve_get_ord(n);
		bn_rand_mod(d, n);
		ec_mul_gen(q, d);
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free(n);
	}

	return result;
}

int cp_ecies_enc(ec_t r, uint8_t *out, size_t *out_len, const uint8_t *in,
		size_t in_len, const ec_t q) {
	bn_t k, n, x;
	ec_t p;
	size_t l;
	/* AES takes keys of 16, 24 or 32 bytes, at least the security level. */
	int result = RLC_OK, size = (ec_param_level() <= 128 ? 16 :
			(ec_param_level() <= 192 ? 24 : 32));
	uint8_t _x[RLC_FC_BYTES + 1], iv[RLC_BC_LEN] = { 0 };
	uint8_t key[2 * 8 * (RLC_FC_BYTES + 1)];

	/* An invalid key, such as infinity, would not hide the message. */
	if (!ec_is_valid(q)) {
		return RLC_ERR;
	}

	bn_null(k);
	bn_null(n);
	bn_null(x);
	ec_null(p);

	RLC_TRY {
		bn_new(k);
		bn_new(n);
		bn_new(x);
		ec_new(p);

		ec_curve_get_ord(n);
		bn_rand_mod(k, n);

		ec_mul_gen(r, k);
		ec_mul_sec(p, q, k);
		ec_get_x(x, p);
		l = bn_size_bin(x);
		if (bn_bits(x) % 8 == 0) {
			/* Compatibility with BouncyCastle. */
			l = l + 1;
		}
		bn_write_bin(_x, l, x);
		md_kdf(key, 2 * size, _x, l);
		l = *out_len;
		if (bc_aes_cbc_enc(out, out_len, in, in_len, key, size, iv)
				!= RLC_OK || (*out_len + RLC_MD_LEN) > l) {
			result = RLC_ERR;
		} else {
			md_hmac(out + *out_len, out, *out_len, key + size, size);
			*out_len += RLC_MD_LEN;
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		/* Erase the shared secret and the keys derived from it. */
		util_zero(_x, sizeof(_x));
		util_zero(key, sizeof(key));
		util_zero(k->dp, k->alloc * sizeof(dig_t));
		util_zero(x->dp, x->alloc * sizeof(dig_t));
		util_zero(p, sizeof(*p));
		bn_free(k);
		bn_free(n);
		bn_free(x);
		ec_free(p);
	}

	return result;
}

int cp_ecies_dec(uint8_t *out, size_t *out_len, const ec_t r, const uint8_t *in,
		size_t in_len, const bn_t d) {
	ec_t p;
	bn_t x;

	/* AES takes keys of 16, 24 or 32 bytes, at least the security level. */
	int l, result = RLC_OK, size = (ec_param_level() <= 128 ? 16 :
			(ec_param_level() <= 192 ? 24 : 32));
	uint8_t _x[RLC_FC_BYTES + 1], h[RLC_MD_LEN], iv[RLC_BC_LEN] = { 0 };
	uint8_t key[2 * 8 * (RLC_FC_BYTES + 1)];

	/* The ephemeral key must be a valid point of prime order, or
	 * invalid-curve and small-subgroup points could leak the private key. */
	if (in_len < RLC_MD_LEN || !ec_is_valid(r)) {
		return RLC_ERR;
	}

	bn_null(x);
	ec_null(p);

	RLC_TRY {
		bn_new(x);
		ec_new(p);

		ec_curve_get_ord(x);
		if (bn_sign(d) == RLC_NEG || bn_is_zero(d) || bn_cmp(d, x) != RLC_LT) {
			/* The private key must be in [1, n - 1]. */
			result = RLC_ERR;
		} else {
			ec_mul_sec(p, r, d);
			ec_get_x(x, p);
			l = bn_size_bin(x);
			if (bn_bits(x) % 8 == 0) {
				/* Compatibility with BouncyCastle. */
				l = l + 1;
			}
			bn_write_bin(_x, l, x);
			md_kdf(key, 2 * size, _x, l);
			md_hmac(h, in, in_len - RLC_MD_LEN, key + size, size);
			if (util_cmp_sec(h, in + in_len - RLC_MD_LEN, RLC_MD_LEN)) {
				result = RLC_ERR;
			} else {
				if (bc_aes_cbc_dec(out, out_len, in, in_len - RLC_MD_LEN,
							key, size, iv) != RLC_OK) {
					result = RLC_ERR;
				}
			}
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		/* Erase the shared secret and the keys derived from it. */
		util_zero(_x, sizeof(_x));
		util_zero(key, sizeof(key));
		util_zero(x->dp, x->alloc * sizeof(dig_t));
		util_zero(p, sizeof(*p));
		bn_free(x);
		ec_free(p);
	}

	return result;
}
