/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2019 RELIC Authors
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
 * Implementation of context-hiding linearly homomophic signature protocol.
 *
 * @ingroup cp
 */

#include "relic.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Indicates that signing keys can be ECDSA keys, which are points in G_1 and
 * need an ordinary curve over a prime field.
 */
#if EC_CUR == EC_PRIME && \
	!(FP_PRIME == 318 || (FP_PRIME == 381 && defined(EC_SUPER)))
#define CMLHS_ECDSA
#endif

/**
 * Computes the product of the hs[i][label[j]]^f[i][j] as one simultaneous
 * exponentiation.
 *
 * @param[out] c			- the result.
 * @param[in] label			- the integer labels.
 * @param[in] hs			- the hashes of the labels in G_T.
 * @param[in] f				- the coefficients of the linear functions.
 * @param[in] flen			- the number of coefficients of each function.
 * @param[in] slen			- the number of functions.
 */
static void cmlhs_exp(gt_t c, const int label[], const gt_t *hs[],
		const dig_t *f[], const size_t flen[], size_t slen) {
	size_t l, m = 0;
	gt_t *g;
	bn_t *b;

	for (size_t i = 0; i < slen; i++) {
		m += flen[i];
	}
	if (m == 0) {
		gt_set_unity(c);
		return;
	}

	g = RLC_ALLOCA(gt_t, m);
	b = RLC_ALLOCA(bn_t, m);
	if (g == NULL || b == NULL) {
		RLC_FREE(g);
		RLC_FREE(b);
		RLC_THROW(ERR_NO_MEMORY);
		return;
	}
	for (l = 0; l < m; l++) {
		gt_null(g[l]);
		bn_null(b[l]);
	}

	RLC_TRY {
		l = 0;
		for (size_t i = 0; i < slen; i++) {
			for (size_t j = 0; j < flen[i]; j++, l++) {
				gt_new(g[l]);
				bn_new(b[l]);
				gt_copy(g[l], hs[i][label[j]]);
				bn_set_dig(b[l], f[i][j]);
			}
		}
		gt_exp_sim_lot(c, (const gt_t *)g, (const bn_t *)b, m);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		for (l = 0; l < m; l++) {
			gt_free(g[l]);
			bn_free(b[l]);
		}
		RLC_FREE(g);
		RLC_FREE(b);
	}
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int cp_cmlhs_init(g1_t h) {
	int result = RLC_OK;

	RLC_TRY {
		g1_rand(h);
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	return result;
}

int cp_cmlhs_gen(bn_t x[], gt_t hs[], size_t len, uint8_t prf[], size_t plen,
		bn_t sk, g2_t pk, bn_t d, g2_t y, int bls) {
	gt_t gt, t[RLC_GT_TABLE];
	bn_t n;
	int result = RLC_OK;
#ifdef CMLHS_ECDSA
	/* An ECDSA key is a point in G_1. */
	g1_t g1;

	g1_null(g1);
#endif

	gt_null(gt);
	bn_null(n);
	for (size_t i = 0; i < RLC_GT_TABLE; i++) {
		gt_null(t[i]);
	}

	RLC_TRY {
		bn_new(n);
		for (size_t i = 0; i < RLC_GT_TABLE; i++) {
			gt_new(t[i]);
		}
#ifdef CMLHS_ECDSA
		g1_new(g1);
#endif
		gt_new(gt);

		pc_get_ord(n);
		gt_get_gen(gt);

		rand_bytes(prf, plen);

		bn_rand_mod(d, n);
		g2_mul_gen(y, d);

		/* Generate elements for n tags, with secret exponents of a fixed
		 * base, so a table pays for itself from four of them. */
		if (len > 3) {
			gt_exp_pre(t, gt, bn_bits(n));
		}
		for (size_t i = 0; i < len; i++) {
			bn_rand_mod(x[i], n);
			if (len > 3) {
				gt_exp_fix_sec(hs[i], (const gt_t *)t, x[i], bn_bits(n));
			} else {
				gt_exp_sec(hs[i], gt, x[i]);
			}
		}

		if (bls) {
			result = cp_bls_gen(sk, pk);
		} else {
#ifdef CMLHS_ECDSA
			if (cp_ecdsa_gen(sk, g1) == RLC_OK) {
				g2_set_g1(pk, g1);
			} else {
				result = RLC_ERR;
			}
#else
			/* ECDSA keys must be points in G1 over a prime field. */
			result = RLC_ERR;
#endif
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
#ifdef CMLHS_ECDSA
		g1_free(g1);
#endif
		gt_free(gt);
		bn_free(n);
		for (size_t i = 0; i < RLC_GT_TABLE; i++) {
			gt_free(t[i]);
		}
	}
	return result;
}

int cp_cmlhs_sig(g1_t sig, g2_t z, g1_t a, g1_t c, g1_t r, g2_t s,
		const bn_t msg, const char *data, int label, const bn_t x[],
		const g1_t h, const uint8_t prf[], size_t plen, const bn_t d,
		const bn_t sk, int bls) {
	bn_t k, m, n;
	g1_t t;
	uint8_t mac[RLC_MD_LEN];
	size_t len, dlen = strlen(data);
	/* Room for the point z in uncompressed form, whatever it is. */
	uint8_t *buf = RLC_ALLOCA(uint8_t,
			1 + 2 * (sizeof(z->x) / (sizeof(fp_t))) * RLC_FP_BYTES + dlen);
	int result = RLC_OK;

	bn_null(k);
	bn_null(m);
	bn_null(n);
	g1_null(t);

	RLC_TRY {
		bn_new(k);
		bn_new(m);
		bn_new(n);
		g1_new(t);

		pc_get_ord(n);
		/* Generate r and s. */
		bn_rand_mod(k, n);
		bn_rand_mod(m, n);

		/* Compute S = -g2^s, C = g1^s. */
		g2_mul_gen(s, m);
		g2_neg(s, s);
		g1_mul_gen(c, m);
		/* Compute R = g1^(r - ys). */
		bn_mul(m, d, m);
		bn_mod(m, m, n);
		bn_sub(m, k, m);
		bn_mod(m, m, n);
		g1_mul_gen(r, m);

		/* Compute A = g1^(x + r) * \prod H_j^(y * m_j). */
		bn_add(k, x[label], k);
		bn_mod(k, k, n);
		g1_mul_gen(a, k);
		bn_mul(k, d, msg);
		bn_mod(k, k, n);
		g1_mul_sec(t, h, k);
		g1_add(a, a, t);
		g1_norm(a, a);
		/* Compute z = F_K(delta), Z = g2^z, A = A^(1/z). */
		md_hmac(mac, (const uint8_t *)data, dlen, prf, plen);
		bn_read_bin(k, mac, RLC_MD_LEN);
		bn_mod(k, k, n);
		g2_mul_gen(z, k);
		/* Blind the secret, as inversion takes variable time. */
		bn_rand_mod(m, n);
		bn_mul(k, k, m);
		bn_mod(k, k, n);
		bn_mod_inv(k, k, n);
		bn_mul(k, k, m);
		bn_mod(k, k, n);
		g1_mul_sec(a, a, k);

		/* Compute C = C * sum H_j^m_j. */
		bn_mod(k, msg, n);
		g1_mul_sec(t, h, k);
		g1_add(c, c, t);
		g1_norm(c, c);

		/* Sign Z || data. */
		len = g2_size_bin(z, 0);
		g2_write_bin(buf, len, z, 0);
		memcpy(buf + len, data, dlen);
		if (bls) {
			result = cp_bls_sig(sig, buf, len + dlen, sk);
		} else {
#ifdef CMLHS_ECDSA
			result = cp_ecdsa_sig(m, n, buf, len + dlen, 0, sk);
			fp_prime_conv(sig->x, m);
			fp_prime_conv(sig->y, n);
			fp_set_dig(sig->z, 1);
#else
			/* ECDSA keys must be points in G1 over a prime field. */
			result = RLC_ERR;
#endif
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		/* Erase the output of the PRF, which gives the secret exponent z. */
		util_zero(mac, sizeof(mac));
		bn_free(k);
		bn_free(m);
		bn_free(n);
		g1_free(t);
		RLC_FREE(buf);
	}
	return result;
}

int cp_cmlhs_fun(g1_t a, g1_t c, const g1_t as[], const g1_t cs[],
		const dig_t f[], size_t len) {
	int result = RLC_OK;

	g1_mul_sim_dig(a, as, f, len);
	g1_mul_sim_dig(c, cs, f, len);

	return result;
}

int cp_cmlhs_evl(g1_t r, g2_t s, const g1_t rs[], const g2_t ss[],
		const dig_t f[], size_t len) {
	int result = RLC_OK;

	g1_mul_sim_dig(r, rs, f, len);
	g2_mul_sim_dig(s, ss, f, len);

	return result;
}

int cp_cmlhs_ver(const g1_t r, const g2_t s, const g1_t *sig, const g2_t *z,
		const g1_t *a, const g1_t *c, const bn_t m, const char *data,
		const g1_t h, const int *label, const gt_t *hs[], const dig_t *f[],
		const size_t *flen, const g2_t *y, const g2_t *pk, size_t slen,
		int bls) {
	g1_t g1, p[1];
	g2_t q[1];
	gt_t e, u, v;
	bn_t k, n;
	size_t len, dlen = strlen(data);
	/* Room for any point z[i] in uncompressed form, whatever s is. */
	uint8_t *buf = RLC_ALLOCA(uint8_t,
			1 + 2 * (sizeof(s->x) / (sizeof(fp_t))) * RLC_FP_BYTES + dlen);
	int ok, result = 0;

	g1_null(g1);
	g1_null(p[0]);
	g2_null(q[0]);
	gt_null(e);
	gt_null(u);
	gt_null(v);
	bn_null(k);
	bn_null(n);

	RLC_TRY {
		g1_new(g1);
		g1_new(p[0]);
		g2_new(q[0]);
		gt_new(e);
		gt_new(u);
		gt_new(v);
		bn_new(k);
		bn_new(n);

		/* Torsion added to these elements would not change the pairings,
		 * a result outside [0, n) would verify as its residue, and with y[i]
		 * at infinity, anyone could change c[i] and the result together. With
		 * h at infinity, any result would verify. */
		pc_get_ord(n);
		ok = g1_is_valid(r) && g2_is_valid(s) && g1_is_valid(h) &&
				bn_sign(m) == RLC_POS && bn_cmp(m, n) == RLC_LT;
		for (size_t i = 0; ok && i < slen; i++) {
			ok = g1_is_valid(a[i]) && g1_is_valid(c[i]) && g2_is_valid(y[i]);
		}
		for (size_t i = 0; ok && i < slen; i++) {
			len = g2_size_bin(z[i], 0);
			g2_write_bin(buf, len, z[i], 0);
			memcpy(buf + len, data, dlen);
			if (bls) {
				ok = cp_bls_ver(sig[i], buf, len + dlen, pk[i]);
			} else {
#ifdef CMLHS_ECDSA
				fp_prime_back(k, sig[i]->x);
				fp_prime_back(n, sig[i]->y);
				g1_set_g2(g1, pk[i]);
				ok = cp_ecdsa_ver(k, n, buf, len + dlen, 0, g1);
#else
				/* ECDSA keys must be points in G1 over a prime field. */
				ok = 0;
#endif
			}
		}

		if (ok) {
			pc_map_sim(e, a, z, slen);
			pc_map_sim_gen(u, c, y, slen, r);

			cmlhs_exp(v, label, hs, f, flen, slen);
			gt_mul(u, u, v);
			ok = (gt_cmp(e, u) == RLC_EQ);
		}

		if (ok) {
			/* Check that e(G_1, s) * e(sum c_i - m * h, G_2) = 1. */
			g1_get_gen(p[0]);
			g2_copy(q[0], s);
			g1_mul(g1, h, m);
			g1_neg(g1, g1);
			for (size_t i = 0; i < slen; i++) {
				g1_add(g1, g1, c[i]);
			}
			g1_norm(g1, g1);
			pc_map_sim_gen(e, p, q, 1, g1);
			ok = gt_is_unity(e);
		}

		result = ok;
	}
	RLC_CATCH_ANY {
		result = 0;
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		g1_free(g1);
		g1_free(p[0]);
		g2_free(q[0]);
		gt_free(e);
		gt_free(u);
		gt_free(v);
		bn_free(k);
		bn_free(n);
		RLC_FREE(buf);
	}
	return result;
}

void cp_cmlhs_off(gt_t vk, const int label[], const gt_t *hs[],
		const dig_t *f[], const size_t flen[], size_t slen) {
	cmlhs_exp(vk, label, hs, f, flen, slen);
}

int cp_cmlhs_onv(const g1_t r, const g2_t s, const g1_t sig[], const g2_t z[],
		const g1_t a[], const g1_t c[], const bn_t msg, const char *data,
		const g1_t h, const gt_t vk, const g2_t y[], const g2_t pk[],
		size_t slen, int bls) {
	g1_t g1, p[1];
	g2_t q[1];
	gt_t e, u;
	bn_t k, n;
	size_t len, dlen = strlen(data);
	/* Room for any point z[i] in uncompressed form, whatever s is. */
	uint8_t *buf = RLC_ALLOCA(uint8_t,
			1 + 2 * (sizeof(s->x) / (sizeof(fp_t))) * RLC_FP_BYTES + dlen);
	int ok, result = 0;

	g1_null(g1);
	g1_null(p[0]);
	g2_null(q[0]);
	gt_null(e);
	gt_null(u);
	bn_null(k);
	bn_null(n);

	RLC_TRY {
		g1_new(g1);
		g1_new(p[0]);
		g2_new(q[0]);
		gt_new(e);
		gt_new(u);
		bn_new(k);
		bn_new(n);

		/* Torsion added to these elements would not change the pairings,
		 * a result outside [0, n) would verify as its residue, and with y[i]
		 * at infinity, anyone could change c[i] and the result together. With
		 * h at infinity, any result would verify. */
		pc_get_ord(n);
		ok = g1_is_valid(r) && g2_is_valid(s) && g1_is_valid(h) &&
				bn_sign(msg) == RLC_POS && bn_cmp(msg, n) == RLC_LT;
		for (size_t i = 0; ok && i < slen; i++) {
			ok = g1_is_valid(a[i]) && g1_is_valid(c[i]) && g2_is_valid(y[i]);
		}
		for (size_t i = 0; ok && i < slen; i++) {
			len = g2_size_bin(z[i], 0);
			g2_write_bin(buf, len, z[i], 0);
			memcpy(buf + len, data, dlen);
			if (bls) {
				ok = cp_bls_ver(sig[i], buf, len + dlen, pk[i]);
			} else {
#ifdef CMLHS_ECDSA
				fp_prime_back(k, sig[i]->x);
				fp_prime_back(n, sig[i]->y);
				g1_set_g2(g1, pk[i]);
				ok = cp_ecdsa_ver(k, n, buf, len + dlen, 0, g1);
#else
				/* ECDSA keys must be points in G1 over a prime field. */
				ok = 0;
#endif
			}
		}

		if (ok) {
			pc_map_sim(e, a, z, slen);
			pc_map_sim_gen(u, c, y, slen, r);
			gt_mul(u, u, vk);
			ok = (gt_cmp(e, u) == RLC_EQ);
		}

		if (ok) {
			/* Check that e(G_1, s) * e(sum c_i - m * h, G_2) = 1. */
			g1_get_gen(p[0]);
			g2_copy(q[0], s);
			g1_mul(g1, h, msg);
			g1_neg(g1, g1);
			for (size_t i = 0; i < slen; i++) {
				g1_add(g1, g1, c[i]);
			}
			g1_norm(g1, g1);
			pc_map_sim_gen(e, p, q, 1, g1);
			ok = gt_is_unity(e);
		}

		result = ok;
	} RLC_CATCH_ANY {
		result = 0;
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		g1_free(g1);
		g1_free(p[0]);
		g2_free(q[0]);
		gt_free(e);
		gt_free(u);
		bn_free(k);
		bn_free(n);
		RLC_FREE(buf);
	}
	return result;
}
