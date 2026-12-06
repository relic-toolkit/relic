/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2020 RELIC Authors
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
 * Implementation of exponentiation in pairing groups.
 *
 * @ingroup pc
 */

#include "relic_pc.h"
#include "relic_core.h"
#include "relic_bn_low.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

#if FP_PRIME <= 1536

/**
 * Apply Frobenius endomorphism in different pairing-friendly curve families.
 *
 * @param[in] c			- the result.
 * @param[in] a			- the extension field element to exponentiate.
 */
static void gt_psi(gt_t c, const gt_t a) {
	gt_t b;

	gt_null(b);

	RLC_TRY {
		gt_new(b);

		switch (ep_curve_is_pairf()) {
			case EP_K16:
				/* u = (2*p^5 - p) mod r */
				gt_frb(b, a, 1);
				gt_frb(c, b, 4);
				gt_sqr(c, c);
				gt_inv(b, b);
				gt_mul(c, c, b);
				break;
			case EP_AFG16:
				/* u = -p^5 mod r */
				gt_frb(c, a, 5);
				gt_inv(c, c);
				break;
			case EP_SG18:
				/* -3*u = (2*p^2 - p^5) mod r */
				gt_frb(b, a, 5);
				gt_inv(b, b);
				gt_frb(c, a, 2);
				gt_sqr(c, c);
				gt_mul(c, c, b);
				break;
			case EP_K18:
				/* For KSS18, we have that x = p^4 - 3*p = (p^3 - 3)p mod n. */
				gt_sqr(b, a);
				gt_mul(b, b, a);
				gt_frb(c, a, 3);
				gt_inv(b, b);
				gt_mul(c, c, b);
				gt_frb(c, c, 1);
				break;
			case EP_SG54:
				/* 3*u^2 = p^11 mod r. */
				gt_frb(c, a, 11);
				break;
			case EP_FM18:
				/* For FM18, we have that u = (p^4-p) mod r. */
				gt_frb(b, a, 3);
				gt_inv(b, b);
				gt_mul(c, a, b);
				gt_frb(c, c, 1);
				gt_inv(c, c);
				break;
			default:
				gt_frb(c, a, 1);
				break;
		}	
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		gt_free(b);
	}
}

#endif

/**
 * Size of the tables of odd powers in the window methods.
 */
#define GT_EXP_TAB			(1 << (RLC_WIDTH - 2))

/**
 * Number of tables of the signed comb that exponentiates a fixed element of
 * G_T, each of 2^(RLC_DEPTH - 1) elements, for RLC_GT_TABLE elements in all.
 */
#define GT_FIX_TABS			2

/**
 * Recodes an odd integer of at most d * RLC_DEPTH - 1 bits for a signed comb
 * of RLC_DEPTH teeth and d columns (the modified LSB-set representation), in
 * constant time: column j has the sign s_j (1 if negative) and the index x_j
 * of RLC_DEPTH - 1 bits, the other digits of the column being 0 or s_j.
 *
 * @param[out] s			- the signs of the columns.
 * @param[out] x			- the indices of the columns.
 * @param[in] k				- the odd integer.
 * @param[in] d				- the number of columns.
 */
static void gt_rec_cmb(uint8_t *s, uint8_t *x, const bn_t k, size_t d) {
	size_t n = RLC_CEIL(d * RLC_DEPTH + 1, RLC_DIG);
	dig_t c, *t = RLC_ALLOCA(dig_t, n);

	if (t == NULL) {
		RLC_THROW(ERR_NO_MEMORY);
		return;
	}

	bn_write_raw(t, n, k);
	/* The first row is all ones in absolute value: the bit above each digit
	 * gives its sign, with the top digit positive. */
	bn_rsh1_low(t, t, n);
	for (size_t j = 0; j < d - 1; j++) {
		s[j] = 1 - (t[0] & 1);
		bn_rsh1_low(t, t, n);
	}
	s[d - 1] = 0;
	for (size_t j = 0; j < d; j++) {
		x[j] = 0;
	}
	/* Each other digit is 0 or the sign of its column, and a negative one
	 * borrows from the rest, as floor(k / 2) + 1. */
	for (size_t m = 1; m < RLC_DEPTH; m++) {
		for (size_t j = 0; j < d; j++) {
			c = t[0] & 1;
			x[j] |= c << (m - 1);
			bn_rsh1_low(t, t, n);
			c &= s[j];
			for (size_t i = 0; i < n; i++) {
				t[i] += c;
				c = (t[i] < c);
			}
		}
	}
	RLC_FREE(t);
}

/**
 * Exponentiates a fixed element from G_T by an integer of at most l bits with
 * the signed comb of gt_exp_pre(), in constant time if sec is set.
 *
 * @param[out] c			- the result.
 * @param[in] t				- the precomputation table.
 * @param[in] b				- the integer exponent.
 * @param[in] l				- the length given to gt_exp_pre() in bits.
 * @param[in] sec			- the flag for constant time.
 */
static void gt_exp_cmb(gt_t c, const gt_t *t, const bn_t b, size_t l,
		int sec) {
	size_t e = RLC_CEIL(l + 1, RLC_DEPTH * GT_FIX_TABS), d = e * GT_FIX_TABS;
	size_t h = 1 << (RLC_DEPTH - 1), j;
	uint8_t *s = RLC_ALLOCA(uint8_t, d), *x = RLC_ALLOCA(uint8_t, d), ev, ng;
	gt_t u, q;
	bn_t k;

	if (s == NULL || x == NULL) {
		RLC_FREE(s);
		RLC_FREE(x);
		RLC_THROW(ERR_NO_MEMORY);
		return;
	}

	gt_null(u);
	gt_null(q);
	bn_null(k);

	RLC_TRY {
		gt_new(u);
		gt_new(q);
		bn_new(k);

		/* An even exponent is made odd by adding one, corrected at the end
		 * by the inverse of the base, which is the first entry. */
		bn_abs(k, b);
		ng = (bn_sign(b) == RLC_NEG);
		ev = bn_is_even(k);
		k->dp[0] |= ev;
		gt_rec_cmb(s, x, k, d);

		/* Column q * e + i of table q, one squaring per i. */
		for (int i = (int)e - 1; i >= 0; i--) {
			if (i != (int)e - 1) {
				gt_sqr(c, c);
			}
			for (size_t r = 0; r < GT_FIX_TABS; r++) {
				j = r * e + i;
				if (sec) {
					for (size_t m = 0; m < h; m++) {
						gt_copy_sec(u, t[r * h + m], m == x[j]);
					}
					gt_inv(q, u);
					gt_copy_sec(u, q, s[j]);
				} else {
					gt_copy(u, t[r * h + x[j]]);
					if (s[j]) {
						gt_inv(u, u);
					}
				}
				if (i == (int)e - 1 && r == 0) {
					gt_copy(c, u);
				} else {
					gt_mul(c, c, u);
				}
			}
		}

		gt_inv(q, t[0]);
		if (sec) {
			gt_set_unity(u);
			gt_copy_sec(u, q, ev);
			gt_mul(c, c, u);
			gt_inv(q, c);
			gt_copy_sec(c, q, ng);
		} else {
			if (ev) {
				gt_mul(c, c, q);
			}
			if (ng) {
				gt_inv(c, c);
			}
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		gt_free(u);
		gt_free(q);
		bn_free(k);
		RLC_FREE(s);
		RLC_FREE(x);
	}
}

#if FP_PRIME < 1536 && FP_PRIME != 544

/**
 * Exponentiates elements from G_T simultaneously, decomposing the exponents
 * with the Frobenius endomorphism and interleaving w-NAF recodings, so that
 * all of them share the same chain of squarings.
 *
 * @param[out] e			- the result.
 * @param[in] a				- the elements to exponentiate.
 * @param[in] b				- the exponents.
 * @param[in] m				- the number of elements.
 * @param[in] f				- the maximum Frobenius power.
 */
static void gt_exp_gls_naf(gt_t e, const gt_t *a, const bn_t *b, size_t m,
		size_t f) {
	size_t l, w = RLC_WIDTH;
	int zero = 1;
	int8_t *naf  = RLC_ALLOCA(int8_t, m * f * (RLC_FP_BITS + 1));
	int8_t n0, *s = RLC_ALLOCA(int8_t, m * f);
	int one = 1;
	gt_t q, *t = RLC_ALLOCA(gt_t, m * f * GT_EXP_TAB);
	bn_t n, u, *_b = RLC_ALLOCA(bn_t, m * f);
	size_t *_l = RLC_ALLOCA(size_t, m * f);

	for (size_t k = 0; k < m; k++) {
		zero &= bn_is_zero(b[k]);
	}
	if (zero) {
		RLC_FREE(naf);
		RLC_FREE(s);
		RLC_FREE(t);
		RLC_FREE(_b);
		RLC_FREE(_l);
		return gt_set_unity(e);
	}

	bn_null(n);
	bn_null(u);
	gt_null(q);

	for (size_t i = 0; i < m * f; i++) {
		bn_null(_b[i]);
	}
	for (size_t i = 0; i < m * f * GT_EXP_TAB; i++) {
		gt_null(t[i]);
	}

	RLC_TRY {
		bn_new(n);
		bn_new(u);
		gt_new(q);
		for (size_t i = 0; i < m * f; i++) {
			bn_new(_b[i]);
			for (size_t j = 0; j < GT_EXP_TAB; j++) {
				gt_new(t[i * GT_EXP_TAB + j]);
			}
		}

		ep_curve_frbase(u);
		gt_get_ord(n);
		for (size_t k = 0; k < m; k++) {
			bn_abs(_b[k * f], b[k]);
			bn_mod(_b[k * f], _b[k * f], n);
			if (bn_sign(b[k]) == RLC_NEG) {
				bn_neg(_b[k * f], _b[k * f]);
			}
			bn_rec_frb(_b + k * f, f, _b[k * f], u, n, ep_curve_get_rec(),
					ep_curve_is_pairf() == EP_BN);
		}

		l = 0;
		for (size_t i = 0; i < m * f; i++) {
			l = RLC_MAX(l, bn_bits(_b[i]));
		}
		/* Short subscalars amortize a table only when they are long enough,
		 * as measured on BLS12, BLS24 and BLS48 curves. */
		if (l < bn_bits(u) / 2) {
			w = RLC_MIN(2 + (l >= 12) + (l >= 20), RLC_WIDTH);
		}

		l = 0;
		for (size_t i = 0; i < m * f; i++) {
			s[i] = bn_sign(_b[i]);
			_l[i] = RLC_FP_BITS + 1;
			bn_rec_naf(naf + i * (RLC_FP_BITS + 1), &_l[i], _b[i], w);
			l = RLC_MAX(l, _l[i]);
		}

		/* Build a table of odd powers for each of the m * f subexponents. */
		for (size_t k = 0; k < m; k++) {
			gt_t *_t = t + k * f * GT_EXP_TAB;
			int8_t *_s = s + k * f;

			if (ep_curve_is_pairf() == EP_K16 ||
					ep_curve_is_pairf() == EP_AFG16 || ep_curve_embed() == 18) {
				/* The endomorphism is expensive, so apply it once per table. */
				gt_copy(_t[0], a[k]);
				for (size_t i = 1; i < f; i++) {
					gt_psi(_t[i * GT_EXP_TAB], _t[(i - 1) * GT_EXP_TAB]);
				}
				for (size_t i = 0; i < f; i++) {
					gt_copy(q, _t[i * GT_EXP_TAB]);
					if (_s[i] == RLC_NEG) {
						gt_inv(q, _t[i * GT_EXP_TAB]);
					}
					if (w > 2) {
						gt_sqr(_t[i * GT_EXP_TAB], q);
						gt_mul(_t[i * GT_EXP_TAB + 1], _t[i * GT_EXP_TAB], q);
						for (size_t j = 2; j < GT_EXP_TAB; j++) {
							gt_mul(_t[i * GT_EXP_TAB + j],
									_t[i * GT_EXP_TAB + j - 1],
									_t[i * GT_EXP_TAB]);
						}
					}
					gt_copy(_t[i * GT_EXP_TAB], q);
				}
			} else {
				gt_copy(q, a[k]);
				if (_s[0] == RLC_NEG) {
					gt_inv(q, q);
				}
				if (w > 2) {
					gt_sqr(_t[0], q);
					gt_mul(_t[1], _t[0], q);
					for (size_t j = 2; j < GT_EXP_TAB; j++) {
						gt_mul(_t[j], _t[j - 1], _t[0]);
					}
				}
				gt_copy(_t[0], q);
				for (size_t i = 1; i < f; i++) {
					for (size_t j = 0; j < ((size_t)1 << (w - 2)); j++) {
						gt_psi(_t[i * GT_EXP_TAB + j],
								_t[(i - 1) * GT_EXP_TAB + j]);
						if (_s[i] != _s[i - 1]) {
							gt_inv(_t[i * GT_EXP_TAB + j],
									_t[i * GT_EXP_TAB + j]);
						}
					}
				}
			}
		}

		/* The accumulator is copied, not squared or multiplied, while it is
		 * still the identity. */
		gt_set_unity(e);
		for (int j = l - 1; j >= 0; j--) {
			if (!one) {
				gt_sqr(e, e);
			}

			for (size_t i = 0; i < m * f; i++) {
				n0 = naf[i * (RLC_FP_BITS + 1) + j];
				if (n0 > 0) {
					if (one) {
						gt_copy(e, t[i * GT_EXP_TAB + n0 / 2]);
					} else {
						gt_mul(e, e, t[i * GT_EXP_TAB + n0 / 2]);
					}
					one = 0;
				}
				if (n0 < 0) {
					if (one) {
						gt_inv(e, t[i * GT_EXP_TAB - n0 / 2]);
					} else {
						gt_inv(q, t[i * GT_EXP_TAB - n0 / 2]);
						gt_mul(e, e, q);
					}
					one = 0;
				}
			}
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(n);
		bn_free(u);
		gt_free(q);
		for (size_t i = 0; i < m * f; i++) {
			bn_free(_b[i]);
			for (size_t j = 0; j < GT_EXP_TAB; j++) {
				gt_free(t[i * GT_EXP_TAB + j]);
			}
		}
		RLC_FREE(naf);
		RLC_FREE(s);
		RLC_FREE(t);
		RLC_FREE(_b);
		RLC_FREE(_l);
	}
}

/**
 * Exponentiates an element from G_T using the variable-time GLS-SAC method.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the element to exponentiate.
 * @param[in] b				- the exponent.
 * @param[in] f				- the maximum Frobenius power.
 */
static void gt_exp_gls_sac(gt_t c, const gt_t a, const bn_t b, size_t d,
		size_t f) {
	size_t l, s = (1 << (f / d - 1));
	bn_t n, *_b = RLC_ALLOCA(bn_t, f), u;
	int8_t col, *e = RLC_ALLOCA(int8_t, d);
	int8_t *sac = RLC_ALLOCA(int8_t, d * f * RLC_FP_BITS);
	gt_t *q = RLC_ALLOCA(gt_t, f), *t = RLC_ALLOCA(gt_t, d * s);

	bn_null(n);
	bn_null(u);

	for (size_t i = 0; i < f; i++) {
		bn_null(_b[i]);
		gt_null(q[i]);
	}
	for (size_t i = 0; i < d * s; i++) {
		gt_null(t[i]);
	}

	RLC_TRY {
		bn_new(n);
		bn_new(u);
		for (size_t i = 0; i < f; i++) {
			bn_new(_b[i]);
			gt_new(q[i]);
		}
		for (size_t i = 0; i < d; i++) {
			for (size_t j = 0; j < s; j++) {
				gt_new(t[i * s + j]);
			}
		}

		ep_curve_frbase(u);
		gt_get_ord(n);
		bn_mod(_b[0], b, n);
		bn_rec_frb(_b, f, _b[0], u, n, ep_curve_get_rec(),
				ep_curve_is_pairf() == EP_BN);

		gt_copy(q[0], a);
		for (size_t i = 1; i < f; i++) {
			gt_psi(q[i], q[i - 1]);
		}
		for (size_t i = 0; i < f; i++) {
			gt_inv(c, q[i]);
			if (bn_sign(_b[i]) == RLC_NEG) {
				gt_copy(q[i], c);
			}
			bn_abs(_b[i], _b[i]);
		}
		for (size_t i = 0; i < d; i++) {
			e[i] = bn_is_even(_b[i * f / d]);
			bn_add_dig(_b[i * f / d], _b[i * f / d], e[i]);
		}
		
		for (size_t i = 0; i < d; i++) {
			gt_copy(t[i * s], q[i * f / d]);
			for (size_t j = 1; j < s; j++) {
				l = util_bits_dig(j);
				gt_mul(t[i * s + j], t[i * s + (j ^ (1 << (l - 1)))],
						q[l + i * f / d]);
			}
			l = RLC_FP_BITS;
			bn_rec_sac(sac + i * f * RLC_FP_BITS, &l, _b + i * f/d, u, d, f/d,
					bn_bits(n), ep_curve_is_pairf() == EP_BN);
		}

		/* The first digit initializes the accumulator. */
		for (int j = l - 1; j >= 0; j--) {
			if (j < (int)l - 1) {
				gt_sqr(c, c);
			}
			for (size_t i = 0; i < d; i++) {
				col = 0;
				for (int k = f / d - 1; k > 0; k--) {
					col <<= 1;
					col += sac[i * f * RLC_FP_BITS + k * l + j];
				}

				if (j == (int)l - 1 && i == 0) {
					if (sac[i * f * RLC_FP_BITS + j]) {
						gt_inv(c, t[i * s + col]);
					} else {
						gt_copy(c, t[i * s + col]);
					}
				} else if (sac[i * f * RLC_FP_BITS + j]) {
					gt_inv(q[1], t[i * s + col]);
					gt_mul(c, c, q[1]);
				} else {
					gt_mul(c, c, t[i * s + col]);
				}
			}
		}

		for (size_t i = 0; i < d; i++) {
			if (e[i]) {
				gt_inv(q[1], q[i * f / d]);
				gt_mul(c, c, q[1]);
			}
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(n);
		bn_free(u);
		for (size_t i = 0; i < f; i++) {
			bn_free(_b[i]);
			gt_free(q[i]);
		}
		for (size_t i = 0; i < d; i++) {
			for (size_t j = 0; j < s; j++) {
				gt_free(t[i * s + j]);
			}
		}
		RLC_FREE(e);
		RLC_FREE(_b);
		RLC_FREE(q);
		RLC_FREE(t);
		RLC_FREE(sac);
	}
}

#endif

#if FP_PRIME < 1536 && FP_PRIME != 544

/**
 * Exponentiates an element from G_T in constant time using the GLS-SAC method.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the element to exponentiate.
 * @param[in] b				- the exponent.
 * @param[in] f				- the maximum Frobenius power.
 */
static void gt_exp_reg_sac(gt_t c, const gt_t a, const bn_t b, size_t d,
		size_t f) {
	size_t l, s = (1 << (f / d - 1));
	bn_t n, *_b = RLC_ALLOCA(bn_t, f), u;
	int8_t col, *e = RLC_ALLOCA(int8_t, d);
	int8_t *sac = RLC_ALLOCA(int8_t, d * f * RLC_FP_BITS);
	gt_t *q = RLC_ALLOCA(gt_t, f), *t = RLC_ALLOCA(gt_t, d * s);

	bn_null(n);
	bn_null(u);

	for (size_t i = 0; i < f; i++) {
		bn_null(_b[i]);
		gt_null(q[i]);
	}
	for (size_t i = 0; i < d * s; i++) {
		gt_null(t[i]);
	}

	RLC_TRY {
		bn_new(n);
		bn_new(u);
		for (size_t i = 0; i < f; i++) {
			bn_new(_b[i]);
			gt_new(q[i]);
		}
		for (size_t i = 0; i < d; i++) {
			for (size_t j = 0; j < s; j++) {
				gt_new(t[i * s + j]);
			}
		}

		ep_curve_frbase(u);
		gt_get_ord(n);
		/* The decomposition runs in constant time for |b| < n. */
		bn_rec_frb(_b, f, b, u, n, ep_curve_get_rec(),
				ep_curve_is_pairf() == EP_BN);

		gt_copy(q[0], a);
		for (size_t i = 1; i < f; i++) {
			gt_psi(q[i], q[i - 1]);
		}
		for (size_t i = 0; i < f; i++) {
			gt_inv(c, q[i]);
			gt_copy_sec(q[i], c, bn_sign(_b[i]) == RLC_NEG);
			bn_abs(_b[i], _b[i]);
		}
		for (size_t i = 0; i < d; i++) {
			/* Make it odd in constant time, as it is even if e = 1. */
			e[i] = bn_is_even(_b[i * f / d]);
			_b[i * f / d]->dp[0] |= e[i];
		}
		
		for (size_t i = 0; i < d; i++) {
			gt_copy(t[i * s], q[i * f / d]);
			for (size_t j = 1; j < s; j++) {
				l = util_bits_dig(j);
				gt_mul(t[i * s + j], t[i * s + (j ^ (1 << (l - 1)))],
						q[l + i * f/d]);
			}
			l = RLC_FP_BITS;
			bn_rec_sac(sac + i * f * RLC_FP_BITS, &l, _b + i * f/d, u, d, f/d,
					bn_bits(n), ep_curve_is_pairf() == EP_BN);
		}

		/* The first digit initializes the accumulator, which depends only
		 * on the loop counters. */
		for (int j = l - 1; j >= 0; j--) {
			if (j < (int)l - 1) {
				gt_sqr(c, c);
			}
			for (size_t i = 0; i < d; i++) {
				col = 0;
				for (int k = f / d - 1; k > 0; k--) {
					col <<= 1;
					col += sac[i * f * RLC_FP_BITS + k * l + j];
				}

				for (size_t m = 0; m < s; m++) {
					gt_copy_sec(q[1], t[i * s + m], m == (size_t)col);
				}
				gt_inv(q[2], q[1]);
				gt_copy_sec(q[1], q[2], sac[i * f * RLC_FP_BITS + j]);
				if (j == (int)l - 1 && i == 0) {
					gt_copy(c, q[1]);
				} else {
					gt_mul(c, c, q[1]);
				}
			}
		}

		for (size_t i = 0; i < d; i++) {
			gt_inv(q[1], q[i * f / d]);
			gt_mul(q[1], q[1], c);
			gt_copy_sec(c, q[1], e[i]);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(n);
		bn_free(u);
		for (size_t i = 0; i < f; i++) {
			bn_free(_b[i]);
			gt_free(q[i]);
		}
		for (size_t i = 0; i < d; i++) {
			for (size_t j = 0; j < s; j++) {
				gt_free(t[i * s + j]);
			}
		}
		RLC_FREE(e);
		RLC_FREE(_b);
		RLC_FREE(q);
		RLC_FREE(t);
		RLC_FREE(sac);
	}
}

#endif

#if FP_PRIME == 1536 || FP_PRIME == 544

/**
 * Exponentiates an element from G_T in constant time.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the element to exponentiate.
 * @param[in] b				- the exponent.
 * @param[in] f				- the maximum Frobenius power.
 */
static void gt_exp_reg_gls(gt_t c, const gt_t a, const bn_t b, size_t f) {
	int8_t c0, n0, *reg  = RLC_ALLOCA(int8_t, f * (RLC_FP_BITS + 1));
	int8_t *e = RLC_ALLOCA(int8_t, f), *s = RLC_ALLOCA(int8_t, f);
	gt_t q, w, *t = RLC_ALLOCA(gt_t, f * GT_EXP_TAB);
	bn_t n, u, *_b = RLC_ALLOCA(bn_t, f);
	size_t l, len, *_l = RLC_ALLOCA(size_t, f);

	if (bn_is_zero(b)) {
		RLC_FREE(reg);
		RLC_FREE(e);
		RLC_FREE(s);
		RLC_FREE(t);
		RLC_FREE(_b);
		RLC_FREE(_l);
		return gt_set_unity(c);
	}

	bn_null(n);
	bn_null(u);
	gt_null(q);
	gt_null(w);

	for (size_t i = 0; i < f; i++) {
		bn_null(_b[i]);
	}
	for (size_t i = 0; i < f * GT_EXP_TAB; i++) {
		gt_null(t[i]);
	}

	RLC_TRY {
		bn_new(n);
		bn_new(u);
		gt_new(q);
		gt_new(w);
		for (size_t i = 0; i < f; i++) {
			bn_new(_b[i]);
			for (size_t j = 0; j < GT_EXP_TAB; j++) {
				gt_new(t[i * GT_EXP_TAB + j]);
			}
		}

		ep_curve_frbase(u);
		gt_get_ord(n);
		if (f > 1) {
			/* The decomposition runs in constant time for |b| < n. */
			bn_rec_frb(_b, f, b, u, n, ep_curve_get_rec(),
					ep_curve_is_pairf() == EP_BN);
			len = bn_bits(u) + (ep_curve_is_pairf() == EP_BN);
		} else {
			/* Without a decomposition, recode the full exponent. */
			bn_abs(_b[0], b);
			bn_mod(_b[0], _b[0], n);
			if (bn_sign(b) == RLC_NEG) {
				bn_neg(_b[0], _b[0]);
			}
			len = bn_bits(n);
		}

		l = 0;
		gt_copy(t[0], a);
		for (size_t i = 0; i < f; i++) {
			s[i] = bn_sign(_b[i]);
			bn_abs(_b[i], _b[i]);
			e[i] = bn_is_even(_b[i]);
			_b[i]->dp[0] |= e[i];

			_l[i] = RLC_FP_BITS + 1;
			bn_rec_reg(reg + i * (RLC_FP_BITS + 1), &_l[i], _b[i], len, RLC_WIDTH);
			l = RLC_MAX(l, _l[i]);
			/* Apply Frobenius before flipping sign to build table. */
			if (i > 0) {
				gt_psi(t[i * GT_EXP_TAB], t[(i - 1) * GT_EXP_TAB]);
			}
		}

		for (size_t i = 0; i < f; i++) {
			gt_inv(q, t[i * GT_EXP_TAB]);
			gt_copy_sec(q, t[i * GT_EXP_TAB], s[i] == RLC_POS);
			if (RLC_WIDTH > 2) {
				gt_sqr(t[i * GT_EXP_TAB], q);
				gt_mul(t[i * GT_EXP_TAB + 1], t[i * GT_EXP_TAB], q);
				for (size_t j = 2; j < GT_EXP_TAB; j++) {
					gt_mul(t[i * GT_EXP_TAB + j], t[i * GT_EXP_TAB + j - 1],
							t[i * (GT_EXP_TAB)]);
				}
			}
			gt_copy(t[i * GT_EXP_TAB], q);
		}

		/* The first digit initializes the accumulator, which depends only
		 * on the loop counters. */
		for (int j = l - 1; j >= 0; j--) {
			for (size_t i = 0; j < (int)l - 1 && i < RLC_WIDTH - 1; i++) {
				gt_sqr(c, c);
			}

			for (size_t i = 0; i < f; i++) {
				n0 = reg[i * (RLC_FP_BITS + 1) + j];
				c0 = (n0 >> 7);
				n0 = ((n0 ^ c0) - c0) >> 1;

				for (size_t m = 0; m < GT_EXP_TAB; m++) {
					gt_copy_sec(w, t[i * GT_EXP_TAB + m], m == (size_t)n0);
				}

				gt_inv(q, w);
				gt_copy_sec(q, w, c0 == 0);
				if (j == (int)l - 1 && i == 0) {
					gt_copy(c, q);
				} else {
					gt_mul(c, c, q);
				}

			}
		}

		for (size_t i = 0; i < f; i++) {
			/* Tables are built with points already negated, so no need here. */
			gt_inv(q, t[i * GT_EXP_TAB]);
			gt_mul(q, c, q);
			gt_copy_sec(c, q, e[i]);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(n);
		bn_free(u);
		gt_free(q);
		gt_free(w);
		for (size_t i = 0; i < f; i++) {
			bn_free(_b[i]);
			for (size_t j = 0; j < GT_EXP_TAB; j++) {
				gt_free(t[i * GT_EXP_TAB + j]);
			}
		}
		RLC_FREE(reg);
		RLC_FREE(e);
		RLC_FREE(s);
		RLC_FREE(t);
		RLC_FREE(_b);
		RLC_FREE(_l);
	}
}

#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void g1_mul(g1_t c, const g1_t a, const bn_t b) {
	bn_t n, _b;

	bn_null(n);
	bn_null(_b);

	if (bn_bits(b) <= RLC_DIG) {
		g1_mul_dig(c, a, b->dp[0]);
		if (bn_sign(b) == RLC_NEG) {
			g1_neg(c, c);
		}
		return;
	}

	RLC_TRY {
		bn_new(n);
		bn_new(_b);

		pc_get_ord(n);
		bn_mod(_b, b, n);

		RLC_CAT(RLC_G1_LOWER, mul)(c, a, _b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(_b);
	}
}

void g1_mul_gen(g1_t c, const bn_t b) {
	bn_t n, _b;

	bn_null(n);
	bn_null(_b);

	RLC_TRY {
		bn_new(n);
		bn_new(_b);

		pc_get_ord(n);
		bn_mod(_b, b, n);

		RLC_CAT(RLC_G1_LOWER, mul_gen)(c, _b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(_b);
	}
}

void g2_mul(g2_t c, const g2_t a, const bn_t b) {
	bn_t n, _b;

	bn_null(n);
	bn_null(_b);

	if (bn_bits(b) <= RLC_DIG) {
		g2_mul_dig(c, a, b->dp[0]);
		if (bn_sign(b) == RLC_NEG) {
			g2_neg(c, c);
		}
		return;
	}

	RLC_TRY {
		bn_new(n);
		bn_new(_b);

		pc_get_ord(n);
		bn_mod(_b, b, n);

		RLC_CAT(RLC_G2_LOWER, mul)(c, a, _b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(_b);
	}
}

void g2_mul_gen(g2_t c, const bn_t b) {
	bn_t n, _b;

	bn_null(n);
	bn_null(_b);

	RLC_TRY {
		bn_new(n);
		bn_new(_b);

		pc_get_ord(n);
		bn_mod(_b, b, n);

		RLC_CAT(RLC_G2_LOWER, mul_gen)(c, _b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(_b);
	}
}

void gt_exp(gt_t c, const gt_t a, const bn_t b) {
	if (bn_bits(b) <= RLC_DIG) {
		gt_exp_dig(c, a, b->dp[0]);
		if (bn_sign(b) == RLC_NEG) {
			gt_inv(c, c);
		}
		return;
	}

#if FP_PRIME == 1536 || FP_PRIME == 544
	bn_t n, _b;

	bn_null(n);
	bn_null(_b);

	RLC_TRY {
		bn_new(n);
		bn_new(_b);

		/* The exponentiation takes exponents up to the size of the field. */
		pc_get_ord(n);
		bn_mod(_b, b, n);
		RLC_CAT(RLC_GT_LOWER, exp_cyc)(c, a, _b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(_b);
	}
#elif FP_PRIME < 1536
	if (ep_curve_embed() == 18) {
		/* A variable-time GLS-SAC is actually faster due to shorter table. */
		gt_exp_gls_sac(c, a, b, 1, ep_curve_frdim());
	} else {
		gt_t _a[1];
		bn_t _b[1];

		gt_null(_a[0]);
		bn_null(_b[0]);

		RLC_TRY {
			gt_new(_a[0]);
			bn_new(_b[0]);
			gt_copy(_a[0], a);
			bn_copy(_b[0], b);
			gt_exp_gls_naf(c, (const gt_t *)_a, (const bn_t *)_b, 1,
					ep_curve_frdim());
		} RLC_CATCH_ANY {
			RLC_THROW(ERR_CAUGHT);
		} RLC_FINALLY {
			gt_free(_a[0]);
			bn_free(_b[0]);
		}
	}
#else
	RLC_CAT(RLC_GT_LOWER, exp)(c, a, b);
#endif
}

void gt_exp_sec(gt_t c, const gt_t a, const bn_t b) {
#if FP_PRIME < 1536 && FP_PRIME != 544
	size_t d = ep_curve_frdim();
	d = (d > 4 ? d / 4 : 1);
	/* The subscalars are split evenly into d groups. */
	while (ep_curve_frdim() % d != 0) {
		d++;
	}
	gt_exp_reg_sac(c, a, b, d, ep_curve_frdim());
#elif FP_PRIME == 1536 || FP_PRIME == 544
	/* There is no decomposition for these curves. */
	gt_exp_reg_gls(c, a, b, 1);
#else
	RLC_CAT(RLC_GT_LOWER, exp_monty)(c, a, b);
#endif
}

void gt_exp_dig(gt_t c, const gt_t a, dig_t b) {
	gt_t s, t;
	bn_t _b;
	int8_t u, naf[RLC_DIG + 1];
	size_t l;

	if (b == 0) {
		gt_set_unity(c);
		return;
	}

	gt_null(s);
	gt_null(t);
	bn_null(_b);

	RLC_TRY {
		gt_new(s);
		gt_new(t);
		bn_new(_b);

		bn_set_dig(_b, b);

		l = RLC_DIG + 1;
		bn_rec_naf(naf, &l, _b, 2);

		gt_inv(s, a);
		gt_copy(t, a);
		for (int i = l - 2; i >= 0; i--) {
			gt_sqr(t, t);
			u = naf[i];
			if (u > 0) {
				gt_mul(t, t, a);
			} else if (u < 0) {
				gt_mul(t, t, s);
			}
		}

		gt_copy(c, t);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		gt_free(s);
		gt_free(t);
		bn_free(_b);
	}
}

void gt_exp_sim(gt_t e, const gt_t a, const bn_t b, const gt_t c, const bn_t d) {
	if (bn_is_zero(b)) {
		return gt_exp(e, c, d);
	}

	if (bn_is_zero(d)) {
		return gt_exp(e, a, b);
	}

#if FP_PRIME == 1536 || FP_PRIME == 544
	bn_t n, _b, _d;

	bn_null_all(n, _b, _d);

	RLC_TRY {
		bn_new_all(n, _b, _d);

		gt_get_ord(n);
		bn_mod(_b, b, n);
		bn_mod(_d, d, n);
		RLC_CAT(RLC_GT_LOWER, exp_cyc_sim)(e, a, _b, c, _d);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free_all(n, _b, _d);
	}
#elif FP_PRIME < 1536
	gt_t _a[2];
	bn_t _b[2];

	for (int i = 0; i < 2; i++) {
		gt_null(_a[i]);
		bn_null(_b[i]);
	}

	RLC_TRY {
		for (int i = 0; i < 2; i++) {
			gt_new(_a[i]);
			bn_new(_b[i]);
		}
		gt_copy(_a[0], a);
		gt_copy(_a[1], c);
		bn_copy(_b[0], b);
		bn_copy(_b[1], d);
		gt_exp_gls_naf(e, (const gt_t *)_a, (const bn_t *)_b, 2,
				ep_curve_frdim());
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		for (int i = 0; i < 2; i++) {
			gt_free(_a[i]);
			bn_free(_b[i]);
		}
	}
#else
	gt_t t;

	gt_null(t);

	RLC_TRY {
		gt_new(t);

		gt_exp(t, a, b);
		gt_exp(e, c, d);
		gt_mul(e, e, t);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		gt_free(t);
	}
#endif
}

void gt_exp_sim_lot(gt_t e, const gt_t *a, const bn_t *b, size_t m) {
	int gls = 0, dig = 1, one = 1;
	size_t l = 0, *_l = RLC_ALLOCA(size_t, m);
	int8_t u, *naf = RLC_ALLOCA(int8_t, m * (RLC_DIG + 1));
	gt_t t;
	bn_t k;

	if (m == 0) {
		RLC_FREE(_l);
		RLC_FREE(naf);
		gt_set_unity(e);
		return;
	}

#if FP_PRIME < 1536 && FP_PRIME != 544
	gls = (ep_curve_embed() != 18);
#endif
	for (size_t i = 0; i < m; i++) {
		dig &= (bn_bits(b[i]) <= RLC_DIG);
	}

	gt_null(t);
	bn_null(k);

	RLC_TRY {
		gt_new(t);
		bn_new(k);

		if (dig) {
			/* Exponents of one digit skip the Frobenius decomposition, whose
			 * tables cost more than they save at this size, and share one
			 * chain of squarings over interleaved NAFs instead. */
			for (size_t i = 0; i < m; i++) {
				bn_abs(k, b[i]);
				_l[i] = RLC_DIG + 1;
				bn_rec_naf(naf + i * (RLC_DIG + 1), &_l[i], k, 2);
				if (bn_sign(b[i]) == RLC_NEG) {
					for (size_t j = 0; j < _l[i]; j++) {
						naf[i * (RLC_DIG + 1) + j] = -naf[i * (RLC_DIG + 1) + j];
					}
				}
				l = RLC_MAX(l, _l[i]);
			}
			gt_set_unity(e);
			for (int j = l - 1; j >= 0; j--) {
				if (!one) {
					gt_sqr(e, e);
				}
				for (size_t i = 0; i < m; i++) {
					u = (j < (int)_l[i] ? naf[i * (RLC_DIG + 1) + j] : 0);
					if (u > 0) {
						gt_copy(t, a[i]);
					} else if (u < 0) {
						gt_inv(t, a[i]);
					} else {
						continue;
					}
					if (one) {
						gt_copy(e, t);
					} else {
						gt_mul(e, e, t);
					}
					one = 0;
				}
			}
		} else if (gls) {
#if FP_PRIME < 1536 && FP_PRIME != 544
			/* Interleave as many elements as fit their tables in 1 MiB of
			 * stack, and multiply the partial results. */
			size_t f = ep_curve_frdim();
			size_t c = (1 << 20) / (f * GT_EXP_TAB * sizeof(gt_t));

			c = RLC_MAX(c, 1);
			gt_exp_gls_naf(e, a, b, RLC_MIN(c, m), f);
			for (size_t i = c; i < m; i += c) {
				gt_exp_gls_naf(t, a + i, b + i, RLC_MIN(c, m - i), f);
				gt_mul(e, e, t);
			}
#endif
		} else {
			gt_exp(e, a[0], b[0]);
			for (size_t i = 1; i < m; i++) {
				gt_exp(t, a[i], b[i]);
				gt_mul(e, e, t);
			}
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		gt_free(t);
		bn_free(k);
		RLC_FREE(_l);
		RLC_FREE(naf);
	}
}

void gt_exp_gen(gt_t c, const bn_t b) {
	gt_t g;

	gt_null(g);

	RLC_TRY {
		gt_new(g);

		gt_get_gen(g);
		gt_exp(c, g, b);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		gt_free(g);
	}
}

void gt_exp_pre(gt_t *t, const gt_t a, size_t l) {
	size_t e = RLC_CEIL(l + 1, RLC_DEPTH * GT_FIX_TABS);
	size_t h = 1 << (RLC_DEPTH - 1), m;
	gt_t p[GT_FIX_TABS * RLC_DEPTH];

	for (size_t i = 0; i < GT_FIX_TABS * RLC_DEPTH; i++) {
		gt_null(p[i]);
	}

	RLC_TRY {
		for (size_t i = 0; i < GT_FIX_TABS * RLC_DEPTH; i++) {
			gt_new(p[i]);
		}

		/* Table q holds b^(1 + sum x_m 2^(m d)) for b = a^(2^(q e)), and
		 * d = GT_FIX_TABS * e, so all the powers are p_k = a^(2^(k e)) of a
		 * single chain, with b^(2^(m d)) = p_(q + GT_FIX_TABS * m). */
		gt_copy(p[0], a);
		for (size_t i = 1; i < GT_FIX_TABS * RLC_DEPTH; i++) {
			gt_copy(p[i], p[i - 1]);
			for (size_t j = 0; j < e; j++) {
				gt_sqr(p[i], p[i]);
			}
		}
		for (size_t q = 0; q < GT_FIX_TABS; q++) {
			gt_copy(t[q * h], p[q]);
			for (size_t x = 1; x < h; x++) {
				m = 1;
				while (((x >> (m - 1)) & 1) == 0) {
					m++;
				}
				gt_mul(t[q * h + x], t[q * h + (x & (x - 1))],
						p[q + GT_FIX_TABS * m]);
			}
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		for (size_t i = 0; i < GT_FIX_TABS * RLC_DEPTH; i++) {
			gt_free(p[i]);
		}
	}
}

void gt_exp_fix(gt_t c, const gt_t *t, const bn_t b, size_t l) {
	if (bn_bits(b) > l) {
		gt_exp(c, t[0], b);
		return;
	}
	gt_exp_cmb(c, t, b, l, 0);
}

void gt_exp_fix_sec(gt_t c, const gt_t *t, const bn_t b, size_t l) {
	if (bn_bits(b) > l) {
		gt_exp_sec(c, t[0], b);
		return;
	}
	gt_exp_cmb(c, t, b, l, 1);
}
