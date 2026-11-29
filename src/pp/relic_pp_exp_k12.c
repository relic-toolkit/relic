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
 * Implementation of the final exponentiation for curves of embedding degree 12.
 *
 * @ingroup pp
 */

#include "relic_core.h"
#include "relic_pp.h"
#include "relic_util.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Computes the final exponentiation of a pairing defined over a Barreto-Naehrig
 * curve.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the extension field element to exponentiate.
 */
static void pp_exp_bn(fp12_t c, fp12_t a) {
	fp12_t t0, t1, t2, t3;
	bn_t x;
	const int *b;
	int l;

	fp12_null(t0);
	fp12_null(t1);
	fp12_null(t2);
	fp12_null(t3);
	bn_null(x);

	RLC_TRY {
		fp12_new(t0);
		fp12_new(t1);
		fp12_new(t2);
		fp12_new(t3);
		bn_new(x);

		/*
		 * New final exponentiation following Fuentes-Castañeda, Knapp and
		 * Rodríguez-Henríquez: Fast Hashing to G_2.
		 */
		fp_prime_get_par(x);
		b = fp_prime_get_par_sps(&l);

		/* First, compute m = f^(p^6 - 1)(p^2 + 1). */
		fp12_conv_cyc(c, a);

		/* Now compute m^((p^4 - p^2 + 1) / r). */
		/* t0 = m^2x. */
		fp12_exp_cyc_sps(t0, c, b, l, RLC_POS);
		fp12_sqr_cyc(t0, t0);
		/* t1 = m^6x. */
		fp12_sqr_cyc(t1, t0);
		fp12_mul(t1, t1, t0);
		/* t2 = m^6x^2. */
		fp12_exp_cyc_sps(t2, t1, b, l, RLC_POS);
		/* t3 = m^12x^3. */
		fp12_sqr_cyc(t3, t2);
		fp12_exp_cyc_sps(t3, t3, b, l, RLC_POS);

		if (bn_sign(x) == RLC_NEG) {
			fp12_inv_cyc(t0, t0);
			fp12_inv_cyc(t1, t1);
			fp12_inv_cyc(t3, t3);
		}

		/* t3 = a = m^12x^3 * m^6x^2 * m^6x. */
		fp12_mul(t3, t3, t2);
		fp12_mul(t3, t3, t1);

		/* t0 = b = 1/(m^2x) * t3. */
		fp12_inv_cyc(t0, t0);
		fp12_mul(t0, t0, t3);

		/* Compute t2 * t3 * m * b^p * a^p^2 * [b * 1/m]^p^3. */
		fp12_mul(t2, t2, t3);
		fp12_mul(t2, t2, c);
		fp12_inv_cyc(c, c);
		fp12_mul(c, c, t0);
		fp12_frb(c, c, 3);
		fp12_mul(c, c, t2);
		fp12_frb(t0, t0, 1);
		fp12_mul(c, c, t0);
		fp12_frb(t3, t3, 2);
		fp12_mul(c, c, t3);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp12_free(t0);
		fp12_free(t1);
		fp12_free(t2);
		fp12_free(t3);
		bn_free(x);
	}
}

/**
 * Computes the final exponentiation of a pairing defined over
 * the SM9 curve.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the extension field element to exponentiate.
 */
static void pp_exp_sm9(fp12_t c, fp12_t a) {
	fp12_t t0, t1, t2, t3, t4, t5, t6, r0, r1;
	bn_t x;
	const int *b;
	int l;

	fp12_null(t0);
	fp12_null(t1);
	fp12_null(t2);
	fp12_null(t3);
	fp12_null(t4);
	fp12_null(t5);
	fp12_null(t6);
	fp12_null(r0);
	fp12_null(r1);
	bn_null(x);

	RLC_TRY {
		fp12_new(t0);
		fp12_new(t1);
		fp12_new(t2);
		fp12_new(t3);
		fp12_new(t4);
		fp12_new(t5);
		fp12_new(t6);
		fp12_new(r0);
		fp12_new(r1);
		bn_new(x);

		fp_prime_get_par(x);
		b = fp_prime_get_par_sps(&l);

		/* First, compute m = f^(p^6 - 1)(p^2 + 1). */
		fp12_conv_cyc(c, a);

		/* Now compute m^((p^4 - p^2 + 1) / r) using addition chain method. */
		fp12_frb(r0, c, 1);
		fp12_frb(r1, c, 2);
		fp12_frb(t0, c, 3);
		fp12_mul(t0, t0, r0);
		fp12_mul(t0, t0, r1);

		fp12_copy(t1, c);

		fp12_exp_cyc_sps(t4, c, b, l, RLC_POS);
		fp12_exp_cyc_sps(t5, t4, b, l, RLC_POS);
		fp12_exp_cyc_sps(t6, t5, b, l, RLC_POS);

		fp12_frb(t3, t4, 1);
		fp12_frb(t2, t5, 2);
		fp12_frb(r0, t6, 1);
		fp12_mul(t6, t6, r0);
		fp12_frb(r0, t5, 1);
		fp12_mul(t4, t4, r0);

		fp12_inv_cyc(t1, t1);
		fp12_inv_cyc(t3, t3);
		fp12_inv_cyc(t4, t4);
		fp12_inv_cyc(t5, t5);
		fp12_inv_cyc(t6, t6);

		fp12_sqr_cyc(r0, t6);
		fp12_mul(r0, r0, t4);
		fp12_mul(r0, r0, t5);
		fp12_mul(r1, t5, t3);
		fp12_mul(r1, r0, r1);
		fp12_mul(r0, r0, t2);
		fp12_sqr_cyc(r1, r1);
		fp12_mul(r1, r1, r0);
		fp12_sqr_cyc(r1, r1);
		fp12_mul(r0, r1, t0);
		fp12_mul(r1, r1, t1);
		fp12_sqr_cyc(r1, r1);
		fp12_mul(c, r0, r1);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp12_free(t0);
		fp12_free(t1);
		fp12_free(t2);
		fp12_free(t3);
		fp12_free(t4);
		fp12_free(t5);
		fp12_free(t6);
		fp12_free(r0);
		fp12_free(r1);
		bn_free(x);
	}
}

/**
 * Computes the final exponentiation of a pairing defined over a
 * Barreto-Lynn-Scott curve.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the extension field element to exponentiate.
 */
static void pp_exp_b12(fp12_t c, fp12_t a) {
	fp12_t t0, t1, t2, t3;
	bn_t x;
	const int *b;
	int l;

	fp12_null(t0);
	fp12_null(t1);
	fp12_null(t2);
	fp12_null(t3);
	bn_null(x);

	RLC_TRY {
		fp12_new(t0);
		fp12_new(t1);
		fp12_new(t2);
		fp12_new(t3);
		bn_new(x);

		/*
		 * Final exponentiation following Hayashida, Hayasaka and Teruya:
		 * Efficient Final Exponentiation via Cyclotomic Structure for Pairings
		 * over Families of Elliptic Curves
		 */
		fp_prime_get_par(x);
		b = fp_prime_get_par_sps(&l);

		/* First, compute m^(p^6 - 1)(p^2 + 1). */
		fp12_conv_cyc(c, a);

		/* Now compute m^((p^4 - p^2 + 1) / r). */
		/* t0 = f^2. */
		fp12_sqr_cyc(t0, c);

		/* t3 = 1/f. */
		fp12_inv_cyc(t3, c);

		if (b[0] == 0) {
			/* t1 = f^x. */
			fp12_exp_cyc_sps(t1, c, b, l, bn_sign(x));

			/* t2 = f^(x^2). */
			fp12_exp_cyc_sps(t2, t1, b, l, bn_sign(x));

			/* t1 = t2/(t1^2 * f). */
			fp12_sqr_cyc(t1, t1);
		} else {
			/*
			 * Variant from Ghammam and Fouotsa saves computing (x-1)^2 power:
			 * Improving the computation of the optimal ate pairing for a high
			 * security level
			 */
			int _b[RLC_TERMS + 1], _l = l;

			/* Halve x by decrementing the exponent of each term. */
			for (int i = 0; i < l; i++) {
				if (b[i] > 0) {
					_b[i] = b[i] - 1;
				} else {
					_b[i] = b[i] + 1;
				}
			}
			/* A lowest term -2 becomes -1, which the sparse form cannot hold
			 * as -0, so write it as 1 - 2 as in fp_prime_set_pairf(). */
			if (b[0] == -1) {
				for (int i = l; i > 0; i--) {
					_b[i] = _b[i - 1];
				}
				_b[0] = 0;
				_b[1] = -1;
				_l = l + 1;
			}

			/* t1 = f^x. */
			fp12_exp_cyc_sps(t1, t0, b, l, bn_sign(x));

			/* t2 = f^(x^2). */
			fp12_exp_cyc_sps(t2, t1, _b, _l, bn_sign(x));
		}

		/* t1 = f^(u^2 - 2u + 1). */
		fp12_mul(t1, t1, t3);
		fp12_inv_cyc(t1, t1);
		fp12_mul(t1, t1, t2);

		/* t2 = t1^(x + p). */
		fp12_exp_cyc_sps(t2, t1, b, l, bn_sign(x));
		fp12_frb(t3, t1, 1);
		fp12_mul(t2, t2, t3);

		/* t3 = t2^(x^2 + p^2 - 1) */
		fp12_exp_cyc_sps(t3, t2, b, l, bn_sign(x));
		fp12_exp_cyc_sps(t3, t3, b, l, bn_sign(x));
		fp12_frb(t1, t2, 2);
		fp12_inv_cyc(t2, t2);
		fp12_mul(t1, t1, t2);
		fp12_mul(t3, t3, t1);

		/* c = t3 * f^3. */
		fp12_mul(t0, t0, c);
		fp12_mul(c, t0, t3);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp12_free(t0);
		fp12_free(t1);
		fp12_free(t2);
		fp12_free(t3);
		bn_free(x);
	}
}

#if FP_PRIME == 1023
/**
 * Exponents (e_0, e_1, e_2, e_3) of the hard part of the final exponentiation
 * for the Cocks-Pinch curve CP12-1023, a short vector of the lattice of
 * e_0 + e_1 p + e_2 p^2 + e_3 p^3 = m (p^4 - p^2 + 1)/r with gcd(m, r) = 1,
 * found by lattice reduction, as the curve has no family.
 */
/** @{ */
#define CP12_P1023_E0	"8BDB4AF2052D2EB1910B8E93C33B7DF4C190E91590B3E40CE0DA95609EDA37D5DE942C38F1ADBE72D02C5E4A6143E19605891DA1213EEA5EAE2530722B091F63D7BE480416E99EB3E271341E73316020AEB58A9DC446BA62A23EBEA11ABDD5571216F55EFFD55A79C607096B025D5F8"
#define CP12_P1023_E1	"-401A2C7ECD8F7DFD6B6CA5C9F55CA032829022F3EFC5AD5B4DB06E85867D8A2F80D24336B61432B8370EB4F7CF8D4D65FEFCE52B305CF4D47554BDCC798186AB21F92CDC4D135262A1E6449FB2507C22D48768313602DED9B9E7E6C2FFAA4DB0E536CF7CCDF8B995450D1DBE9CB9DA85"
#define CP12_P1023_E2	"1BDE8E6F2B299E35BDBCD9BDCE8A4388930019F67602CAD8567753AA9916EA68ECB55667B2FC63DF64446C9F11B44C69DB2E1F950F33DC5735242ED1B1C8351960272DF013C60BC75A26EB3855EC07FA9677AF199E78788388FE548A539B83E5D9792082B6792FC4FD7F07763EA57551"
#define CP12_P1023_E3	"-A6921043F68A1F5E8253375DD69BC28B7B64D0CF9F40E6DABBED23CB0B15F983BAA894094BB9AF0888FB22CB5995AAF967AB823AEF6F9ACDDCE5DB550B263FE879F9DB64A8A26B77C37F2F789F67BA453BDE149601C9F006D3BB6F52AD78E8DC1A50B4F1FCA23581A620BBAB8B277370"
/** @} */

/**
 * Size of the table of odd powers of each base in the w-NAF exponentiation.
 */
#define CP12_P1023_TAB	(1 << (RLC_WIDTH - 2))

/**
 * Computes the final exponentiation of a pairing defined over the Cocks-Pinch
 * curve CP12-1023. The hard part raises f, f^p, f^(p^2) and f^(p^3) to the
 * four exponents of about r^(3/4) bits, sharing the cyclotomic squarings in
 * an interleaved w-NAF exponentiation over one table and its Frobenius maps.
 *
 * @param[out] c			- the result.
 * @param[in] a				- the extension field element to exponentiate.
 */
static void pp_exp_cp12(fp12_t c, fp12_t a) {
	const char *str[4] = { CP12_P1023_E0, CP12_P1023_E1, CP12_P1023_E2,
		CP12_P1023_E3 };
	fp12_t t[4][CP12_P1023_TAB], u;
	int8_t naf[4][RLC_FP_BITS + 1], d;
	size_t l[4], len = 0;
	int i, j, k, one = 1;
	bn_t e;

	bn_null(e);
	fp12_null(u);
	for (i = 0; i < 4; i++) {
		for (j = 0; j < CP12_P1023_TAB; j++) {
			fp12_null(t[i][j]);
		}
	}

	RLC_TRY {
		bn_new(e);
		fp12_new(u);
		for (i = 0; i < 4; i++) {
			for (j = 0; j < CP12_P1023_TAB; j++) {
				fp12_new(t[i][j]);
			}
		}

		/* First, compute f = a^((p^6 - 1)(p^2 + 1)). */
		fp12_conv_cyc(c, a);

		/* Table of f^(2j + 1), conjugated for a negative exponent. */
		fp12_sqr_cyc(u, c);
		fp12_copy(t[0][0], c);
		for (j = 1; j < CP12_P1023_TAB; j++) {
			fp12_mul(t[0][j], t[0][j - 1], u);
		}
		for (i = 0; i < 4; i++) {
			bn_read_str(e, str[i], strlen(str[i]), 16);
			for (j = 0; i > 0 && j < CP12_P1023_TAB; j++) {
				fp12_frb(t[i][j], t[0][j], i);
			}
			if (bn_sign(e) == RLC_NEG) {
				for (j = 0; j < CP12_P1023_TAB; j++) {
					fp12_inv_cyc(t[i][j], t[i][j]);
				}
				bn_neg(e, e);
			}
			l[i] = RLC_FP_BITS + 1;
			bn_rec_naf(naf[i], &l[i], e, RLC_WIDTH);
			len = RLC_MAX(len, l[i]);
		}

		for (k = len - 1; k >= 0; k--) {
			if (!one) {
				fp12_sqr_cyc(c, c);
			}
			for (i = 0; i < 4; i++) {
				d = (k < (int)l[i] ? naf[i][k] : 0);
				if (d == 0) {
					continue;
				}
				if (d > 0) {
					fp12_copy(u, t[i][d / 2]);
				} else {
					fp12_inv_cyc(u, t[i][-d / 2]);
				}
				if (one) {
					fp12_copy(c, u);
					one = 0;
				} else {
					fp12_mul(c, c, u);
				}
			}
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(e);
		fp12_free(u);
		for (i = 0; i < 4; i++) {
			for (j = 0; j < CP12_P1023_TAB; j++) {
				fp12_free(t[i][j]);
			}
		}
	}
}
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void pp_exp_k12(fp12_t c, fp12_t a) {
	switch (ep_curve_is_pairf()) {
		case EP_BN:
			if (ep_param_get() == SM9_P256) {
				pp_exp_sm9(c, a);
			} else {
				pp_exp_bn(c, a);
			}
			break;
		case EP_B12:
			pp_exp_b12(c, a);
			break;
#if FP_PRIME == 1023
		case EP_CP12:
			/* The exponents below are specific to the CP12-1023 parameters. */
			if (ep_param_get() == CP12_P1023) {
				pp_exp_cp12(c, a);
				break;
			}
			RLC_THROW(ERR_NO_VALID);
			break;
#endif
		default:
			RLC_THROW(ERR_NO_VALID);
			break;
	}
}
