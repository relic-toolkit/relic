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
 * Implementation of pairing computation utilities.
 *
 * @ingroup pc
 */

#include "relic_pc.h"
#include "relic_core.h"
#include "relic_ec_mul_tmpl.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Internal macro to map GT function to basic FPX implementation. The final
 * exponentiation from the pairing is used to move element to subgroup.
 *
 * @param[out] A 				- the element to assign.
 */
#define gt_rand_imp(A)			RLC_CAT(RLC_GT_LOWER, rand)(A)

#if FP_PRIME == 1023 || FP_PRIME == 1381
/**
 * Coefficients (a, b) of a short vector with a + b * lambda = 0 mod r for the
 * eigenvalue lambda of the endomorphism (x, y) -> (beta * x, y) of the
 * Cocks-Pinch curves, such that a^2 - ab + b^2 is coprime to the cofactor:
 * [a]P + [b](beta * x, y) is the point at infinity only in G_1.
 */
/** @{ */
#if FP_PRIME == 1023
#define CP_MEM			"2C8FBA1C4210ABE70CC1F7A2FEDB0C155EAF0056D454AFFFFFFD4F5FFFFFFFFF;-2C8FBA1C4210ABE70CC1F7A2FEDB0C155EAF0056D454B0000005614000000001"
#define CP_PARAM		CP12_P1023
#else
#define CP_MEM			"-81ED038340B5C7DC386AFEA786DAAE09F5487CAB2ADBEF851BD4E373FD171460A5E1F54000059F00000001;81ED038340B5C7DC386AFEA786DAAE09F5487CAB2ADBEF851BD4E373FD171460A5E1F53FFFFD307FFFFFFF"
#define CP_PARAM		CP24_P1381
#endif
/** @} */

/* Simultaneous multiplication that, unlike those with a decomposition by an
 * endomorphism, holds for points outside the subgroup of order r. */
TMPL_EC_MUL_SIM_PLAIN(ep, RLC_FP_BITS);

/**
 * Width of the w-NAFs that evaluate a short vector of the lattice of Frobenius
 * decompositions at the Frobenius of a point or of a field element.
 */
#define PC_LAT_W		4

/* Multiplication by a polynomial in psi, for points outside G_2. */
#if FP_PRIME == 1023
TMPL_EC_MUL_FRB_PLAIN(ep2, PC_LAT_W);
#define g2_mul_frb_plain	ep2_mul_frb_plain
#else
TMPL_EC_MUL_FRB_PLAIN(ep4, PC_LAT_W);
#define g2_mul_frb_plain	ep4_mul_frb_plain
#endif

/**
 * Reads the short vector in the first row of the basis of the lattice of
 * Frobenius decompositions, which follows the first row of n * B^(-1).
 *
 * @param[out] c			- the ep_curve_frdim() coefficients.
 */
static void pc_get_lat(bn_t *c) {
	const bn_st *v = ep_curve_get_lat() + ep_curve_frdim();

	for (int i = 0; i < ep_curve_frdim(); i++) {
		bn_read_raw(c[i], v[i].dp, v[i].used);
		c[i]->sign = v[i].sign;
	}
}

/**
 * Evaluates the short vector c in the first row of the lattice of Frobenius
 * decompositions at the Frobenius of a point, computing sum c_i psi^i(P). The
 * point need not be in G_2.
 *
 * @param[out] r			- the result.
 * @param[in] a				- the point.
 */
static void pc_lat_g2(g2_t r, const g2_t a) {
	bn_t c[RLC_EP_DIM];

	for (int i = 0; i < RLC_EP_DIM; i++) {
		bn_null(c[i]);
	}

	RLC_TRY {
		for (int i = 0; i < RLC_EP_DIM; i++) {
			bn_new(c[i]);
		}
		pc_get_lat(c);
		g2_mul_frb_plain(r, a, (const bn_t *)c, ep_curve_frdim());
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		for (int i = 0; i < RLC_EP_DIM; i++) {
			bn_free(c[i]);
		}
	}
}

/**
 * Evaluates the short vector c in the first row of the lattice of Frobenius
 * decompositions at the Frobenius of a field element, computing the product
 * of the a^(c_i p^i) as the multiplication by a polynomial in psi does for
 * points. The element must be in
 * the cyclotomic subgroup, for the squarings and inversions.
 *
 * @param[out] r			- the result.
 * @param[in] a				- the field element.
 */
static void pc_lat_gt(gt_t r, const gt_t a) {
	const size_t f = ep_curve_frdim(), e = 1 << (PC_LAT_W - 2);
	int8_t naf[RLC_EP_DIM * (RLC_FP_BITS + 1)];
	gt_t u, t[RLC_EP_DIM << (PC_LAT_W - 2)];
	bn_t c[RLC_EP_DIM];
	size_t l = 0, _l;

	gt_null(u);
	for (size_t i = 0; i < f * e; i++) {
		gt_null(t[i]);
	}
	for (int i = 0; i < RLC_EP_DIM; i++) {
		bn_null(c[i]);
	}

	RLC_TRY {
		gt_new(u);
		for (size_t i = 0; i < f * e; i++) {
			gt_new(t[i]);
		}
		for (int i = 0; i < RLC_EP_DIM; i++) {
			bn_new(c[i]);
		}
		pc_get_lat(c);
		for (size_t i = 0; i < f; i++) {
			int8_t *n = naf + i * (RLC_FP_BITS + 1);
			_l = RLC_FP_BITS + 1;
			bn_rec_naf(n, &_l, c[i], PC_LAT_W);
			for (size_t j = 0; j < _l; j++) {
				n[j] = (bn_sign(c[i]) == RLC_NEG ? -n[j] : n[j]);
			}
			for (size_t j = _l; j <= RLC_FP_BITS; j++) {
				n[j] = 0;
			}
			l = RLC_MAX(l, _l);
		}
		/* Odd powers of a, then their images under the Frobenius. */
		gt_sqr(u, a);
		gt_copy(t[0], a);
		for (size_t j = 1; j < e; j++) {
			gt_mul(t[j], t[j - 1], u);
		}
		for (size_t i = 1; i < f; i++) {
			for (size_t j = 0; j < e; j++) {
				gt_frb(t[i * e + j], t[(i - 1) * e + j], 1);
			}
		}
		gt_set_unity(r);
		for (int k = l - 1; k >= 0; k--) {
			gt_sqr(r, r);
			for (size_t i = 0; i < f; i++) {
				int8_t d = naf[i * (RLC_FP_BITS + 1) + k];
				if (d > 0) {
					gt_mul(r, r, t[i * e + d / 2]);
				} else if (d < 0) {
					gt_inv(u, t[i * e + (-d) / 2]);
					gt_mul(r, r, u);
				}
			}
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		gt_free(u);
		for (size_t i = 0; i < f * e; i++) {
			gt_free(t[i]);
		}
		for (int i = 0; i < RLC_EP_DIM; i++) {
			bn_free(c[i]);
		}
	}
}
#endif

#if FP_PRIME == 688
/**
 * Coefficients of x^0 up to x^12 in Phi_42(x) = x^12 + x^11 - x^9 - x^8 +
 * x^6 - x^4 - x^3 + x + 1, for the membership tests of the BLS42 curve.
 */
static const int B42_PHI[13] = { 1, 1, 0, -1, -1, 0, 1, 0, -1, -1, 0, 1, 1 };

/* Simultaneous multiplication that, unlike those with a decomposition by an
 * endomorphism, holds for points outside the subgroup of order r. */
TMPL_EC_MUL_SIM_PLAIN(ep, RLC_FP_BITS);
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void gt_rand(gt_t a) {
	gt_rand_imp(a);
	pc_exp(a, a);
}

void gt_get_gen(gt_t g) {
    gt_copy(g, core_get()->gt_g);
}

#if FP_PRIME == 318 || (FP_PRIME == 381 && defined(EC_SUPER))

int g1_is_valid(const g1_t a) {
	g1_t u, v;
	bn_t d;
	int r = 0;

	if (g1_is_infty(a)) {
		return 0;
	}

	g1_null(u);
	g1_null(v);
	bn_null(d);

	RLC_TRY {
		g1_new(u);
		g1_new(v);
		bn_new(d);

		/* The endomorphism psi acts as [p] on the whole curve, so checking
		 * [p]P == [d]P gives [c * r]P = O in p = d + c * r, and thus [r]P = O
		 * because the cofactor #E/r is coprime to c. */
		fp_prime_get_par(d);
		ep4_mul_basic(u, a, d);
		ep4_psi(v, a);
		r = g1_on_curve(a) && (g1_cmp(u, v) == RLC_EQ);
	} RLC_CATCH_ANY {
		r = 0;
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		g1_free(u);
		g1_free(v);
		bn_free(d);
	}

	return r;
}

#else

int g1_is_valid(const g1_t a) {
	bn_t n, t;
	g1_t u, v, w;
	size_t l0, l1, r = 0;
	int8_t naf0[RLC_FP_BITS + 1], naf1[RLC_FP_BITS + 1];

	if (g1_is_infty(a)) {
		return 0;
	}

	bn_null(n);
	bn_null(t);
	g1_null(u);
	g1_null(v);
	g1_null(w);

	RLC_TRY {
		bn_new(n);
		bn_new(t);
		g1_new(u);
		g1_new(v);
		g1_new(w);

		ep_curve_get_cof(n);
		if (bn_cmp_dig(n, 1) == RLC_EQ) {
			/* If curve has prime order, simpler to check if point on curve. */
			r = g1_on_curve(a);
		} else {
			fp_prime_get_par(n);
			switch (ep_curve_is_pairf()) {
				/* Formulas from "Co-factor clearing and subgroup membership
				 * testing on pairing-friendly curves" by El Housni, Guillevic,
				 * Piellard. https://eprint.iacr.org/2022/352.pdf */
				case EP_B12:
				case EP_B24:
				case EP_B48:
					/* Check [\psi^2(P) == [-z^2]P. */
					bn_sqr(n, n);
					if (ep_curve_is_pairf() == EP_B24) {
						/* Check [\psi^2(P) == [-z^4]P. */
						bn_sqr(n, n);
					}
					if (ep_curve_is_pairf() == EP_B48) {
						/* Check [\psi^2(P) == [-z^8]P. */
						bn_sqr(n, n);
						bn_sqr(n, n);
					}
					g1_mul_any(u, a, n);
					g1_neg(u, u);
					ep_psi(v, a);
					ep_psi(v, v);
					r = g1_on_curve(a) && (g1_cmp(v, u) == RLC_EQ);
					break;
#if FP_PRIME == 688
				case EP_B42:
					/* The test \psi(P) == [-z^7]P is unsound, because
					 * z^2 - z + 1 shares a factor with the cofactor. Write
					 * Phi_42(z) = a_1 * z^7 + a_0 instead, for a_1 = z^5 +
					 * z^4 - z^2 - z and a_0 = (z - 1) * a_1 + 1, and check
					 * that [a_0]P - [a_1](beta * x, y) == O: the eigenvalue
					 * is -z^7 and the norm a_0^2 + a_0 * a_1 + a_1^2 is
					 * coprime to the cofactor. */
					bn_add_dig(t, n, 1);
					bn_mul(t, t, n);
					bn_mul(t, t, n);
					bn_sub_dig(t, t, 1);
					bn_mul(t, t, n);
					bn_sub_dig(t, t, 1);
					bn_mul(t, t, n);
					bn_sub_dig(n, n, 1);
					bn_mul(n, n, t);
					bn_add_dig(n, n, 1);
					g1_copy(u, a);
					fp_mul(u->x, u->x, ep_curve_get_beta());
					g1_neg(u, u);
					ep_mul_sim_plain(v, a, n, u, t);
					r = g1_on_curve(a) && g1_is_infty(v);
					break;
#endif
				/* if (u % 2) == 0, check (u**4)*\psi(P) == P
    		 	* else check (u**4-1)//2 * (\psi(P) - P) == P */
				case EP_AFG16:
					bn_sqr(n, n);
					bn_sqr(n, n);
					ep_psi(u, a);
					if (!bn_is_even(n)) {
						bn_sub_dig(n, n, 1);
						bn_hlv(n, n);
						g1_sub(u, u, a);
						g1_norm(u, u);
					}
					g1_mul_any(u, u, n);
					r = g1_on_curve(a) && (g1_cmp(u, a) == RLC_EQ);
					break;
				/* Formulas from "Fast Subgroup Membership Testings on Pairing-
				 * friendly Curves" by Yu Dai, Kaizhan Lin, Chang-An Zhao,
				 * Zijian Zhou. https://eprint.iacr.org/2022/348.pdf */
				case EP_K16:
				    /* If u = 25 or 45 mod 70 then a1 = ((u//5)**4 + 5)//14
					 * is an integer by definition. */
					bn_div_dig(n, n, 5);
					bn_sqr(n, n);
					bn_sqr(n, n);
					bn_add_dig(n, n, 5);
					bn_div_dig(n, n, 14);
					bn_mul_dig(n, n, 17);
					bn_neg(n, n);
					bn_add_dig(n, n, 6);
					/* Compute P1 = a1*P. */
					g1_mul_any(w, a, n);
					/* Compute \psi([17]P1) - [31]P1 */
					g1_dbl(u, w);
					g1_dbl(u, u);
					g1_dbl(u, u);
					g1_dbl(v, u);
					g1_add(u, v, w);
					g1_dbl(v, v);
					g1_sub(v, v, w);
					ep_psi(u, u);
					g1_add(u, u, v);
					g1_neg(u, u);
					r = g1_on_curve(a) && (g1_cmp(u, a) == RLC_EQ);
					break;
				case EP_FM16:
					/* Check that P == (u**4)*\phi(P). */
					g1_mul_any(u, a, n);
					g1_mul_any(u, u, n);
					g1_mul_any(u, u, n);
					g1_mul_any(u, u, n);
					ep_psi(u, u);
					r = g1_on_curve(a) && (g1_cmp(u, a) == RLC_EQ);
					break;
				case EP_K18:
					/* Check that [a_0]P + [a_1]\psi(P)) == O, for
					 * a_0 = 19a_1 + 1, a_1 = (x/7)^3 */
					bn_div_dig(n, n, 7);
					bn_sqr(t, n);
					bn_mul(n, n, t);
					bn_mul_dig(t, n, 19);
					bn_add_dig(t, t, 1);
					ep_psi(v, a);

					l0 = l1 = RLC_FP_BITS + 1;
					bn_rec_naf(naf0, &l0, t, 2);
					bn_rec_naf(naf1, &l1, n, 2);

					ep_copy(u, a);
					for (int i = RLC_MAX(l0, l1) - 2; i >= 0; i--) {
						g1_dbl(u, u);
						if (naf0[i] > 0) {
							g1_add(u, u, a);
						}
						if (naf0[i] < 0) {
							g1_sub(u, u, a);
						}
						if (naf1[i] > 0) {
							g1_add(u, u, v);
						}
						if (naf1[i] < 0) {
							g1_sub(u, u, v);
						}
					}
					if (bn_sign(n) == RLC_NEG) {
						g1_neg(u, u);
					}
					r = g1_on_curve(a) && g1_is_infty(u);
					break;
				case EP_FM18:
					/* Check that [u^3 - 1]P == \psi(P). */
					ep_psi(u, a);
					bn_sqr(t, n);
					bn_mul(t, t, n);
					bn_sub_dig(t, t, 1);
					g1_mul_any(v, a, t);
					r = g1_on_curve(a) && (g1_cmp(u, v) == RLC_EQ);
					break;
				case EP_SG18:
					/* Check that [9u^3+2]\psi(P) == -P. */
					/* Apply \psi twice to get the other beta. */
					ep_psi(u, a);
					ep_psi(u, u);
					g1_mul_any(v, u, n);
					g1_mul_any(v, v, n);
					g1_mul_any(v, v, n);
					g1_mul_dig(v, v, 9);
					g1_dbl(u, u);
					g1_add(v, v, u);
					g1_norm(v, v);
					g1_neg(v, v);
					r = g1_on_curve(a) && (g1_cmp(a, v) == RLC_EQ);
					break;
#if FP_PRIME == 1023 || FP_PRIME == 1381
				case EP_CP12:
				case EP_CP24:
					/* Check that [a]P + [b](beta * x, y) == O, which only the
					 * points of G_1 satisfy. */
					if (ep_param_get() == CP_PARAM) {
						const char *s = strchr(CP_MEM, ';');
						bn_read_str(n, CP_MEM, s - CP_MEM, 16);
						bn_read_str(t, s + 1, strlen(s + 1), 16);
						g1_copy(u, a);
						fp_mul(u->x, u->x, ep_curve_get_beta());
						ep_mul_sim_plain(v, a, n, u, t);
						r = g1_on_curve(a) && g1_is_infty(v);
						break;
					}
					/* Fall through. */
#endif
				default:
					pc_get_ord(n);
					bn_sub_dig(n, n, 1);
					/* Otherwise, check order explicitly. */
					g1_mul_any(u, a, n);
					g1_neg(u, u);
					r = g1_on_curve(a) && (g1_cmp(u, a) == RLC_EQ);
					break;
			}
		}
	} RLC_CATCH_ANY {
		r = 0;
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(t);
		g1_free(u);
		g1_free(v);
		g1_free(w);
	}

	return r;
}

#endif

int g2_is_valid(const g2_t a) {
#if FP_PRIME >= 1536 || FP_PRIME == 318 || \
	(FP_PRIME == 381 && defined(EC_SUPER))
	return g1_is_valid(a);
#else
	g2_t s, t, u, v, w;
	bn_t n, m;
	dig_t rem;
	int r = 0;

	if (g2_is_infty(a)) {
		return 0;
	}

	bn_null(n);
	bn_null(m);
	g2_null(s);
	g2_null(t);
	g2_null(u);
	g2_null(v);
	g2_null(w);

	RLC_TRY {
		bn_new(n);
		bn_new(m);
		g2_new(s);
		g2_new(t);
		g2_new(u);
		g2_new(v);
		g2_new(w);

		fp_prime_get_par(n);
		switch (ep_curve_is_pairf()) {
			/* Formulas from "Co-factor clearing and subgroup membership
			* testing on pairing-friendly curves" by El Housni, Guillevic,
			* Piellard. https://eprint.iacr.org/2022/352.pdf */
			case EP_B12:
			case EP_B24:
			case EP_B48:
				/* Check \psi(P) == [z]P. */
				fp_prime_get_par(n);
				g2_mul_any(u, a, n);
				g2_frb(v, a, 1);
				r = g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				break;
#if FP_PRIME == 688
			case EP_B42:
				/* Check \psi(P) == [z]P, which alone is unsound because
				 * p - z shares a factor with the cofactor. Then \psi acts
				 * as z on P, so check Phi_42(\psi)(P) = [r]P == O with
				 * Horner's rule, from the coefficients of x^11 down. */
				g2_mul_any(u, a, n);
				g2_frb(v, a, 1);
				r = g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				g2_add(u, v, a);
				for (int i = 10; i >= 0; i--) {
					g2_frb(u, u, 1);
					if (B42_PHI[i] > 0) {
						g2_add(u, u, a);
					} else if (B42_PHI[i] < 0) {
						g2_sub(u, u, a);
					}
				}
				r &= g2_is_infty(u);
				break;
#endif
			/* Formulas from "Fast Subgroup Membership Testings for G1,
			 * G2 and GT on Pairing-friendly Curves" by Dai et al.
			 * https://eprint.iacr.org/2022/348.pdf */
			case EP_BN:
				/*Check that [z+1]P+[z]\psi(P)+[z]\psi^2(P)=[2z]\psi^3(P)*/
				g2_mul_any(u, a, n);
				g2_frb(v, u, 1);
				g2_add(u, u, a);
				g2_add(u, u, v);
				g2_frb(v, v, 1);
				g2_add(u, u, v);
				g2_frb(v, v, 1);
                g2_dbl(v, v);
				r = g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				break;
			/* If u is even, check that [u*p^3]P = P
			 * else check [p^5]P = [u]P. */
			case EP_AFG16:
				g2_mul_any(u, a, n);
				if (bn_is_even(n)) {
					g2_frb(v, u, 3);
					g2_copy(u, a);
				} else {
					g2_frb(v, a, 5);
				}
				r = g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				break;
			/* Formulas from "Fast Subgroup Membership Testings for G1,
			 * G2 and GT on Pairing-friendly Curves" by Dai et al.
			 * https://eprint.iacr.org/2022/348.pdf
			 * Paper has u = 45 mod 70, we ran their code for u = 25 mod 70. */
			case EP_K16:
				bn_mod_dig(&rem, n, 70);
				if (rem == 45) {
					bn_neg(n, n);
				}
				/* Compute s = (\pm u - 25)/70. */
				bn_sub_dig(n, n, 25);
				bn_div_dig(n, n, 70);
				/* [11s+4, 9s+3, 3s+1, -(3s+1), -13*u-5, -7*u-3, u, -11s-4] */
				/* or [11s+4, -9s-3, 3s+1, 3s+1, -13*u-5, 7*u+3, u, 11s+4]. */
				g2_mul_any(u, a, n);	/* u = a^s*/
				g2_frb(w, u, 6);
				g2_dbl(s, u);
				g2_add(v, s, a);
				g2_add(t, v, u);		/* t = a^(3s + 1) */
				g2_copy(u, v);			/* u = a^(2s + 1)*/
				g2_frb(v, t, 2);
				g2_add(w, w, v);
				g2_frb(v, t, 3);
				if (rem == 45) {
					g2_add(w, w, v);
				} else {
					g2_sub(w, w, v);
				}
				g2_dbl(v, t);
				g2_add(t, t, v);		/* t = a^(9s + 3). */
				g2_frb(v, t, 1);
				if (rem == 45) {
					g2_neg(v, v);
				}
				g2_add(w, w, v);
				g2_sub(s, t, s);		/* s = a^(7s + 3). */
				g2_frb(v, s, 5);
				if (rem == 45) {
					g2_add(w, w, v);
				} else {
					g2_sub(w, w, v);
				}
				g2_add(t, t, u);		/* t = a^(11s + 4). */
				g2_add(w, w, t);
				g2_frb(v, t, 7);
				if (rem == 45) {
					g2_add(w, w, v);
				} else {
					g2_sub(w, w, v);
				}
				g2_add(t, t, u);		/* t = a^(13s + 5). */
				g2_frb(t, t, 4);
				r = g2_on_curve(a) && (g2_cmp(w, t) == RLC_EQ);
				break;
			case EP_FM16:
				/* Check that u*Q == psi(Q). */
				g2_mul_any(u, a, n);
				g2_frb(v, a, 1);
				r = g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				break;
			case EP_K18:
				/* Check that P + u*psi2P + 2*psi3P == \mathcal{O}. */
				g2_frb(u, a, 2);
				g2_frb(v, u, 1);
				g2_dbl(v, v);
				g2_mul_any(u, u, n);
				g2_add(v, v, u);
				g2_neg(u, v);
				r = g2_on_curve(a) && (g2_cmp(u, a) == RLC_EQ);
				break;
			case EP_FM18:
				/* Check that Q == -u*\psi^2(Q). */
				bn_neg(n, n);
				g2_mul_any(u, a, n);
				g2_frb(u, u, 2);
				r = g2_on_curve(a) && (g2_cmp(u, a) == RLC_EQ);
				break;
			case EP_SG18:
				/* Check that 3u*P + 2\psi^2(P) == \psi^5P] and [3]P \eq O. */
				bn_mul_dig(n, n, 3);
				g2_mul_any(u, a, n);
				r = g2_is_infty(a) == 0;
				g2_frb(v, a, 2);
				g2_add(u, u, v);
				g2_add(u, u, v);
				g2_frb(v, a, 5);
				r &= g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				break;
			case EP_SG54:
				/* Check that \psi^11(P) == [3u^2]P, whose kernel in the
				 * twist over Fp^9 is exactly the subgroup of order r. */
				ep_curve_frbase(n);
				g2_mul_any(u, a, n);
				g2_frb(v, a, 11);
				r = g2_on_curve(a) && (g2_cmp(u, v) == RLC_EQ);
				break;
#if FP_PRIME == 1023 || FP_PRIME == 1381
			case EP_CP12:
			case EP_CP24:
				/* With c the first row of the lattice of the Frobenius
				 * decompositions, check that sum c_i psi^i(P) == O, as the
				 * resultant of sum c_i x^i and the characteristic polynomial
				 * of psi is coprime to the cofactor. */
				if (ep_curve_get_lat() != NULL) {
					pc_lat_g2(v, a);
					r = g2_on_curve(a) && g2_is_infty(v);
					break;
				}
				/* Fall through. */
#endif
			default:
				pc_get_ord(n);
				bn_sub_dig(n, n, 1);
				/* Otherwise, check order explicitly. */
				g2_mul_any(u, a, n);
				g2_neg(u, u);
				r = g2_on_curve(a) && (g2_cmp(u, a) == RLC_EQ);
				break;
		}
		/* Points of order 2 are never in G_2, which has odd order. The twist
		 * y^2 = x^3 + ax of the KSS16 curves has (0, 0), where the complete
		 * formulas for addition fail and both sides of a test above can end
		 * at infinity, so reject them explicitly. */
		g2_neg(s, a);
		r = r && (g2_cmp(s, a) != RLC_EQ);
	} RLC_CATCH_ANY {
		r = 0;
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(m);
		g2_free(s);
		g2_free(t);
		g2_free(u);
		g2_free(v);
		g2_free(w);
	}

	return r;
#endif
}

int gt_is_valid(const gt_t a) {
	bn_t n, m;
	gt_t s, t, u, v, w;
	int l, r = 0;
	const int *b;
	dig_t rem;

	if (gt_is_unity(a)) {
		return 0;
	}

	bn_null(n);
	bn_null(m);
	gt_null(s);
	gt_null(t);
	gt_null(u);
	gt_null(v);
	gt_null(w);

	RLC_TRY {
		bn_new(n);
		bn_new(m);
		gt_new(s);
		gt_new(t);
		gt_new(u);
		gt_new(v);
		gt_new(w);

		fp_prime_get_par(n);
		b = fp_prime_get_par_sps(&l);
		switch (ep_curve_is_pairf()) {
			/* Formulas from "Families of SNARK-friendly 2-chains of
			 * elliptic curves" by Housni and Guillevic.
			 * https://eprint.iacr.org/2021/1359.pdf */
			case EP_B12:
				if (core_get()->ep_id == B12_P383) {
					/* GT-strong, so test for cyclotomic only. */
					r = 1;
				} else {
					/* Check that a^u = a^p. */
					gt_frb(u, a, 1);
					fp12_exp_cyc_sps((void *)v, (void *)a, b, l, bn_sign(n));
					r = (gt_cmp(u, v) == RLC_EQ);
				}
				r &= fp12_test_cyc((void *)a);
				break;
			case EP_SS3:
				/* Check that a^d = a^p, which gives a^(c * r) = 1 in
				 * p = d + c * r, and thus a^r = 1 because Phi_12(p)/r is
				 * coprime to c. */
				gt_frb(u, a, 1);
				fp12_exp_cyc_sps((void *)v, (void *)a, b, l, bn_sign(n));
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp12_test_cyc((void *)a);
				break;
			case EP_B24:
				/* Check that a^u = a^p. */
				gt_frb(u, a, 1);
				fp24_exp_cyc_sps((void *)v, (void *)a, b, l, bn_sign(n));
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp24_test_cyc((void *)a);
				break;
			case EP_B48:
				/* Check that a^u = a^p. */
				gt_frb(u, a, 1);
				fp48_exp_cyc_sps((void *)v, (void *)a, b, l, bn_sign(n));
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp48_test_cyc((void *)a);
				break;
#if FP_PRIME == 688
			case EP_B42:
				/* Check that a^u = a^p, which alone is unsound because
				 * p - u shares a factor with Phi_6(p), and that a^Phi_42(p)
				 * = 1 with Horner's rule, as gcd(p - u, Phi_42(p)) = r. */
				gt_frb(u, a, 1);
				fp42_exp_cyc_sps((void *)v, (void *)a, b, l, bn_sign(n));
				r = !fp42_is_zero((void *)a) && (gt_cmp(u, v) == RLC_EQ);
				if (r) {
					fp42_inv((void *)w, (void *)a);
					gt_mul(u, u, a);
					for (int i = 10; i >= 0; i--) {
						gt_frb(u, u, 1);
						if (B42_PHI[i] > 0) {
							gt_mul(u, u, a);
						} else if (B42_PHI[i] < 0) {
							gt_mul(u, u, w);
						}
					}
					r = gt_is_unity(u);
				}
				break;
#endif
			/* Formulas from "Fast Subgroup Membership Testings for G1,
			 * G2 and GT on Pairing-friendly Curves" by Dai et al.
			 * https://eprint.iacr.org/2022/348.pdf */
			case EP_BN:
				/*Check that [z+1]P+[z]\psi(P)+[z]\psi^2(P)=[2z]\psi^3(P)*/
				fp12_exp_cyc_sps((void *)u, (void *)a, b, l, bn_sign(n));
				gt_frb(v, u, 1);
				gt_mul(u, u, a);
				gt_mul(u, u, v);
				gt_frb(v, v, 1);
				gt_mul(u, u, v);
				gt_frb(v, v, 1);
				gt_sqr(v, v);
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp12_test_cyc((void *)a);
				break;
			/* If u is even, check that [u*p^3]P = P
			 * else check [p^5]P = [u]P. */
			case EP_AFG16:
				fp_prime_get_par(n);
				gt_exp(u, a, n);
				if (bn_is_even(n)) {
					gt_frb(v, u, 3);
					gt_copy(u, a);
				} else {
					gt_frb(v, a, 5);
				}
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp16_test_cyc((void *)a);
				break;
			case EP_K16:
				fp_prime_get_par(n);
				bn_mod_dig(&rem, n, 70);
				if (rem == 45) {
					bn_neg(n, n);
				}
				/* Compute s = (u - 25)/70. */
				bn_sub_dig(n, n, 25);
				bn_div_dig(n, n, 70);
				/* Vectors for u = 25 or 45 mod 70 below, respectively:     */
				/* [11s+4, 9s+3, 3s+1, -(3s+1), -13*u-5, -7*u-3, u, -11s-4] */
				/* or [11s+4, -9s-3, 3s+1, 3s+1, -13*u-5, 7*u+3, u, 11s+4]. */
				gt_exp(u, a, n);	/* u = a^s*/
				gt_frb(w, u, 6);
				gt_sqr(s, u);
				gt_mul(v, s, a);
				gt_mul(t, v, u);		/* t = a^(3s + 1) */
				gt_copy(u, v);			/* u = a^(2s + 1)*/
				gt_frb(v, t, 2);
				gt_mul(w, w, v);
				gt_frb(v, t, 3);
				if (rem != 45) {
					gt_inv(v, v);
				}
				gt_mul(w, w, v);
				gt_sqr(v, t);
				gt_mul(t, t, v);		/* t = a^(9s + 3). */
				gt_frb(v, t, 1);
				if (rem == 45) {
					gt_inv(v, v);
				}
				gt_mul(w, w, v);
				gt_inv(s, s);
				gt_mul(s, t, s);		/* s = a^(7s + 3). */
				gt_frb(v, s, 5);
				if (rem != 45) {
					gt_inv(v, v);
				}
				gt_mul(w, w, v);
				gt_mul(t, t, u);		/* t = a^(11s + 4). */
				gt_mul(w, w, t);
				gt_frb(v, t, 7);
				if (rem != 45) {
					gt_inv(v, v);
				}
				gt_mul(w, w, v);
				gt_mul(t, t, u);		/* t = a^(13s + 5). */
				gt_frb(t, t, 4);
				r = (gt_cmp(w, t) == RLC_EQ);
				r &= fp16_test_cyc((void *)a);
				break;
			case EP_FM16:
				/* Check that u*Q == psi(Q). */
				fp_prime_get_par(n);
				gt_exp(u, a, n);
				gt_frb(v, a, 1);
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp16_test_cyc((void *)a);
				break;
			case EP_K18:
				/* Check that P + u*psi2P + 2*psi3P == \mathcal{O}. */
				gt_frb(u, a, 2);
				gt_frb(v, u, 1);
				gt_sqr(v, v);
				fp18_exp_cyc_sps((void *)u, (void *)u, b, l, bn_sign(n));
				gt_mul(v, v, u);
				gt_inv(u, v);
				r = (gt_cmp(u, a) == RLC_EQ);
				r &= fp18_test_cyc((void *)a);
				break;
			case EP_FM18:
				/* Check that Q == -u*\psi^2(Q). */
				bn_neg(n, n);
				gt_exp(u, a, n);
				gt_frb(u, u, 2);
				r = (gt_cmp(u, a) == RLC_EQ);
				r &= fp18_test_cyc((void *)a);
				break;
			case EP_SG18:
				/* Check that a^(3u) * \psi^2(a)^2 == \psi^5(a). */
				fp_prime_get_par(n);
				bn_mul_dig(n, n, 3);
				fp18_exp_cyc((void *)u, (void *)a, n);
				gt_frb(v, a, 2);
				gt_mul(u, u, v);
				gt_mul(u, u, v);
				gt_frb(v, a, 5);
				r = (gt_cmp(u, v) == RLC_EQ);
				r &= fp18_test_cyc((void *)a);
				break;
			case EP_SG54:
				/* Check that a^(3u) * \psi(a) * \psi^10(a) == 1, since
				 * p^10 + p + 3u = 0 mod r and the gcd of p^10 + p + 3u and
				 * Phi_54(p) is r. */
				fp_prime_get_par(n);
				bn_mul_dig(n, n, 3);
				fp54_exp_cyc((void *)u, (void *)a, n);
				gt_frb(v, a, 1);
				gt_mul(u, u, v);
				gt_frb(v, v, 9);
				gt_mul(u, u, v);
				r = gt_is_unity(u);
				r &= fp54_test_cyc((void *)a);
				break;
#if FP_PRIME == 1023 || FP_PRIME == 1381
			case EP_CP12:
			case EP_CP24:
				/* With c the first row of the lattice, check that the product
				 * of psi^i(a)^c_i is one, as sum c_i p^i = m * r with m
				 * coprime to Phi_k(p)/r. The exponentiations assume that a
				 * is in the cyclotomic subgroup, so test it first. */
				if (ep_curve_get_lat() != NULL) {
					r = RLC_CAT(RLC_GT_LOWER, test_cyc)((void *)a);
					if (r) {
						pc_lat_gt(v, a);
						r = gt_is_unity(v);
					}
					break;
				}
				/* Fall through. */
#endif
			default:
				/* Common case. The inversion assumes that a is in the
				 * cyclotomic subgroup, so test it too, and the exponentiation
				 * must not assume that a is in G_T, as a decomposition with
				 * the Frobenius would. */
				pc_get_ord(n);
				bn_sub_dig(n, n, 1);
				gt_exp_any(u, a, n);
				gt_inv(u, u);
				r = (gt_cmp(u, a) == RLC_EQ);
				switch (ep_curve_embed()) {
					case 2:
						r &= fp2_test_cyc((void *)a);
						break;
					case 8:
						r &= fp8_test_cyc((void *)a);
						break;
					case 12:
						r &= fp12_test_cyc((void *)a);
						break;
				}
				break;
		}
		/* G_T has odd order, so it never holds -1, the only element of order
		 * 2 in the multiplicative group. Some tests above only check that the
		 * norm is one, which -1 passes, and rely on the family test to reject
		 * it. The product is generic, as squarings may assume a cyclotomic
		 * element. */
		gt_mul(s, a, a);
		r = r && !gt_is_unity(s);
	} RLC_CATCH_ANY {
		r = 0;
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(n);
		bn_free(m);
		gt_free(s);
		gt_free(t);
		gt_free(u);
		gt_free(v);
		gt_free(w);
	}

	return r;
}

int g1_read_bin(g1_t a, const uint8_t *bin, size_t len) {
	if (RLC_CAT(RLC_G1_LOWER, read_bin)(a, bin, len) != RLC_OK) {
		return RLC_ERR;
	}
	/* Points on the curve may lie outside the subgroup of prime order. */
	if (!g1_is_infty(a) && !g1_is_valid(a)) {
		RLC_THROW(ERR_NO_VALID);
		return RLC_ERR;
	}
	return RLC_OK;
}

int g2_read_bin(g2_t a, const uint8_t *bin, size_t len) {
	if (RLC_CAT(RLC_G2_LOWER, read_bin)(a, bin, len) != RLC_OK) {
		return RLC_ERR;
	}
	/* Points on the curve may lie outside the subgroup of prime order. */
	if (!g2_is_infty(a) && !g2_is_valid(a)) {
		RLC_THROW(ERR_NO_VALID);
		return RLC_ERR;
	}
	return RLC_OK;
}

int gt_read_bin(gt_t a, const uint8_t *bin, size_t len) {
	if (RLC_CAT(RLC_GT_LOWER, read_bin)(a, bin, len) != RLC_OK) {
		return RLC_ERR;
	}
	/* Field elements may lie outside the subgroup of prime order. */
	if (!gt_is_unity(a) && !gt_is_valid(a)) {
		RLC_THROW(ERR_NO_VALID);
		return RLC_ERR;
	}
	return RLC_OK;
}
