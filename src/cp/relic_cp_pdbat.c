/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2025 RELIC Authors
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
 * Implementation of batch pairing delegation protocols.
 *
 * @ingroup cp
 */

#include "relic.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Statistical distance 1/2^\sigma between sampling and uniform distribution.
 */
#define RAND_DIST		40

/**
 * Bound \tau on how many elements the adversary can compute.
 */
#define BND_TIME		70

/**
 * Length \varphi = ceil((\sigma - 1)/2) + \tau of the exponents in AMORE.
 */
#define AMORE_EXP		(RAND_DIST / 2 + BND_TIME)

/**
 * Length \varphi - \sigma of the blinding of the AMORE key in each execution.
 */
#define AMORE_BLD		(AMORE_EXP - RAND_DIST)

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int cp_pdbat_gen(g1_t u, g2_t v, gt_t e) {
	int result = RLC_OK;

	RLC_TRY {
		g1_rand(u);
		g2_rand(v);
		pc_map(e, u, v);
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	return result;
}

int cp_pdbat_ask(bn_t *l, bn_t *b, g1_t *z, g2_t c, const g1_t u, const g2_t v,
		const g1_t *p, const g2_t *q, size_t m) {
	bn_t n;
	int result = RLC_OK;

	/* A single argument at infinity would let the answer reveal e(U, V),
	 * so reject such arguments before using the key. */
	for (size_t i = 0; i < m; i++) {
		if (g1_is_infty(p[i]) || g2_is_infty(q[i])) {
			return RLC_ERR;
		}
	}

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		pc_get_ord(n);
		for (size_t i = 0; i < m; i++) {
			bn_rand_mod(l[i], n);
			bn_rand(b[i], RLC_POS, RAND_DIST);
			g1_mul_sim(z[i], p[i], b[i], u, l[i]);
		}
		g2_mul_sim_lot(c, q, l, m);
		g2_sub(c, c, v);
		g2_norm(c, c);
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	} RLC_FINALLY {
		bn_free(n);
	}

	return result;
}

int cp_pdbat_ans(gt_t *w, const g1_t *z, const g2_t i, const g1_t u,
		const g1_t *p, const g2_t *q, size_t m) {
	g1_t *_p = (g1_t *)RLC_ALLOCA(g1_t, m + 1);
	g2_t *_q = (g2_t *)RLC_ALLOCA(g2_t, m + 1);
	int result = RLC_OK;

	if (_p == NULL || _q == NULL) {
		RLC_FREE(_p);
		RLC_FREE(_q);
		RLC_THROW(ERR_NO_MEMORY);
		return RLC_ERR;
	}

	for (size_t i = 0; i <= m; i++) {
		g1_null(_p[i]);
		g2_null(_q[i]);
	}

	RLC_TRY {
		for (size_t i = 0; i < m; i++) {
			g1_new(_p[i]);
			g2_new(_q[i]);
			g1_copy(_p[i], z[i]);
			g2_copy(_q[i], q[i]);
		}
		g1_new(_p[m]);
		g2_new(_q[m]);
		g1_neg(_p[m], u);
		g2_copy(_q[m], i);
		pc_map_sim(w[0], _p, _q, m + 1);
		for (size_t i = 0; i < m; i++) {
			pc_map(w[i + 1], p[i], q[i]);
		}
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	} RLC_FINALLY {
		for (size_t i = 0; i <= m; i++) {
			g1_free(_p[i]);
			g2_free(_q[i]);
		}
		RLC_FREE(_p);
		RLC_FREE(_q);
	}

	return result;
}

int cp_pdbat_ver(gt_t *rs, const gt_t *w, const bn_t *b, const gt_t e,
		size_t m) {
	gt_t u;
	int ok, result = 0;

	gt_null(u);

	RLC_TRY {
		gt_new(u);

		ok = gt_is_valid(w[0]);
		for (size_t i = 0; i < m; i++) {
			ok &= gt_is_valid(w[i + 1]);
			gt_copy(rs[i], w[i + 1]);
		}
		/* The exponentiations share one chain of squarings. */
		gt_exp_sim_lot(u, w + 1, b, m);
		gt_mul(u, u, e);

		ok &= (gt_cmp(u, w[0]) == RLC_EQ);
		if (!ok) {
			for (size_t i = 0; i < m; i++) {
				gt_set_unity(rs[i]);
			}
		}

		result = ok;
	} RLC_CATCH_ANY {
		result = 0;
	} RLC_FINALLY {
		gt_free(u);
	}

	return result;
}

int cp_mvbat_gen(bn_t *l, g2_t r, g2_t *rs, size_t m) {
	bn_t n;
	int result = RLC_OK;

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		pc_get_ord(n);
		g2_rand(r);
		for (size_t i = 0; i < m; i++) {
			bn_rand_mod(l[i], n);
			g2_mul(rs[i], r, l[i]);
		}
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	} RLC_FINALLY {
		bn_free(n);
	}

	return result;
}

int cp_mvbat_ask(bn_t *b, g2_t *qs, const g2_t *rs, const g2_t *q, size_t m) {
	bn_t n;
	int result = RLC_OK;

	/* An argument at infinity would hand over the blinding term R_i,
	 * so reject such arguments before using it. */
	for (size_t i = 0; i < m; i++) {
		if (g2_is_infty(q[i])) {
			return RLC_ERR;
		}
	}

	bn_null(n);

	RLC_TRY {
		bn_new(n);

		pc_get_ord(n);

		for (size_t i = 0; i < m; i++) {
			bn_rand(b[i], RLC_POS, RAND_DIST);
			g2_mul(qs[i], q[i], b[i]);
			g2_add(qs[i], qs[i], rs[i]);
		}
		g2_norm_sim(qs, qs, m);
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	} RLC_FINALLY {
		bn_free(n);
	}

	return result;
}

int cp_mvbat_ans(gt_t *as, gt_t *bs, const g2_t *qs, const g1_t *p,
		const g2_t *q, size_t m) {
	
	for (size_t i = 0; i < m; i++) {
		pc_map(as[i], p[i], q[i]);
		pc_map(bs[i], p[i], qs[i]);
	}

	return RLC_OK;
}

int cp_mvbat_ver(gt_t *rs, const gt_t *as, const gt_t *bs, const bn_t *b,
		const bn_t *l, const g2_t r, const g1_t *p, size_t m) {
	g1_t u;
	gt_t v, w, alpha;
	int ok, result = 0;

	g1_null(u);
	gt_null(v);
	gt_null(w);
	gt_null(alpha);

	RLC_TRY {
		g1_new(u);
		gt_new(v);
		gt_new(w);
		gt_new(alpha);

		ok = 1;
		for (size_t i = 0; i < m; i++) {
			ok &= gt_is_valid(as[i]);
			ok &= gt_is_valid(bs[i]);
		}

		gt_set_unity(v);
		g1_mul_sim_lot(u, p, l, m);
		pc_map(alpha, u, r);
		for (size_t i = 0; i < m; i++) {
			gt_mul(v, v, bs[i]);
			gt_copy(rs[i], as[i]);
		}
		/* The exponentiations share one chain of squarings. */
		gt_exp_sim_lot(w, as, b, m);
		gt_mul(alpha, alpha, w);

		ok &= (gt_cmp(v, alpha) == RLC_EQ);
		if (!ok) {
			for (size_t i = 0; i < m; i++) {
				gt_set_unity(rs[i]);
			}
		}

		result = ok;
	} RLC_CATCH_ANY {
		result = 0;
	} RLC_FINALLY {
		g1_free(u);
		gt_free(v);
		gt_free(w);
		gt_free(alpha);
	}

	return result;
}

int cp_amore_gen(bn_t s, gt_t e, gt_t *t) {
	bn_t n;
	int result = RLC_OK;

	bn_null(n);

	RLC_TRY {
		bn_new(n);
		pc_get_ord(n);
		bn_rand_mod(s, n);
		/* The key is long-term, so exponentiate in constant time, and keep a
		 * table of the generator for the blinding of each execution. */
		gt_get_gen(e);
		gt_exp_pre(t, e, AMORE_BLD);
		gt_exp_sec(e, e, s);
		gt_inv(e, e);
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	} RLC_FINALLY {
		bn_free(n);
	}
	return result;
}

int cp_amore_ask(bn_t *r, gt_t f, g1_t *c, g2_t x, g2_t d, g1_t u, g2_t v,
		const bn_t s, const gt_t e, const gt_t *t, const g1_t *p,
		const g2_t *q, size_t m) {
	bn_t n, k, z, b, w, *o = NULL;
	gt_t g;
	int result = RLC_OK;
	size_t eps = AMORE_EXP;

	/* A single argument at infinity would put -[s]P in the request or let
	 * the answer reveal e, so reject such arguments before using the key. */
	for (size_t i = 0; i < m; i++) {
		if (g1_is_infty(p[i]) || g2_is_infty(q[i])) {
			return RLC_ERR;
		}
	}

	if (m > 1) {
		o = RLC_ALLOCA(bn_t, m);
		if (o == NULL) {
			RLC_THROW(ERR_NO_MEMORY);
			return RLC_ERR;
		}
		for (size_t i = 0; i < m; i++) {
			bn_null(o[i]);
		}
	}

	bn_null_all(n, k, z, b, w);
	gt_null(g);

	RLC_TRY {
		bn_new_all(n, k, z, b, w);
		gt_new(g);
		for (size_t i = 0; m > 1 && i < m; i++) {
			bn_new(o[i]);
		}

		pc_get_ord(n);
		/* The key of this execution is s' = s - w for a fresh w of eps - sigma
		 * bits, checked against f = e * g^w = e(G_1, G_2)^(-s'), as a key
		 * shared by all executions lets the server take ratios of answers to
		 * related inputs, whose exponents are short combinations of the r_i
		 * that reveal e. The exponentiation does not depend on the inputs. */
		bn_rand(w, RLC_POS, AMORE_BLD);
		gt_exp_fix(g, t, w, AMORE_BLD);
		gt_mul(f, e, g);
		/* Sample r from Z_q* and compute U = [z]P. */
		bn_rand_mod(z, n);
		g1_mul_gen(u, z);
		/* Compute V = [s'/z]Q, blinding z as inversion takes variable time,
		 * since z and s'/z together reveal the key s'. */
		bn_rand_mod(b, n);
		bn_mul(k, z, b);
		bn_mod(k, k, n);
		bn_mod_inv(k, k, n);
		bn_mul(k, k, b);
		bn_mod(k, k, n);
		bn_add(b, s, n);
		bn_sub(b, b, w);
		bn_mul(k, k, b);
		bn_mod(k, k, n);
		g2_mul_gen(v, k);
		/* The blinding factor is no longer needed, so b keeps the base of
		 * the Frobenius decomposition that the server uses in G_T. */
		ep_curve_frbase(b);

		if (m == 1) {
			g1_add(c[0], p[0], u);
			g1_mul_sec(c[0], c[0], k);
			g1_neg(c[0], c[0]);
			if (ep_curve_is_pairf() == EP_BN || ep_curve_embed() <= 2) {
				bn_rand(r[0], RLC_POS, eps);
			} else {
				bn_rand_frb(r[0], b, n, eps);
			}
			g2_mul(d, q[0], r[0]);
			g2_sub(d, v, d);
		} else {
			/* Mask each C_i = [r_i]P_i + [o_i]U with its own short o_i, and
			 * set D = sum [o_i]Q_i and X = [z](D - V). A mask shared by all
			 * C_i cancels in C_i - C_j and lets the server shift results
			 * between pairs, while recovering the o_i from D is a discrete
			 * logarithm in m >= 2 dimensions. */
			for (size_t i = 0; i < m; i++) {
				do {
					bn_rand(o[i], RLC_POS, eps);
				} while (bn_is_zero(o[i]));
			}
			g2_mul_sim_lot(d, q, o, m);
			g2_sub(x, d, v);
			g2_mul_sec(x, x, z);

			for (size_t i = 0; i < m; i++) {
				if (ep_curve_is_pairf() == EP_BN || ep_curve_embed() <= 2) {
					bn_rand(r[i], RLC_POS, eps);
				} else {
					bn_rand_frb(r[i], b, n, eps);
				}
				g1_mul_sim(c[i], p[i], r[i], u, o[i]);
				if (g1_is_infty(c[i])) {
					result = RLC_ERR;
				}
			}
			g1_norm_sim(c, c, m);
			g2_norm(x, x);
			if (g2_is_infty(x)) {
				result = RLC_ERR;
			}
		}
		g2_norm(d, d);
		if (g2_is_infty(d)) {
			result = RLC_ERR;
		}
	}
	RLC_CATCH_ANY {
		result = RLC_ERR;
	}
	RLC_FINALLY {
		bn_free_all(n, k, z, b, w);
		gt_free(g);
		for (size_t i = 0; m > 1 && i < m; i++) {
			bn_free(o[i]);
		}
		RLC_FREE(o);
	}
	return result;
}

int cp_amore_ans(gt_t *gs, const g1_t *c, const g2_t x, const g2_t d,
		const g1_t *p, const g2_t *q, size_t m) {
	g1_t *_p = (g1_t *)RLC_ALLOCA(g1_t, m + 1);
	g2_t *_q = (g2_t *)RLC_ALLOCA(g2_t, m + 1);
	int result = RLC_OK;

	if (_p == NULL || _q == NULL) {
		RLC_FREE(_p);
		RLC_FREE(_q);
		RLC_THROW(ERR_NO_MEMORY);
		return RLC_ERR;
	}

	for (size_t i = 0; i <= m; i++) {
		g1_null(_p[i]);
		g2_null(_q[i]);
	}

	RLC_TRY {
		for (size_t i = 0; i <= m; i++) {
			g1_new(_p[i]);
			g2_new(_q[i]);
		}

		if (m == 1) {
			/* gs_1 = e(p_0, d) * e(c_0, G_2). */
			g1_copy(_p[0], p[0]);
			g2_copy(_q[0], d);
			pc_map(gs[0], p[0], q[0]);
			pc_map_sim_gen(gs[1], _p, _q, 1, c[0]);
		} else {
			for (size_t i = 0; i < m; i++) {
				pc_map(gs[i], p[i], q[i]);
			}

			/* gs_m = prod e(c_i, -q_i) * e(G_1, x), as the inverse of a
			 * single product of m + 1 pairings. */
			for (size_t i = 0; i < m; i++) {
				g1_copy(_p[i], c[i]);
				g2_copy(_q[i], q[i]);
			}
			g1_get_gen(_p[m]);
			g1_neg(_p[m], _p[m]);
			g2_copy(_q[m], x);
			pc_map_sim(gs[m], _p, _q, m + 1);
			gt_inv(gs[m], gs[m]);
		}
	} RLC_CATCH_ANY {
		result = RLC_ERR;
	} RLC_FINALLY {
		for (size_t i = 0; i <= m; i++) {
			g1_free(_p[i]);
			g2_free(_q[i]);
		}
		RLC_FREE(_p);
		RLC_FREE(_q);
	}
	return result;
}

int cp_amore_ver(gt_t *gs, const bn_t *r, const gt_t f, size_t m) {
	int ok, result = 0;
	gt_t t, u;

	gt_null(t);
	gt_null(u);

	RLC_TRY {
		gt_new(t);
		gt_new(u);

		ok = 1;
		for (size_t i = 0; i < m; i++) {
			ok &= gt_is_valid(gs[i]);
		}
		/* The exponentiations share one chain of squarings. */
		gt_exp_sim_lot(u, (const gt_t *)gs, r, m);
		gt_mul(t, u, gs[m]);
		ok &= (gt_cmp(t, f) == RLC_EQ);

		if (!ok) {
			for (size_t i = 0; i < m; i++) {
				gt_set_unity(gs[i]);
			}
		}

		result = ok;
	} RLC_CATCH_ANY {
		result = 0;
	}
	RLC_FINALLY {
		gt_free(t);
		gt_free(u);
	}
	return result;
}
