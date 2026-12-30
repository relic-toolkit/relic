/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2026 RELIC Authors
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
 * Templates for jumps of half-delta division steps (Bernstein and Yang, TCHES
 * 2019) on digit vectors, for constant-time inversion modulo an odd integer.
 *
 * @ingroup tmpl
 */

#ifndef RLC_BN_JMPDS_TMPL_H
#define RLC_BN_JMPDS_TMPL_H

#include "relic_core.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

/**
 * Defines a template for jumps of half-delta division steps, with zeta =
 * -(delta + 1/2) as in libsecp256k1, as the static functions:
 *
 * - P_steps(m, zeta, f, g, s), which performs s <= RLC_DIG - 4 division steps
 *   on the lowest digits f and g, of which f must be odd, and returns the
 *   updated zeta and the transition matrix m = (u, v; q, r) scaled by 2^s, with
 *   the rows packed in single digits within each half;
 * - P_apply(f, g, d, e, m, s, p, rdc, size), which applies the transition
 *   matrix of s division steps to (f, g) and to (d, e), with f = d * a and
 *   g = e * a mod an odd p of size digits, dividing by 2^s exactly by adding
 *   the right multiples of p to d and e, as in update_de of libsecp256k1, for
 *   rdc = -p^(-1) mod 2^RLC_DIG. All values have size + 1 signed digits in
 *   two's complement, and d, e stay in (-2p, p).
 *
 * The time of both depends only on the number of steps and the size, and a
 * size known at compile time lets the compiler unroll the update.
 *
 * @param[in] P			- the prefix of the functions.
 * @param[in] Z			- the signed type of zeta.
 */
#define TMPL_BN_JMPDS(P, Z)													\
	static inline Z P##_steps(dis_t m[4], Z zeta, dig_t f, dig_t g,			\
			int s) {														\
		const int h = RLC_DIG / 2;											\
		dig_t uv, qr, c0, c1;												\
		dis_t u, v, q, r, t0, t1;											\
																			\
		m[0] = m[3] = 1;													\
		m[1] = m[2] = 0;													\
		for (int k, half = 0; half < 2; half++) {							\
			k = (half == 0 ? s / 2 : s - s / 2);							\
			uv = 1;															\
			qr = (dig_t)1 << h;												\
			for (int j = 0; j < k; j++) {									\
				/* c0 is all ones if zeta < 0, c1 if g is odd. */			\
				c0 = zeta >> (8 * sizeof(zeta) - 1);						\
				c1 = -(g & 1);												\
				/* Add (f, u, v) to (g, q, r) if g is odd, negated if		\
				 * zeta < 0. */												\
				g += ((f ^ c0) - c0) & c1;									\
				qr += ((uv ^ c0) - c0) & c1;								\
				/* Swap if zeta < 0 and g is odd, then update zeta. */		\
				c0 &= c1;													\
				zeta = (zeta ^ (dis_t)c0) - 1;								\
				/* When swapping, (f, u, v) becomes the old (g, q, r). */	\
				f += g & c0;												\
				uv += qr & c0;												\
				/* Halve g by doubling (u, v) instead, keeping integer		\
				 * entries. */												\
				g >>= 1;													\
				uv += uv;													\
			}																\
			/* Unpack the signed entries and accumulate the matrix			\
			 * product. */													\
			u = (dis_t)(uv << h) >> h;										\
			v = (dis_t)(uv - u) >> h;										\
			q = (dis_t)(qr << h) >> h;										\
			r = (dis_t)(qr - q) >> h;										\
			t0 = u * m[0] + v * m[2];										\
			t1 = u * m[1] + v * m[3];										\
			m[2] = q * m[0] + r * m[2];										\
			m[3] = q * m[1] + r * m[3];										\
			m[0] = t0;														\
			m[1] = t1;														\
		}																	\
		return zeta;														\
	}																		\
																			\
	static inline void P##_apply(dig_t *f, dig_t *g, dig_t *d, dig_t *e,	\
			const dis_t m[4], int s, const dig_t *p, dig_t rdc,				\
			size_t size) {													\
		const dis_t u = m[0], v = m[1], q = m[2], r = m[3];					\
		const dig_t sd = -RLC_SIGN(d[size]), se = -RLC_SIGN(e[size]);		\
		dig_t f1 = 0, f0 = 0, g1 = 0, g0 = 0;								\
		dig_t d1 = 0, d0 = 0, e1 = 0, e0 = 0;								\
		dig_t fs = 0, gs = 0, ds = 0, es = 0, fi, gi, di, ei, cd, ce;		\
		dis_t md, me;														\
		size_t i;															\
																			\
		/* Choose md and me to clear the low s bits of the sums. */			\
		md = (u & sd) + (v & se);											\
		me = (q & sd) + (r & se);											\
		cd = RLC_MLO_DIG((dig_t)u, d[0]) + RLC_MLO_DIG((dig_t)v, e[0]);		\
		ce = RLC_MLO_DIG((dig_t)q, d[0]) + RLC_MLO_DIG((dig_t)r, e[0]);		\
		md -= (md - RLC_MLO_DIG(cd, rdc)) & RLC_MASK(s);					\
		me -= (me - RLC_MLO_DIG(ce, rdc)) & RLC_MASK(s);					\
																			\
		for (i = 0; i < size; i++) {										\
			fi = f[i];														\
			gi = g[i];														\
			di = d[i];														\
			ei = e[i];														\
			RLC_MAC_DIG(f1, f0, u, fi, 0);									\
			RLC_MAC_DIG(f1, f0, v, gi, 0);									\
			RLC_MAC_DIG(g1, g0, q, fi, 0);									\
			RLC_MAC_DIG(g1, g0, r, gi, 0);									\
			RLC_MAC_DIG(d1, d0, u, di, 0);									\
			RLC_MAC_DIG(d1, d0, v, ei, 0);									\
			RLC_MAC_DIG(d1, d0, md, p[i], 0);								\
			RLC_MAC_DIG(e1, e0, q, di, 0);									\
			RLC_MAC_DIG(e1, e0, r, ei, 0);									\
			RLC_MAC_DIG(e1, e0, me, p[i], 0);								\
			/* Store the previous digits shifted right by s bits. */		\
			if (i > 0) {													\
				f[i - 1] = (fs >> s) | (f0 << (RLC_DIG - s));				\
				g[i - 1] = (gs >> s) | (g0 << (RLC_DIG - s));				\
				d[i - 1] = (ds >> s) | (d0 << (RLC_DIG - s));				\
				e[i - 1] = (es >> s) | (e0 << (RLC_DIG - s));				\
			}																\
			/* Keep the current digits and shift the accumulators by a		\
			 * digit. */													\
			fs = f0;														\
			gs = g0;														\
			ds = d0;														\
			es = e0;														\
			f0 = f1;														\
			g0 = g1;														\
			d0 = d1;														\
			e0 = e1;														\
			f1 = -RLC_SIGN(f1);												\
			g1 = -RLC_SIGN(g1);												\
			d1 = -RLC_SIGN(d1);												\
			e1 = -RLC_SIGN(e1);												\
		}																	\
		/* Only the top digits are signed, and p has none. */				\
		fi = f[i];															\
		gi = g[i];															\
		di = d[i];															\
		ei = e[i];															\
		RLC_MAC_DIG(f1, f0, u, fi, -RLC_SIGN(fi));							\
		RLC_MAC_DIG(f1, f0, v, gi, -RLC_SIGN(gi));							\
		RLC_MAC_DIG(g1, g0, q, fi, -RLC_SIGN(fi));							\
		RLC_MAC_DIG(g1, g0, r, gi, -RLC_SIGN(gi));							\
		RLC_MAC_DIG(d1, d0, u, di, -RLC_SIGN(di));							\
		RLC_MAC_DIG(d1, d0, v, ei, -RLC_SIGN(ei));							\
		RLC_MAC_DIG(e1, e0, q, di, -RLC_SIGN(di));							\
		RLC_MAC_DIG(e1, e0, r, ei, -RLC_SIGN(ei));							\
		f[i - 1] = (fs >> s) | (f0 << (RLC_DIG - s));						\
		g[i - 1] = (gs >> s) | (g0 << (RLC_DIG - s));						\
		d[i - 1] = (ds >> s) | (d0 << (RLC_DIG - s));						\
		e[i - 1] = (es >> s) | (e0 << (RLC_DIG - s));						\
		f[i] = (dis_t)f0 >> s;												\
		g[i] = (dis_t)g0 >> s;												\
		d[i] = (dis_t)d0 >> s;												\
		e[i] = (dis_t)e0 >> s;												\
	}

#endif /* !RLC_BN_JMPDS_TMPL_H */
