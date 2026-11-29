/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2009 RELIC Authors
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
 * @defgroup relic Core functions
 */

/**
 * @file
 *
 * Interface of the library core functions.
 *
 * @ingroup relic
 */

#ifndef RLC_CORE_H
#define RLC_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#include "relic_bn.h"
#include "relic_eb.h"
#include "relic_epx.h"
#include "relic_ed.h"
#include "relic_pc.h"
#include "relic_conf.h"
#include "relic_bench.h"
#include "relic_rand.h"
#include "relic_label.h"
#include "relic_alloc.h"

/*============================================================================*/
/* Constant definitions                                                       */
/*============================================================================*/

/**
 * Indicates that the function executed correctly.
 */
#define RLC_OK			0

/**
 * Indicates that an error occurred during the function execution.
 */
#define RLC_ERR			1

/**
 * Indicates that a comparison returned that the first argument was lesser than
 * the second argument.
 */
#define RLC_LT			-1

/**
 * Indicates that a comparison returned that the first argument was equal to
 * the second argument.
 */
#define RLC_EQ			0

/**
 * Indicates that a comparison returned that the first argument was greater than
 * the second argument.
 */
#define RLC_GT			1

/**
 * Indicates that two incomparable elements are not equal.
 */
#define RLC_NE			2

/**
 * Optimization identifer for the case where a coefficient is 0.
 */
#define RLC_ZERO		0

/**
 * Optimization identifer for the case where a coefficient is 1.
 */
#define RLC_ONE			1

/**
 * Optimization identifer for the case where a coefficient is 2.
 */
#define RLC_TWO			2

/**
 * Optimization identifier for the case where a coefficient is -3.
 */
#define RLC_MIN3		3

/**
 * Optimization identifer for the case where a coefficient is small.
 */
#define RLC_TINY		4

/**
 * Optimization identifier for the case where the coefficient is arbitrary.
 */
#define RLC_HUGE		5

/**
 * Optimization identifier for the case where a coefficient is a power of 2
 * larger than 2.
 */
#define RLC_POW2		6

/**
 * Maximum number of terms to describe a sparse object.
 */
#define RLC_TERMS		16

/*============================================================================*/
/* Type definitions                                                           */
/*============================================================================*/

/**
 * Library context.
 */
typedef struct _ctx_t {
	/** The value returned by the last call, can be RLC_OK or RLC_ERR. */
	int code;
	/** Error number of the last error thrown. */
	err_t number;
	/** A flag to indicate if error messages are printed. */
	int quiet;

	/** Number of try-catch blocks entered and not yet caught. */
	int depth;
	/** The depths of the try-catch blocks with an error pending, one bit per
	 * depth as given by RLC_ERR_BIT(). */
	uint_t pending;

#ifdef WITH_FB
	/** Identifier of the currently configured binary field. */
	int fb_id;
	/** Irreducible binary polynomial. */
	fb_st fb_poly;
	/** Non-zero coefficients of a trinomial or pentanomial. */
	int fb_pa, fb_pb, fb_pc;
	/** Positions of the non-zero coefficients of trinomials or pentanomials. */
	int fb_na, fb_nb, fb_nc;
	/** Powers of z with non-zero traces. */
	int fb_ta, fb_tb, fb_tc;
#if FB_SLV == FB_QUICK || !defined(RLC_STRIP)
	/** Table of precomputed half-traces. */
	fb_st fb_half[(RLC_DIG / 8 + 1) * RLC_FB_DIGS][16];
#endif /* FB_SLV == FB_QUICK */
	/** Square root of z. */
	fb_st fb_srz;
#ifdef FB_PRECO
	/** Multiplication table for the polynomial z^(1/2). */
	fb_st fb_tab_srz[256];
#endif /* FB_PRECO */
	/** Stores an addition chain for (RLC_FB_BITS - 1). */
	int chain[RLC_TERMS + 1];
	/** Stores the length of the addition chain. */
	int chain_len;
#if FB_INV == FB_ITOHT || FB_INV == FB_LOWER || !defined(RLC_STRIP)
	/** Tables for repeated squarings, one per element of the chain. */
	fb_st fb_tab_sqr[RLC_FB_CHAIN][RLC_FB_TABLE];
#endif /* FB_INV == FB_ITOHT */
#endif /* WITH_FB */

#ifdef WITH_EB
	/** Identifier of the currently configured binary elliptic curve. */
	int eb_id;
	/** The a-coefficient of the elliptic curve. */
	fb_st eb_a;
	/** The b-coefficient of the elliptic curve. */
	fb_st eb_b;
	/** Optimization identifier for the a-coefficient. */
	int eb_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int eb_opt_b;
	/** The generator of the elliptic curve. */
	eb_st eb_g;
	/** The order of the group of points in the elliptic curve. */
	bn_st eb_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st eb_h;
	/** Flag that stores if the binary curve has efficient endomorphisms. */
	int eb_is_kbltz;
#ifdef EB_PRECO
	/** Precomputation table for generator multiplication. */
	eb_st eb_pre[RLC_EB_TABLE];
	/** Array of pointers to the precomputation table. */
	eb_st *eb_ptr[RLC_EB_TABLE];
#endif /* EB_PRECO */
#endif /* WITH_EB */

#ifdef WITH_FP
	/** Identifier of the currently configured prime field. */
	int fp_id;
	/** Prime modulus. */
	bn_st prime;
	/** Prime modulus divided by 3. */
	bn_st over3;
	/** Parameter for generating prime. */
	bn_st par;
	/** Parameter in sparse form. */
	int par_sps[RLC_TERMS + 1];
	/** Length of sparse prime representation. */
	int par_len;
	/** Value (R^2 mod p) for converting small integers to Montgomery form. */
	fp_st conv;
	/** Value of constant one in Montgomery form. */
	fp_st one;
	/** Value of R^3 mod p for inversion by jump division steps. */
	fp_st inv;
	/** Root of unity of order 2^f for square root extraction, for 2^f | p - 1
	 * with f maximal. */
	fp_st srt;
	/** Powers z^k for 0 <= k < 2^w of z = srt^(2^(f - w)), for w = RLC_DEPTH,
	 * which identify the w-bit digits of a discrete logarithm in square
	 * roots. */
	fp_st srt_tab[1 << RLC_DEPTH];
	/** Powers srt^(-2^t) for 0 <= t < f, which remove the digits. */
	fp_st srt_pow[RLC_FP_SRT_MAX];
	/** Primitive cube root of unity for cube root extraction. */
	fp_st crt;
	/** Primitive cube root of unity that defines the cubic residue symbol. */
	fp_st cub;
	/** Coordinates in two's complement of the primary prime of norm p in the
	 * Eisenstein integers, for the cubic residue symbol. */
	dig_t cub_pi[2][RLC_FP_DIGS + 1];
	/** Absolute values of the scaled coordinates of the inverse of that prime,
	 * to divide by it with one multiplication. */
	dig_t cub_inv[2][RLC_FP_DIGS + 1];
	/** Signs of the scaled coordinates of the inverse of that prime. */
	int cub_sgn[2];
	/** Exponent of the cubic residue symbol of R in Montgomery form, and
	 * otherwise 0, to divide it out of that of stored elements. */
	int cub_r;
	/** Primitive fourth root of unity that defines the quartic residue
	 * symbol. */
	fp_st qrt;
	/** Coordinates in two's complement of the primary prime of norm p in the
	 * Gaussian integers, for the quartic residue symbol. */
	dig_t qrt_pi[2][RLC_FP_DIGS + 1];
	/** Absolute values of the scaled coordinates of the inverse of that prime,
	 * to divide by it with one multiplication. */
	dig_t qrt_inv[2][RLC_FP_DIGS + 1];
	/** Signs of the scaled coordinates of the inverse of that prime. */
	int qrt_sgn[2];
	/** Exponent of the quartic residue symbol of R in Montgomery form, and
	 * otherwise 0, to divide it out of that of stored elements. */
	int qrt_r;
	/** Inverse of qnr for root extraction. */
	fp_st iqnr;
	/** Quadratic non-residue. */
	int qnr;
	/** Cubic non-residue. */
	int cnr;
	/** Prime modulus modulo 8. */
	dig_t mod8;
	/** Prime modulus modulo 18. */
	dig_t mod18;
	/** 2-adicity. */
	dig_t ad2;
	/** Value derived from the prime used for modular reduction. */
	dig_t u;
	/** Value floor(2^(|p| + RLC_DIG - 1) / p) for multiplying by a digit. */
	dig_t rdc1;
	/** Sparse representation of prime modulus. */
	int sps[RLC_TERMS + 1];
	/** Length of sparse prime representation. */
	int sps_len;
#endif /* WITH_FP */

#ifdef WITH_EP
	/** Identifier of the currently configured prime elliptic curve. */
	int ep_id;
	/** The a-coefficient of the elliptic curve. */
	fp_st ep_a;
	/** The b-coefficient of the elliptic curve. */
	fp_st ep_b;
	/** The b-coefficient if it fits in a digit, zero otherwise. */
	dig_t ep_b_dig;
	/** The generator of the elliptic curve. */
	ep_st ep_g;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st ep_h;
	/** The distinguished non-square used by the mapping function */
	fp_st ep_map_u;
	/** Precomputed constants for hashing. */
	fp_st ep_map_c[7];
	fp_st beta;
	/** Parameters required by the GLV method. @{ */
	bn_st ep_v1[3];
	bn_st ep_v2[3];
	/** @} */
	/** Constant for dividing by the base of Frobenius expansions in
	 * decompositions of scalars. */
	bn_st ep_rec;
#ifdef WITH_EPX
	/** Lattice of Frobenius decompositions, if they do not take digits in a
	 * base, and the length in bits of their subscalars. @{ */
	bn_st ep_lat[RLC_EP_LAT];
	size_t ep_lat_bits;
	/** @} */
#endif
	/** Optimization identifier for the a-coefficient. */
	int ep_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep_opt_b;
	/** Flag that stores if the prime curve has efficient endomorphisms. */
	int ep_is_endom;
	/** Flag that stores if the prime curve is supersingular. */
	int ep_is_super;
	/** Flag that stores if the prime curve is pairing-friendly. */
	int ep_is_pairf;
	/** Flag that indicates whether this curve uses an isogeny for the SSWU mapping. */
	int ep_is_ctmap;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication. */
	ep_st ep_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep_st *ep_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
	/** The isogeny map coefficients for the SSWU mapping. */
	iso_st ep_iso;
#endif /* WITH_EP */

#ifdef WITH_EPX
	/** The generator of the elliptic curve. */
	ep2_t ep2_g;
	/** The 'a' coefficient of the curve. */
	fp2_t ep2_a;
	/** The 'b' coefficient of the curve. */
	fp2_t ep2_b;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep2_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st ep2_h;
	/** The distinguished non-square used by the mapping function */
	fp2_t ep2_map_u;
	/** The constants needed for hashing. */
	fp2_t ep2_map_c[4];
	/** The constants needed for Frobenius. */
	fp2_t ep2_frb[2];
	/** Optimization identifier for the a-coefficient. */
	int ep2_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep2_opt_b;
	/** Flag that stores if the prime curve is a twist. */
	int ep2_is_twist;
	/** Flag that indicates whether this curve uses an isogeny for the SSWU mapping. */
	int ep2_is_ctmap;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication.*/
	ep2_st ep2_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep2_st *ep2_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
	/** The isogeny map coefficients for the SSWU mapping. */
	iso2_st ep2_iso;
	/** The generator of the elliptic curve. */
	ep3_t ep3_g;
	/** The 'a' coefficient of the curve. */
	fp3_t ep3_a;
	/** The 'b' coefficient of the curve. */
	fp3_t ep3_b;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep3_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st ep3_h;
	/** The constants needed for Frobenius. */
	fp3_t ep3_frb[3];
	/** Optimization identifier for the a-coefficient. */
	int ep3_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep3_opt_b;
	/** Flag that stores if the prime curve is a twist. */
	int ep3_is_twist;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication.*/
	ep3_st ep3_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep3_st *ep3_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
	/** The generator of the elliptic curve. */
	ep7_t ep7_g;
	/** The 'a' coefficient of the curve. */
	fp7_t ep7_a;
	/** The 'b' coefficient of the curve. */
	fp7_t ep7_b;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep7_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st ep7_h;
	/** The constants needed for Frobenius, in the prime field. */
	fp_st ep7_frb[2];
	/** Optimization identifier for the a-coefficient. */
	int ep7_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep7_opt_b;
	/** Flag that stores if the prime curve is a twist. */
	int ep7_is_twist;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication.*/
	ep7_st ep7_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep7_st *ep7_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
	/** The generator of the elliptic curve. */
	ep4_t ep4_g;
	/** The 'a' coefficient of the curve. */
	fp4_t ep4_a;
	/** The 'b' coefficient of the curve. */
	fp4_t ep4_b;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep4_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st ep4_h;
	/** The constants needed for Frobenius. */
	fp4_t ep4_frb[2];
	/** The constants of the pairing on a supersingular curve, in order:
	 * B^-((p+1)/3), B^-((p-1)/2), B^((p^2-1)/3), B^((p-2)/3)^(p^3),
	 * B^((2p-1)/3)^(p^3), 1/N3 and -1/N2, where B is the b-coefficient and
	 * N3, N2 are the norms to Fp^2 of B^((p^2-1)/3), B^((p^2-1)/2). */
	fp4_t ep4_ss3[7];
	/** Optimization identifier for the a-coefficient. */
	int ep4_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep4_opt_b;
	/** Flag that stores if the prime curve is a twist. */
	int ep4_is_twist;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication.*/
	ep4_st ep4_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep4_st *ep4_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
	/** The generator of the elliptic curve. */
	ep8_t ep8_g;
	/** The 'a' coefficient of the curve. */
	fp8_t ep8_a;
	/** The 'b' coefficient of the curve. */
	fp8_t ep8_b;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep8_r;
	/** The cofactor of the group order in the elliptic curve. */
	bn_st ep8_h;
	/** The constants needed for Frobenius. */
	fp8_t ep8_frb[2];
	/** Optimization identifier for the a-coefficient. */
	int ep8_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep8_opt_b;
	/** Flag that stores if the prime curve is a twist. */
	int ep8_is_twist;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication.*/
	ep8_st ep8_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep8_st *ep8_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
	/** The generator of the elliptic curve. */
	ep9_t ep9_g;
	/** The 'a' coefficient of the curve. */
	fp9_t ep9_a;
	/** The 'b' coefficient of the curve. */
	fp9_t ep9_b;
	/** The order of the group of points in the elliptic curve. */
	bn_st ep9_r;
	/** The constants needed for Frobenius and its 11th power. */
	fp9_t ep9_frb[4];
	/** Optimization identifier for the a-coefficient. */
	int ep9_opt_a;
	/** Optimization identifier for the b-coefficient. */
	int ep9_opt_b;
	/** Flag that stores if the prime curve is a twist. */
	int ep9_is_twist;
#ifdef EP_PRECO
	/** Precomputation table for generator multiplication.*/
	ep9_st ep9_pre[RLC_EP_TABLE];
	/** Array of pointers to the precomputation table. */
	ep9_st *ep9_ptr[RLC_EP_TABLE];
#endif /* EP_PRECO */
#endif /* WITH_EPX */

#ifdef WITH_ED
	/** Identifier of the currently configured Edwards elliptic curve. */
	int ed_id;
	/** The 'a' coefficient of the Edwards elliptic curve. */
	fp_st ed_a;
	/** The 'd' coefficient of the Edwards elliptic curve. */
	fp_st ed_d;
	/** Precomputed constants for hashing. */
	fp_st ed_map_c[4];
	/** The generator of the Edwards elliptic curve. */
	ed_st ed_g;
	/** The order of the group of points in the Edwards elliptic curve. */
	bn_st ed_r;
	/** The cofactor of the Edwards elliptic curve. */
	bn_st ed_h;

#ifdef ED_PRECO
	/** Precomputation table for generator multiplication. */
	ed_st ed_pre[RLC_ED_TABLE];
	/** Array of pointers to the precomputation table. */
	ed_st *ed_ptr[RLC_ED_TABLE];
#endif /* ED_PRECO */
#endif

#if defined(WITH_FPX) || defined(WITH_PP)
	/** Integer part of the quadratic non-residue in the quadratic extension. */
	dis_t qnr2;
	/** Constants for computing Frobenius maps in higher extensions. @{ */
	fp_st fp2_p0[2];
	fp2_st fp2_pz[2];
	fp2_st fp2_p1[5];
	fp2_st fp2_p2[4];
	int frb3[3];
	/** Integer part of the cubic non-residue in the cubic extension. */
	dis_t cnr3;
	fp_st fp3_p0[2];
	fp3_st fp3_p1[5];
	fp3_st fp3_p2[2];
	/** Integer part of the non-residue of the septic extension, and the
	 * powers of the seventh root of unity E^((p - 1)/7). @{ */
	dis_t qnr7;
	fp_st fp7_p[7];
	/** @} */
	/** The 42nd root of unity E^((p - 1)/42), for the Frobenius in the
	 * extensions of degree 21 and 42 above the septic one. */
	fp_st fp7_z;
	int frb4;
	fp2_st fp4_p1;
	/** The constant fp4_p1 squared and cubed, for fp4_mul_frb(). */
	fp2_st fp4_pk[2];
	int frb8;
	fp2_st fp8_p1;
	/** The constant fp8_p1 squared and cubed, for fp8_mul_frb(). */
	fp2_st fp8_pk[2];
	/** @} */
#endif /* WITH_PP */

#if defined(WITH_PC)
	gt_t gt_g;
#if defined(RLC_PC_GEN)
	/** The table of the generator of G_2 for pairings with it. */
	RLC_CAT(RLC_PC_FIELD, t) g2_tab[RLC_PC_TABLE];
#endif
#endif

#if RLC_BENCH > 0
	/** Stores the time measured before the execution of the benchmark. */
	ben_t before;
	/** Stores the time measured after the execution of the benchmark. */
	ben_t after;
	/** Stores the sum of timings for the current benchmark. */
	ull_t total;
#endif

#if RLC_RAND != RLC_CALL
	/** Internal state of the PRNG. */
	uint8_t rand[RLC_RAND_SIZE];
#else
	void (*rand_call)(uint8_t *, size_t, void *);
	void *rand_args;
#endif
	/** Flag to indicate if PRNG is seed. */
	int seeded;
	/** Counter to keep track of number of calls since last seeding. */
	uint64_t counter;
#ifdef RLC_RAND_FORK
	/** Identifier of the process that seeded the PRNG. */
	long pid;
#endif

#if RLC_TIMER == RLC_PERF
	/** File descriptor for perf system call. */
	int perf_fd;
	/** Buffer for storing perf data, */
	struct perf_event_mmap_page *perf_buf;
#endif

	/** Function pointer to underlying lznct implementation. */
#if RLC_ARCH == RLC_X86
	unsigned int (*lzcnt_ptr)(dig_t);
	unsigned int (*tzcnt_ptr)(dig_t);
#elif RLC_ARCH == RLC_X64 || RLC_ARCH == RLC_A64
	unsigned int (*lzcnt_ptr)(ull_t);
	unsigned int (*tzcnt_ptr)(ull_t);
#endif
} ctx_t;

/*============================================================================*/
/* Function prototypes                                                        */
/*============================================================================*/

/**
 * Initializes the library. Calling it again without calling core_clean() first
 * leaks the state allocated by the previous call when RLC_ALLOC = RLC_DYNAMIC.
 * With multithreading, the context of a thread that has none is allocated
 * with malloc() and freed by core_clean(); to avoid the allocation, set a
 * context with core_set() before calling this function. A POSIX thread that
 * exits without calling core_clean() has its contexts freed then; on Windows,
 * each thread must call core_clean() before it exits.
 *
 * @return RLC_OK if no error occurs, RLC_ERR otherwise.
 */
int core_init(void);

/**
 * Finalizes the library with the current error condition.
 *
 * @return RLC_OK if no error has occurred, RLC_ERR otherwise.
 */
int core_clean(void);

#if defined(RLC_MULTI)

#include "relic_multi.h"

/**
 * Returns the context of a thread that has none yet, after calling the
 * initializer set by core_set_thread_initializer(), if any.
 *
 * @return a pointer to the library context, or NULL if there is none.
 */
ctx_t *core_get_init(void);

/**
 * Returns a pointer to the current library context, which is private to each
 * thread. The call is inlined, and only a thread without a context calls its
 * initializer.
 *
 * @return a pointer to the library context, or NULL if there is none.
 */
static inline ctx_t *core_get(void) {
	if (core_ctx == NULL) {
		return core_get_init();
	}
	return core_ctx;
}

#else

/**
 * Pointer to the current library context.
 */
extern ctx_t *core_ctx;

/**
 * Returns a pointer to the current library context. Without multithreading,
 * the context is a single pointer, so the call is inlined.
 *
 * @return a pointer to the library context.
 */
static inline ctx_t *core_get(void) {
	return core_ctx;
}

#endif

/**
 * Switched the library context to a new context.
 *
 * @param[in] ctx					- the new library context.
 */
void core_set(ctx_t *ctx);

#if defined(RLC_MULTI)

/**
 * Set an initializer function which is called when the context
 * is uninitialized. This function is called for every thread.
 *
 * @param[in] init function to call when the current context is not initialized
 * @param[in] init_ptr a pointer which is passed to the initialized
 */
void core_set_thread_initializer(void (*init)(void *init_ptr), void *init_ptr);
#endif

#if defined(RLC_MULTI)
/**
 * Gives the calling thread a context of its own for a parallel section, so
 * that threads do not share the depth of try-catch blocks. A context kept by
 * each thread for sections is used, allocated on first use, with the error
 * state reset and with the quiet flag and the instructions chosen by
 * arch_init() of the given context.
 * Other fields are not set up, so the section can only use integer arithmetic.
 *
 * @param[in] ctx			- the context of the thread starting the section.
 * @return the context the calling thread was using.
 */
ctx_t *core_par_enter(const ctx_t *ctx);

/**
 * Restores the context of the calling thread after a parallel section and
 * returns the error of the section, to be passed on after the section.
 *
 * @param[in] prev			- the context returned by core_par_enter().
 * @return the last error thrown in the section, or zero if there was none.
 */
err_t core_par_leave(ctx_t *prev);
#endif

#include "relic_err.h"

#ifdef __cplusplus
}
#endif

#endif /* !RLC_CORE_H */
