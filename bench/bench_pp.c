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
 * Benchmarks for pairings defined over prime elliptic curves.
 *
 * @ingroup bench
 */

#include <stdio.h>

#include "relic.h"
#include "relic_bench.h"

static void pairing1(void) {
	bn_t k, n, l;
	ep_t p[2], q[2];
	fp_t e1, e2, e3;
	fp_t t[2 * RLC_PP_TABLE_K1];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	fp_null(e1);
	fp_null(e2);
	fp_null(e3);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	fp_new(e1);
	fp_new(e2);
	fp_new(e3);

	for (j = 0; j < 2; j++) {
		ep_null(p[j]);
		ep_null(q[j]);
		ep_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K1; j++) {
		fp_null(t[j]);
		fp_new(t[j]);
	}

	ep_curve_get_ord(n);

	BENCH_RUN("pp_add_k1") {
		ep_rand(p[0]);
		ep_rand(p[1]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k1(e1, e2, p[0], p[1], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k1_basic") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k1_basic(e1, e2, p[0], p[1], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k1_projc") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k1_projc(e1, e2, p[0], p[1], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k1") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		fp_set_dig(e3, 1);
		BENCH_ADD(pp_dbl_k1(e1, e2, p[0], e3, p[0], e3, q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k1_basic") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k1_basic(e1, e2, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k1_projc") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		fp_set_dig(e3, 1);
		BENCH_ADD(pp_dbl_k1_projc(e1, e2, p[0], e3, p[0], e3, q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k1") {
		fp_rand(e1);
		BENCH_ADD(pp_exp_k1(e1, e1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k1") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k1(e1, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k1") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k1(e1, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_sim_k1 (2)") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		ep_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k1(e1, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k1") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k1(e1, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_sim_k1 (2)") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		ep_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k1(e1, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k1") {
		ep_rand(q[0]);
		BENCH_ADD(pp_map_pre_k1(t, q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k1") {
		ep_rand(q[0]);
		pp_map_pre_k1(t, q[0]);
		ep_rand(p[0]);
		BENCH_ADD(pp_map_fix_k1(e1, p[0], (const fp_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k1 (1 + 1)") {
		const fp_t *u[1] = { (const fp_t *)t };

		ep_rand(p[0]);
		ep_rand(p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		pp_map_pre_k1(t, q[1]);
		BENCH_ADD(pp_map_sim_fix_k1(e1, p, q, 1, p + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k1 (0 + 2)") {
		const fp_t *u[2] = { (const fp_t *)t,
			(const fp_t *)(t + RLC_PP_TABLE_K1) };

		ep_rand(p[0]);
		ep_rand(p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		pp_map_pre_k1(t, q[0]);
		pp_map_pre_k1(t + RLC_PP_TABLE_K1, q[1]);
		BENCH_ADD(pp_map_sim_fix_k1(e1, NULL, NULL, 0, p, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp_free(e1);
	fp_free(e2);
	fp_free(e3);
	for (j = 0; j < 2; j++) {
		ep_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K1; j++) {
		fp_free(t[j]);
	}
}

static void pairing3(void) {
	ep4_t p[2], q[2];
	fp12_t e;
	fp4_t t[2 * RLC_PP_TABLE_K3];
	int j;

	fp12_null(e);
	fp12_new(e);

	for (j = 0; j < 2; j++) {
		ep4_null(p[j]);
		ep4_null(q[j]);
		ep4_new(p[j]);
		ep4_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K3; j++) {
		fp4_null(t[j]);
		fp4_new(t[j]);
	}

	BENCH_RUN("pp_exp_k3") {
		fp12_rand(e);
		BENCH_ADD(pp_exp_k3(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k3") {
		ep4_rand(p[0]);
		ep4_rand(q[0]);
		BENCH_ADD(pp_map_k3(e, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k3 (2)") {
		ep4_rand(p[0]);
		ep4_rand(q[0]);
		ep4_rand(p[1]);
		ep4_rand(q[1]);
		BENCH_ADD(pp_map_sim_k3(e, p, q, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k3") {
		ep4_rand(q[0]);
		BENCH_ADD(pp_map_pre_k3(t, q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k3") {
		ep4_rand(q[0]);
		pp_map_pre_k3(t, q[0]);
		ep4_rand(p[0]);
		BENCH_ADD(pp_map_fix_k3(e, p[0], (const fp4_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k3 (1 + 1)") {
		const fp4_t *u[1] = { (const fp4_t *)t };

		ep4_rand(p[0]);
		ep4_rand(p[1]);
		ep4_rand(q[0]);
		ep4_rand(q[1]);
		pp_map_pre_k3(t, q[1]);
		BENCH_ADD(pp_map_sim_fix_k3(e, p, q, 1, p + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k3 (0 + 2)") {
		const fp4_t *u[2] = { (const fp4_t *)t,
			(const fp4_t *)(t + RLC_PP_TABLE_K3) };

		ep4_rand(p[0]);
		ep4_rand(p[1]);
		ep4_rand(q[0]);
		ep4_rand(q[1]);
		pp_map_pre_k3(t, q[0]);
		pp_map_pre_k3(t + RLC_PP_TABLE_K3, q[1]);
		BENCH_ADD(pp_map_sim_fix_k3(e, NULL, NULL, 0, p, u, 2));
	}
	BENCH_END;

	fp12_free(e);
	for (j = 0; j < 2; j++) {
		ep4_free(p[j]);
		ep4_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K3; j++) {
		fp4_free(t[j]);
	}
}

static void pairing2(void) {
	bn_t k, n, l;
	ep_t p[2], q[2];
	fp2_t e;
	fp_t t[2 * RLC_PP_TABLE_K2];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	fp2_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	fp2_new(e);

	for (j = 0; j < 2; j++) {
		ep_null(p[j]);
		ep_null(q[j]);
		ep_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K2; j++) {
		fp_null(t[j]);
		fp_new(t[j]);
	}

	ep_curve_get_ord(n);

	BENCH_RUN("pp_add_k2") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k2(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k2_basic") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k2_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k2_projc") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k2_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k2_projc_basic") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k2_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k2_projc_lazyr") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k2_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k2") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k2(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k2_basic") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k2_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k2_projc") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k2_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k2_projc_basic") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k2_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k2_projc_lazyr") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k2_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k2") {
		fp2_rand(e);
		BENCH_ADD(pp_exp_k2(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k2") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k2(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k2") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k2(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_sim_k2 (2)") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		ep_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k2(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k2") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k2(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_sim_k2 (2)") {
		ep_rand(p[0]);
		ep_rand(q[0]);
		ep_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k2(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k2") {
		ep_rand(q[0]);
		BENCH_ADD(pp_map_pre_k2(t, q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k2") {
		ep_rand(q[0]);
		pp_map_pre_k2(t, q[0]);
		ep_rand(p[0]);
		BENCH_ADD(pp_map_fix_k2(e, p[0], (const fp_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k2 (1 + 1)") {
		const fp_t *u[1] = { (const fp_t *)t };

		ep_rand(p[0]);
		ep_rand(p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		pp_map_pre_k2(t, q[1]);
		BENCH_ADD(pp_map_sim_fix_k2(e, p, q, 1, p + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k2 (0 + 2)") {
		const fp_t *u[2] = { (const fp_t *)t,
			(const fp_t *)(t + RLC_PP_TABLE_K2) };

		ep_rand(p[0]);
		ep_rand(p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		pp_map_pre_k2(t, q[0]);
		pp_map_pre_k2(t + RLC_PP_TABLE_K2, q[1]);
		BENCH_ADD(pp_map_sim_fix_k2(e, NULL, NULL, 0, p, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp2_free(e);
	for (j = 0; j < 2; j++) {
		ep_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K2; j++) {
		fp_free(t[j]);
	}
}

static void pairing8(void) {
	bn_t k, n, l;
	ep2_t p[2], r;
	ep_t q[2];
	fp8_t e;
	fp2_t t[2 * RLC_PP_TABLE_K8];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep2_null(r);
	fp8_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep2_new(r);
	fp8_new(e);

	for (j = 0; j < 2; j++) {
		ep2_null(p[j]);
		ep_null(q[j]);
		ep2_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K8; j++) {
		fp2_null(t[j]);
		fp2_new(t[j]);
	}

	ep2_curve_get_ord(n);

	BENCH_RUN("pp_add_k8") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k8(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k8_basic") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k8_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k8_projc") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k8_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k8") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k8(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k8_basic") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k8_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k8_projc") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k8_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k8") {
		fp8_rand(e);
		BENCH_ADD(pp_exp_k8(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k8") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k8(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_tatep_k8 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k8(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k8") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k8(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_weilp_k8 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k8(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oate_k8") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k8(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k8") {
		ep2_rand(p[0]);
		BENCH_ADD(pp_map_pre_k8(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k8") {
		ep2_rand(p[0]);
		pp_map_pre_k8(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k8(e, q[0], (const fp2_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k8 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k8(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k8 (1 + 1)") {
		const fp2_t *u[1] = { (const fp2_t *)t };

		ep2_rand(p[0]);
		ep2_rand(p[1]);
		pp_map_pre_k8(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k8(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k8 (0 + 2)") {
		const fp2_t *u[2] = { (const fp2_t *)t,
			(const fp2_t *)(t + RLC_PP_TABLE_K8) };

		ep2_rand(p[0]);
		ep2_rand(p[1]);
		pp_map_pre_k8(t, p[0]);
		pp_map_pre_k8(t + RLC_PP_TABLE_K8, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k8(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp8_free(e);
	ep2_free(r);
	for (j = 0; j < 2; j++) {
		ep2_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K8; j++) {
		fp2_free(t[j]);
	}
}

static void pairing12(void) {
	bn_t k, n, l;
	ep2_t p[2], r;
	ep_t q[2];
	fp12_t e;
	fp2_t t[2 * RLC_PP_TABLE_K12];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep2_null(r);
	fp12_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep2_new(r);
	fp12_new(e);

	for (j = 0; j < 2; j++) {
		ep2_null(p[j]);
		ep_null(q[j]);
		ep2_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K12; j++) {
		fp2_null(t[j]);
		fp2_new(t[j]);
	}

	ep2_curve_get_ord(n);

	BENCH_RUN("pp_add_k12") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k12(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k12_basic") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k12_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k12_projc") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k12_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k12_projc_basic") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k12_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k12_projc_lazyr") {
		ep2_rand(p[0]);
		ep2_dbl(r, p[0]);
		ep2_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k12_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k12") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k12(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k12_basic") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k12_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k12_projc") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k12_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k12_projc_basic") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k12_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k12_projc_lazyr") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k12_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k12") {
		fp12_rand(e);
		BENCH_ADD(pp_exp_k12(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k12") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k12(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k12 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k12(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k12") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k12(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_sim_k12 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k12(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k12") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k12(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_sim_k12 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k12(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k12") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k12(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k12 (2)") {
		ep2_rand(p[0]);
		ep_rand(q[0]);
		ep2_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k12(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k12") {
		ep2_rand(p[0]);
		BENCH_ADD(pp_map_pre_k12(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k12") {
		ep2_rand(p[0]);
		pp_map_pre_k12(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k12(e, q[0], (const fp2_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k12 (1 + 1)") {
		const fp2_t *u[1] = { (const fp2_t *)t };

		ep2_rand(p[0]);
		ep2_rand(p[1]);
		pp_map_pre_k12(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k12(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k12 (0 + 2)") {
		const fp2_t *u[2] = { (const fp2_t *)t,
			(const fp2_t *)(t + RLC_PP_TABLE_K12) };

		ep2_rand(p[0]);
		ep2_rand(p[1]);
		pp_map_pre_k12(t, p[0]);
		pp_map_pre_k12(t + RLC_PP_TABLE_K12, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k12(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp12_free(e);
	ep2_free(r);
	for (j = 0; j < 2; j++) {
		ep2_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K12; j++) {
		fp2_free(t[j]);
	}
}

static void pairing16(void) {
	bn_t k, n, l;
	ep4_t p[2], r;
	ep_t q[2];
	fp16_t e;
	fp4_t t[2 * RLC_PP_TABLE_K16];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep4_null(r);
	fp16_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep4_new(r);
	fp16_new(e);

	for (j = 0; j < 2; j++) {
		ep4_null(p[j]);
		ep_null(q[j]);
		ep4_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K16; j++) {
		fp4_null(t[j]);
		fp4_new(t[j]);
	}

	ep4_curve_get_ord(n);

	BENCH_RUN("pp_add_k16") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k16(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k16_basic") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k16_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k16_projc") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k16_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k16_projc_basic") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k16_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k16_projc_lazyr") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k16_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k16") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k16(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k16_basic") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k16_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k16_projc") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k16_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k16") {
		fp16_rand(e);
		BENCH_ADD(pp_exp_k16(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k16") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k16(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k16 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k16(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k16") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k16(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_sim_k16 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k16(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k16") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k16(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_sim_k16 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k16(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k16") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k16(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k16 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k16(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k16") {
		ep4_rand(p[0]);
		BENCH_ADD(pp_map_pre_k16(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k16") {
		ep4_rand(p[0]);
		pp_map_pre_k16(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k16(e, q[0], (const fp4_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k16 (1 + 1)") {
		const fp4_t *u[1] = { (const fp4_t *)t };

		ep4_rand(p[0]);
		ep4_rand(p[1]);
		pp_map_pre_k16(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k16(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k16 (0 + 2)") {
		const fp4_t *u[2] = { (const fp4_t *)t,
			(const fp4_t *)(t + RLC_PP_TABLE_K16) };

		ep4_rand(p[0]);
		ep4_rand(p[1]);
		pp_map_pre_k16(t, p[0]);
		pp_map_pre_k16(t + RLC_PP_TABLE_K16, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k16(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp16_free(e);
	ep4_free(r);
	for (j = 0; j < 2; j++) {
		ep4_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K16; j++) {
		fp4_free(t[j]);
	}
}

static void pairing18(void) {
	bn_t k, n, l;
	ep3_t p[2], r;
	ep_t q[2];
	fp18_t e;
	fp3_t t[2 * RLC_PP_TABLE_K18];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep3_null(r);
	fp18_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep3_new(r);
	fp18_new(e);

	for (j = 0; j < 2; j++) {
		ep3_null(p[j]);
		ep_null(q[j]);
		ep3_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K18; j++) {
		fp3_null(t[j]);
		fp3_new(t[j]);
	}

	ep3_curve_get_ord(n);

	BENCH_RUN("pp_add_k18") {
		ep3_rand(p[0]);
		ep3_dbl(r, p[0]);
		ep3_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k18(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k18_basic") {
		ep3_rand(p[0]);
		ep3_dbl(r, p[0]);
		ep3_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k18_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k18_projc") {
		ep3_rand(p[0]);
		ep3_dbl(r, p[0]);
		ep3_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k18_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k18_projc_basic") {
		ep3_rand(p[0]);
		ep3_dbl(r, p[0]);
		ep3_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k18_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k18_projc_lazyr") {
		ep3_rand(p[0]);
		ep3_dbl(r, p[0]);
		ep3_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k18_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k18") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k18(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k18_basic") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k18_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k18_projc") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k18_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k18_projc_basic") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k18_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k18_projc_lazyr") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k18_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k18") {
		fp18_rand(e);
		BENCH_ADD(pp_exp_k18(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k18") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k18(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k18 (2)") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		ep3_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k18(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k18") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k18(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_sim_k18 (2)") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		ep3_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k18(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k18") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k18(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_sim_k18 (2)") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		ep3_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k18(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k18") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k18(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k18 (2)") {
		ep3_rand(p[0]);
		ep_rand(q[0]);
		ep3_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k18(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k18") {
		ep3_rand(p[0]);
		BENCH_ADD(pp_map_pre_k18(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k18") {
		ep3_rand(p[0]);
		pp_map_pre_k18(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k18(e, q[0], (const fp3_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k18 (1 + 1)") {
		const fp3_t *u[1] = { (const fp3_t *)t };

		ep3_rand(p[0]);
		ep3_rand(p[1]);
		pp_map_pre_k18(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k18(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k18 (0 + 2)") {
		const fp3_t *u[2] = { (const fp3_t *)t,
			(const fp3_t *)(t + RLC_PP_TABLE_K18) };

		ep3_rand(p[0]);
		ep3_rand(p[1]);
		pp_map_pre_k18(t, p[0]);
		pp_map_pre_k18(t + RLC_PP_TABLE_K18, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k18(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp18_free(e);
	ep3_free(r);
	for (j = 0; j < 2; j++) {
		ep3_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K18; j++) {
		fp3_free(t[j]);
	}
}

static void pairing24(void) {
	bn_t k, n, l;
	ep4_t p[2], r;
	ep_t q[2];
	fp24_t e;
	fp4_t t[2 * RLC_PP_TABLE_K24];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep4_null(r);
	fp24_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep4_new(r);
	fp24_new(e);

	for (j = 0; j < 2; j++) {
		ep4_null(p[j]);
		ep_null(q[j]);
		ep4_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K24; j++) {
		fp4_null(t[j]);
		fp4_new(t[j]);
	}

	ep4_curve_get_ord(n);

	BENCH_RUN("pp_add_k24") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k24(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k24_basic") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k24_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k24_projc") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k24_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k24_projc_basic") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k24_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k24_projc_lazyr") {
		ep4_rand(p[0]);
		ep4_dbl(r, p[0]);
		ep4_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k24_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k24") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k24(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k24_basic") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k24_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k24_projc") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k24_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k24_projc_basic") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k24_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k24_projc_lazyr") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k24_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k24") {
		fp24_rand(e);
		BENCH_ADD(pp_exp_k24(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k24") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k24(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k24 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k24(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k24") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k24(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_tatep_k24 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k24(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k24") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k24(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_weilp_k24 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k24(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k24") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k24(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k24 (2)") {
		ep4_rand(p[0]);
		ep_rand(q[0]);
		ep4_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k24(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k24") {
		ep4_rand(p[0]);
		BENCH_ADD(pp_map_pre_k24(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k24") {
		ep4_rand(p[0]);
		pp_map_pre_k24(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k24(e, q[0], (const fp4_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k24 (1 + 1)") {
		const fp4_t *u[1] = { (const fp4_t *)t };

		ep4_rand(p[0]);
		ep4_rand(p[1]);
		pp_map_pre_k24(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k24(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k24 (0 + 2)") {
		const fp4_t *u[2] = { (const fp4_t *)t,
			(const fp4_t *)(t + RLC_PP_TABLE_K24) };

		ep4_rand(p[0]);
		ep4_rand(p[1]);
		pp_map_pre_k24(t, p[0]);
		pp_map_pre_k24(t + RLC_PP_TABLE_K24, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k24(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp24_free(e);
	ep4_free(r);
	for (j = 0; j < 2; j++) {
		ep4_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K24; j++) {
		fp4_free(t[j]);
	}
}

static void pairing42(void) {
	bn_t k, n, l;
	ep7_t p[2], r;
	ep_t q[2];
	fp42_t e;
	fp7_t t[2 * RLC_PP_TABLE_K42];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep7_null(r);
	fp42_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep7_new(r);
	fp42_new(e);

	for (j = 0; j < 2; j++) {
		ep7_null(p[j]);
		ep_null(q[j]);
		ep7_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K42; j++) {
		fp7_null(t[j]);
		fp7_new(t[j]);
	}

	ep7_curve_get_ord(n);

	BENCH_RUN("pp_add_k42") {
		ep7_rand(p[0]);
		ep7_dbl(r, p[0]);
		ep7_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k42(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k42_basic") {
		ep7_rand(p[0]);
		ep7_dbl(r, p[0]);
		ep7_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k42_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k42_projc") {
		ep7_rand(p[0]);
		ep7_dbl(r, p[0]);
		ep7_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k42_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k42_projc_basic") {
		ep7_rand(p[0]);
		ep7_dbl(r, p[0]);
		ep7_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k42_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k42_projc_lazyr") {
		ep7_rand(p[0]);
		ep7_dbl(r, p[0]);
		ep7_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k42_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k42") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k42(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k42_basic") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k42_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k42_projc") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k42_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k42_projc_basic") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k42_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k42_projc_lazyr") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k42_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k42") {
		fp42_rand(e);
		BENCH_ADD(pp_exp_k42(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k42") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k42(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k42 (2)") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		ep7_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k42(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k42") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k42(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_tatep_k42 (2)") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		ep7_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k42(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k42") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k42(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_weilp_k42 (2)") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		ep7_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k42(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k42") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k42(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k42 (2)") {
		ep7_rand(p[0]);
		ep_rand(q[0]);
		ep7_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k42(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k42") {
		ep7_rand(p[0]);
		BENCH_ADD(pp_map_pre_k42(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k42") {
		ep7_rand(p[0]);
		pp_map_pre_k42(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k42(e, q[0], (const fp7_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k42 (1 + 1)") {
		const fp7_t *u[1] = { (const fp7_t *)t };

		ep7_rand(p[0]);
		ep7_rand(p[1]);
		pp_map_pre_k42(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k42(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k42 (0 + 2)") {
		const fp7_t *u[2] = { (const fp7_t *)t,
			(const fp7_t *)(t + RLC_PP_TABLE_K42) };

		ep7_rand(p[0]);
		ep7_rand(p[1]);
		pp_map_pre_k42(t, p[0]);
		pp_map_pre_k42(t + RLC_PP_TABLE_K42, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k42(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp42_free(e);
	ep7_free(r);
	for (j = 0; j < 2; j++) {
		ep7_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K42; j++) {
		fp7_free(t[j]);
	}
}

static void pairing48(void) {
	bn_t k, n, l;
	ep8_t p[2], r;
	ep_t q[2];
	fp48_t e;
	fp8_t t[2 * RLC_PP_TABLE_K48];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep8_null(r);
	fp48_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep8_new(r);
	fp48_new(e);

	for (j = 0; j < 2; j++) {
		ep8_null(p[j]);
		ep_null(q[j]);
		ep8_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K48; j++) {
		fp8_null(t[j]);
		fp8_new(t[j]);
	}

	ep8_curve_get_ord(n);

	BENCH_RUN("pp_add_k48") {
		ep8_rand(p[0]);
		ep8_dbl(r, p[0]);
		ep8_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k48(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k48_basic") {
		ep8_rand(p[0]);
		ep8_dbl(r, p[0]);
		ep8_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k48_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k48_projc") {
		ep8_rand(p[0]);
		ep8_dbl(r, p[0]);
		ep8_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k48_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k48_projc_basic") {
		ep8_rand(p[0]);
		ep8_dbl(r, p[0]);
		ep8_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k48_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k48_projc_lazyr") {
		ep8_rand(p[0]);
		ep8_dbl(r, p[0]);
		ep8_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k48_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k48") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k48(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k48_basic") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k48_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k48_projc") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k48_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k48_projc_basic") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k48_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k48_projc_lazyr") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k48_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k48") {
		fp48_rand(e);
		BENCH_ADD(pp_exp_k48(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k48") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k48(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k48 (2)") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		ep8_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k48(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k48") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k48(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_tatep_k48 (2)") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		ep8_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k48(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k48") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k48(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_weilp_k48 (2)") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		ep8_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k48(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k48") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k48(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k48 (2)") {
		ep8_rand(p[0]);
		ep_rand(q[0]);
		ep8_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k48(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k48") {
		ep8_rand(p[0]);
		BENCH_ADD(pp_map_pre_k48(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k48") {
		ep8_rand(p[0]);
		pp_map_pre_k48(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k48(e, q[0], (const fp8_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k48 (1 + 1)") {
		const fp8_t *u[1] = { (const fp8_t *)t };

		ep8_rand(p[0]);
		ep8_rand(p[1]);
		pp_map_pre_k48(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k48(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k48 (0 + 2)") {
		const fp8_t *u[2] = { (const fp8_t *)t,
			(const fp8_t *)(t + RLC_PP_TABLE_K48) };

		ep8_rand(p[0]);
		ep8_rand(p[1]);
		pp_map_pre_k48(t, p[0]);
		pp_map_pre_k48(t + RLC_PP_TABLE_K48, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k48(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp48_free(e);
	ep8_free(r);
	for (j = 0; j < 2; j++) {
		ep8_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K48; j++) {
		fp8_free(t[j]);
	}
}

static void pairing54(void) {
	bn_t k, n, l;
	ep9_t p[2], r;
	ep_t q[2];
	fp54_t e;
	fp9_t t[2 * RLC_PP_TABLE_K54];
	int j;

	bn_null(k);
	bn_null(n);
	bn_null(l);
	ep9_null(r);
	fp54_null(e);

	bn_new(k);
	bn_new(n);
	bn_new(l);
	ep9_new(r);
	fp54_new(e);

	for (j = 0; j < 2; j++) {
		ep9_null(p[j]);
		ep_null(q[j]);
		ep9_new(p[j]);
		ep_new(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K54; j++) {
		fp9_null(t[j]);
		fp9_new(t[j]);
	}

	ep9_curve_get_ord(n);

	BENCH_RUN("pp_add_k54") {
		ep9_rand(p[0]);
		ep9_dbl(r, p[0]);
		ep9_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k54(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k54_basic") {
		ep9_rand(p[0]);
		ep9_dbl(r, p[0]);
		ep9_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k54_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k54_projc") {
		ep9_rand(p[0]);
		ep9_dbl(r, p[0]);
		ep9_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k54_projc(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k54_projc_basic") {
		ep9_rand(p[0]);
		ep9_dbl(r, p[0]);
		ep9_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k54_projc_basic(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_add_k54_projc_lazyr") {
		ep9_rand(p[0]);
		ep9_dbl(r, p[0]);
		ep9_norm(r, r);
		ep_rand(q[0]);
		BENCH_ADD(pp_add_k54_projc_lazyr(e, r, p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k54") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k54(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k54_basic") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k54_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k54_projc") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k54_projc(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k54_projc_basic") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k54_projc_basic(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_dbl_k54_projc_lazyr") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_dbl_k54_projc_lazyr(e, p[0], p[0], q[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_exp_k54") {
		fp54_rand(e);
		BENCH_ADD(pp_exp_k54(e, e));
	}
	BENCH_END;

	BENCH_RUN("pp_map_k54") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_k54(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_k54 (2)") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		ep9_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_k54(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_tatep_k54") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_tatep_k54(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_tatep_k54 (2)") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		ep9_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_tatep_k54(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_weilp_k54") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_weilp_k54(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_weilp_k54 (2)") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		ep9_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_weilp_k54(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_oatep_k54") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_oatep_k54(e, q[0], p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_oatep_k54 (2)") {
		ep9_rand(p[0]);
		ep_rand(q[0]);
		ep9_rand(p[1]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_oatep_k54(e, q, p, 2));
	}
	BENCH_END;

	BENCH_RUN("pp_map_pre_k54") {
		ep9_rand(p[0]);
		BENCH_ADD(pp_map_pre_k54(t, p[0]));
	}
	BENCH_END;

	BENCH_RUN("pp_map_fix_k54") {
		ep9_rand(p[0]);
		pp_map_pre_k54(t, p[0]);
		ep_rand(q[0]);
		BENCH_ADD(pp_map_fix_k54(e, q[0], (const fp9_t *)t));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k54 (1 + 1)") {
		const fp9_t *u[1] = { (const fp9_t *)t };

		ep9_rand(p[0]);
		ep9_rand(p[1]);
		pp_map_pre_k54(t, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k54(e, q, p, 1, q + 1, u, 1));
	}
	BENCH_END;

	BENCH_RUN("pp_map_sim_fix_k54 (0 + 2)") {
		const fp9_t *u[2] = { (const fp9_t *)t,
			(const fp9_t *)(t + RLC_PP_TABLE_K54) };

		ep9_rand(p[0]);
		ep9_rand(p[1]);
		pp_map_pre_k54(t, p[0]);
		pp_map_pre_k54(t + RLC_PP_TABLE_K54, p[1]);
		ep_rand(q[0]);
		ep_rand(q[1]);
		BENCH_ADD(pp_map_sim_fix_k54(e, NULL, NULL, 0, q, u, 2));
	}
	BENCH_END;

	bn_free(k);
	bn_free(n);
	bn_free(l);
	fp54_free(e);
	ep9_free(r);
	for (j = 0; j < 2; j++) {
		ep9_free(p[j]);
		ep_free(q[j]);
	}
	for (j = 0; j < 2 * RLC_PP_TABLE_K54; j++) {
		fp9_free(t[j]);
	}
}

int main(void) {
	if (core_init() != RLC_OK) {
		core_clean();
		return 1;
	}

	conf_print();

	util_banner("Benchmarks for the PP module:", 0);

	if (ep_param_set_any_pairf() != RLC_OK) {
		RLC_THROW(ERR_NO_CURVE);
		core_clean();
		return 0;
	}

	ep_param_print();
	util_banner("Arithmetic:", 1);

	if (ep_curve_embed() == 1) {
		pairing1();
	}

	if (ep_curve_embed() == 2) {
		pairing2();
	}

	if (ep_curve_embed() == 8) {
		pairing8();
	}

	if (ep_curve_is_pairf() == EP_SS3) {
		pairing3();
	}

	if (ep_curve_embed() == 12 && ep_curve_is_pairf() != EP_SS3) {
		pairing12();
	}

	if (ep_curve_embed() == 16) {
		pairing16();
	}

	if (ep_curve_embed() == 18) {
		pairing18();
	}

	if (ep_curve_embed() == 24) {
		pairing24();
	}

	if (ep_curve_embed() == 42) {
		pairing42();
	}

	if (ep_curve_embed() == 48) {
		pairing48();
	}

	if (ep_curve_embed() == 54) {
		pairing54();
	}

	core_clean();
	return 0;
}
