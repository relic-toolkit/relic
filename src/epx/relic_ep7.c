/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2022 RELIC Authors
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
 * Implementation of point arithmetic and utilities on prime elliptic curves
 * over a septic extension field.
 *
 * @ingroup epx
 */

#include "relic_core.h"
#include "relic_ep_util_tmpl.h"
#include "relic_ep_add_tmpl.h"
#include "relic_ep_dbl_tmpl.h"
#include "relic_ep_map_tmpl.h"
#include "relic_md.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_EP_ARITH(ep7, fp7);

TMPL_EP_RHS(ep7, fp7);

TMPL_EP_BIN(ep7, fp7);

void ep7_frb(ep7_t r, const ep7_t p, int i) {
	ctx_t *ctx = core_get();

	/* With w^42 = E in the prime field, w^(p - 1) = z is the 42nd root of
	 * unity, so the untwisting by w^2 and w^3 leaves the constants z^(-2) and
	 * z^(-3) on M-type twists, or z^2 and z^3 on D-type ones, in Fp. */
	ep7_copy(r, p);
	for (; i > 0; i--) {
		fp7_frb(r->x, r->x, 1);
		fp7_frb(r->y, r->y, 1);
		fp7_frb(r->z, r->z, 1);
		fp7_mul_fp(r->x, r->x, ctx->ep7_frb[0]);
		fp7_mul_fp(r->y, r->y, ctx->ep7_frb[1]);
	}
}

void ep7_psi(ep7_t r, const ep7_t p) {
	/* For BLS curves, the Frobenius acts on G_2 as p = u mod r. */
	ep7_frb(r, p, 1);
}

TMPL_EP_MAP(ep7, fp7);
