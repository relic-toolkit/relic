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
 * Implementation of point multiplication on prime elliptic curves over
 * a septic extension field.
 *
 * @ingroup epx
 */

#include "relic_core.h"
#include "relic_ep_mul_tmpl.h"
#include "relic_md.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

TMPL_EPX_MUL(ep7, fp7, 12, 4, WNAF);

void ep7_mul_cof(ep7_t r, const ep7_t p) {
	bn_t z;
	ep7_t a, s, t;

	bn_null(z);
	ep7_null_all(a, s, t);

	RLC_TRY {
		bn_new(z);
		ep7_new_all(a, s, t);

		/*
		 * Instead of the cofactor of 4297 bits, multiply by the polynomial
		 * (psi^3 + 1) * ((z - 1) * sum_{j = 0}^{6} z^j * psi^(6 - j) +
		 * 2 * psi^7 - 1) in psi, a short vector of the lattice of polynomials
		 * of degree below 12 that map the twist into G_2, which is nonzero
		 * modulo r at psi = z.
		 */
		fp_prime_get_par(z);
		/* a = [z - 1]P. */
		ep7_mul_basic(a, p, z);
		ep7_sub(a, a, p);
		/* s = sum_{j = 0}^{6} [z^j]psi^(6 - j)(a), by Horner's rule in z. */
		ep7_copy(s, a);
		ep7_copy(t, a);
		for (int i = 1; i <= 6; i++) {
			ep7_mul_basic(s, s, z);
			ep7_frb(t, t, 1);
			ep7_add(s, s, t);
		}
		/* s = s + [2]psi^7(P) - P. */
		ep7_dbl(t, p);
		ep7_frb(t, t, 7);
		ep7_add(s, s, t);
		ep7_sub(s, s, p);
		/* r = psi^3(s) + s. */
		ep7_frb(t, s, 3);
		ep7_add(r, t, s);
		ep7_norm(r, r);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		bn_free(z);
		ep7_free_all(a, s, t);
	}
}
