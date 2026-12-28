/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2011 RELIC Authors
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
 * Implementation of prime field exponentiation functions.
 *
 * @ingroup bn
 */

#include <string.h>

#include "relic_conf.h"
#include "relic_core.h"
#include "relic_fb.h"
#include "relic_bn.h"
#include "relic_util.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void fb_exp_basic(fb_t c, const fb_t a, const bn_t b) {
	size_t l;
	fb_t r;

	if (bn_is_zero(b)) {
		fb_set_dig(c, 1);
		return;
	}

	fb_null(r);

	RLC_TRY {
		fb_new(r);

		l = bn_bits(b);

		fb_copy(r, a);

		for (int i = l - 2; i >= 0; i--) {
			fb_sqr(r, r);
			if (bn_get_bit(b, i)) {
				fb_mul(r, r, a);
			}
		}

		if (bn_sign(b) == RLC_NEG) {
			fb_inv(c, r);
		} else {
			fb_copy(c, r);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fb_free(r);
	}
}

void fb_exp_slide(fb_t c, const fb_t a, const bn_t b) {
	fb_t t[1 << (RLC_WIDTH - 1)], r;
	uint8_t win[RLC_FB_BITS + 1];
	size_t l;

	fb_null(r);

	if (bn_is_zero(b)) {
		fb_set_dig(c, 1);
		return;
	}

	/* Initialize table. */
	for (size_t i = 0; i < (1 << (RLC_WIDTH - 1)); i++) {
		fb_null(t[i]);
	}

	RLC_TRY {
		for (size_t i = 0; i < (1 << (RLC_WIDTH - 1)); i ++) {
			fb_new(t[i]);
		}
		fb_new(r);

		fb_copy(t[0], a);
		fb_sqr(r, a);

		/* Create table. */
		for (size_t i = 1; i < 1 << (RLC_WIDTH - 1); i++) {
			fb_mul(t[i], t[i - 1], r);
		}

		fb_set_dig(r, 1);
		l = RLC_FB_BITS + 1;
		bn_rec_slw(win, &l, b, RLC_WIDTH);
		for (size_t i = 0; i < l; i++) {
			if (win[i] == 0) {
				fb_sqr(r, r);
			} else {
				for (size_t j = 0; j < util_bits_dig(win[i]); j++) {
					fb_sqr(r, r);
				}
				fb_mul(r, r, t[win[i] >> 1]);
			}
		}

		if (bn_sign(b) == RLC_NEG) {
			fb_inv(c, r);
		} else {
			fb_copy(c, r);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		for (size_t i = 0; i < (1 << (RLC_WIDTH - 1)); i++) {
			fb_free(t[i]);
		}
		fb_free(r);
	}
}

void fb_exp_monty(fb_t c, const fb_t a, const bn_t b) {
	fb_t t[2];

	if (bn_is_zero(b)) {
		fb_set_dig(c, 1);
		return;
	}

	fb_null(t[0]);
	fb_null(t[1]);

	RLC_TRY {
		fb_new(t[0]);
		fb_new(t[1]);

		fb_set_dig(t[0], 1);
		fb_copy(t[1], a);

		/* Run over all digits of b and read its bits without branching, so
		 * that only the number of digits is revealed. Leading zeros leave
		 * the ladder unchanged. */
		for (int i = RLC_DIG * b->used - 1; i >= 0; i--) {
			int j = bn_get_bit(b, i);
			dv_swap_sec(t[0], t[1], RLC_FB_DIGS, j ^ 1);
			fb_mul(t[0], t[0], t[1]);
			fb_sqr(t[1], t[1]);
			dv_swap_sec(t[0], t[1], RLC_FB_DIGS, j ^ 1);
		}

		if (bn_sign(b) == RLC_NEG) {
			fb_inv(c, t[0]);
		} else {
			fb_copy(c, t[0]);
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fb_free(t[1]);
		fb_free(t[0]);
	}
}
