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
 * @file
 *
 * Tests for manipulating temporary double-precision digit vectors.
 *
 * @ingroup test
 */

#include <stdio.h>

#include "relic.h"
#include "relic_test.h"
#include "relic_bn_low.h"

static int memory(void) {
	err_t e = ERR_CAUGHT;
	int code = RLC_ERR;
	dv_t a;

	dv_null(a);

	RLC_TRY {
		TEST_CASE("temporary memory can be allocated") {
			dv_new(a);
			dv_free(a);
		} TEST_END;
	} RLC_CATCH(e) {
		switch (e) {
			case ERR_NO_MEMORY:
				util_print("FATAL ERROR!\n");
				RLC_ERROR(end);
				break;
		}
	}
	code = RLC_OK;
  end:
	return code;
}

static int copy(void) {
	dv_t a, b;
	int code = RLC_ERR;

	dv_null(a);
	dv_null(b);

	RLC_TRY {
		dv_new(a);
		dv_new(b);

		TEST_CASE("copy and comparison are consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			rand_bytes((uint8_t *)b, RLC_DV_DIGS * sizeof(dig_t));
			if (dv_cmp(a, b, RLC_DV_DIGS) != RLC_EQ) {
				if (dv_cmp(a, b, RLC_DV_DIGS) == RLC_GT) {
					TEST_ASSERT(dv_cmp(b, a, RLC_DV_DIGS) == RLC_LT, end);
				} else {
					TEST_ASSERT(dv_cmp(b, a, RLC_DV_DIGS) == RLC_GT, end);
				}
			}
			if (dv_cmp_sec(a, b, RLC_DV_DIGS) != RLC_EQ) {
				if (dv_cmp_sec(a, b, RLC_DV_DIGS) == RLC_GT) {
					TEST_ASSERT(dv_cmp_sec(b, a, RLC_DV_DIGS) == RLC_LT, end);
				} else {
					TEST_ASSERT(dv_cmp_sec(b, a, RLC_DV_DIGS) == RLC_GT, end);
				}
			}
			dv_copy(a, b, RLC_DV_DIGS);
			TEST_ASSERT(dv_cmp(a, b, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_cmp_sec(a, b, RLC_DV_DIGS) == RLC_EQ, end);
		}
		TEST_END;

		TEST_CASE("conditional copy and comparison are consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			rand_bytes((uint8_t *)b, RLC_DV_DIGS * sizeof(dig_t));
			dv_copy_sec(a, b, RLC_DV_DIGS, 0);
			TEST_ASSERT(dv_equ(a, b, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ_sec(a, b, RLC_DV_DIGS) == RLC_NE, end);
			dv_copy(a, b, RLC_DV_DIGS);
			TEST_ASSERT(dv_equ(a, b, RLC_DV_DIGS) == RLC_EQ, end);
			dv_copy_sec(a, b, RLC_DV_DIGS, 1);
			TEST_ASSERT(dv_equ_sec(a, b, RLC_DV_DIGS) == RLC_EQ, end);
		}
		TEST_END;

		TEST_CASE("constant-time comparisons agree with the others") {
			size_t j;

			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			rand_bytes((uint8_t *)b, RLC_DV_DIGS * sizeof(dig_t));
			TEST_ASSERT(dv_cmp_sec(a, b, RLC_DV_DIGS) ==
				dv_cmp(a, b, RLC_DV_DIGS), end);
			TEST_ASSERT(dv_equ_sec(a, b, RLC_DV_DIGS) ==
				dv_equ(a, b, RLC_DV_DIGS), end);
			/* Make the vectors differ in a single digit, at either end. */
			for (j = 0; j < RLC_DV_DIGS; j += RLC_DV_DIGS - 1) {
				dv_copy(b, a, RLC_DV_DIGS);
				b[j] ^= 1;
				TEST_ASSERT(dv_cmp_sec(a, b, RLC_DV_DIGS) ==
					dv_cmp(a, b, RLC_DV_DIGS), end);
				TEST_ASSERT(dv_cmp_sec(b, a, RLC_DV_DIGS) ==
					dv_cmp(b, a, RLC_DV_DIGS), end);
				TEST_ASSERT(dv_equ_sec(a, b, RLC_DV_DIGS) == RLC_NE, end);
				TEST_ASSERT(dv_equ(a, b, RLC_DV_DIGS) == RLC_NE, end);
				if (RLC_DV_DIGS == 1) {
					break;
				}
			}
		}
		TEST_END;
	} RLC_CATCH_ANY {
		RLC_ERROR(end);
	}
	code = RLC_OK;
  end:
	dv_free(a);
	dv_free(b);
	return code;
}

static int zero(void) {
	dv_t a;
	int code = RLC_ERR;

	dv_null(a);

	RLC_TRY {
		dv_new(a);

		TEST_CASE("zero test is consistent") {
			dv_zero(a, RLC_DV_DIGS);
			TEST_ASSERT(dv_is_zero(a, RLC_DV_DIGS) == 1, end);
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			a[0] |= 1;
			TEST_ASSERT(dv_is_zero(a, RLC_DV_DIGS) == 0, end);
		}
		TEST_END;

		TEST_CASE("zero test finds a digit set anywhere") {
			for (size_t i = 0; i < RLC_DV_DIGS; i++) {
				dv_zero(a, RLC_DV_DIGS);
				a[i] = 1;
				TEST_ASSERT(dv_is_zero(a, RLC_DV_DIGS) == 0, end);
				/* and the same digit is invisible to a shorter test */
				TEST_ASSERT(dv_is_zero(a, i) == 1, end);
			}
		}
		TEST_END;

		TEST_CASE("zero test of no digits is trivially true") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			TEST_ASSERT(dv_is_zero(a, 0) == 1, end);
		}
		TEST_END;
	} RLC_CATCH_ANY {
		RLC_ERROR(end);
	}
	code = RLC_OK;
  end:
	dv_free(a);
	return code;
}

static int bits(void) {
	dv_t a;
	bn_t b;
	int code = RLC_ERR;

	dv_null(a);
	bn_null(b);

	RLC_TRY {
		dv_new(a);
		bn_new(b);

		TEST_CASE("bit length is consistent") {
			dv_zero(a, RLC_DV_DIGS);
			TEST_ASSERT(dv_bits(a, RLC_DV_DIGS) == 0, end);
			TEST_ASSERT(dv_bits(a, 0) == 0, end);
			TEST_ASSERT(util_bits_dig(0) == 0, end);
			TEST_ASSERT(util_trail_dig(0) == RLC_DIG, end);
			for (size_t j = 0; j < RLC_DIG; j++) {
				a[0] = (dig_t)1 << j;
				TEST_ASSERT(util_bits_dig(a[0]) == j + 1, end);
				TEST_ASSERT(util_trail_dig(a[0]) == j, end);
				TEST_ASSERT(util_trail_dig(~(a[0] - 1)) == j, end);
				TEST_ASSERT(dv_bits(a, 1) == j + 1, end);
				a[0] |= a[0] - 1;
				TEST_ASSERT(util_bits_dig(a[0]) == j + 1, end);
				TEST_ASSERT(dv_bits(a, 1) == j + 1, end);
			}
		}
		TEST_END;

		TEST_CASE("digit additions and subtractions with carries agree") {
			dig_t x, y, s, d, c, b, m = ~(dig_t)0;
			for (int k = 0; k < 1000; k++) {
				rand_bytes((uint8_t *)&x, sizeof(dig_t));
				rand_bytes((uint8_t *)&y, sizeof(dig_t));
				/* Every few steps an extreme value, which carries the most. */
				if (k % 4 == 1) {
					x = m;
				}
				if (k % 8 == 3) {
					y = m;
				}
				b = c = (dig_t)(k & 1);
				RLC_ADD_DIG(c, s, x, y);
				/* The carry is set exactly when x + y + b exceeds m. */
				TEST_ASSERT(c == (dig_t)((x > m - y) || (x == m - y && b)),
						end);
				/* Subtracting y and the carry in again gives back x, with a
				 * borrow exactly when the addition carried. */
				RLC_SUB_DIG(b, d, s, y);
				TEST_ASSERT(d == x && b == c, end);
			}
		}
		TEST_END;

		TEST_CASE("digit multiplication and addition agree") {
			dig_t x, y, z, h, l, p, q, c, m = ~(dig_t)0;
			for (int k = 0; k < 1000; k++) {
				rand_bytes((uint8_t *)&x, sizeof(dig_t));
				rand_bytes((uint8_t *)&y, sizeof(dig_t));
				rand_bytes((uint8_t *)&z, sizeof(dig_t));
				/* All three at the maximum give the largest sum, 2^(2 w) - 2^w. */
				if (k % 4 == 1) {
					x = y = z = m;
				}
				RLC_MAD_DIG(h, l, x, y, z);
				RLC_MUL_DIG(p, q, x, y);
				c = 0;
				RLC_ADD_DIG(c, q, q, z);
				TEST_ASSERT(l == q && h == p + c, end);
			}
		}
		TEST_END;

		TEST_CASE("signed digit products accumulate correctly") {
			dig_t x, y, sb, c1, c0, e1, e0, p1, p0, ux, uy, n, c, m = ~(dig_t)0;
			for (int k = 0; k < 1000; k++) {
				rand_bytes((uint8_t *)&x, sizeof(dig_t));
				rand_bytes((uint8_t *)&y, sizeof(dig_t));
				rand_bytes((uint8_t *)&c0, sizeof(dig_t));
				rand_bytes((uint8_t *)&c1, sizeof(dig_t));
				if (k % 4 == 1) {
					x = (dig_t)1 << (RLC_DIG - 1);
					y = m;
				}
				/* y is unsigned for even k and signed for odd k. */
				sb = (k & 1) ? (dig_t)0 - RLC_SIGN(y) : 0;
				/* The product from the magnitudes, negated for unlike signs. */
				ux = (RLC_SIGN(x) ? 0 - x : x);
				uy = (sb ? 0 - y : y);
				RLC_MUL_DIG(p1, p0, ux, uy);
				n = RLC_SIGN(x) ^ (sb & 1);
				if (n) {
					p1 = ~p1 + (p0 == 0);
					p0 = 0 - p0;
				}
				c = 0;
				RLC_ADD_DIG(c, e0, c0, p0);
				e1 = c1 + p1 + c;
				RLC_MAC_DIG(c1, c0, x, y, sb);
				TEST_ASSERT(c0 == e0 && c1 == e1, end);
			}
		}
		TEST_END;

		TEST_CASE("bit length agrees with that of an integer") {
			for (size_t k = 1; k <= RLC_BN_DIGS; k++) {
				rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
				/* Zero digits on top, as in a shorter value. */
				dv_zero(a + k / 2, k - k / 2);
				bn_read_raw(b, a, k);
				TEST_ASSERT(dv_bits(a, k) == bn_bits(b), end);
			}
		}
		TEST_END;
	} RLC_CATCH_ANY {
		RLC_ERROR(end);
	}
	code = RLC_OK;
  end:
	dv_free(a);
	bn_free(b);
	return code;
}

static int swap(void) {
	dv_t a, b, c, d;
	int code = RLC_ERR;

	dv_null(a);
	dv_null(b);
	dv_null(c);
	dv_null(d);

	RLC_TRY {
		dv_new(a);
		dv_new(b);
		dv_new(c);
		dv_new(d);

		TEST_CASE("conditional swap and copy are consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			rand_bytes((uint8_t *)b, RLC_DV_DIGS * sizeof(dig_t));
			dv_copy(c, a, RLC_DV_DIGS);
			dv_swap_sec(a, b, RLC_DV_DIGS, 1);
			TEST_ASSERT(dv_equ_sec(c, b, RLC_DV_DIGS) == RLC_EQ, end);
		}
		TEST_END;

		TEST_CASE("conditional swap and comparison are consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			rand_bytes((uint8_t *)b, RLC_DV_DIGS * sizeof(dig_t));
			dv_copy(c, a, RLC_DV_DIGS);
			dv_copy(d, b, RLC_DV_DIGS);
			dv_swap_sec(a, b, RLC_DV_DIGS, 0);
			TEST_ASSERT(dv_equ(c, a, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ(d, b, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ(c, b, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ(d, a, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ_sec(c, a, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ_sec(d, b, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ_sec(c, b, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ_sec(d, a, RLC_DV_DIGS) == RLC_NE, end);
			dv_swap_sec(a, b, RLC_DV_DIGS, 1);
			TEST_ASSERT(dv_equ(c, b, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ(d, a, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ(c, a, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ(d, b, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ_sec(c, b, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ_sec(d, a, RLC_DV_DIGS) == RLC_EQ, end);
			TEST_ASSERT(dv_equ_sec(c, a, RLC_DV_DIGS) == RLC_NE, end);
			TEST_ASSERT(dv_equ_sec(d, b, RLC_DV_DIGS) == RLC_NE, end);
		}
		TEST_END;
	} RLC_CATCH_ANY {
		RLC_ERROR(end);
	}
	code = RLC_OK;
  end:
	dv_free(a);
	dv_free(b);
	dv_free(c);
	dv_free(d);
	return code;
}

static int shifting(void) {
	int code = RLC_ERR;
	dv_t a, b, c;
	bn_t x;

	dv_null(a);
	dv_null(b);
	dv_null(c);
	bn_null(x);

	RLC_TRY {
		dv_new(a);
		dv_new(b);
		dv_new(c);
		bn_new(x);

		TEST_CASE("shifting by 1 digit is consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			a[RLC_DV_DIGS - 1] = 0;
			dv_lshd(b, a, RLC_DV_DIGS, 1);
			dv_rshd(c, b, RLC_DV_DIGS, 1);
			TEST_ASSERT(dv_cmp(c, a, RLC_DV_DIGS) == RLC_EQ, end);
		} TEST_END;

		TEST_CASE("shifting by no or all digits is consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			dv_lshd(b, a, RLC_DV_DIGS, 0);
			TEST_ASSERT(dv_cmp(b, a, RLC_DV_DIGS) == RLC_EQ, end);
			dv_rshd(b, a, RLC_DV_DIGS, 0);
			TEST_ASSERT(dv_cmp(b, a, RLC_DV_DIGS) == RLC_EQ, end);
			dv_lshd(b, a, RLC_DV_DIGS, RLC_DV_DIGS);
			TEST_ASSERT(dv_is_zero(b, RLC_DV_DIGS), end);
			dv_copy(b, a, RLC_DV_DIGS);
			dv_rshd(b, a, RLC_DV_DIGS, RLC_DV_DIGS + 1);
			TEST_ASSERT(dv_is_zero(b, RLC_DV_DIGS), end);
		} TEST_END;

		if (RLC_DV_DIGS > 1) {
			TEST_CASE("shifting by 2 digits is consistent") {
				rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
				a[RLC_DV_DIGS - 1] = 0;
				a[RLC_DV_DIGS - 2] = 0;
				dv_lshd(b, a, RLC_DV_DIGS, 2);
				dv_rshd(c, b, RLC_DV_DIGS, 2);
				TEST_ASSERT(dv_cmp(c, a, RLC_DV_DIGS) == RLC_EQ, end);
			} TEST_END;
		}

		TEST_CASE("constant-time shifts agree with those of integers") {
			size_t n = RLC_BN_DIGS;
			for (int k = 0; k < 100; k++) {
				dig_t bits;
				rand_bytes((uint8_t *)a, n * sizeof(dig_t));
				rand_bytes((uint8_t *)&bits, sizeof(dig_t));
				bits %= (dig_t)RLC_DIG * n;
				bn_read_raw(x, a, n);
				bn_lsh(x, x, bits);
				bn_mod_2b(x, x, RLC_DIG * n);
				bn_write_raw(c, n, x);
				dv_lsh(b, a, n, bits, n);
				TEST_ASSERT(dv_cmp(b, c, n) == RLC_EQ, end);
				bn_read_raw(x, a, n);
				bn_rsh(x, x, bits);
				bn_write_raw(c, n, x);
				dv_rsh(b, a, n, bits);
				TEST_ASSERT(dv_cmp(b, c, n) == RLC_EQ, end);
			}
		} TEST_END;

		TEST_CASE("sign of a digit vector is consistent") {
			rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
			a[RLC_DV_DIGS - 1] |= (dig_t)1 << (RLC_DIG - 1);
			TEST_ASSERT(dv_sign(a, RLC_DV_DIGS) == (dig_t)~(dig_t)0, end);
			a[RLC_DV_DIGS - 1] ^= (dig_t)1 << (RLC_DIG - 1);
			TEST_ASSERT(dv_sign(a, RLC_DV_DIGS) == 0, end);
			TEST_ASSERT(dv_sign(a, 0) == 0, end);
		} TEST_END;

		TEST_CASE("absolute value of a digit vector is correct") {
			size_t n = RLC_BN_DIGS;
			for (int k = 0; k < 100; k++) {
				rand_bytes((uint8_t *)a, n * sizeof(dig_t));
				TEST_ASSERT(dv_abs(b, a, n) == dv_sign(a, n), end);
				if (dv_sign(a, n)) {
					bn_addn_low(c, a, b, n);
					TEST_ASSERT(dv_is_zero(c, n), end);
				} else {
					TEST_ASSERT(dv_cmp(b, a, n) == RLC_EQ, end);
				}
				dv_copy(c, a, n);
				dv_abs(c, c, n);
				TEST_ASSERT(dv_cmp(b, c, n) == RLC_EQ, end);
			}
		} TEST_END;

		TEST_CASE("sign extension of a digit vector is consistent") {
			size_t n = RLC_BN_DIGS;
			for (int k = 0; k < 100; k++) {
				rand_bytes((uint8_t *)a, RLC_DV_DIGS * sizeof(dig_t));
				dv_copy(b, a, n);
				dv_sext(a, n, RLC_DV_DIGS);
				TEST_ASSERT(dv_cmp(a, b, n) == RLC_EQ, end);
				dv_abs(b, b, n);
				dv_abs(c, a, RLC_DV_DIGS);
				TEST_ASSERT(dv_cmp(b, c, n) == RLC_EQ, end);
				TEST_ASSERT(dv_is_zero(c + n, RLC_DV_DIGS - n), end);
			}
		} TEST_END;
	}
	RLC_CATCH_ANY {
		RLC_ERROR(end);
	}
	code = RLC_OK;
  end:
	dv_free(a);
	dv_free(b);
	dv_free(c);
	bn_free(x);
	return code;
}

int main(void) {
	if (core_init() != RLC_OK) {
		core_clean();
		return 1;
	}

	util_banner("Tests for the DV module:\n", 0);

	if (memory() != RLC_OK) {
		core_clean();
		return 1;
	}

	if (copy() != RLC_OK) {
		core_clean();
		return 1;
	}

	if (zero() != RLC_OK) {
		core_clean();
		return 1;
	}

	if (bits() != RLC_OK) {
		core_clean();
		return 1;
	}

	if (swap() != RLC_OK) {
		core_clean();
		return 1;
	}

	if (shifting() != RLC_OK) {
		core_clean();
		return 1;
	}

	util_banner("All tests have passed.\n", 0);

	core_clean();
	return 0;
}
