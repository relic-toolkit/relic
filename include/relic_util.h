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
 * @defgroup util Misc utilities
 */

/**
 * @file
 *
 * Interface of misc utilitles.
 *
 * @ingroup util
 */

#ifndef RLC_UTIL_H
#define RLC_UTIL_H

#include "relic_arch.h"
#include "relic_types.h"
#include "relic_label.h"

#if defined(_MSC_VER)
#include <intrin.h>
#endif

/*============================================================================*/
/* Macro definitions                                                          */
/*============================================================================*/

/**
 * Returns the minimum between two numbers.
 *
 * @param[in] A		- the first number.
 * @param[in] B		- the second number.
 */
#define RLC_MIN(A, B)			((A) < (B) ? (A) : (B))

/**
 * Returns the maximum between two numbers.
 *
 * @param[in] A		- the first number.
 * @param[in] B		- the second number.
 */
#define RLC_MAX(A, B)			((A) > (B) ? (A) : (B))

/**
 * Splits a bit count in a digit count and an updated bit count.
 *
 * @param[out] B		- the resulting bit count.
 * @param[out] D		- the resulting digit count.
 * @param[out] V		- the bit count.
 */
#define RLC_RIP(B, D, V)													\
	D = (V) >> (RLC_DIG_LOG); B = (V) - ((D) * (1 << RLC_DIG_LOG));

/**
 * Computes the ceiling function of an integer division.
 *
 * @param[in] A			- the dividend.
 * @param[in] B			- the divisor.
 */
#define RLC_CEIL(A, B)			((A) / (B) + ((A) % (B) != 0))

/**
 * Returns a bit mask to isolate the lowest part of a digit.
 *
 * @param[in] B			- the number of bits to isolate.
 */
#define RLC_MASK(B)															\
	((-(dig_t)((B) >= RLC_WSIZE)) | (((dig_t)1 << ((B) % RLC_WSIZE)) - 1))

/**
 * Returns a bit mask to isolate the lowest half of a digit.
 */
#define RLC_LMASK				(RLC_MASK(RLC_DIG >> 1))

/**
 * Returns a bit mask to isolate the highest half of a digit.
 */
#define RLC_HMASK				(RLC_LMASK << (RLC_DIG >> 1))

/**
 * Bit mask used to return an entire digit.
 */
#define RLC_DMASK				(RLC_HMASK | RLC_LMASK)

/**
 * Bit mask used to divide by 3.
 */
#define RLC_3MASK				((RLC_DMASK - 1)/3 + 1)

/**
 * Returns the lowest half of a digit.
 *
 * @param[in] D			- the digit.
 */
#define RLC_LOW(D)				((D) & RLC_LMASK)

/**
 * Returns the highest half of a digit.
 *
 * @param[in] D			- the digit.
 */
#define RLC_HIGH(D)				((D) >> (RLC_DIG >> 1))

/**
 * Returns the sign bit of a digit.
 *
 * @param[in] D			- the digit.
 */
#define RLC_SIGN(D)				(((dig_t)(D)) >> (RLC_DIG - 1))

/**
 * Returns 1 if a value is nonzero and 0 otherwise, from the top bit of
 * X | -X, without a comparison that compilers may turn into a branch.
 *
 * @param[in] X			- the value, converted to a digit.
 */
#define RLC_NZ(X)				RLC_SIGN(((dig_t)(X)) | (0 - (dig_t)(X)))

/**
 * Returns a digit of all ones if a bit is one and zero if it is zero, the mask
 * that the conditional operations build from their condition bit.
 *
 * @param[in] B			- the bit, converted to a digit.
 */
#define RLC_COND(B)				((dig_t)0 - (dig_t)(B))

/**
 * Returns 1 if a digit is less than another and 0 otherwise, from the borrow of
 * their difference, without a comparison that compilers may turn into a branch.
 * Without a double-precision type, the arguments are evaluated more than once.
 *
 * @param[in] A			- the first digit.
 * @param[in] B			- the second digit.
 */
#ifdef RLC_NODBL
#define RLC_LESS(A, B)														\
	RLC_SIGN((~(dig_t)(A) & (dig_t)(B)) |									\
		(~((dig_t)(A) ^ (dig_t)(B)) & ((dig_t)(A) - (dig_t)(B))))
#else
#define RLC_LESS(A, B)														\
	((dig_t)(((dbl_t)(dig_t)(A) - (dig_t)(B)) >> RLC_DIG) & 1)
#endif

/**
 * Selects between two values based on the value of a given flag.
 *
 * @param[in] A			- the first argument.
 * @param[in] B			- the second argument.
 * @param[in] C			- the selection flag.
 */
#define RLC_SEL(A, B, C) 		((-(C) & ((A) ^ (B))) ^ (A))

/**
 * Swaps two values.
 *
 * @param[in] A			- the first argument.
 * @param[in] B			- the second argument.
 */
#define RLC_SWAP(A, B) 			((A) ^= (B), (B) ^= (A), (A) ^= (B))

/**
 * Returns the given character in upper case.
 *
 * @param[in] C			- the character.
 */
#define RLC_UPP(C)				((C) - 0x20 * (((C) >= 'a') && ((C) <= 'z')))

/**
  *  Indirection to help some compilers expand symbols.
  */
#define RLC_ECHO(A) 			A

/**
 * Concatenates two tokens.
 */
/** @{ */
#define RLC_CAT(A, B)			_RLC_CAT(A, B)
#define _RLC_CAT(A, B)			A ## B
/** @} */

/**
 * Selects a basic or advanced version of a function by checking if an
 * additional argument was passed.
 */
/** @{ */
#define RLC_OPT(...)			_OPT(__VA_ARGS__, _imp, _basic, _error)
#define _OPT(...)				RLC_ECHO(__OPT(__VA_ARGS__))
#define __OPT(_1, _2, N, ...)	N
/** @} */

/**
 * Applies a statement macro to each of up to sixteen arguments, in order.
 */
/** @{ */
#define RLC_EACH(M, ...)													\
	RLC_ECHO(RLC_CAT(_RLC_EACH, _RLC_NARGS(__VA_ARGS__))(M, __VA_ARGS__))
#define _RLC_NARGS(...)														\
	RLC_ECHO(__RLC_NARGS(__VA_ARGS__, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7,	\
		6, 5, 4, 3, 2, 1))
#define __RLC_NARGS(_1, _2, _3, _4, _5, _6, _7, _8, _9, _10, _11, _12, _13,	\
		_14, _15, _16, N, ...)		N
#define _RLC_EACH1(M, A)		M(A);
#define _RLC_EACH2(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH1(M, __VA_ARGS__))
#define _RLC_EACH3(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH2(M, __VA_ARGS__))
#define _RLC_EACH4(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH3(M, __VA_ARGS__))
#define _RLC_EACH5(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH4(M, __VA_ARGS__))
#define _RLC_EACH6(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH5(M, __VA_ARGS__))
#define _RLC_EACH7(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH6(M, __VA_ARGS__))
#define _RLC_EACH8(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH7(M, __VA_ARGS__))
#define _RLC_EACH9(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH8(M, __VA_ARGS__))
#define _RLC_EACH10(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH9(M, __VA_ARGS__))
#define _RLC_EACH11(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH10(M, __VA_ARGS__))
#define _RLC_EACH12(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH11(M, __VA_ARGS__))
#define _RLC_EACH13(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH12(M, __VA_ARGS__))
#define _RLC_EACH14(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH13(M, __VA_ARGS__))
#define _RLC_EACH15(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH14(M, __VA_ARGS__))
#define _RLC_EACH16(M, A, ...)	M(A); RLC_ECHO(_RLC_EACH15(M, __VA_ARGS__))
/** @} */

/**
 * Generic macro to initialize an object to NULL.
 *
 * @param[out] A			- the object to initialize.
 */
#if RLC_ALLOC == RLC_AUTO
#define RLC_NULL(A)			/* empty */
#else
#define RLC_NULL(A)			A = NULL;
#endif

/**
 * Accumulates a double precision digit in a triple register variable.
 *
 * @param[in,out] R2		- most significant word of the triple register.
 * @param[in,out] R1		- middle word of the triple register.
 * @param[in,out] R0		- lowest significant word of the triple register.
 * @param[in] A				- the first digit to multiply.
 * @param[in] B				- the second digit to multiply.
 */
#define RLC_COMBA_STEP_MUL(R2, R1, R0, A, B)								\
	dig_t _r, _r0, _r1;														\
	RLC_MUL_DIG(_r1, _r0, A, B);											\
	RLC_COMBA_ADD(_r, R2, R1, R0, _r0);										\
	(R1) += _r1;															\
	(R2) += (R1) < _r1;														\

/**
 * Computes the step of a Comba squaring.
 *
 * @param[in,out] R2		- most significant word of the triple register.
 * @param[in,out] R1		- middle word of the triple register.
 * @param[in,out] R0		- lowest significant word of the triple register.
 * @param[in] A				- the first digit to multiply.
 * @param[in] B				- the second digit to multiply.
 */
#define RLC_COMBA_STEP_SQR(R2, R1, R0, A, B)								\
	dig_t _r, _r0, _r1;														\
	RLC_MUL_DIG(_r1, _r0, A, B);											\
	dig_t _s0 = _r0 + _r0;													\
	dig_t _s1 = _r1 + _r1 + (_s0 < _r0);									\
	RLC_COMBA_ADD(_r, R2, R1, R0, _s0);										\
	(R1) += _s1;															\
	(R2) += (R1) < _s1;														\
	(R2) += (_s1 < _r1);													\

/**
 * Accumulates a single precision digit in a triple register variable.
 *
 * @param[in,out] T			- the temporary variable.
 * @param[in,out] R2		- most significant word of the triple register.
 * @param[in,out] R1		- middle word of the triple register.
 * @param[in,out] R0		- lowest significant word of the triple register.
 * @param[in] A				- the first digit to accumulate.
 */
#define RLC_COMBA_ADD(T, R2, R1, R0, A)										\
	(T) = (R1);																\
	(R0) += (A);															\
	(R1) += (R0) < (A);														\
	(R2) += (R1) < (T);														\

/**
 * Selects a real or dummy printing function depending on library flags.
 *
 * @param[in] F			- the format string.
 */
#ifndef RLC_QUIET
#define util_print(F, ...)		util_printf(RLC_STR(F), ##__VA_ARGS__)
#else
#define util_print(F, ...)		/* empty */
#endif

/**
 * Prints a standard label.
 *
 * @param[in] L			- the label of the banner.
 * @param[in] I			- if the banner is inside an hierarchy.
 */
#define util_banner(L, I)													\
	if (!I) {																\
		util_print("\n-- " L "\n");											\
	} else {																\
		util_print("\n** " L "\n\n");										\
	}																		\

/*============================================================================*/
/* Function prototypes                                                        */
/*============================================================================*/

/**
 * Converts a small digit to a character.
 */
char util_conv_char(dig_t i);

/**
 * Writes an unsigned integer as four bytes in big-endian order, so that what
 * is written does not depend on the endianness of the platform.
 *
 * @param[out] bin			- the resulting byte vector, of four bytes.
 * @param[in] a				- the integer to write.
 */
void util_write_uint32(uint8_t *bin, uint32_t a);

/**
 * Writes an unsigned integer as eight bytes in big-endian order. The width is
 * fixed, so that what is written depends neither on the endianness nor on the
 * size of size_t on the platform.
 *
 * @param[out] bin			- the resulting byte vector, of eight bytes.
 * @param[in] a				- the integer to write.
 */
void util_write_size(uint8_t *bin, size_t a);

/**
 * Returns the bit length of a digit, in constant time. The count of leading
 * zeros takes the same time for every input on the processors with an
 * instruction for it, and the portable version selects with masks. The call is
 * inlined, as it often runs inside loops.
 *
 * @param[in] a				- the digit.
 * @return the position of the highest bit set plus one, or 0 for zero.
 */
static inline size_t util_bits_dig(dig_t a) {
#if defined(__GNUC__) && RLC_DIG == 64
	/* a | 1 keeps the count defined, and the mask clears it for zero. */
	return (size_t)(RLC_COND(RLC_NZ(a)) &
			(dig_t)(RLC_DIG - __builtin_clzll(a | 1)));
#elif defined(__GNUC__) && RLC_DIG == 32 && __SIZEOF_INT__ == 4
	return (size_t)(RLC_COND(RLC_NZ(a)) &
			(dig_t)(RLC_DIG - __builtin_clz(a | 1)));
#elif defined(_MSC_VER) && (RLC_DIG == 64 || RLC_DIG == 32)
	/* The index of the highest bit, from a | 1 so that it is defined. */
	unsigned long i;
#if RLC_DIG == 64
	_BitScanReverse64(&i, a | 1);
#else
	_BitScanReverse(&i, a | 1);
#endif
	return (size_t)(RLC_COND(RLC_NZ(a)) & (dig_t)(i + 1));
#else
	dig_t b = 0, s;

	/* Move to the upper half when it is nonzero, by constant shifts. */
	for (int k = RLC_DIG_LOG - 1; k >= 0; k--) {
		s = RLC_NZ(a >> (1 << k));
		b += s << k;
		a ^= RLC_COND(s) & (a ^ (a >> (1 << k)));
	}
	return (size_t)(b + RLC_NZ(a));
#endif
}

/**
 * Returns the number of trailing zero bits of a digit, in constant time. The
 * count takes the same time for every input on the processors with an
 * instruction for it, and the portable version selects with masks. The call is
 * inlined, as it often runs inside loops.
 *
 * @param[in] a				- the digit.
 * @return the number of trailing zero bits, or RLC_DIG for zero.
 */
static inline size_t util_trail_dig(dig_t a) {
#if defined(__GNUC__) && RLC_DIG == 64
	/* The top bit keeps the count defined, and zero adds one more. */
	return (size_t)(__builtin_ctzll(a | ((dig_t)1 << (RLC_DIG - 1))) +
			(1 ^ RLC_NZ(a)));
#elif defined(__GNUC__) && RLC_DIG == 32 && __SIZEOF_INT__ == 4
	return (size_t)(__builtin_ctz(a | ((dig_t)1 << (RLC_DIG - 1))) +
			(1 ^ RLC_NZ(a)));
#elif defined(_MSC_VER) && (RLC_DIG == 64 || RLC_DIG == 32)
	/* The index of the lowest bit, with the top bit set so that it is
	 * defined, and zero adds one more. */
	unsigned long i;
#if RLC_DIG == 64
	_BitScanForward64(&i, a | ((dig_t)1 << (RLC_DIG - 1)));
#else
	_BitScanForward(&i, a | ((dig_t)1 << (RLC_DIG - 1)));
#endif
	return (size_t)(i + (1 ^ RLC_NZ(a)));
#else
	dig_t b = 0, s;

	/* Move to the upper half when the lower one is zero, by constant shifts. */
	for (int k = RLC_DIG_LOG - 1; k >= 0; k--) {
		s = 1 ^ RLC_NZ(a & (((dig_t)1 << (1 << k)) - 1));
		b += s << k;
		a ^= RLC_COND(s) & (a ^ (a >> (1 << k)));
	}
	return (size_t)(b + (1 ^ (a & 1)));
#endif
}

/**
 * Compares two buffers in constant time.
 *
 * @param[in] a				- the first buffer.
 * @param[in] b				- the second buffer.
 * @param[in] n				- the length in bytes of the buffers.
 * @return RLC_EQ if they are equal and RLC_NE otherwise.
 */
int util_cmp_sec(const void *a, const void *b, size_t n);

/**
 * Overwrites a buffer with zeros, even when it is not read afterwards.
 *
 * @param[out] a			- the buffer.
 * @param[in] n				- the length in bytes of the buffer.
 */
void util_zero(void *a, size_t n);

/**
 * Computes a random permutation in [0, n-1].
 *
 * @param[out] p 			- the resulting permutation.
 * @param[in] n 			- the size of the permutation.
 */
void util_perm(uint_t p[], size_t n);

/**
 * Formats and prints data following a printf-like syntax.
 *
 * @param[in] format		- the format.
 * @param[in] ...			- the list of arguments matching the format.
 */
void util_printf(const char *format, ...);

/**
 * Prints a digit.
 *
 * @param[in] a 			- the digit to print.
 * @param[in] pad 			- the flag to indicate if the digit must be padded
 * 							with zeroes.
 */
void util_print_dig(dig_t a, int pad);

#endif /* !RLC_UTIL_H */
