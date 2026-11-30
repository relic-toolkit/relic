/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2021 RELIC Authors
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
 * Implementation of the final exponentiation for curves of embedding degree 24.
 *
 * @ingroup pp
 */

#include "relic_core.h"
#include "relic_pp.h"
#include "relic_pp_tmpl.h"
#include "relic_util.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

#if FP_PRIME == 1381
/**
 * Exponents (e_0, ..., e_7) of the hard part of the final exponentiation for
 * the Cocks-Pinch curve CP24-1381, a short vector of the lattice of
 * sum e_i p^i = m (p^8 - p^4 + 1)/r with gcd(m, r) = 1, found by lattice
 * reduction, as the curve has no family.
 */
/** @{ */
#define CP24_P1381_E0	"-38D0DD70B2FC7A289A51AD79CC7B24DEDA11213458F5024F7AA989BF3784B5825FE678C2E389360219D4A24201C929747266A77B71997C6BE7363D8C810E15BBA207A0325B69D645D0D15C4EB09E8EA1890C6048AE0CAF33E64864295275D1DB1B220F62AE1AB49DCCB6A73776316463437A3D677A702AABE6196DFA0E9EF68F66F111D5CEA1097E20C6CCBD705B76C95B25554C148C5DB3C8EAE27B0BFCE3D0A319"
#define CP24_P1381_E1	"-D3AC6D8773482BF8751412F8E1EA442ADFF3F89FD2AD12F696112F0CD0DE8E1EB0A9DABA65EE3A32322FAF93C0C4980518FD378FDED9A1DE8A258CDB8F30D80016E95C1272BA0D955A9D01009A4B88A2107CB7FB4483BF365F2948DA96C14929F658D2023598F4666297921BF81C4DCE7564C9A6AF0092EEB96E0672DACFCFD279A44247C62BF3F436A887B333ED56B7C2538DF710E8E65816D41CE380B15637475"
#define CP24_P1381_E2	"-19F72EA86C0FD59A0B13A7A10D8C37EEE8821A1A2FE9676CA33F512FCA3E5BA83E413BD06A2C3D42C8E932BD62B36BDF0BE492E5A7BEA60C2DB68B98DBF6B62FFB0713552B0F8542E6ADA380B53D76F1119306A0A26479459098F0A5D29065E4AD3E88CABCE5C605510923B770A134692480360B1AD5ABFBC562295FC48CE4C9829852D9B18318129118087048FBE59A073B91A905E34D35E7D5E474D49786306E6E"
#define CP24_P1381_E3	"-11618B5F7DA8EE2BE8C2F26B084AEA194D24697E206F13D7F71C9C53F2EB5BD9411ED3EDFADFB65A87669FBDE40FB030D876A63CA06EAAFA257900863C8F24E5486A7CD643D503F0B1E2F2D8377AF1D471DD5BEE66FB0D1EE878C9DAF092394C9BB9FE1FF4C3CB6FB59F5592607FB06387688A7F8E1EAFE60209538D8F8B46A86F886E8231DBD4E9A266EC147CC900B2F4E17D5E03363688AF7ECA7C41055E247B3E"
#define CP24_P1381_E4	"2063FBFE562FC097CCA237991BA718435E2F69599D01A790532BBF9CBDF54177D1163B2BB4B04391343622ACE4F2886841E9930EF913544F14C9ED2FDF1B93192B60C83F43C40D4C632B64EDAE9D8B2E2DEDE46B844973012BAB1C5F7EB36FCB832BE9B0197A625F4B620D2DB915EF5AF173A3C9950C5703768262517393CC544551CD2DF4F913B33313BF43D173D88E6E22C25AF034503BBFBE18BA69FBD2476533"
#define CP24_P1381_E5	"-101556F04BA8B49725F2BDB050FBD5EA8460078D82D42CB25704BF3B51BB7A66F00C2B1D0C9F4CB923C6DE62CC7E2353ADE03338E63B509AF4A0490433ADB132B33A8277327479B2CB9025BA2994A2A443DA0863E04C551AA767ECD255DF8DD19B4EA067183E5B45816ECD2B6355370DC6279A738B1584DD8E2CBC4241B0FD92EBC84F8E3A8A559D999822FD7DB79291067ABB95A64438520744CAB73643832EE79"
#define CP24_P1381_E6	"-19E26EB623F41EE93CF8967D39DF4D8BD4F0367B9DFA7138F3FA059C70EAE3FE1499E2FBB5F59A20F57735A80CB0A8453699BD857B903D86C4733C7246F0712E16584F4D51879EAE71803EAA47481B310041DDE1B038BA3076A3A9988ECFB5090CCC40927B8A15930B5FF34D58D6196621077634716725F53A61E5B1B53673D8160775D53C095564FFADB6E48CFBD401A5051914B11465D769DD49281374BBA4F2C0"
#define CP24_P1381_E7	"-F078FCAE90098A3AACD10BACE6F8F9462CDEE610BC6A5979D6C7BEADDF8564B1DFF529EFC00C51DB50797262C4A2AC3278AFDCDF331FAA8D2EB6455BC09D619F9C2B63FF9BAADB357A98523A6D5DB8150941FCA22DCE73190375947F50677DE6AA9E935DB3E4F038080B1C8B1FFB407E9FE852E411A80231A6E5319CA28ED2E6CAE2E0999317537345AD768BAC29DCA471096A1FE4F7350AA6AABBA9507C81FA1C0"
/** @} */

TMPL_FPX_EXP_FRB_PLAIN(fp24, pp);

TMPL_PP_EXP_LAT(24);
#endif

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void pp_exp_k24(fp24_t c, fp24_t a) {
	fp24_t t0, t1, t2;
	const int *b;
	bn_t x;
	int l;

	bn_null(x);
	fp24_null(t0);
	fp24_null(t1);
	fp24_null(t2);

#if FP_PRIME == 1381
	/* The exponents below are specific to the CP24-1381 parameters. */
	if (ep_curve_is_pairf() == EP_CP24) {
		const char *str[8] = { CP24_P1381_E0, CP24_P1381_E1, CP24_P1381_E2,
			CP24_P1381_E3, CP24_P1381_E4, CP24_P1381_E5, CP24_P1381_E6,
			CP24_P1381_E7 };
		if (ep_param_get() == CP24_P1381) {
			pp_exp_lat_k24(c, a, str, 8);
		} else {
			RLC_THROW(ERR_NO_VALID);
		}
		return;
	}
#endif

	RLC_TRY {
		bn_new(x);
		fp24_new(t0);
		fp24_new(t1);
		fp24_new(t2);

		/*
		 * Final exponentiation following Hayashida, Hayasaka and Teruya:
		 * Efficient Final Exponentiation via Cyclotomic Structure for Pairings
		 * over Families of Elliptic Curves: https://eprint.iacr.org/2020/875
		 */
		fp_prime_get_par(x);
		b = fp_prime_get_par_sps(&l);
		/* First, compute m^(p^12 - 1)(p^4 + 1). */
		fp24_conv_cyc(c, a);

		/* t0 = f^(x-1)^2. */
		if (bn_sign(x) == RLC_NEG && b[0] == 0 && b[1] == -1) {
			fp24_exp_cyc_sps(t0, c, b+2, l-2, RLC_POS);
			fp24_exp_cyc_sps(t0, t0, b+2, l-2, RLC_POS);
		} else {
			fp24_exp_cyc_sps(t1, c, b, l, bn_sign(x));
			fp24_inv_cyc(t0, c);
			fp24_mul(t1, t1, t0);
			fp24_exp_cyc_sps(t0, t1, b, l, bn_sign(x));
			fp24_inv_cyc(t1, t1);
			fp24_mul(t0, t0, t1);
		}

		/* t1 = t0^(x + p). */
		fp24_exp_cyc_sps(t1, t0, b, l, bn_sign(x));
		fp24_frb(t0, t0, 1);
		fp24_mul(t1, t1, t0);

		/* t0 = t1^(x^2 + p^2). */
		fp24_exp_cyc_sps(t0, t1, b, l, RLC_POS);
		fp24_exp_cyc_sps(t0, t0, b, l, RLC_POS);
		fp24_frb(t1, t1, 2);
		fp24_mul(t0, t0, t1);

		/* t1 = t0^(x^4 + p^4 - 1). */
		fp24_exp_cyc_sps(t1, t0, b, l, RLC_POS);
		fp24_exp_cyc_sps(t1, t1, b, l, RLC_POS);
		fp24_exp_cyc_sps(t1, t1, b, l, RLC_POS);
		fp24_exp_cyc_sps(t1, t1, b, l, RLC_POS);
		fp24_inv_cyc(t2, t0);
		fp24_frb(t0, t0, 4);
		fp24_mul(t1, t1, t0);
		fp24_mul(t1, t1, t2);

		/* c = c^3. */
		fp24_sqr_cyc(t0, c);
		fp24_mul(c, c, t0);
		fp24_mul(c, c, t1);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		bn_free(x);
		fp24_free(t0);
		fp24_free(t1);
		fp24_free(t2);
	}
}
