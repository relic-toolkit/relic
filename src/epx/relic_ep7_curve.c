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
 * Implementation of configuration of prime elliptic curves over a cubic
 * extension field.
 *
 * @ingroup epx
 */

#include "relic_core.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

#if FP_PRIME == 688
/**
 * Parameters for the twist over the septic extension of the BLS42 curve,
 * y^2 = x^3 + v with v^7 = 34.
 */
/** @{ */
#define B42_P688_A0		"0"
#define B42_P688_A1		"0"
#define B42_P688_A2		"0"
#define B42_P688_A3		"0"
#define B42_P688_A4		"0"
#define B42_P688_A5		"0"
#define B42_P688_A6		"0"
#define B42_P688_B0		"0"
#define B42_P688_B1		"1"
#define B42_P688_B2		"0"
#define B42_P688_B3		"0"
#define B42_P688_B4		"0"
#define B42_P688_B5		"0"
#define B42_P688_B6		"0"
#define B42_P688_X0		"49DC8D23053EA7E80ED31839BB39C068D40A6DD38CA0A4691C9D989F6D6CAB6D78942E19C6F6BB3AC054B522209ACCA89CFF03D1119991AF70304DA0F6797AA222119296CB534C566171F4193497E98BDF66CD836642"
#define B42_P688_X1		"AA79407977CC194B02A483B40DEB2D3A8CC5125784F90D93B6D288796D6FB297DCD97279B0F6754FFE6A3CAF3839E516BBD5FED6821D77945A470CD29E9AA429548F69322FA5575859DDD4153993528C1594BBD61C23"
#define B42_P688_X2		"5564510BD1E39EFACAF6A762939A3193C313FA5AADCE12AB6F6F856DDF04B5A7D14C2C0EBC72B0E41C583D27B2CB3A1EA0489AD5751A5EE606AC92A7580B01758C14F0A879EEA5E690561D5CBBCF259AFBDB048CF6BD"
#define B42_P688_X3		"9F5D63EF0DBC61FCA761B145A236A2FDBA6B9BF6D0C838C6ABB8D0C2E581052627C05816B8F4DD4FE3AF5EB96D27BB3927F2B86574D990829BE09246397635A2A44B613335BD5BE460D8BDF7680BFD7B364B509D74F0"
#define B42_P688_X4		"E5EE726D8DB8E41AD4335A2E0342E6213D2AF026296FE13328FDEC7B3E2383382847B3625F4B1AB651D9DBC842116DDFBC7D8BDC9492F5E9ADD611C8E35EE0F0491424F0CB69BCCFC23DEA696645C3656DD6A6C7125"
#define B42_P688_X5		"B44FEFCDC5E942D0197004033FE97554A63A99A6AEDE1602577D5168495D18B8FC0FADA1A9B861967CBA272FFF2FEEC55FCB5E46CA1421B8D96DA3800EBDC6833796314168C0B51D8344809FD179F8EA1F3F58E08B16"
#define B42_P688_X6		"AEE6FC7E1B5C7D9B9615525D60E1393505003DA2AC0FACBC852B0AA304220F3E8CF9AD05B64E06E9F1ADEDE45B4C91706168AB4224C9294900ED40675D69E5FECC64739D56CB25184D180E5E1F9132C84BA20ABA83C8"
#define B42_P688_Y0		"16AC3237471FF39A22C8285556C6BFC51AD4952FD6E9B097F147749D99A116D10A98D53E5F216EA91D08BF86FBEC28FC6BB50780B8397D2C2E1983316478D4EAA22DF58E640140E89BF8664BBB6BF2D45C0D727F969B"
#define B42_P688_Y1		"2E1A44A08C2BA26EDD5B141D5CD129C92689C2EDD6C91E303D7A8F38D5DBB4F166EC67459409E175141B1E689E02EEA5FD41FF5FCF10D8B28FC03F3D2FDE16EAE0FC4184C1C5A89FBFB9F332352504E5480DB4894C6D"
#define B42_P688_Y2		"1C1D2DC792D847082EF682B3577F9A07854F6DAFCA33ACA24AA067D743CC5B9930256618AE39D42A21CBA8DBA411AFF8DB425AD55EB99C6CD76CE2846F0EFC7888137EF9F32F61F243278FD48D0561DF443E75A38AC5"
#define B42_P688_Y3		"381590122C9F371298C4FB96199B72145199E59D0148CD9AF9B98A89FD5C82EBB6F65053CC213242A1AC2C0205F078DDBA5C8EDF69C96B7642997023E1460DA7080BC43EF4BB22CBBC5B9A755CFEF5F081C27AF0A7D9"
#define B42_P688_Y4		"745CD7D76B364DF53DBF38C83DC4F7F2103A03FAFBF7CB74938DC0284BDB861FD37E1070CFF8AC05D4A31C52E20B06EC7D0B417F13870DF2C3B3BDD1C377C8DF1766D97A149AEA471AA4312134DC9FA6AE2DB59AE052"
#define B42_P688_Y5		"A419E341B80872231FE1A66B2790F55F863A6FDD6F8C88761ACF2C4E8EA8A267223FCA0A535010724C228747BBF2E1A08E07ECE254895D769088EF7ABC8094E2A195E1945E04C9BEF31DC2C2423E20F4426443BEB8A7"
#define B42_P688_Y6		"BE1C1A1F74C2A39A08129BEFB33ADC9C2A0F60D66B3CF621D92DD1C9B4429E791EF99E6082A184B877BB944C47873A8D738E39F00CB169C3D2C88A97D9DB18F898CF60AFE643516EA71FC46E1F9AF68E9EC062053246"
#define B42_P688_R2		"1E0F4AFD460F1A885C9D525EDEF8536B7A2C863FFC40C78F55E4A95E87089B7B15B556D7FCD8226BE72BBD09240FBC15DFFB01A262917ED4DDC000329700000001"
#define B42_P688_H2		"166B10E2F8275A27ED7722F90FD6FFFB1E3CFD694EFD05BAC8A1FBBD4456D8D9D7E9246D07E77E4F59A7D5B89581488677D83E95677A8D3C8A0B73F8ECDC006062084CC821C75D282CCFDD4ED225DF53902156CFABA3AE6A57D4F12C149B9C512077BC7BF66364F35B0336010E47B3129024F631D1441DAEF16A1A9B1ADA6F6C189CE426438ED90156A9B029BD91C26D7CAE45D4D66FE23282375F0E44F3946266B01435230A8A270D53761BFD9F0D7B5013FD2B2294214E268EED14172CE4870E06869492DD17DF8126C0EBDF03E2EEDE4470EBFEDBD362A845BB103D589FC3D96A21A63B3FD1FC3C8AD9D6F18C988E908B457BAEAFB516921331C2014CE5E963EDAF2D0FC2CCB9E8A90A6A64A4520E096F6892F2873542F82994D35D7B6340F4F40220EFE85730EEB95EB3CD48800FD79957EAAC0810ABDBDC5DFC2BE495BD5526F8CCE186ECE67AD6B14483248E985BC0DCEBA9BB9C95A34A33C11DCEA496C553ACE310A5000F30F59E06BEDFF1376754AF092DD795B246F9E3911A76E020B7D0F2F84AD518E2A37E3F3FDE7F83FB73876FEB7226A6838088B973DF242037AE25E18834AB5E0787DA796644DADEBF5444D192A6F0C07C4A2B8ED3ABAAE8AE9995702CF1B9F9A517722048CDAA70BE88460F0D178294DE067800A3A65D8CC2394DB63BB0EEFB17CA591421E1F3CCBE66FEE0F84F89E0834C1A1965EFCB6553FD2E679D530741E6C7A13F17365E2DE9F874000086E80000001"
/** @} */
#endif

/**
 * Assigns a set of ordinary elliptic curve parameters.
 *
 * @param[in] CURVE		- the curve parameters to assign.
 */
#define EP7_ASSIGN(CURVE)													\
	RLC_GET(str, CURVE##_A0, sizeof(CURVE##_A0));							\
	fp_read_str(a[0], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_A1, sizeof(CURVE##_A1));							\
	fp_read_str(a[1], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_A2, sizeof(CURVE##_A2));							\
	fp_read_str(a[2], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_A3, sizeof(CURVE##_A3));							\
	fp_read_str(a[3], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_A4, sizeof(CURVE##_A4));							\
	fp_read_str(a[4], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_A5, sizeof(CURVE##_A5));							\
	fp_read_str(a[5], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_A6, sizeof(CURVE##_A6));							\
	fp_read_str(a[6], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B0, sizeof(CURVE##_B0));							\
	fp_read_str(b[0], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B1, sizeof(CURVE##_B1));							\
	fp_read_str(b[1], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B2, sizeof(CURVE##_B2));							\
	fp_read_str(b[2], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B3, sizeof(CURVE##_B3));							\
	fp_read_str(b[3], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B4, sizeof(CURVE##_B4));							\
	fp_read_str(b[4], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B5, sizeof(CURVE##_B5));							\
	fp_read_str(b[5], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_B6, sizeof(CURVE##_B6));							\
	fp_read_str(b[6], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X0, sizeof(CURVE##_X0));							\
	fp_read_str(g->x[0], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X1, sizeof(CURVE##_X1));							\
	fp_read_str(g->x[1], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X2, sizeof(CURVE##_X2));							\
	fp_read_str(g->x[2], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X3, sizeof(CURVE##_X3));							\
	fp_read_str(g->x[3], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X4, sizeof(CURVE##_X4));							\
	fp_read_str(g->x[4], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X5, sizeof(CURVE##_X5));							\
	fp_read_str(g->x[5], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_X6, sizeof(CURVE##_X6));							\
	fp_read_str(g->x[6], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y0, sizeof(CURVE##_Y0));							\
	fp_read_str(g->y[0], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y1, sizeof(CURVE##_Y1));							\
	fp_read_str(g->y[1], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y2, sizeof(CURVE##_Y2));							\
	fp_read_str(g->y[2], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y3, sizeof(CURVE##_Y3));							\
	fp_read_str(g->y[3], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y4, sizeof(CURVE##_Y4));							\
	fp_read_str(g->y[4], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y5, sizeof(CURVE##_Y5));							\
	fp_read_str(g->y[5], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_Y6, sizeof(CURVE##_Y6));							\
	fp_read_str(g->y[6], str, strlen(str), 16);								\
	RLC_GET(str, CURVE##_R2, sizeof(CURVE##_R2));							\
	bn_read_str(r, str, strlen(str), 16);									\
	RLC_GET(str, CURVE##_H2, sizeof(CURVE##_H2));							\
	bn_read_str(h, str, strlen(str), 16);

/**
 * Detects an optimization based on the curve coefficients.
 */
static void ep7_detect_opt(int *opt, fp7_t a) {
	fp7_t t;
	fp7_null(t);

	RLC_TRY {
		fp7_new(t);
		fp7_set_dig(t, 3);
		fp7_neg(t, t);

		if (fp7_cmp(a, t) == RLC_EQ) {
			*opt = RLC_MIN3;
		} else if (fp7_is_zero(a)) {
			*opt = RLC_ZERO;
		} else if (fp7_cmp_dig(a, 1) == RLC_EQ) {
			*opt = RLC_ONE;
		} else if (fp7_cmp_dig(a, 2) == RLC_EQ) {
			*opt = RLC_TWO;
		} else if ((fp_bits(a[0]) <= RLC_DIG) && fp_is_zero(a[1]) &&
				fp_is_zero(a[2]) && fp_is_zero(a[3]) && fp_is_zero(a[4]) &&
				fp_is_zero(a[5]) && fp_is_zero(a[6])) {
			*opt = RLC_TINY;
		} else {
			*opt = RLC_HUGE;
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp7_free(t);
	}
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void ep7_curve_init(void) {
	ctx_t *ctx = core_get();

#ifdef EP_PRECO
	for (int i = 0; i < RLC_EP_TABLE; i++) {
		ctx->ep7_ptr[i] = &(ctx->ep7_pre[i]);
	}
#endif

#if RLC_ALLOC == RLC_DYNAMIC
	ep7_new(ctx->ep7_g);
	fp7_new(ctx->ep7_a);
	fp7_new(ctx->ep7_b);
#endif

#ifdef EP_PRECO
#if RLC_ALLOC == RLC_DYNAMIC
	for (int i = 0; i < RLC_EP_TABLE; i++) {
		fp7_new(ctx->ep7_pre[i].x);
		fp7_new(ctx->ep7_pre[i].y);
		fp7_new(ctx->ep7_pre[i].z);
	}
#endif
#endif
	bn_make(&(ctx->ep7_r), RLC_FP_DIGS);
	bn_make(&(ctx->ep7_h), RLC_FP_DIGS);
}

void ep7_curve_clean(void) {
	ctx_t *ctx = core_get();
	if (ctx != NULL) {
#ifdef EP_PRECO
		for (int i = 0; i < RLC_EP_TABLE; i++) {
			fp7_free(ctx->ep7_pre[i].x);
			fp7_free(ctx->ep7_pre[i].y);
			fp7_free(ctx->ep7_pre[i].z);
		}
#endif
		bn_clean(&(ctx->ep7_r));
		bn_clean(&(ctx->ep7_h));
		ep7_free(ctx->ep7_g);
		fp7_free(ctx->ep7_a);
		fp7_free(ctx->ep7_b);
	}
}

int ep7_curve_opt_a(void) {
	return core_get()->ep7_opt_a;
}

int ep7_curve_opt_b(void) {
	return core_get()->ep7_opt_b;
}

void ep7_curve_mul_a(fp7_t c, const fp7_t a) {
	ctx_t *ctx = core_get();
	switch (ctx->ep7_opt_a) {
		case RLC_ZERO:
			fp7_zero(c);
			break;
		case RLC_ONE:
			fp7_copy(c, a);
			break;
		case RLC_TWO:
			fp7_dbl(c, a);
			break;
#if FP_RDC != FP_MONTY
		case RLC_TINY:
			fp7_mul_dig(c, a, ctx->ep7_a[0][0]);
			break;
#endif
		default:
			fp7_mul(c, a, ctx->ep7_a);
			break;
	}
}

void ep7_curve_mul_b(fp7_t c, const fp7_t a) {
	ctx_t *ctx = core_get();
	switch (ctx->ep7_opt_b) {
		case RLC_ZERO:
			fp7_zero(c);
			break;
		case RLC_ONE:
			fp7_copy(c, a);
			break;
#if FP_RDC != FP_MONTY
		case RLC_TINY:
			fp7_mul_dig(c, a, ctx->ep7_b[0][0]);
			break;
#endif
		default:
			fp7_mul(c, a, ctx->ep7_b);
			break;
	}
}

int ep7_curve_is_twist(void) {
	return core_get()->ep7_is_twist;
}

void ep7_curve_get_gen(ep7_t g) {
	ep7_copy(g, core_get()->ep7_g);
}

fp_t *ep7_curve_get_a(void) {
	return core_get()->ep7_a;
}

fp_t *ep7_curve_get_b(void) {
	return core_get()->ep7_b;
}

void ep7_curve_get_ord(bn_t n) {
	ctx_t *ctx = core_get();
	if (ctx->ep7_is_twist) {
		ep_curve_get_ord(n);
	} else {
		bn_copy(n, &(ctx->ep7_r));
	}
}

void ep7_curve_get_cof(bn_t h) {
	bn_copy(h, &(core_get()->ep7_h));
}

#if defined(EP_PRECO)

ep7_t *ep7_curve_get_tab(void) {
#if RLC_ALLOC == RLC_AUTO
	return (ep7_t *)*(core_get()->ep7_ptr);
#else
	return core_get()->ep7_ptr;
#endif
}

#endif

void ep7_curve_set_twist(int type) {
	char str[16 * RLC_FP_BYTES + 1];
	ctx_t *ctx = core_get();
	ep7_t g;
	fp7_t a, b;
	bn_t r, h;

	ep7_null(g);
	fp7_null(a);
	fp7_null(b);
	bn_null(r);
	bn_null(h);

	ctx->ep7_is_twist = 0;
	if (type == RLC_EP_MTYPE || type == RLC_EP_DTYPE) {
		ctx->ep7_is_twist = type;
	} else {
		return;
	}

	RLC_TRY {
		ep7_new(g);
		fp7_new(a);
		fp7_new(b);
		bn_new(r);
		bn_new(h);

		switch (ep_param_get()) {
#if FP_PRIME == 688
			case B42_P688:
				EP7_ASSIGN(B42_P688);
				break;
#endif
			default:
				(void)str;
				RLC_THROW(ERR_NO_VALID);
				break;
		}

		fp7_zero(g->z);
		fp7_set_dig(g->z, 1);
		g->coord = EC_AFFIN;

		ep7_copy(ctx->ep7_g, g);
		fp7_copy(ctx->ep7_a, a);
		fp7_copy(ctx->ep7_b, b);

		ep7_detect_opt(&(ctx->ep7_opt_a), ctx->ep7_a);
		ep7_detect_opt(&(ctx->ep7_opt_b), ctx->ep7_b);

		bn_copy(&(ctx->ep7_r), r);
		bn_copy(&(ctx->ep7_h), h);

		/* The constants z^(-2) and z^(-3) on M-type twists, or z^2 and z^3 on
		 * D-type ones, for the 42nd root of unity z = w^(p - 1). */
		fp7_field_get_frb(ctx->ep7_frb[0], 2);
		fp7_field_get_frb(ctx->ep7_frb[1], 3);
		if (type == RLC_EP_MTYPE) {
			fp_inv(ctx->ep7_frb[0], ctx->ep7_frb[0]);
			fp_inv(ctx->ep7_frb[1], ctx->ep7_frb[1]);
		}

#if defined(WITH_PC) && RLC_GT_EMBED == 42
		/* Compute pairing generator. */
		pc_core_calc();
#endif

#if defined(EP_PRECO)
		ep7_mul_pre((ep7_t *)ep7_curve_get_tab(), ctx->ep7_g);
#endif
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		ep7_free(g);
		fp7_free(a);
		fp7_free(b);
		bn_free(r);
		bn_free(h);
	}
}

void ep7_curve_set(const fp7_t a, const fp7_t b, const ep7_t g, const bn_t r, const bn_t h) {
	ctx_t *ctx = core_get();
	ctx->ep7_is_twist = 0;

	fp7_copy(ctx->ep7_a, a);
	fp7_copy(ctx->ep7_b, b);

	ep7_detect_opt(&(ctx->ep7_opt_a), ctx->ep7_a);
	ep7_detect_opt(&(ctx->ep7_opt_b), ctx->ep7_b);

	ep7_norm(ctx->ep7_g, g);
	bn_copy(&(ctx->ep7_r), r);
	bn_copy(&(ctx->ep7_h), h);

#if defined(EP_PRECO)
	ep7_mul_pre((ep7_t *)ep7_curve_get_tab(), ctx->ep7_g);
#endif
}
