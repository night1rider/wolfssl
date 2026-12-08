/* hse_cryptocb.h
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* Lightweight BSP-free crypto-callback interface for the NXP S32K3 HSE port.
 * Included by wc_port.c for wolfCrypt_Init() auto-registration without
 * pulling in NXP SDK or HSE firmware headers. */

#ifndef WOLFSSL_S32K3_HSE_CRYPTOCB_H
#define WOLFSSL_S32K3_HSE_CRYPTOCB_H

#include <wolfssl/wolfcrypt/settings.h>

#if defined(WOLFSSL_S32) && defined(WOLF_CRYPTO_CB)

#include <wolfssl/wolfcrypt/cryptocb.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Generic CryptoCB dispatcher for NXP S32K3 HSE (umbrella devId; REGISTER
 * rejects WOLFSSL_S32K3_DEVID_RNG_* child devIds with BAD_FUNC_ARG).
 * Returns 0, CRYPTOCB_UNAVAILABLE, or a negative wolfCrypt error code. */
WOLFSSL_API int wc_S32_CryptoCb(int devIdArg, wc_CryptoInfo* infoArg,
                                void* ctx);

/* Register umbrella S32K3 HSE device + child RNG devIds (atomic rollback).
 * INVALID_DEVID selects WOLFSSL_S32_DEVID; child devIds return BAD_FUNC_ARG.
 * Returns 0, ALREADY_E, WC_HW_E, BUFFER_E, or BAD_FUNC_ARG. */
WOLFSSL_API int wc_S32K3_CryptoCb_RegisterDevice(int devId);

/* Unregister umbrella S32K3 HSE device + child RNG devIds and sweep completed
 * quarantined MU channels. INVALID_DEVID selects WOLFSSL_S32_DEVID; child
 * devIds are ignored as a no-op. */
WOLFSSL_API void wc_S32K3_CryptoCb_UnRegisterDevice(int devId);

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLF_CRYPTO_CB */

#endif /* WOLFSSL_S32K3_HSE_CRYPTOCB_H */
