/* hse_keys.c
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

/* S32K3 HSE key-lifecycle CryptoCB handlers (SetKey). */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    defined(WOLFSSL_S32K3_AES)

int wc_S32K3_CryptoCb_SetKey(int devId, wc_CryptoInfo* info)
{
    (void)devId;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (info->setkey.type) {
        case WC_SETKEY_AES:
        {
            int    ret;
            int    skipImport;
            int8_t channel;
            Aes*   aes = (Aes*)info->setkey.obj;

            if (aes == NULL) {
                return BAD_FUNC_ARG;
            }
            if (aes->idLen == 0U) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (aes->idLen != WC_HSE_ID_MIN_LEN) {
                return BAD_FUNC_ARG;
            }
            skipImport =
                (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0;
            if (!skipImport &&
                aes->id[WC_HSE_ID_CATALOG] != WC_HSE_KEY_CATALOG_ID_RAM) {
                return BAD_FUNC_ARG;
            }
            if (aes->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
                return BAD_FUNC_ARG;
            }
            if (info->setkey.keySz != AES_128_KEY_SIZE &&
                info->setkey.keySz != AES_256_KEY_SIZE) {
                if (skipImport) {
                    return BAD_FUNC_ARG;
                }
                (void)wc_s32k3_aes_free(aes);
                aes->id[WC_HSE_ID_CTRL] |= WC_HSE_CTRL_SW_KEY;
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (!skipImport && info->setkey.key == NULL) {
                return BAD_FUNC_ARG;
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(aes->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            ret = wc_S32K3_AesSetKey_HSE_ex(aes,
                (const byte*)info->setkey.key,
                info->setkey.keySz,
                (const byte*)info->setkey.aux,
                channel);
            wc_MU_ReleaseChannel(aes->id[WC_HSE_ID_MU], channel);
            /* Unless key is HSE-only (SKIP_IMPORT), return CRYPTOCB_UNAVAILABLE
             * so wolfSSL also builds its software key schedule. */
            if (!skipImport && ret == 0) {
                aes->id[WC_HSE_ID_CTRL] |= WC_HSE_CTRL_SW_KEY;
                ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            return ret;
        }
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_SETKEY && WOLFSSL_S32K3_AES */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
