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

/* S32K3 HSE key-lifecycle CryptoCB handlers (SetKey and ExportKey). */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))

int wc_S32K3_CryptoCb_SetKey(int devId, wc_CryptoInfo* info)
{
    (void)devId;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (info->setkey.type) {
#if defined(WOLFSSL_S32K3_AES)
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
#endif
#if defined(WOLFSSL_S32K3_ECC)
        case WC_SETKEY_ECC_PRIV:
        case WC_SETKEY_ECC_PUB:
        {
            int      ret;
            int      skipImport;
            int8_t   channel;
            ecc_key* eccObj = (ecc_key*)info->setkey.obj;
            ecc_key* eccTmp = (ecc_key*)info->setkey.key;

            if (eccObj == NULL || eccTmp == NULL) {
                return BAD_FUNC_ARG;
            }
            if (eccObj->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            skipImport =
                (eccObj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0;
            if (!skipImport &&
                eccObj->id[WC_HSE_ID_CATALOG] != WC_HSE_KEY_CATALOG_ID_RAM) {
                return BAD_FUNC_ARG;
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(eccObj->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            if (info->setkey.type == WC_SETKEY_ECC_PRIV) {
                ret = wc_S32K3_EccSetKey_Priv_ex(eccObj, eccTmp,
                                                 info->setkey.keySz, channel);
            }
            else {
                ret = wc_S32K3_EccSetKey_Pub_ex(eccObj, eccTmp,
                                                info->setkey.keySz, channel);
            }
            wc_MU_ReleaseChannel(eccObj->id[WC_HSE_ID_MU], channel);
            return ret;
        }
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
        case WC_SETKEY_RSA_PRIV:
#endif
        case WC_SETKEY_RSA_PUB:
        {
            int     ret;
            int8_t  channel;
            RsaKey* rsaObj = (RsaKey*)info->setkey.obj;
            RsaKey* rsaTmp = (RsaKey*)info->setkey.key;

            if (rsaObj == NULL || rsaTmp == NULL) {
                return BAD_FUNC_ARG;
            }
            if (rsaObj->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(rsaObj->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
            if (info->setkey.type == WC_SETKEY_RSA_PRIV) {
                ret = wc_S32K3_RsaSetKey_Priv_ex(rsaObj, rsaTmp,
                                                 info->setkey.keySz, channel);
            }
            else
#endif
            {
                ret = wc_S32K3_RsaSetKey_Pub_ex(rsaObj, rsaTmp,
                                                info->setkey.keySz, channel);
            }
            wc_MU_ReleaseChannel(rsaObj->id[WC_HSE_ID_MU], channel);
            return ret;
        }
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_SETKEY && (AES || ECC || RSA) */

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_EXPORT_KEY)

int wc_S32K3_CryptoCb_ExportKey(wc_CryptoInfo* info)
{
    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    if (info->export_key.type == WC_PK_TYPE_ECDSA_SIGN) {
        ecc_key* src = (ecc_key*)info->export_key.obj;
        ecc_key* out = (ecc_key*)info->export_key.out;
        int      ret;
        int8_t   channel;
        uint32_t hseRsp;

        if (src == NULL || out == NULL) {
            return BAD_FUNC_ARG;
        }
        if (src->idLen != WC_HSE_ID_MIN_LEN ||
            (src->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        if (wc_HSE_Init() == 0U) {
            return WC_HW_E;
        }
        ret = wc_s32k3_ecc_ensure_ctx(src);
        if (ret != 0) {
            return ret;
        }
        if (((wc_HSE_Context_t*)src->devCtx)->hseContextValid ==
            WC_HSE_ECC_CTX_FAILED) {
            return WC_HW_E;
        }
        ret = wc_MU_AcquireChannel(src->id[WC_HSE_ID_MU],
                                   WC_HSE_CHANNEL_ANY, &channel);
        if (ret != 0) {
            return ret;
        }
        hseRsp = wc_HSE_ExportEccPublicKey_ex(
            (wc_HSE_Context_t*)src->devCtx, src->id[WC_HSE_ID_MU], channel,
            out, src->heap);
        wc_MU_ReleaseChannel(src->id[WC_HSE_ID_MU], channel);
        if (hseRsp != WC_HSE_SRV_RSP_OK) {
            return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
        }
        return 0;
    }
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    if (info->export_key.type == WC_PK_TYPE_RSA) {
        RsaKey*  obj = (RsaKey*)info->export_key.obj;
        RsaKey*  out = (RsaKey*)info->export_key.out;
        int      ret;
        int8_t   channel;
        uint32_t hseRsp;

        if (obj == NULL || out == NULL) {
            return BAD_FUNC_ARG;
        }
        if (obj->idLen != WC_HSE_ID_MIN_LEN) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        /* If public n/e are already populated in RAM (from SetKey or keygen),
         * fall back to software export so non-EXPORTABLE slots still flatten
         * without an unnecessary HSE EXPORT_KEY round trip. */
        if (!mp_iszero(&obj->n) && !mp_iszero(&obj->e)) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        if (wc_HSE_Init() == 0U) {
            return WC_HW_E;
        }
        ret = wc_s32k3_rsa_ensure_valid_ctx(obj);
        if (ret != 0) {
            return ret;
        }
        ret = wc_MU_AcquireChannel(obj->id[WC_HSE_ID_MU],
                                   WC_HSE_CHANNEL_ANY, &channel);
        if (ret != 0) {
            return ret;
        }
        hseRsp = wc_HSE_ExportRsaPublicKey_ex(
            (wc_HSE_Context_t*)obj->devCtx, obj->id[WC_HSE_ID_MU], channel,
            out, obj->heap);
        wc_MU_ReleaseChannel(obj->id[WC_HSE_ID_MU], channel);
        if (hseRsp != WC_HSE_SRV_RSP_OK) {
            return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
        }
        return 0;
    }
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_EXPORT_KEY */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
