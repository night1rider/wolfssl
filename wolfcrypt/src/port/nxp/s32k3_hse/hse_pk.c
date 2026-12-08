/* hse_pk.c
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

/* S32K3 HSE public-key CryptoCB dispatcher (ECC / ECDH / RSA). */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLF_CRYPTO_CB) && \
    (defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))

#ifdef WOLFSSL_S32K3_ECC
static int wc_s32k3_pk_ecc_get_size_key(const ecc_key* key, int* keySizeOut)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        keyHandle;
    uint32_t        hseRsp;
    int8_t          channel;
    int             ret;

    int             wolfCurveId = 0;
    uint32_t        keyByteSize = 0U;

    if (key == NULL || keySizeOut == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (key->dp != NULL) {
        *keySizeOut = key->dp->size;
        return 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HW_E;
    }
    if (key->devCtx != NULL) {
        if (((const wc_HSE_Context_t*)key->devCtx)->hseContextValid ==
            WC_HSE_ECC_CTX_FAILED) {
            return WC_HW_E;
        }
        keyHandle = wc_hse_context_get_keyhandle(
            (const wc_HSE_Context_t*)key->devCtx);
    }
    else {
        keyHandle = WC_HSE_KEY_HANDLE(key->id[WC_HSE_ID_CATALOG],
                                      key->id[WC_HSE_ID_GROUP],
                                      key->id[WC_HSE_ID_SLOT]);
    }
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        return ret;
    }
    hseRsp = wc_HSE_GetKeyInfo_ex(key->id[WC_HSE_ID_MU], channel, keyHandle,
                                  &keyInfo, key->heap);
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
    if (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) {
        return WC_TIMEOUT_E;
    }
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (wc_HSE_EccKeyInfoToCurve(&keyInfo, &wolfCurveId, &keyByteSize) ==
        WC_HSE_SRV_RSP_OK) {
        (void)wolfCurveId;
        *keySizeOut = (int)keyByteSize;
        return 0;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* WOLFSSL_S32K3_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
static int wc_s32k3_pk_rsa_get_key_bytes_ch(const RsaKey* key, int8_t channel,
                                            word32* nBytesOut)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        keyHandle;
    uint32_t        hseRsp;

    if (key->devCtx != NULL) {
        keyHandle = wc_hse_context_get_keyhandle(
            (const wc_HSE_Context_t*)key->devCtx);
    }
    else {
        keyHandle = WC_HSE_KEY_HANDLE(key->id[WC_HSE_ID_CATALOG],
                                      key->id[WC_HSE_ID_GROUP],
                                      key->id[WC_HSE_ID_SLOT]);
    }
    hseRsp = wc_HSE_GetKeyInfo_ex(key->id[WC_HSE_ID_MU], channel, keyHandle,
                                  &keyInfo, key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }
    if (keyInfo.keyBitLen == 0U ||
        (keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PAIR &&
         keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PUB)) {
        return BAD_FUNC_ARG;
    }
    *nBytesOut = (word32)((keyInfo.keyBitLen + 7U) / 8U);
    return 0;
}

static int wc_s32k3_pk_rsa_get_size(wc_CryptoInfo* info)
{
    const RsaKey* key = info->pk.rsa_get_size.key;
    int8_t        channel;
    word32        nBytes = 0U;
    int           nSz;
    int           ret;

    if (key == NULL || info->pk.rsa_get_size.keySize == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    nSz = mp_unsigned_bin_size(&key->n);
    if (nSz > 0) {
        *info->pk.rsa_get_size.keySize = nSz;
        return 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HW_E;
    }
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_pk_rsa_get_key_bytes_ch(key, channel, &nBytes);
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
    if (ret == 0) {
        *info->pk.rsa_get_size.keySize = (int)nBytes;
    }
    return ret;
}

static int wc_s32k3_pk_rsa_op(wc_CryptoInfo* info)
{
    RsaKey* key  = info->pk.rsa.key;
    int     type = info->pk.rsa.type;
#if defined(WC_S32_CRYPTOCB_RSA_VERIFY) || defined(WC_S32_CRYPTOCB_RSA_SIGN)
    int8_t  channel;
#endif
    int     ret  = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (key == NULL || info->pk.rsa.in == NULL ||
        info->pk.rsa.out == NULL || info->pk.rsa.outLen == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    if (type == RSA_PUBLIC_DECRYPT || type == RSA_PUBLIC_ENCRYPT) {
#ifdef WC_S32_CRYPTOCB_RSA_VERIFY
        if (wc_HSE_Init() == 0U) {
            return WC_HW_E;
        }
        ret = wc_s32k3_rsa_check_in(info->pk.rsa.in, info->pk.rsa.inLen, key,
                                    type);
        if (ret != 0) {
            return ret;
        }
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret != 0) {
            return ret;
        }
        if (type == RSA_PUBLIC_DECRYPT && mp_unsigned_bin_size(&key->n) <= 0) {
            word32 nBytes = 0U;
            ret = wc_s32k3_pk_rsa_get_key_bytes_ch(key, channel, &nBytes);
            if (ret == 0 && info->pk.rsa.inLen != nBytes) {
                ret = BAD_FUNC_ARG;
            }
            if (ret != 0) {
                wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
                return ret;
            }
        }
        ret = wc_s32k3_rsa_public_decrypt_wrapper_ex(
            info->pk.rsa.in, info->pk.rsa.inLen, info->pk.rsa.out,
            info->pk.rsa.outLen, key, channel);
        wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
#endif
    }
    else if (type == RSA_PRIVATE_ENCRYPT || type == RSA_PRIVATE_DECRYPT) {
#ifdef WC_S32_CRYPTOCB_RSA_SIGN
        if (wc_HSE_Init() == 0U) {
            return WC_HW_E;
        }
        ret = wc_s32k3_rsa_check_in(info->pk.rsa.in, info->pk.rsa.inLen, key,
                                    type);
        if (ret != 0) {
            return ret;
        }
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret != 0) {
            return ret;
        }
        ret = wc_s32k3_rsa_private_encrypt_wrapper_ex(
            info->pk.rsa.in, info->pk.rsa.inLen, info->pk.rsa.out,
            info->pk.rsa.outLen, key, channel);
        wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
#elif !defined(WOLFSSL_RSA_PUBLIC_ONLY)
        /* Fail closed on HSE-bound keys whose SW private exponent was cleared
         * so wolfCrypt never runs mp_exptmod(..., d=0, n) -> bogus sig 1. */
        if (mp_iszero(&key->d)) {
            return MISSING_KEY;
        }
#else
        return MISSING_KEY;
#endif
    }
    return ret;
}
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

int wc_S32K3_CryptoCb_Pk(wc_CryptoInfo* info)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (info->pk.type) {
#ifdef WOLFSSL_S32K3_ECC
#ifdef HAVE_ECC_DHE
        case WC_PK_TYPE_EC_KEYGEN:
        {
            ecc_key* key     = info->pk.eckg.key;
            int      size    = info->pk.eckg.size;
            int      curveId = info->pk.eckg.curveId;

            if (key == NULL) {
                return BAD_FUNC_ARG;
            }
            if (key->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (curveId == ECC_CURVE_DEF) {
                if (key->dp != NULL) {
                    curveId = key->dp->id;
                }
                else if (size == 32) {
                    curveId = ECC_SECP256R1;
                }
                else if (size == 66) {
                    curveId = ECC_SECP521R1;
                }
            }
            if (curveId != ECC_SECP256R1 && curveId != ECC_SECP521R1) {
                return ECC_CURVE_OID_E;
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_s32k3_ecc_keygen_ex(info->pk.eckg.rng, key, size, curveId);
            break;
        }
#endif /* HAVE_ECC_DHE */
#ifdef HAVE_ECC_SIGN
        case WC_PK_TYPE_ECDSA_SIGN:
        {
#ifdef WC_S32_CRYPTOCB_ECDSA_SIGN
            ecc_key* key = info->pk.eccsign.key;
            int8_t   channel;

            if (key == NULL) {
                return BAD_FUNC_ARG;
            }
            if (key->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            ret = wc_s32k3_ecdsa_sign_wrapper_ex(
                info->pk.eccsign.in, info->pk.eccsign.inlen,
                info->pk.eccsign.out, info->pk.eccsign.outlen, key, channel);
            wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
#else
            ret = wc_s32k3_ecc_sw_check(info->pk.eccsign.key);
#endif /* WC_S32_CRYPTOCB_ECDSA_SIGN */
            break;
        }
#endif /* HAVE_ECC_SIGN */
#ifdef HAVE_ECC_VERIFY
        case WC_PK_TYPE_ECDSA_VERIFY:
        {
#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
            ecc_key* key = info->pk.eccverify.key;
            int8_t   channel;
#endif
            if (info->pk.eccverify.res != NULL) {
                *info->pk.eccverify.res = 0;
            }
#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
            if (key == NULL) {
                return BAD_FUNC_ARG;
            }
            if (key->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            ret = wc_s32k3_ecdsa_verify_wrapper_ex(
                info->pk.eccverify.sig, info->pk.eccverify.siglen,
                info->pk.eccverify.hash, info->pk.eccverify.hashlen,
                info->pk.eccverify.res, key, channel);
            wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
#else
            ret = wc_s32k3_ecc_sw_check(info->pk.eccverify.key);
#endif /* WC_S32_CRYPTOCB_ECDSA_VERIFY */
            break;
        }
#endif /* HAVE_ECC_VERIFY */
#ifdef HAVE_ECC_DHE
        case WC_PK_TYPE_ECDH:
        {
#if defined(WC_RETURN_ECDH_HSE_KEY_HANDLE) && defined(WOLFSSL_S32K3_ECDH)
            ecc_key* priv = info->pk.ecdh.private_key;
            int8_t   channel;

            if (priv == NULL || info->pk.ecdh.public_key == NULL ||
                info->pk.ecdh.out == NULL || info->pk.ecdh.outlen == NULL) {
                return BAD_FUNC_ARG;
            }
            if (priv->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (*info->pk.ecdh.outlen != (word32)sizeof(wc_hseKeyHandle_t)) {
                return wc_s32k3_ecc_sw_check(priv);
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(priv->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            ret = wc_s32k3_ecc_shared_secret_ex(
                priv, info->pk.ecdh.public_key, info->pk.ecdh.out,
                info->pk.ecdh.outlen, channel);
            wc_MU_ReleaseChannel(priv->id[WC_HSE_ID_MU], channel);
#else
            ret = wc_s32k3_ecc_sw_check(info->pk.ecdh.private_key);
#endif
            break;
        }
#endif /* HAVE_ECC_DHE */
        case WC_PK_TYPE_EC_GET_SIZE:
            ret = wc_s32k3_pk_ecc_get_size_key(info->pk.ecc_get_size.key,
                                               info->pk.ecc_get_size.keySize);
            break;
        case WC_PK_TYPE_EC_GET_SIG_SIZE:
        {
            int keySz = 0;

            if (info->pk.ecc_get_sig_size.key == NULL ||
                info->pk.ecc_get_sig_size.sigSize == NULL) {
                return BAD_FUNC_ARG;
            }
            if (info->pk.ecc_get_sig_size.key->dp != NULL) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            ret = wc_s32k3_pk_ecc_get_size_key(info->pk.ecc_get_sig_size.key,
                                               &keySz);
            if (ret == 0) {
                *info->pk.ecc_get_sig_size.sigSize =
                    wc_ecc_sig_size_calc(keySz);
            }
            break;
        }
#endif /* WOLFSSL_S32K3_ECC */
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
        case WC_PK_TYPE_RSA_KEYGEN:
        {
            RsaKey* key = info->pk.rsakg.key;

            if (key == NULL) {
                return BAD_FUNC_ARG;
            }
            if (key->idLen != WC_HSE_ID_MIN_LEN) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_s32k3_rsa_keygen_ex(info->pk.rsakg.rng, key,
                                         info->pk.rsakg.size,
                                         info->pk.rsakg.e);
            break;
        }
#endif /* WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY */
        case WC_PK_TYPE_RSA_GET_SIZE:
            ret = wc_s32k3_pk_rsa_get_size(info);
            break;
        case WC_PK_TYPE_RSA:
            ret = wc_s32k3_pk_rsa_op(info);
            break;
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */
        default:
            ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            break;
    }

    return ret;
}

#endif /* WOLF_CRYPTO_CB && (WOLFSSL_S32K3_ECC || WOLFSSL_S32K3_RSA) */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
