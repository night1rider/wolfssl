/* hse_ecc.c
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

/* S32K3 HSE ECC HAL (key import/export/gen, ECDSA sign/verify, native zero-copy
 * variants) and wolfCrypt CryptoCB glue. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)

#include <wolfssl/wolfcrypt/random.h>
#ifndef NO_ASN
    #include <wolfssl/wolfcrypt/asn.h>
#endif

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

/* =============================================================================
 *  Internal ECC HAL Helpers
 * ===========================================================================*/

/* Map wolfSSL curve ID to HSE curve ID, key bit len, and coordinate bytes. */
static uint32_t wc_HSE_EccCurveInfo(int wolfCurveId, uint8_t* hseCurveId,
                                    uint16_t* keyBitLen,
                                    uint32_t* keyByteSize)
{
    switch (wolfCurveId) {
        case ECC_SECP256R1:
            *hseCurveId  = WC_HSE_EC_SEC_SECP256R1;
            *keyBitLen   = 256U;
            *keyByteSize = 32U;
            return WC_HSE_SRV_RSP_OK;
        case ECC_SECP521R1:
            *hseCurveId  = WC_HSE_EC_SEC_SECP521R1;
            *keyBitLen   = 521U;
            *keyByteSize = 66U;
            return WC_HSE_SRV_RSP_OK;
        default:
            return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
}

/* Map HSE ECC key info (bit length + curve ID) to wolfSSL curve and bytes. */
WC_HSE_LOCAL uint32_t wc_HSE_EccKeyInfoToCurve(const wc_hseKeyInfo_t* ki,
                                               int* wolfCurveId,
                                               uint32_t* keyByteSize)
{
    if (ki->keyBitLen == 256U &&
        ki->specific.eccCurveId == WC_HSE_EC_SEC_SECP256R1) {
        *wolfCurveId = ECC_SECP256R1;
        *keyByteSize = 32U;
        return WC_HSE_SRV_RSP_OK;
    }
    if (ki->keyBitLen == 521U &&
        ki->specific.eccCurveId == WC_HSE_EC_SEC_SECP521R1) {
        *wolfCurveId = ECC_SECP521R1;
        *keyByteSize = 66U;
        return WC_HSE_SRV_RSP_OK;
    }
    return WC_HSE_SRV_RSP_NOT_SUPPORTED;
}

/* Populate wolfCrypt ecc_key curve and affine public point from raw X||Y. */
static uint32_t wc_HSE_SetEccPubCoords(ecc_key* key, int wolfCurveId,
                                       const uint8_t* rawXY,
                                       uint32_t keyByteSize)
{
    if (wc_ecc_set_curve(key, 0, wolfCurveId) != 0) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    if (mp_read_unsigned_bin(key->pubkey.x, rawXY, keyByteSize) != MP_OKAY ||
        mp_read_unsigned_bin(key->pubkey.y, rawXY + keyByteSize,
                             keyByteSize) != MP_OKAY) {
        key->dp   = NULL;
        key->idx  = 0;
        key->type = 0;
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    (void)mp_set(key->pubkey.z, 1);
    key->type = ECC_PUBLICKEY;
    return WC_HSE_SRV_RSP_OK;
}

/* Cleanup descriptor and bounce buffer, or quarantine channel on timeout. */
static void wc_HSE_EccCleanupOrAbandon(uint8_t muInstance, int8_t requestedCh,
                                       volatile wc_hseSrvDescriptor_t* srvDesc,
                                       uint8_t* hseBuf, uint32_t bufSz,
                                       void* heap, uint32_t response)
{
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                 bufSz, heap);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, bufSz, heap);
    }
}

/* Fill common hseKeyInfo_t fields for an ECC public or pair key import. */
static void wc_HSE_FillEccKeyInfo(wc_hseKeyInfo_t* keyInfo, uint8_t keyType,
                                  uint16_t keyFlags, uint16_t keyBitLen,
                                  uint8_t hseCurveId)
{
    XMEMSET(keyInfo, 0, sizeof(*keyInfo));
    keyInfo->keyType               = keyType;
    keyInfo->keyFlags              = keyFlags;
    keyInfo->keyBitLen             = keyBitLen;
    keyInfo->specific.eccCurveId   = hseCurveId;
}

/* Fill common ECDSA sign/verify descriptor fields. */
static void wc_HSE_FillEcdsaSignReq(volatile wc_hseSrvDescriptor_t* srvDesc,
                                    uint8_t authDir, uint32_t keyHandle,
                                    uint8_t hashAlgo, uint32_t hashLen,
                                    uint32_t pHash, uint32_t pSigR,
                                    uint32_t pSigS, uint32_t pRLen,
                                    uint32_t pSLen)
{
    srvDesc->hseSrv.signReq.accessMode                 =
        WC_HSE_ACCESS_MODE_ONE_PASS;
    srvDesc->hseSrv.signReq.streamId                   = 0U;
    srvDesc->hseSrv.signReq.authDir                    = authDir;
    srvDesc->hseSrv.signReq.keyHandle                  = keyHandle;
    srvDesc->hseSrv.signReq.sgtOption                  =
        WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.signReq.bInputIsHashed             = 1U;
    srvDesc->hseSrv.signReq.signScheme.signSch         = WC_HSE_SIGN_ECDSA;
    srvDesc->hseSrv.signReq.signScheme.sch.ecdsa.hashAlgo = hashAlgo;
    srvDesc->hseSrv.signReq.inputLength                = hashLen;
    srvDesc->hseSrv.signReq.pInput                     = pHash;
    srvDesc->hseSrv.signReq.pSignature[0]              = pSigR;
    srvDesc->hseSrv.signReq.pSignature[1]              = pSigS;
    srvDesc->hseSrv.signReq.pSignatureLength[0]        = pRLen;
    srvDesc->hseSrv.signReq.pSignatureLength[1]        = pSLen;
}

/* Decode ECDSA signature (DER unless NO_ASN) into padded big-endian R and S. */
static uint32_t wc_HSE_DecodeEcdsaSig(const uint8_t* sig, uint32_t sigLen,
                                      uint8_t* sigR, uint8_t* sigS,
                                      uint16_t keyBitLen, uint32_t keyByteSize,
                                      void* heap)
{
#ifndef NO_ASN
    DECL_MP_INT_SIZE(r, MAX_ECC_BITS);
    DECL_MP_INT_SIZE(s, MAX_ECC_BITS);
    uint32_t ret = WC_HSE_SRV_RSP_INVALID_PARAM;

    (void)heap;
    if (keyBitLen > (uint16_t)MAX_ECC_BITS) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    NEW_MP_INT_SIZE(r, MAX_ECC_BITS, heap, DYNAMIC_TYPE_ECC);
#ifdef MP_INT_SIZE_CHECK_NULL
    if (r == NULL) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
#endif
    NEW_MP_INT_SIZE(s, MAX_ECC_BITS, heap, DYNAMIC_TYPE_ECC);
#ifdef MP_INT_SIZE_CHECK_NULL
    if (s == NULL) {
        FREE_MP_INT_SIZE(r, heap, DYNAMIC_TYPE_ECC);
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
#endif
    /* MAX_ECC_BITS <= SP_INT_BITS, so INIT_MP_INT_SIZE succeeds
     * unconditionally under SP/TFM math. */
    (void)INIT_MP_INT_SIZE(r, MAX_ECC_BITS);
    (void)INIT_MP_INT_SIZE(s, MAX_ECC_BITS);

    /* Use wolfCrypt's strict ASN.1 INTEGER decoder (same as SW verifier) so
     * negative-encoded and non-canonical DER signatures are rejected. */
    if (DecodeECC_DSA_Sig_Ex(sig, sigLen, r, s, 0) == 0 &&
        mp_to_unsigned_bin_len(r, sigR, (int)keyByteSize) == MP_OKAY &&
        mp_to_unsigned_bin_len(s, sigS, (int)keyByteSize) == MP_OKAY) {
        ret = WC_HSE_SRV_RSP_OK;
    }
    mp_clear(r);
    mp_clear(s);
    FREE_MP_INT_SIZE(s, heap, DYNAMIC_TYPE_ECC);
    FREE_MP_INT_SIZE(r, heap, DYNAMIC_TYPE_ECC);
    return ret;
#else
    (void)keyBitLen;
    (void)heap;
    if (sigLen != 2U * keyByteSize) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(sigR, sig, keyByteSize);
    XMEMCPY(sigS, sig + keyByteSize, keyByteSize);
    return WC_HSE_SRV_RSP_OK;
#endif
}

/* Encode raw big-endian R and S into caller buffer (DER unless NO_ASN). */
static uint32_t wc_HSE_EncodeEcdsaSig(const uint8_t* sigR, uint32_t rLen,
                                      const uint8_t* sigS, uint32_t sLen,
                                      uint32_t keyByteSize,
                                      uint8_t* out, uint32_t* outLen)
{
#ifndef NO_ASN
    word32 derLen = (word32)(*outLen);

    (void)keyByteSize;
    if (wc_ecc_rs_raw_to_sig(sigR, (word32)rLen, sigS, (word32)sLen,
                             out, &derLen) != 0) {
        return (uint32_t)BUFFER_E;
    }
    *outLen = (uint32_t)derLen;
    return WC_HSE_SRV_RSP_OK;
#else
    /* Caller (wc_HSE_EccSignBits_ex) verified *outLen >= 2U * keyByteSize. */
    XMEMSET(out, 0, 2U * keyByteSize);
    XMEMCPY(out + (keyByteSize - rLen), sigR, rLen);
    XMEMCPY(out + keyByteSize + (keyByteSize - sLen), sigS, sLen);
    *outLen = 2U * keyByteSize;
    return WC_HSE_SRV_RSP_OK;
#endif
}

/* =============================================================================
 *  ECC Low-Level HAL
 * ===========================================================================*/

uint32_t wc_HSE_LoadEccPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    ecc_key* key, uint16_t keyFlags, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t keyInfo;
    uint8_t*        hseBuf = NULL;
    uint32_t        segSizes[2];
    const uint8_t*  segSrcs[2];
    uint8_t*        segPtrs[2];
    uint32_t        totalSz;
    uint32_t        response;
    uint32_t        keyByteSize = 0U;
    uint16_t        keyBitLen = 0U;
    uint8_t         hseCurveId = 0U;
    int             sendRet;

    if (hseCtx == NULL || key == NULL || key->dp == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccCurveInfo(key->dp->id, &hseCurveId, &keyBitLen,
                                   &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    wc_HSE_FillEccKeyInfo(&keyInfo, WC_HSE_KEY_TYPE_ECC_PUB, keyFlags,
                          keyBitLen, hseCurveId);

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = 2U * keyByteSize;
    segSrcs[0]  = (const uint8_t*)&keyInfo;
    segSrcs[1]  = NULL;
    totalSz     = segSizes[0] + segSizes[1];

    response = wc_HSE_BufferSetup_ex(2U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    if (mp_to_unsigned_bin_len(key->pubkey.x, segPtrs[1],
                               (int)keyByteSize) != MP_OKAY ||
        mp_to_unsigned_bin_len(key->pubkey.y, segPtrs[1] + keyByteSize,
                               (int)keyByteSize) != MP_OKAY) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx),
                             segPtrs[0]);
    srvDesc->hseSrv.importKeyReq.pKey[0]      = (uint32_t)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.importKeyReq.keyLen[0]    = (uint16_t)(2U * keyByteSize);
    srvDesc->hseSrv.importKeyReq.keyFormat.eccKeyFormat =
        WC_HSE_KEY_FORMAT_ECC_PUB_RAW;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_LoadEccPublicKey(wc_HSE_Context_t* hseCtx, ecc_key* key,
                                 uint16_t keyFlags)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_LoadEccPublicKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                     keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_LoadEccKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                  uint8_t muInstance, int8_t requestedCh,
                                  ecc_key* key, uint16_t keyFlags, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t keyInfo;
    uint8_t*        hseBuf = NULL;
    uint32_t        segSizes[3];
    const uint8_t*  segSrcs[3];
    uint8_t*        segPtrs[3];
    uint32_t        totalSz;
    uint32_t        response;
    uint32_t        keyByteSize = 0U;
    uint16_t        keyBitLen = 0U;
    uint8_t         hseCurveId = 0U;
    int             sendRet;

    if (hseCtx == NULL || key == NULL || key->dp == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccCurveInfo(key->dp->id, &hseCurveId, &keyBitLen,
                                   &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    /* Derive public point in software if private-only key was supplied. */
    if (mp_iszero(key->pubkey.x) && mp_iszero(key->pubkey.y)) {
        int savedDevId = key->devId;
        int pubRet;
        key->devId = INVALID_DEVID;
        pubRet     = wc_ecc_make_pub_ex(key, NULL, NULL);
        key->devId = savedDevId;
        if (pubRet != 0) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }

    wc_HSE_FillEccKeyInfo(&keyInfo, WC_HSE_KEY_TYPE_ECC_PAIR, keyFlags,
                          keyBitLen, hseCurveId);

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = 2U * keyByteSize;
    segSizes[2] = keyByteSize;
    segSrcs[0]  = (const uint8_t*)&keyInfo;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2];

    response = wc_HSE_BufferSetup_ex(3U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    {
        int privRet = mp_to_unsigned_bin_len(wc_ecc_key_get_priv(key),
                                             segPtrs[2], (int)keyByteSize);
        /* Zeroize unblinded scratch scalar under WOLFSSL_ECC_BLIND_K. */
        ecc_put_k(key);
        if (mp_to_unsigned_bin_len(key->pubkey.x, segPtrs[1],
                                   (int)keyByteSize) != MP_OKAY ||
            mp_to_unsigned_bin_len(key->pubkey.y, segPtrs[1] + keyByteSize,
                                   (int)keyByteSize) != MP_OKAY ||
            privRet != MP_OKAY) {
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx),
                             segPtrs[0]);
    srvDesc->hseSrv.importKeyReq.pKey[0]      = (uint32_t)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.importKeyReq.keyLen[0]    = (uint16_t)(2U * keyByteSize);
    srvDesc->hseSrv.importKeyReq.pKey[2]      = (uint32_t)(uintptr_t)segPtrs[2];
    srvDesc->hseSrv.importKeyReq.keyLen[2]    = (uint16_t)keyByteSize;
    srvDesc->hseSrv.importKeyReq.keyFormat.eccKeyFormat =
        WC_HSE_KEY_FORMAT_ECC_PUB_RAW;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_LoadEccKeyPair(wc_HSE_Context_t* hseCtx, ecc_key* key,
                               uint16_t keyFlags)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_LoadEccKeyPair_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                   keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static uint32_t wc_HSE_EccVerifyBits_ex(wc_HSE_Context_t* hseCtx,
                                        uint8_t muInstance, int8_t requestedCh,
                                        uint16_t keyBitLen, const uint8_t *sig,
                                        uint32_t sigLen, const uint8_t *hash,
                                        uint32_t hashLen, int *result,
                                        void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseRLen;
    uint32_t*      hseSLen;
    uint32_t       segSizes[4];
    const uint8_t* segSrcs[4];
    uint8_t*       segPtrs[4];
    uint32_t       totalSz;
    uint32_t       response;
    uint32_t       keyHandle;
    uint32_t       keyByteSize;
    uint8_t        hashAlgo  = 0U;
    int            hashRet;
    int            sendRet;

    keyHandle   = wc_hse_context_get_keyhandle(hseCtx);
    keyByteSize = (uint32_t)((keyBitLen + 7U) / 8U);

    hashRet = wc_HSE_HashLenToAlgo(hashLen, &hashAlgo);
    if (hashRet != 0) {
        return (uint32_t)hashRet;
    }

    segSizes[0] = hashLen;
    segSizes[1] = keyByteSize;
    segSizes[2] = keyByteSize;
    segSizes[3] = (uint32_t)(2U * sizeof(uint32_t));
    segSrcs[0]  = hash;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    segSrcs[3]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2] + segSizes[3];

    response = wc_HSE_BufferSetup_ex(4U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseRLen  = (uint32_t*)(void*)segPtrs[3];
    hseSLen  = (uint32_t*)(void*)(segPtrs[3] + sizeof(uint32_t));
    *hseRLen = keyByteSize;
    *hseSLen = keyByteSize;
    XMEMSET(segPtrs[1], 0, keyByteSize);
    XMEMSET(segPtrs[2], 0, keyByteSize);

    response = wc_HSE_DecodeEcdsaSig(sig, sigLen, segPtrs[1], segPtrs[2],
                                     keyBitLen, keyByteSize, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return response;
    }
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillEcdsaSignReq(srvDesc, WC_HSE_AUTH_DIR_VERIFY, keyHandle,
                            hashAlgo, hashLen,
                            (uint32_t)(uintptr_t)segPtrs[0],
                            (uint32_t)(uintptr_t)segPtrs[1],
                            (uint32_t)(uintptr_t)segPtrs[2],
                            (uint32_t)(uintptr_t)hseRLen,
                            (uint32_t)(uintptr_t)hseSLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        if (response == WC_HSE_SRV_RSP_VERIFY_FAILED) {
            return WC_HSE_SRV_RSP_OK;
        }
        return response;
    }

    *result = 1;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_EccVerify_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                             int8_t requestedCh, ecc_key* key,
                             const uint8_t *sig, uint32_t sigLen,
                             const uint8_t *hash, uint32_t hashLen,
                             int *result, void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        response;
    uint32_t        keyByteSize = 0U;
    int             wolfCurveId = 0;

    if (result != NULL) {
        *result = 0;
    }
    if (hseCtx == NULL || key == NULL || sig == NULL || hash == NULL ||
        result == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    response = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh,
                                    wc_hse_context_get_keyhandle(hseCtx),
                                    &keyInfo, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return (response == WC_HSE_SRV_RSP_TIMEOUT) ?
            WC_HSE_SRV_RSP_TIMEOUT : WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccKeyInfoToCurve(&keyInfo, &wolfCurveId, &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    (void)wolfCurveId;
    if (key->dp != NULL && (int)keyByteSize != key->dp->size) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    return wc_HSE_EccVerifyBits_ex(hseCtx, muInstance, requestedCh,
                                   keyInfo.keyBitLen, sig, sigLen, hash,
                                   hashLen, result, heap);
}

uint32_t wc_HSE_EccVerify(wc_HSE_Context_t* hseCtx, ecc_key* key,
                          const uint8_t *sig, uint32_t sigLen,
                          const uint8_t *hash, uint32_t hashLen, int *result)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (result != NULL) {
        *result = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_EccVerify_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key, sig,
                              sigLen, hash, hashLen, result, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static uint32_t wc_HSE_EccSignBits_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      uint16_t keyBitLen, const uint8_t *hash,
                                      uint32_t hashLen, uint8_t *sig,
                                      uint32_t *sigLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseRLen;
    uint32_t*      hseSLen;
    uint32_t       segSizes[4];
    const uint8_t* segSrcs[4];
    uint8_t*       segPtrs[4];
    uint32_t       totalSz;
    uint32_t       response;
    uint32_t       keyHandle;
    uint32_t       keyByteSize;
    uint8_t        hashAlgo  = 0U;
    int            hashRet;
    int            sendRet;

    keyHandle   = wc_hse_context_get_keyhandle(hseCtx);
    keyByteSize = (uint32_t)((keyBitLen + 7U) / 8U);

    hashRet = wc_HSE_HashLenToAlgo(hashLen, &hashAlgo);
    if (hashRet != 0) {
        return (uint32_t)hashRet;
    }
#ifdef NO_ASN
    if (*sigLen < 2U * keyByteSize) {
        *sigLen = 2U * keyByteSize;
        return (uint32_t)BUFFER_E;
    }
#endif

    segSizes[0] = hashLen;
    segSizes[1] = keyByteSize;
    segSizes[2] = keyByteSize;
    segSizes[3] = (uint32_t)(2U * sizeof(uint32_t));
    segSrcs[0]  = hash;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    segSrcs[3]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2] + segSizes[3];

    response = wc_HSE_BufferSetup_ex(4U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseRLen  = (uint32_t*)(void*)segPtrs[3];
    hseSLen  = (uint32_t*)(void*)(segPtrs[3] + sizeof(uint32_t));
    *hseRLen = keyByteSize;
    *hseSLen = keyByteSize;
    XMEMSET(segPtrs[1], 0, keyByteSize);
    XMEMSET(segPtrs[2], 0, keyByteSize);
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillEcdsaSignReq(srvDesc, WC_HSE_AUTH_DIR_GENERATE, keyHandle,
                            hashAlgo, hashLen,
                            (uint32_t)(uintptr_t)segPtrs[0],
                            (uint32_t)(uintptr_t)segPtrs[1],
                            (uint32_t)(uintptr_t)segPtrs[2],
                            (uint32_t)(uintptr_t)hseRLen,
                            (uint32_t)(uintptr_t)hseSLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    if (*hseRLen == 0U || *hseRLen > keyByteSize ||
        *hseSLen == 0U || *hseSLen > keyByteSize) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        response = wc_HSE_EncodeEcdsaSig(segPtrs[1], *hseRLen,
                                         segPtrs[2], *hseSLen,
                                         keyByteSize, sig, sigLen);
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_EccSign_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                           int8_t requestedCh, ecc_key* key,
                           const uint8_t *hash, uint32_t hashLen, uint8_t *sig,
                           uint32_t *sigLen, void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        response;
    uint32_t        keyByteSize = 0U;
    int             wolfCurveId = 0;

    if (hseCtx == NULL || key == NULL || hash == NULL || sig == NULL ||
        sigLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    response = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh,
                                    wc_hse_context_get_keyhandle(hseCtx),
                                    &keyInfo, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return (response == WC_HSE_SRV_RSP_TIMEOUT) ?
            WC_HSE_SRV_RSP_TIMEOUT : WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccKeyInfoToCurve(&keyInfo, &wolfCurveId, &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    (void)wolfCurveId;
    if (key->dp != NULL && (int)keyByteSize != key->dp->size) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    return wc_HSE_EccSignBits_ex(hseCtx, muInstance, requestedCh,
                                 keyInfo.keyBitLen, hash, hashLen, sig, sigLen,
                                 heap);
}

uint32_t wc_HSE_EccSign(wc_HSE_Context_t* hseCtx, ecc_key* key,
                        const uint8_t *hash, uint32_t hashLen, uint8_t *sig,
                        uint32_t *sigLen)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_EccSign_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key, hash,
                            hashLen, sig, sigLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static uint32_t wc_HSE_GenerateEccKeyPairPub_ex(wc_HSE_Context_t* hseCtx,
                                                uint8_t muInstance,
                                                int8_t requestedCh,
                                                int wolfCurveId,
                                                uint16_t keyFlags,
                                                ecc_key* keyOut, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t       segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t*       segPtrs[1];
    uint32_t       pubKeySize = 0U;
    uint32_t       response;
    uint32_t       keyByteSize;
    uint16_t       keyBitLen;
    uint8_t        hseCurveId;
    int            sendRet;

    if (hseCtx == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccCurveInfo(wolfCurveId, &hseCurveId, &keyBitLen,
                                   &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    if (keyOut != NULL) {
        pubKeySize  = 2U * keyByteSize;
        segSizes[0] = pubKeySize;
        segSrcs[0]  = NULL;
        response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf,
                                         segPtrs, heap);
        if (response != WC_HSE_SRV_RSP_OK) {
            return response;
        }
        XMEMSET(segPtrs[0], 0, pubKeySize);
        WC_HSE_CACHE_CLEAN(hseBuf, pubKeySize);
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_KEY_GENERATE,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, pubKeySize, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.keyGenReq.targetKeyHandle =
        wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.keyGenReq.keyInfo.keyType             =
        WC_HSE_KEY_TYPE_ECC_PAIR;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyFlags            = keyFlags;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyBitLen           = keyBitLen;
    srvDesc->hseSrv.keyGenReq.keyInfo.specific.eccCurveId = hseCurveId;
    srvDesc->hseSrv.keyGenReq.keyGenScheme                =
        WC_HSE_KEY_GEN_ECC_KEY_PAIR;
    srvDesc->hseSrv.keyGenReq.sch.eccKey.pPubKey          =
        (keyOut != NULL) ? (uint32_t)(uintptr_t)segPtrs[0] : 0U;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   pubKeySize, heap, response);
        return response;
    }

    if (keyOut != NULL) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, pubKeySize);
        response = wc_HSE_SetEccPubCoords(keyOut, wolfCurveId, segPtrs[0],
                                          keyByteSize);
        if (response == WC_HSE_SRV_RSP_OK) {
            keyOut->type = ECC_PRIVATEKEY;
        }
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, pubKeySize, heap);
    return response;
}

uint32_t wc_HSE_GenerateEccKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      int wolfCurveId, uint16_t keyFlags,
                                      void* heap)
{
    return wc_HSE_GenerateEccKeyPairPub_ex(hseCtx, muInstance, requestedCh,
                                           wolfCurveId, keyFlags, NULL, heap);
}

uint32_t wc_HSE_GenerateEccKeyPair(wc_HSE_Context_t* hseCtx, int wolfCurveId,
                                   uint16_t keyFlags)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_GenerateEccKeyPair_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                       wolfCurveId, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static uint32_t wc_HSE_ExportEccPubKeyInfo_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const wc_hseKeyInfo_t* keyInfo,
                                              ecc_key* key, uint8_t* keyTypeOut,
                                              void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*        hseBuf = NULL;
    uint16_t*       hsePubKeyLen;
    uint32_t        segSizes[3];
    const uint8_t*  segSrcs[3];
    uint8_t*        segPtrs[3];
    uint32_t        totalSz;
    uint32_t        response;
    uint32_t        keyHandle;
    uint32_t        keyByteSize;
    uint32_t        pubKeySize;
    int             wolfCurveId;
    int             sendRet;

    keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    response = wc_HSE_EccKeyInfoToCurve(keyInfo, &wolfCurveId, &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    pubKeySize = 2U * keyByteSize;

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = pubKeySize;
    segSizes[2] = (uint32_t)sizeof(uint16_t);
    segSrcs[0]  = NULL;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2];

    response = wc_HSE_BufferSetup_ex(3U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hsePubKeyLen  = (uint16_t*)(void*)segPtrs[2];
    *hsePubKeyLen = (uint16_t)pubKeySize;
    XMEMSET(segPtrs[0], 0, segSizes[0]);
    XMEMSET(segPtrs[1], 0, pubKeySize);
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_EXPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.exportKeyReq.targetKeyHandle        = keyHandle;
    srvDesc->hseSrv.exportKeyReq.pKeyInfo               =
        (uint32_t)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.exportKeyReq.pKey[0]                =
        (uint32_t)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.exportKeyReq.pKeyLen[0]             =
        (uint32_t)(uintptr_t)hsePubKeyLen;
    srvDesc->hseSrv.exportKeyReq.keyFormat.eccKeyFormat =
        WC_HSE_KEY_FORMAT_ECC_PUB_RAW;
    srvDesc->hseSrv.exportKeyReq.cipher.cipherKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.exportKeyReq.keyContainer.authKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    if (*hsePubKeyLen != (uint16_t)pubKeySize) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        response = wc_HSE_SetEccPubCoords(key, wolfCurveId, segPtrs[1],
                                          keyByteSize);
        if (response == WC_HSE_SRV_RSP_OK && keyTypeOut != NULL) {
            const wc_hseKeyInfo_t* ki =
                (const wc_hseKeyInfo_t*)(const void*)segPtrs[0];
            *keyTypeOut = ki->keyType;
        }
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

static uint32_t wc_HSE_ExportEccPubInfo_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh, ecc_key* key,
                                           uint8_t* keyTypeOut, void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        response;

    if (hseCtx == NULL || key == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh,
                                    wc_hse_context_get_keyhandle(hseCtx),
                                    &keyInfo, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    return wc_HSE_ExportEccPubKeyInfo_ex(hseCtx, muInstance, requestedCh,
                                         &keyInfo, key, keyTypeOut, heap);
}

uint32_t wc_HSE_ExportEccPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      ecc_key* key, void* heap)
{
    return wc_HSE_ExportEccPubInfo_ex(hseCtx, muInstance, requestedCh, key,
                                      NULL, heap);
}

uint32_t wc_HSE_ExportEccPublicKey(wc_HSE_Context_t* hseCtx, ecc_key* key)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_ExportEccPublicKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                       NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  ECC Native Zero-Copy HAL (WC_HSE_ZERO_COPY_ENABLED)
 * ===========================================================================*/
#ifdef WC_HSE_ZERO_COPY_ENABLED

uint32_t wc_HSE_ExportEccPublicKey_native_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t* pPubKey,
                                             uint32_t* pPubKeyLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t keyInfo;
    uint8_t*        hseBuf = NULL;
    uint16_t*       hsePubKeyLen;
    uint32_t        segSizes[2];
    const uint8_t*  segSrcs[2];
    uint8_t*        segPtrs[2];
    uint32_t        totalSz;
    uint32_t        response;
    uint32_t        keyHandle;
    uint32_t        keyByteSize;
    uint32_t        pubKeySize;
    int             wolfCurveId;
    int             sendRet;

    if (hseCtx == NULL || pPubKey == NULL || pPubKeyLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    keyHandle = wc_hse_context_get_keyhandle(hseCtx);

    response = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh, keyHandle,
                                    &keyInfo, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    response = wc_HSE_EccKeyInfoToCurve(&keyInfo, &wolfCurveId, &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    (void)wolfCurveId;
    pubKeySize = 2U * keyByteSize;
    if (*pPubKeyLen < pubKeySize || !wc_HSE_CanDma(pPubKey, pubKeySize)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = (uint32_t)sizeof(uint16_t);
    segSrcs[0]  = NULL;
    segSrcs[1]  = NULL;
    totalSz     = segSizes[0] + segSizes[1];

    response = wc_HSE_BufferSetup_ex(2U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hsePubKeyLen  = (uint16_t*)(void*)segPtrs[1];
    *hsePubKeyLen = (uint16_t)pubKeySize;
    XMEMSET(segPtrs[0], 0, segSizes[0]);
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);
    WC_HSE_CACHE_CLEAN(pPubKey, pubKeySize);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_EXPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.exportKeyReq.targetKeyHandle        = keyHandle;
    srvDesc->hseSrv.exportKeyReq.pKeyInfo               =
        (uint32_t)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.exportKeyReq.pKey[0]                =
        (uint32_t)(uintptr_t)pPubKey;
    srvDesc->hseSrv.exportKeyReq.pKeyLen[0]             =
        (uint32_t)(uintptr_t)hsePubKeyLen;
    srvDesc->hseSrv.exportKeyReq.keyFormat.eccKeyFormat =
        WC_HSE_KEY_FORMAT_ECC_PUB_RAW;
    srvDesc->hseSrv.exportKeyReq.cipher.cipherKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.exportKeyReq.keyContainer.authKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    WC_HSE_CACHE_INVALIDATE(pPubKey, pubKeySize);
    if (*hsePubKeyLen != (uint16_t)pubKeySize) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        *pPubKeyLen = (uint32_t)(*hsePubKeyLen);
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_ExportEccPublicKey_native(wc_HSE_Context_t* hseCtx,
                                          uint8_t* pPubKey,
                                          uint32_t* pPubKeyLen)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_ExportEccPublicKey_native_ex(hseCtx, WC_HSE_MU_DEFAULT,
                                              channel, pPubKey, pPubKeyLen,
                                              NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_LoadEccPublicKey_native_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t* pPubKey,
                                           uint32_t pubKeyLen,
                                           uint16_t keyFlags, int wolfCurveId,
                                           void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t keyInfo;
    uint8_t*        hseBuf = NULL;
    uint32_t        segSizes[1];
    const uint8_t*  segSrcs[1];
    uint8_t*        segPtrs[1];
    uint32_t        response;
    uint32_t        keyByteSize = 0U;
    uint16_t        keyBitLen = 0U;
    uint8_t         hseCurveId = 0U;
    int             sendRet;

    if (hseCtx == NULL || pPubKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccCurveInfo(wolfCurveId, &hseCurveId, &keyBitLen,
                                   &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (pubKeyLen != 2U * keyByteSize || !wc_HSE_CanDma(pPubKey, pubKeyLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillEccKeyInfo(&keyInfo, WC_HSE_KEY_TYPE_ECC_PUB, keyFlags,
                          keyBitLen, hseCurveId);
    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSrcs[0]  = (const uint8_t*)&keyInfo;

    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    WC_HSE_CACHE_CLEAN(pPubKey, pubKeyLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx),
                             segPtrs[0]);
    srvDesc->hseSrv.importKeyReq.pKey[0]      = (uint32_t)(uintptr_t)pPubKey;
    srvDesc->hseSrv.importKeyReq.keyLen[0]    = (uint16_t)pubKeyLen;
    srvDesc->hseSrv.importKeyReq.keyFormat.eccKeyFormat =
        WC_HSE_KEY_FORMAT_ECC_PUB_RAW;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_LoadEccPublicKey_native(wc_HSE_Context_t* hseCtx,
                                        const uint8_t* pPubKey,
                                        uint32_t pubKeyLen, uint16_t keyFlags,
                                        int wolfCurveId)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_LoadEccPublicKey_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                            pPubKey, pubKeyLen, keyFlags,
                                            wolfCurveId, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_LoadEccKeyPair_native_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance,
                                         int8_t requestedCh,
                                         const uint8_t* pPubKey,
                                         uint32_t pubKeyLen,
                                         const uint8_t* pPrivKey,
                                         uint32_t privKeyLen,
                                         uint16_t keyFlags, int wolfCurveId,
                                         void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t keyInfo;
    uint8_t*        hseBuf = NULL;
    uint32_t        segSizes[1];
    const uint8_t*  segSrcs[1];
    uint8_t*        segPtrs[1];
    uint32_t        response;
    uint32_t        keyByteSize = 0U;
    uint16_t        keyBitLen = 0U;
    uint8_t         hseCurveId = 0U;
    int             sendRet;

    if (hseCtx == NULL || pPubKey == NULL || pPrivKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_EccCurveInfo(wolfCurveId, &hseCurveId, &keyBitLen,
                                   &keyByteSize);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (pubKeyLen != 2U * keyByteSize || privKeyLen != keyByteSize ||
        !wc_HSE_CanDma(pPubKey, pubKeyLen) ||
        !wc_HSE_CanDma(pPrivKey, privKeyLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillEccKeyInfo(&keyInfo, WC_HSE_KEY_TYPE_ECC_PAIR, keyFlags,
                          keyBitLen, hseCurveId);
    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSrcs[0]  = (const uint8_t*)&keyInfo;

    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    WC_HSE_CACHE_CLEAN(pPubKey, pubKeyLen);
    WC_HSE_CACHE_CLEAN(pPrivKey, privKeyLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx),
                             segPtrs[0]);
    srvDesc->hseSrv.importKeyReq.pKey[0]      = (uint32_t)(uintptr_t)pPubKey;
    srvDesc->hseSrv.importKeyReq.keyLen[0]    = (uint16_t)pubKeyLen;
    srvDesc->hseSrv.importKeyReq.pKey[2]      = (uint32_t)(uintptr_t)pPrivKey;
    srvDesc->hseSrv.importKeyReq.keyLen[2]    = (uint16_t)privKeyLen;
    srvDesc->hseSrv.importKeyReq.keyFormat.eccKeyFormat =
        WC_HSE_KEY_FORMAT_ECC_PUB_RAW;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_LoadEccKeyPair_native(wc_HSE_Context_t* hseCtx,
                                      const uint8_t* pPubKey,
                                      uint32_t pubKeyLen,
                                      const uint8_t* pPrivKey,
                                      uint32_t privKeyLen, uint16_t keyFlags,
                                      int wolfCurveId)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_LoadEccKeyPair_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                          pPubKey, pubKeyLen, pPrivKey,
                                          privKeyLen, keyFlags, wolfCurveId,
                                          NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_EccSign_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, uint32_t curveByteSize,
                                  const uint8_t *hash, uint32_t hashLen,
                                  uint8_t *pSigR, uint32_t *pSigRLen,
                                  uint8_t *pSigS, uint32_t *pSigSLen,
                                  void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseRLen;
    uint32_t*      hseSLen;
    uint32_t       segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t*       segPtrs[1];
    uint32_t       response;
    uint8_t        hashAlgo = 0U;
    int            hashRet;
    int            sendRet;

    if (hseCtx == NULL || hash == NULL || pSigR == NULL || pSigRLen == NULL ||
        pSigS == NULL || pSigSLen == NULL || curveByteSize == 0U ||
        *pSigRLen < curveByteSize || *pSigSLen < curveByteSize) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    hashRet = wc_HSE_HashLenToAlgo(hashLen, &hashAlgo);
    if (hashRet != 0) {
        return (uint32_t)hashRet;
    }
    if (!wc_HSE_CanDma(hash, hashLen) ||
        !wc_HSE_CanDma(pSigR, curveByteSize) ||
        !wc_HSE_CanDma(pSigS, curveByteSize)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)(2U * sizeof(uint32_t));
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseRLen  = (uint32_t*)(void*)segPtrs[0];
    hseSLen  = (uint32_t*)(void*)(segPtrs[0] + sizeof(uint32_t));
    *hseRLen = curveByteSize;
    *hseSLen = curveByteSize;
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);
    WC_HSE_CACHE_CLEAN(hash, hashLen);
    WC_HSE_CACHE_CLEAN(pSigR, curveByteSize);
    WC_HSE_CACHE_CLEAN(pSigS, curveByteSize);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillEcdsaSignReq(srvDesc, WC_HSE_AUTH_DIR_GENERATE,
                            wc_hse_context_get_keyhandle(hseCtx), hashAlgo,
                            hashLen, (uint32_t)(uintptr_t)hash,
                            (uint32_t)(uintptr_t)pSigR,
                            (uint32_t)(uintptr_t)pSigS,
                            (uint32_t)(uintptr_t)hseRLen,
                            (uint32_t)(uintptr_t)hseSLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, segSizes[0]);
    WC_HSE_CACHE_INVALIDATE(pSigR, curveByteSize);
    WC_HSE_CACHE_INVALIDATE(pSigS, curveByteSize);
    if (*hseRLen == 0U || *hseRLen > curveByteSize ||
        *hseSLen == 0U || *hseSLen > curveByteSize) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        *pSigRLen = *hseRLen;
        *pSigSLen = *hseSLen;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_EccSign_native(wc_HSE_Context_t* hseCtx, uint32_t curveByteSize,
                               const uint8_t *hash, uint32_t hashLen,
                               uint8_t *pSigR, uint32_t *pSigRLen,
                               uint8_t *pSigS, uint32_t *pSigSLen)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_EccSign_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                   curveByteSize, hash, hashLen, pSigR,
                                   pSigRLen, pSigS, pSigSLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_EccVerify_native_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    uint32_t curveByteSize, const uint8_t *hash,
                                    uint32_t hashLen, const uint8_t *pSigR,
                                    uint32_t *pSigRLen, const uint8_t *pSigS,
                                    uint32_t *pSigSLen, int *result, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseRLen;
    uint32_t*      hseSLen;
    uint32_t       segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t*       segPtrs[1];
    uint32_t       response;
    uint8_t        hashAlgo = 0U;
    int            hashRet;
    int            sendRet;

    if (result != NULL) {
        *result = 0;
    }
    if (hseCtx == NULL || hash == NULL || pSigR == NULL || pSigRLen == NULL ||
        pSigS == NULL || pSigSLen == NULL || result == NULL ||
        curveByteSize == 0U || *pSigRLen == 0U || *pSigRLen > curveByteSize ||
        *pSigSLen == 0U || *pSigSLen > curveByteSize) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hashRet = wc_HSE_HashLenToAlgo(hashLen, &hashAlgo);
    if (hashRet != 0) {
        return (uint32_t)hashRet;
    }
    if (!wc_HSE_CanDma(hash, hashLen) ||
        !wc_HSE_CanDma(pSigR, curveByteSize) ||
        !wc_HSE_CanDma(pSigS, curveByteSize)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)(2U * sizeof(uint32_t));
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseRLen  = (uint32_t*)(void*)segPtrs[0];
    hseSLen  = (uint32_t*)(void*)(segPtrs[0] + sizeof(uint32_t));
    *hseRLen = *pSigRLen;
    *hseSLen = *pSigSLen;
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);
    WC_HSE_CACHE_CLEAN(hash, hashLen);
    WC_HSE_CACHE_CLEAN(pSigR, *pSigRLen);
    WC_HSE_CACHE_CLEAN(pSigS, *pSigSLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillEcdsaSignReq(srvDesc, WC_HSE_AUTH_DIR_VERIFY,
                            wc_hse_context_get_keyhandle(hseCtx), hashAlgo,
                            hashLen, (uint32_t)(uintptr_t)hash,
                            (uint32_t)(uintptr_t)pSigR,
                            (uint32_t)(uintptr_t)pSigS,
                            (uint32_t)(uintptr_t)hseRLen,
                            (uint32_t)(uintptr_t)hseSLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_EccCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        if (response == WC_HSE_SRV_RSP_VERIFY_FAILED) {
            return WC_HSE_SRV_RSP_OK;
        }
        return response;
    }

    *result = 1;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_EccVerify_native(wc_HSE_Context_t* hseCtx,
                                 uint32_t curveByteSize, const uint8_t *hash,
                                 uint32_t hashLen, const uint8_t *pSigR,
                                 uint32_t *pSigRLen, const uint8_t *pSigS,
                                 uint32_t *pSigSLen, int *result)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (result != NULL) {
        *result = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_EccVerify_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                     curveByteSize, hash, hashLen, pSigR,
                                     pSigRLen, pSigS, pSigSLen, result, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* =============================================================================
 *  ECC CryptoCB Glue
 * ===========================================================================*/

WC_HSE_LOCAL int wc_s32k3_ecc_ensure_ctx(ecc_key* key)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx != NULL) {
        return 0;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return wc_hse_context_init_ext((wc_HSE_Context_t**)&key->devCtx,
                                   key->id[WC_HSE_ID_SLOT],
                                   key->id[WC_HSE_ID_GROUP],
                                   key->id[WC_HSE_ID_CATALOG],
                                   key->heap);
}

int wc_s32k3_ecc_free_ctx(ecc_key* key)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx != NULL) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)key->devCtx, key->heap);
        key->devCtx = NULL;
    }
    return 0;
}

/* Guard software fallback when ECC key resides exclusively in HSE. */
WC_HSE_LOCAL int wc_s32k3_ecc_sw_check(const ecc_key* key)
{
    if (key == NULL || key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) {
        WOLFSSL_S32K3_SW_FALLBACK_PRINTF(
            "WARNING: ECC falling back to software\n");
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return WC_NO_ERR_TRACE(MISSING_KEY);
}

static void wc_s32k3_ecc_clear_meta(ecc_key* obj)
{
    obj->dp   = NULL;
    obj->idx  = 0;
    obj->type = 0;
    mp_zero(obj->pubkey.x);
    mp_zero(obj->pubkey.y);
    mp_zero(obj->pubkey.z);
}

static void wc_s32k3_ecc_invalidate_on_fail(ecc_key* obj, uint32_t hseRsp,
                                            int8_t channel)
{
    wc_s32k3_ecc_clear_meta(obj);
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_ECC_CTX_FAILED;
    if (hseRsp != WC_HSE_SRV_RSP_TIMEOUT &&
        obj->id[WC_HSE_ID_CATALOG] == WC_HSE_KEY_CATALOG_ID_RAM) {
        (void)wc_HSE_EraseKey_ex(
            obj->id[WC_HSE_ID_MU], channel,
            wc_hse_context_get_keyhandle((wc_HSE_Context_t*)obj->devCtx),
            obj->heap);
    }
}

#ifdef WOLF_CRYPTO_CB_SETKEY
static int wc_s32k3_ecc_copy_meta(ecc_key* obj, ecc_key* tmpKey, int keyType)
{
    int ret;

    ret = wc_ecc_set_curve(obj, wc_ecc_size(tmpKey), tmpKey->dp->id);
    if (ret != 0) {
        return ret;
    }
    ret = wc_ecc_copy_point(&tmpKey->pubkey, &obj->pubkey);
    if (ret != MP_OKAY) {
        return ret;
    }
    obj->type = keyType;
    return 0;
}

static int wc_S32K3_EccSetKey_Skip_ex(ecc_key* obj, int keyType,
                                      uint8_t hseCurveId,
                                      uint16_t expBitLen, int8_t channel)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        hseRsp;

    hseRsp = wc_HSE_GetKeyInfo_ex(
        obj->id[WC_HSE_ID_MU], channel,
        wc_hse_context_get_keyhandle((wc_HSE_Context_t*)obj->devCtx),
        &keyInfo, obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }
    if (keyInfo.keyBitLen != expBitLen ||
        keyInfo.specific.eccCurveId != hseCurveId) {
        return BAD_FUNC_ARG;
    }
    if (keyType == ECC_PRIVATEKEY) {
        if (keyInfo.keyType != WC_HSE_KEY_TYPE_ECC_PAIR) {
            return BAD_FUNC_ARG;
        }
    }
    else {
        if (keyInfo.keyType != WC_HSE_KEY_TYPE_ECC_PAIR &&
            keyInfo.keyType != WC_HSE_KEY_TYPE_ECC_PUB) {
            return BAD_FUNC_ARG;
        }
    }
    hseRsp = wc_HSE_ExportEccPubKeyInfo_ex((wc_HSE_Context_t*)obj->devCtx,
                                           obj->id[WC_HSE_ID_MU], channel,
                                           &keyInfo, obj, NULL, obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }
    obj->type = keyType;
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = 0U;
    return 0;
}

WC_HSE_LOCAL int wc_S32K3_EccSetKey_Priv_ex(ecc_key* obj, ecc_key* tmpKey,
                                            word32 keySz, int8_t channel)
{
    uint8_t  hseCurveId  = 0U;
    uint16_t expBitLen   = 0U;
    uint32_t keyByteSize = 0U;
    int      ret;
    uint32_t hseRsp;

    (void)keySz;
    if (tmpKey->dp == NULL ||
        wc_HSE_EccCurveInfo(tmpKey->dp->id, &hseCurveId, &expBitLen,
                            &keyByteSize) != WC_HSE_SRV_RSP_OK) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_ecc_ensure_ctx(obj);
    if (ret != 0) {
        return ret;
    }

    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    ecc_forcezero_k(obj);
    if (obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) {
        return wc_S32K3_EccSetKey_Skip_ex(obj, ECC_PRIVATEKEY, hseCurveId,
                                          expBitLen, channel);
    }

    hseRsp = wc_HSE_LoadEccKeyPair_ex((wc_HSE_Context_t*)obj->devCtx,
                                      obj->id[WC_HSE_ID_MU], channel, tmpKey,
                                      wc_HSE_IdGetFlags(obj->id), obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        wc_s32k3_ecc_invalidate_on_fail(obj, hseRsp, channel);
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }

    ret = wc_s32k3_ecc_copy_meta(obj, tmpKey, ECC_PRIVATEKEY);
    if (ret != 0) {
        wc_s32k3_ecc_invalidate_on_fail(obj, WC_HSE_SRV_RSP_OK, channel);
        return ret;
    }

#ifdef WC_HSE_ECC_KEEP_SW_PRIV
    ret = mp_copy(wc_ecc_key_get_priv(tmpKey), wc_ecc_key_get_priv(obj));
    if (ret != MP_OKAY) {
        wc_s32k3_ecc_invalidate_on_fail(obj, WC_HSE_SRV_RSP_OK, channel);
        ecc_forcezero_k(obj);
        return ret;
    }
    obj->id[WC_HSE_ID_CTRL] |= WC_HSE_CTRL_SW_KEY;
#endif
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = 0U;
    return 0;
}

WC_HSE_LOCAL int wc_S32K3_EccSetKey_Pub_ex(ecc_key* obj, ecc_key* tmpKey,
                                           word32 keySz, int8_t channel)
{
    uint8_t  hseCurveId  = 0U;
    uint16_t expBitLen   = 0U;
    uint32_t keyByteSize = 0U;
    int      ret;
    uint32_t hseRsp;

    (void)keySz;
    if (tmpKey->dp == NULL ||
        wc_HSE_EccCurveInfo(tmpKey->dp->id, &hseCurveId, &expBitLen,
                            &keyByteSize) != WC_HSE_SRV_RSP_OK) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_ecc_ensure_ctx(obj);
    if (ret != 0) {
        return ret;
    }

    if (!(obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT)) {
        ret = wc_ecc_check_key(tmpKey);
        if (ret != 0) {
            return ret;
        }
    }

    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    ecc_forcezero_k(obj);
    if (obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) {
        return wc_S32K3_EccSetKey_Skip_ex(obj, ECC_PUBLICKEY, hseCurveId,
                                          expBitLen, channel);
    }

    hseRsp = wc_HSE_LoadEccPublicKey_ex((wc_HSE_Context_t*)obj->devCtx,
                                        obj->id[WC_HSE_ID_MU], channel, tmpKey,
                                        wc_HSE_IdGetFlags(obj->id), obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        wc_s32k3_ecc_invalidate_on_fail(obj, hseRsp, channel);
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }

    ret = wc_s32k3_ecc_copy_meta(obj, tmpKey, ECC_PUBLICKEY);
    if (ret != 0) {
        wc_s32k3_ecc_invalidate_on_fail(obj, WC_HSE_SRV_RSP_OK, channel);
    }
    else {
        ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = 0U;
    }
    return ret;
}
#endif /* WOLF_CRYPTO_CB_SETKEY */

#if defined(WC_S32_CRYPTOCB_ECDSA_SIGN) || defined(WC_S32_CRYPTOCB_ECDSA_VERIFY)
static int wc_s32k3_ecc_check_key_size_ex(ecc_key* key, int8_t channel,
                                          uint16_t* keyBitLenOut)
{
    wc_HSE_Context_t* ctx = (wc_HSE_Context_t*)key->devCtx;
    wc_hseKeyInfo_t   keyInfo;
    uint32_t          keyByteSize = 0U;
    int               wolfCurveId = 0;
    uint32_t          hseRsp;

    if (ctx->hseContextValid == WC_HSE_ECC_CTX_FAILED) {
        return WC_HW_E;
    }
    hseRsp = wc_HSE_GetKeyInfo_ex(key->id[WC_HSE_ID_MU], channel,
                                  wc_hse_context_get_keyhandle(ctx),
                                  &keyInfo, key->heap);
    if (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) {
        return WC_TIMEOUT_E;
    }
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return (key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) ?
            WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE) : WC_HW_E;
    }
    if (wc_HSE_EccKeyInfoToCurve(&keyInfo, &wolfCurveId,
                                 &keyByteSize) != WC_HSE_SRV_RSP_OK) {
        return wc_s32k3_ecc_sw_check(key);
    }
    (void)wolfCurveId;
    if (key->dp != NULL && (int)keyByteSize != key->dp->size) {
        return BAD_FUNC_ARG;
    }
    *keyBitLenOut = keyInfo.keyBitLen;
    return 0;
}
#endif

#ifdef WC_S32_CRYPTOCB_ECDSA_SIGN
WC_HSE_LOCAL int wc_s32k3_ecdsa_sign_wrapper_ex(const byte* hash,
                                                word32 hashLen, byte* sig,
                                                word32* sigLen, ecc_key* key,
                                                int8_t channel)
{
    int      ret;
    uint16_t keyBitLen = 0U;
    uint32_t hseRsp;

    if (hash == NULL || sig == NULL || sigLen == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_ecc_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_ecc_check_key_size_ex(key, channel, &keyBitLen);
    if (ret != 0) {
        return ret;
    }

    {
        uint32_t outLen = (uint32_t)(*sigLen);
        hseRsp = wc_HSE_EccSignBits_ex((wc_HSE_Context_t*)key->devCtx,
                                       key->id[WC_HSE_ID_MU], channel,
                                       keyBitLen, hash, hashLen, sig, &outLen,
                                       key->heap);
        if (hseRsp == (uint32_t)WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return wc_s32k3_ecc_sw_check(key);
        }
        if (hseRsp == (uint32_t)BUFFER_E) {
            *sigLen = (word32)outLen;
            return BUFFER_E;
        }
        if (hseRsp != WC_HSE_SRV_RSP_OK) {
            return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
        }
        *sigLen = (word32)outLen;
    }
    return 0;
}
#endif /* WC_S32_CRYPTOCB_ECDSA_SIGN */

#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
WC_HSE_LOCAL int wc_s32k3_ecdsa_verify_wrapper_ex(const byte* sig,
                                                  word32 sigLen,
                                                  const byte* hash,
                                                  word32 hashLen, int* result,
                                                  ecc_key* key, int8_t channel)
{
    int      ret;
    uint16_t keyBitLen = 0U;
    uint32_t hseRsp;

    if (sig == NULL || hash == NULL || result == NULL) {
        return BAD_FUNC_ARG;
    }
    *result = 0;

    ret = wc_s32k3_ecc_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_ecc_check_key_size_ex(key, channel, &keyBitLen);
    if (ret != 0) {
        return ret;
    }

    hseRsp = wc_HSE_EccVerifyBits_ex((wc_HSE_Context_t*)key->devCtx,
                                     key->id[WC_HSE_ID_MU], channel, keyBitLen,
                                     sig, sigLen, hash, hashLen, result,
                                     key->heap);
    if (hseRsp == (uint32_t)WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        return wc_s32k3_ecc_sw_check(key);
    }
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }
    return 0;
}
#endif /* WC_S32_CRYPTOCB_ECDSA_VERIFY */

#ifndef WOLFSSL_S32K3_ECC_NATIVE_KEYGEN
/* SW keygen + HSE import; acquires MU channel only for import (never across
 * inner SW RNG calls to avoid multi-thread channel deadlock). */
static int wc_s32k3_ecc_keygen_sw(WC_RNG* rng, ecc_key* key, int size,
                                  int curveId)
{
#ifdef WC_NO_RNG
    (void)rng;
    (void)key;
    (void)size;
    (void)curveId;
    return NOT_COMPILED_IN;
#else
    int      ret;
    int      ownRng = 0;
    int8_t   channel;
    WC_RNG   localRng;
    WC_RNG*  useRng = rng;
    ecc_key* tmpKey;

    if (useRng == NULL) {
        ret = wc_InitRng_ex(&localRng, key->heap, WOLFSSL_S32_DEVID);
        if (ret != 0) {
            return ret;
        }
        useRng = &localRng;
        ownRng = 1;
    }

    tmpKey = (ecc_key*)XMALLOC(sizeof(ecc_key), key->heap, DYNAMIC_TYPE_ECC);
    if (tmpKey == NULL) {
        if (ownRng) {
            wc_FreeRng(&localRng);
        }
        return MEMORY_E;
    }

    /* tmpKey is non-NULL with INVALID_DEVID; wc_ecc_init_ex / wc_ecc_set_rng
     * succeed unconditionally under SP/TFM math. */
    (void)wc_ecc_init_ex(tmpKey, key->heap, INVALID_DEVID);
    (void)wc_ecc_set_rng(tmpKey, useRng);
    ret = wc_ecc_make_key_ex(useRng, size, tmpKey, curveId);
    (void)wc_ecc_set_rng(tmpKey, NULL);
    if (ownRng) {
        wc_FreeRng(&localRng);
    }

    if (ret == 0) {
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret == 0) {
            ret = wc_S32K3_EccSetKey_Priv_ex(key, tmpKey,
                                             (word32)wc_ecc_size(tmpKey),
                                             channel);
            wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
        }
    }

    wc_ecc_free(tmpKey);
    wc_ForceZero(tmpKey, sizeof(*tmpKey));
    XFREE(tmpKey, key->heap, DYNAMIC_TYPE_ECC);
    return ret;
#endif /* WC_NO_RNG */
}
#endif /* !WOLFSSL_S32K3_ECC_NATIVE_KEYGEN */

static int wc_s32k3_ecc_setup_from_hse_ex(ecc_key* key, int8_t channel,
                                          int expectedCurveId)
{
    int      ret;
    uint8_t  exportedKeyType = 0U;
    uint32_t hseRsp;

    ret = wc_s32k3_ecc_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }

    hseRsp = wc_HSE_ExportEccPubInfo_ex((wc_HSE_Context_t*)key->devCtx,
                                        key->id[WC_HSE_ID_MU], channel, key,
                                        &exportedKeyType, key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
    }
    if (key->dp->id != expectedCurveId) {
        wc_s32k3_ecc_clear_meta(key);
        return ECC_CURVE_OID_E;
    }
    if (exportedKeyType != WC_HSE_KEY_TYPE_ECC_PAIR) {
        wc_s32k3_ecc_clear_meta(key);
        return BAD_FUNC_ARG;
    }
    key->type = ECC_PRIVATEKEY;
    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = 0U;
    return 0;
}

WC_HSE_LOCAL int wc_s32k3_ecc_keygen_ex(WC_RNG* rng, ecc_key* key, int size,
                                        int curveId)
{
    int    ret = 0;
    int8_t channel;

    key->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    ecc_forcezero_k(key);

    if (key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) {
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret == 0) {
            ret = wc_s32k3_ecc_setup_from_hse_ex(key, channel, curveId);
            wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
        }
    }
    else if (key->id[WC_HSE_ID_CATALOG] != WC_HSE_KEY_CATALOG_ID_RAM) {
        return BAD_FUNC_ARG;
    }
    else {
#ifdef WOLFSSL_S32K3_ECC_NATIVE_KEYGEN
        uint32_t hseRsp;
        (void)rng;
        (void)size;
        ret = wc_s32k3_ecc_ensure_ctx(key);
        if (ret == 0) {
            ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret == 0) {
                hseRsp = wc_HSE_GenerateEccKeyPairPub_ex(
                    (wc_HSE_Context_t*)key->devCtx, key->id[WC_HSE_ID_MU],
                    channel, curveId, wc_HSE_IdGetFlags(key->id), key,
                    key->heap);
                if (hseRsp != WC_HSE_SRV_RSP_OK) {
                    wc_s32k3_ecc_invalidate_on_fail(key, hseRsp, channel);
                    ret = (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ?
                        WC_TIMEOUT_E : WC_HW_E;
                }
                else {
                    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = 0U;
                }
                wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
            }
        }
#else
        ret = wc_s32k3_ecc_keygen_sw(rng, key, size, curveId);
#endif
    }

    if (ret != 0) {
        key->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
        ecc_forcezero_k(key);
    }
    return ret;
}

#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
