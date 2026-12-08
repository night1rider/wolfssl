/* hse_rsa.c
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

/* S32K3 HSE RSA HAL (key import/export/keygen, sign/verify, raw cipher)
 * and wolfCrypt CryptoCB helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#define WC_HSE_RSA_MAX_EXP_BYTES 16U

/* =============================================================================
 *  Internal RSA HAL Helpers
 * ===========================================================================*/

static int wc_HSE_RsaCheckHashAlgo(uint32_t hashLen, uint8_t hashAlgo)
{
    uint8_t expAlgo = 0U;
    return (wc_HSE_HashLenToAlgo(hashLen, &expAlgo) == 0 &&
            expAlgo == hashAlgo) ? 0 : -1;
}

static void wc_HSE_RsaCleanupOrAbandon(uint8_t muInstance, int8_t requestedCh,
                                       volatile wc_hseSrvDescriptor_t* srvDesc,
                                       uint8_t* hseBuf, uint32_t totalLen,
                                       void* heap, uint32_t response)
{
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                 totalLen, heap);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
    }
}

static uint32_t wc_HSE_RsaPrepareAndErase_ex(
    uint32_t srvId, uint8_t muInstance, int8_t requestedCh,
    wc_hseKeyHandle_t keyHandle, void* heap,
    volatile wc_hseSrvDescriptor_t** srvDescOut)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t                        response;

    srvDesc = wc_HSE_PrepareDescriptor_ex(srvId, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    response = wc_HSE_EraseKey_ex(muInstance, requestedCh, keyHandle, heap);
    if (response != WC_HSE_SRV_RSP_OK &&
        response != WC_HSE_SRV_RSP_KEY_EMPTY) {
#ifndef WC_HSE_ENABLE_SHARED_MEM
        /* Separate heap descriptor; shared-mem slot was already cleaned or
         * abandoned by wc_HSE_EraseKey_ex and must stay untouched on TIMEOUT */
        wc_HSE_Cleanup_ex(srvDesc, heap);
#endif
        return response;
    }

#ifdef WC_HSE_ENABLE_SHARED_MEM
    /* EraseKey reused the per-channel shared descriptor slot; re-stamp it. */
    (void)wc_HSE_PrepareDescriptor_ex(srvId, muInstance, requestedCh, heap);
#endif
    *srvDescOut = srvDesc;
    return WC_HSE_SRV_RSP_OK;
}

static void wc_HSE_FillRsaSignReq(volatile wc_hseSrvDescriptor_t* srvDesc,
                                  uint8_t authDir, uint32_t keyHandle,
                                  uint8_t hashAlgo, uint32_t hashLen,
                                  uint32_t pInput, uint32_t pSig,
                                  uint32_t pSigLen)
{
    srvDesc->hseSrv.signReq.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    srvDesc->hseSrv.signReq.streamId   = 0U;
    srvDesc->hseSrv.signReq.authDir    = authDir;
    srvDesc->hseSrv.signReq.bInputIsHashed = 1U;
    srvDesc->hseSrv.signReq.signScheme.signSch = WC_HSE_SIGN_RSASSA_PKCS1_V15;
    srvDesc->hseSrv.signReq.signScheme.sch.rsaPkcs1v15.hashAlgo = hashAlgo;
    srvDesc->hseSrv.signReq.keyHandle  = keyHandle;
    srvDesc->hseSrv.signReq.sgtOption  = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.signReq.inputLength = hashLen;
    srvDesc->hseSrv.signReq.pInput     = (HOST_ADDR)pInput;
    srvDesc->hseSrv.signReq.pSignatureLength[0] = (HOST_ADDR)pSigLen;
    srvDesc->hseSrv.signReq.pSignatureLength[1] = 0U;
    srvDesc->hseSrv.signReq.pSignature[0] = (HOST_ADDR)pSig;
    srvDesc->hseSrv.signReq.pSignature[1] = 0U;
}

static void wc_HSE_FillRsaCipherReq(volatile wc_hseSrvDescriptor_t* srvDesc,
                                    uint8_t cipherDir, uint32_t keyHandle,
                                    uint32_t inputLen, uint32_t pInput,
                                    uint32_t pOut, uint32_t pOutLen)
{
    srvDesc->hseSrv.rsaCipherReq.cipherDir = cipherDir;
    srvDesc->hseSrv.rsaCipherReq.rsaScheme.rsaAlgo = WC_HSE_RSA_ALGO_NO_PADDING;
    srvDesc->hseSrv.rsaCipherReq.keyHandle     = keyHandle;
    srvDesc->hseSrv.rsaCipherReq.inputLength   = inputLen;
    srvDesc->hseSrv.rsaCipherReq.pInput        = (HOST_ADDR)pInput;
    srvDesc->hseSrv.rsaCipherReq.pOutputLength = (HOST_ADDR)pOutLen;
    srvDesc->hseSrv.rsaCipherReq.pOutput       = (HOST_ADDR)pOut;
}

static int wc_HSE_RsaRspToRet(uint32_t hseRsp)
{
    return (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
}

/* =============================================================================
 *  RSA Key Import / Generate / Export HAL
 * ===========================================================================*/

static int wc_HSE_RsaCheckPubExp(mp_int* e, int eSz)
{
    uint8_t eBuf[WC_HSE_RSA_MAX_EXP_BYTES];

    if (eSz <= 0 || eSz > (int)WC_HSE_RSA_MAX_EXP_BYTES ||
        mp_cmp_d(e, 3U) == MP_LT) {
        return -1;
    }
    (void)mp_to_unsigned_bin(e, eBuf);
    return ((eBuf[eSz - 1] & 1U) == 0U) ? -1 : 0;
}

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
uint32_t wc_HSE_ImportRsaPrivateKey_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       RsaKey* key, uint16_t keyFlags,
                                       void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t* keyInfo;
    uint8_t*       hseBuf = NULL;
    uint32_t       segSizes[4];
    const uint8_t* segSrcs[4];
    uint8_t*       segPtrs[4];
    uint32_t       totalSz;
    uint32_t       keyHandle;
    uint32_t       response;
    int            nSz;
    int            eSz;
    int            dSz;
    int            sendRet;

    if (hseCtx == NULL || key == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    nSz = mp_unsigned_bin_size(&key->n);
    eSz = mp_unsigned_bin_size(&key->e);
    dSz = mp_unsigned_bin_size(&key->d);
    if (nSz <= 0 || nSz > (RSA_MAX_SIZE / 8) ||
        wc_HSE_RsaCheckPubExp(&key->e, eSz) != 0 ||
        dSz <= 0 || dSz > nSz) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    keyHandle   = wc_hse_context_get_keyhandle(hseCtx);
    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = (uint32_t)nSz;
    segSizes[2] = (uint32_t)eSz;
    segSizes[3] = (uint32_t)nSz;
    segSrcs[0]  = NULL;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    segSrcs[3]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2] + segSizes[3];

    /* Allocate and marshal BEFORE erasing the target slot so a transient OOM
     * never destroys an existing persistent NVM key. */
    response = wc_HSE_BufferSetup_ex(4U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    (void)mp_to_unsigned_bin(&key->n, segPtrs[1]);
    (void)mp_to_unsigned_bin(&key->e, segPtrs[2]);
    (void)mp_to_unsigned_bin_len(&key->d, segPtrs[3], nSz);

    keyInfo = (wc_hseKeyInfo_t*)(void*)segPtrs[0];
    XMEMSET(keyInfo, 0, sizeof(wc_hseKeyInfo_t));
    keyInfo->keyType   = WC_HSE_KEY_TYPE_RSA_PAIR;
    keyInfo->keyBitLen = (uint16_t)mp_count_bits(&key->n);
    keyInfo->keyFlags  = keyFlags;
    keyInfo->specific.pubExponentSize = (uint8_t)eSz;
    keyInfo->keyCounter = 0U;

    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    response = wc_HSE_RsaPrepareAndErase_ex(WC_HSE_SRV_ID_IMPORT_KEY,
                                            muInstance, requestedCh, keyHandle,
                                            heap, &srvDesc);
    if (response != WC_HSE_SRV_RSP_OK) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return response;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, keyHandle, keyInfo);
    srvDesc->hseSrv.importKeyReq.pKey[0]   = (HOST_ADDR)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.importKeyReq.keyLen[0] = (uint16_t)nSz;
    srvDesc->hseSrv.importKeyReq.pKey[1]   = (HOST_ADDR)(uintptr_t)segPtrs[2];
    srvDesc->hseSrv.importKeyReq.keyLen[1] = (uint16_t)eSz;
    srvDesc->hseSrv.importKeyReq.pKey[2]   = (HOST_ADDR)(uintptr_t)segPtrs[3];
    srvDesc->hseSrv.importKeyReq.keyLen[2] = (uint16_t)nSz;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_ImportRsaPrivateKey(wc_HSE_Context_t* hseCtx, RsaKey* key,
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
    ret = wc_HSE_ImportRsaPrivateKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                        keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* !WOLFSSL_RSA_PUBLIC_ONLY */

uint32_t wc_HSE_ImportRsaPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      RsaKey* key, uint16_t keyFlags,
                                      void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t* keyInfo;
    uint8_t*       hseBuf = NULL;
    uint32_t       segSizes[3];
    const uint8_t* segSrcs[3];
    uint8_t*       segPtrs[3];
    uint32_t       totalSz;
    uint32_t       keyHandle;
    uint32_t       response;
    int            nSz;
    int            eSz;
    int            sendRet;

    if (hseCtx == NULL || key == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    nSz = mp_unsigned_bin_size(&key->n);
    eSz = mp_unsigned_bin_size(&key->e);
    if (nSz <= 0 || nSz > (RSA_MAX_SIZE / 8) ||
        wc_HSE_RsaCheckPubExp(&key->e, eSz) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    keyHandle   = wc_hse_context_get_keyhandle(hseCtx);
    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = (uint32_t)nSz;
    segSizes[2] = (uint32_t)eSz;
    segSrcs[0]  = NULL;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2];

    response = wc_HSE_BufferSetup_ex(3U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    (void)mp_to_unsigned_bin(&key->n, segPtrs[1]);
    (void)mp_to_unsigned_bin(&key->e, segPtrs[2]);

    keyInfo = (wc_hseKeyInfo_t*)(void*)segPtrs[0];
    XMEMSET(keyInfo, 0, sizeof(wc_hseKeyInfo_t));
    keyInfo->keyType   = WC_HSE_KEY_TYPE_RSA_PUB;
    keyInfo->keyBitLen = (uint16_t)mp_count_bits(&key->n);
    keyInfo->keyFlags  = keyFlags;
    keyInfo->specific.pubExponentSize = (uint8_t)eSz;
    keyInfo->keyCounter = 0U;

    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    response = wc_HSE_RsaPrepareAndErase_ex(WC_HSE_SRV_ID_IMPORT_KEY,
                                            muInstance, requestedCh, keyHandle,
                                            heap, &srvDesc);
    if (response != WC_HSE_SRV_RSP_OK) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return response;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, keyHandle, keyInfo);
    srvDesc->hseSrv.importKeyReq.pKey[0]   = (HOST_ADDR)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.importKeyReq.keyLen[0] = (uint16_t)nSz;
    srvDesc->hseSrv.importKeyReq.pKey[1]   = (HOST_ADDR)(uintptr_t)segPtrs[2];
    srvDesc->hseSrv.importKeyReq.keyLen[1] = (uint16_t)eSz;
    srvDesc->hseSrv.importKeyReq.pKey[2]   = 0U;
    srvDesc->hseSrv.importKeyReq.keyLen[2] = 0U;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_ImportRsaPublicKey(wc_HSE_Context_t* hseCtx, RsaKey* key,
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
    ret = wc_HSE_ImportRsaPublicKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                       keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static uint32_t wc_HSE_GenerateRsaKeyPair_int_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint32_t keyBitLen, long e,
                                                 uint16_t keyFlags,
                                                 RsaKey* outPubKey, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t       segSizes[2];
    const uint8_t* segSrcs[2];
    uint8_t*       segPtrs[2];
    uint32_t       numSegs;
    uint32_t       modLen = 0U;
    uint32_t       totalSz;
    uint32_t       keyHandle;
    uint32_t       response;
    uint32_t       expLen = 0U;
    uint32_t       i;
    unsigned long  eTmp;
    int            sendRet;

    if (hseCtx == NULL || keyBitLen < RSA_MIN_SIZE ||
        keyBitLen > RSA_MAX_SIZE || e < 3L || (e & 1L) == 0L) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    eTmp = (unsigned long)e;
    while (eTmp > 0UL) {
        expLen++;
        eTmp >>= 8;
    }

    keyHandle   = wc_hse_context_get_keyhandle(hseCtx);
    segSizes[0] = expLen;
    segSrcs[0]  = NULL;
    if (outPubKey != NULL) {
        modLen      = (keyBitLen + 7U) / 8U;
        segSizes[1] = modLen;
        segSrcs[1]  = NULL;
        numSegs     = 2U;
        totalSz     = expLen + modLen;
    }
    else {
        numSegs = 1U;
        totalSz = expLen;
    }
    response = wc_HSE_BufferSetup_ex(numSegs, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    eTmp = (unsigned long)e;
    for (i = 0U; i < expLen; i++) {
        segPtrs[0][expLen - 1U - i] = (uint8_t)(eTmp & 0xFFUL);
        eTmp >>= 8;
    }
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    response = wc_HSE_RsaPrepareAndErase_ex(WC_HSE_SRV_ID_KEY_GENERATE,
                                            muInstance, requestedCh, keyHandle,
                                            heap, &srvDesc);
    if (response != WC_HSE_SRV_RSP_OK) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return response;
    }

    XMEMSET((void*)&srvDesc->hseSrv.keyGenReq, 0,
            sizeof(srvDesc->hseSrv.keyGenReq));
    srvDesc->hseSrv.keyGenReq.targetKeyHandle = keyHandle;
    srvDesc->hseSrv.keyGenReq.keyGenScheme    = WC_HSE_KEY_GEN_RSA_KEY_PAIR;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyType   = WC_HSE_KEY_TYPE_RSA_PAIR;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyBitLen = (uint16_t)keyBitLen;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyFlags  = keyFlags;
    srvDesc->hseSrv.keyGenReq.keyInfo.specific.pubExponentSize =
        (uint8_t)expLen;
    srvDesc->hseSrv.keyGenReq.sch.rsaKey.pubExpLength = expLen;
    srvDesc->hseSrv.keyGenReq.sch.rsaKey.pPubExp =
        (HOST_ADDR)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.keyGenReq.sch.rsaKey.pModulus =
        (outPubKey != NULL) ? (HOST_ADDR)(uintptr_t)segPtrs[1] : 0U;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    if (outPubKey != NULL) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
        if (mp_read_unsigned_bin(&outPubKey->n, segPtrs[1], modLen) != 0 ||
            mp_read_unsigned_bin(&outPubKey->e, segPtrs[0], expLen) != 0) {
            mp_clear(&outPubKey->n);
            mp_clear(&outPubKey->e);
            outPubKey->type = -1;
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_GenerateRsaKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      uint32_t keyBitLen, long e,
                                      uint16_t keyFlags, void* heap)
{
    return wc_HSE_GenerateRsaKeyPair_int_ex(hseCtx, muInstance, requestedCh,
                                            keyBitLen, e, keyFlags, NULL, heap);
}

uint32_t wc_HSE_GenerateRsaKeyPair(wc_HSE_Context_t* hseCtx,
                                   uint32_t keyBitLen, long e,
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
    ret = wc_HSE_GenerateRsaKeyPair_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                       keyBitLen, e, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

static void wc_s32k3_rsa_clear_sw_priv(RsaKey* key)
{
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    mp_forcezero(&key->d);
    mp_forcezero(&key->p);
    mp_forcezero(&key->q);
#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || !defined(RSA_LOW_MEM)
    mp_forcezero(&key->dP);
    mp_forcezero(&key->dQ);
    mp_forcezero(&key->u);
#endif
#else
    (void)key;
#endif
}

uint32_t wc_HSE_ExportRsaPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      RsaKey* key, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyInfo_t* keyInfoBuf;
    uint8_t*       hseBuf = NULL;
    uint16_t*      nLenBuf;
    uint16_t*      eLenBuf;
    uint32_t       segSizes[5];
    const uint8_t* segSrcs[5];
    uint8_t*       segPtrs[5];
    uint32_t       totalSz;
    uint32_t       keyHandle;
    uint32_t       response;
    uint16_t       nMax = (uint16_t)(RSA_MAX_SIZE / 8);
    int            sendRet;

    if (hseCtx == NULL || key == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    keyHandle = wc_hse_context_get_keyhandle(hseCtx);

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = (uint32_t)nMax;
    segSizes[2] = WC_HSE_RSA_MAX_EXP_BYTES;
    segSizes[3] = (uint32_t)sizeof(uint16_t);
    segSizes[4] = (uint32_t)sizeof(uint16_t);
    segSrcs[0]  = NULL;
    segSrcs[1]  = NULL;
    segSrcs[2]  = NULL;
    segSrcs[3]  = NULL;
    segSrcs[4]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2] +
                  segSizes[3] + segSizes[4];

    response = wc_HSE_BufferSetup_ex(5U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    keyInfoBuf = (wc_hseKeyInfo_t*)(void*)segPtrs[0];
    nLenBuf    = (uint16_t*)(void*)segPtrs[3];
    eLenBuf    = (uint16_t*)(void*)segPtrs[4];
    *nLenBuf   = nMax;
    *eLenBuf   = (uint16_t)WC_HSE_RSA_MAX_EXP_BYTES;
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_EXPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.exportKeyReq.targetKeyHandle = keyHandle;
    srvDesc->hseSrv.exportKeyReq.pKeyInfo = (HOST_ADDR)(uintptr_t)keyInfoBuf;
    srvDesc->hseSrv.exportKeyReq.pKey[0]  = (HOST_ADDR)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.exportKeyReq.pKey[1]  = (HOST_ADDR)(uintptr_t)segPtrs[2];
    srvDesc->hseSrv.exportKeyReq.pKey[2]  = 0U;
    srvDesc->hseSrv.exportKeyReq.pKeyLen[0] = (HOST_ADDR)(uintptr_t)nLenBuf;
    srvDesc->hseSrv.exportKeyReq.pKeyLen[1] = (HOST_ADDR)(uintptr_t)eLenBuf;
    srvDesc->hseSrv.exportKeyReq.pKeyLen[2] = 0U;
    srvDesc->hseSrv.exportKeyReq.cipher.cipherKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.exportKeyReq.keyContainer.authKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);

    if ((keyInfoBuf->keyType != WC_HSE_KEY_TYPE_RSA_PAIR &&
         keyInfoBuf->keyType != WC_HSE_KEY_TYPE_RSA_PUB) ||
        *nLenBuf == 0U || *nLenBuf > nMax ||
        *eLenBuf == 0U || *eLenBuf > (uint16_t)WC_HSE_RSA_MAX_EXP_BYTES) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_s32k3_rsa_clear_sw_priv(key);
    if (mp_read_unsigned_bin(&key->n, segPtrs[1], (word32)*nLenBuf) !=
            MP_OKAY ||
        mp_read_unsigned_bin(&key->e, segPtrs[2], (word32)*eLenBuf) !=
            MP_OKAY) {
        mp_clear(&key->n);
        mp_clear(&key->e);
        key->type = -1;
        response  = WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    else {
        key->type = RSA_PUBLIC;
        response  = WC_HSE_SRV_RSP_OK;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_ExportRsaPublicKey(wc_HSE_Context_t* hseCtx, RsaKey* key)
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
    ret = wc_HSE_ExportRsaPublicKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, key,
                                       NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  RSA PKCS#1 v1.5 Sign / Verify HAL
 * ===========================================================================*/

uint32_t wc_HSE_RsaSign_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                 int8_t requestedCh, const uint8_t *pHash,
                                 uint32_t hashLen, uint8_t hashAlgo,
                                 uint8_t *pSignature, uint32_t *pSignatureLen,
                                 void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseSigLen;
    uint32_t       segSizes[3];
    const uint8_t* segSrcs[3];
    uint8_t*       segPtrs[3];
    uint32_t       totalSz;
    uint32_t       sigCap;
    uint32_t       response;
    int            sendRet;

    if (hseCtx == NULL || pHash == NULL || pSignature == NULL ||
        pSignatureLen == NULL || hashLen == 0U || *pSignatureLen == 0U ||
        wc_HSE_RsaCheckHashAlgo(hashLen, hashAlgo) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    sigCap      = *pSignatureLen;
    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSizes[1] = hashLen;
    segSizes[2] = sigCap;
    segSrcs[0]  = NULL;
    segSrcs[1]  = pHash;
    segSrcs[2]  = NULL;

    response = wc_HSE_BufferSetup_ex(3U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    totalSz    = segSizes[0] + segSizes[1] + segSizes[2];
    hseSigLen  = (uint32_t*)(void*)segPtrs[0];
    *hseSigLen = sigCap;
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillRsaSignReq(srvDesc, WC_HSE_AUTH_DIR_GENERATE,
                          wc_hse_context_get_keyhandle(hseCtx), hashAlgo,
                          hashLen, (uint32_t)(uintptr_t)segPtrs[1],
                          (uint32_t)(uintptr_t)segPtrs[2],
                          (uint32_t)(uintptr_t)hseSigLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    if (*hseSigLen == 0U || *hseSigLen > sigCap) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        *pSignatureLen = *hseSigLen;
        XMEMCPY(pSignature, segPtrs[2], *pSignatureLen);
        response = WC_HSE_SRV_RSP_OK;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_RsaSign_alloc(wc_HSE_Context_t* hseCtx, const uint8_t *pHash,
                              uint32_t hashLen, uint8_t hashAlgo,
                              uint8_t *pSignature, uint32_t *pSignatureLen)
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
    ret = wc_HSE_RsaSign_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, pHash,
                                  hashLen, hashAlgo, pSignature, pSignatureLen,
                                  NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaSign_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, const uint8_t *pHash,
                                  uint32_t hashLen, uint8_t hashAlgo,
                                  uint8_t *pSignature, uint32_t *pSignatureLen,
                                  void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseSigLen;
    uint32_t       segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t*       segPtrs[1];
    uint32_t       sigCap;
    uint32_t       response;
    int            sendRet;

    if (hseCtx == NULL || pHash == NULL || pSignature == NULL ||
        pSignatureLen == NULL || hashLen == 0U || *pSignatureLen == 0U ||
        wc_HSE_RsaCheckHashAlgo(hashLen, hashAlgo) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    sigCap = *pSignatureLen;
    if (!wc_HSE_CanDma(pHash, hashLen) || !wc_HSE_CanDma(pSignature, sigCap)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseSigLen  = (uint32_t*)(void*)segPtrs[0];
    *hseSigLen = sigCap;
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);
    WC_HSE_CACHE_CLEAN(pHash, hashLen);
    WC_HSE_CACHE_CLEAN(pSignature, sigCap);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillRsaSignReq(srvDesc, WC_HSE_AUTH_DIR_GENERATE,
                          wc_hse_context_get_keyhandle(hseCtx), hashAlgo,
                          hashLen, (uint32_t)(uintptr_t)pHash,
                          (uint32_t)(uintptr_t)pSignature,
                          (uint32_t)(uintptr_t)hseSigLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, segSizes[0]);
    WC_HSE_CACHE_INVALIDATE(pSignature, sigCap);
    if (*hseSigLen == 0U || *hseSigLen > sigCap) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        *pSignatureLen = *hseSigLen;
        response = WC_HSE_SRV_RSP_OK;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_RsaSign_native(wc_HSE_Context_t* hseCtx, const uint8_t *pHash,
                               uint32_t hashLen, uint8_t hashAlgo,
                               uint8_t *pSignature, uint32_t *pSignatureLen)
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
    ret = wc_HSE_RsaSign_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, pHash,
                                   hashLen, hashAlgo, pSignature, pSignatureLen,
                                   NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaSign_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                           int8_t requestedCh, const uint8_t *pHash,
                           uint32_t hashLen, uint8_t hashAlgo,
                           uint8_t *pSignature, uint32_t *pSignatureLen,
                           void* heap)
{
    if (hseCtx == NULL || pHash == NULL || pSignature == NULL ||
        pSignatureLen == NULL || hashLen == 0U || *pSignatureLen == 0U ||
        wc_HSE_RsaCheckHashAlgo(hashLen, hashAlgo) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pHash, hashLen) &&
        wc_HSE_CanDma(pSignature, *pSignatureLen)) {
        return wc_HSE_RsaSign_native_ex(hseCtx, muInstance, requestedCh, pHash,
                                        hashLen, hashAlgo, pSignature,
                                        pSignatureLen, heap);
    }
#endif

    return wc_HSE_RsaSign_alloc_ex(hseCtx, muInstance, requestedCh, pHash,
                                   hashLen, hashAlgo, pSignature,
                                   pSignatureLen, heap);
}

uint32_t wc_HSE_RsaSign(wc_HSE_Context_t* hseCtx, const uint8_t *pHash,
                        uint32_t hashLen, uint8_t hashAlgo, uint8_t *pSignature,
                        uint32_t *pSignatureLen)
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
    ret = wc_HSE_RsaSign_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, pHash, hashLen,
                            hashAlgo, pSignature, pSignatureLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_RsaVerify_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh,
                                   const uint8_t *pSignature,
                                   uint32_t signatureLen, const uint8_t *pHash,
                                   uint32_t hashLen, uint8_t hashAlgo,
                                   int *pResult, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseSigLen;
    uint32_t       segSizes[3];
    const uint8_t* segSrcs[3];
    uint8_t*       segPtrs[3];
    uint32_t       totalSz;
    uint32_t       response;
    int            sendRet;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (hseCtx == NULL || pSignature == NULL || pHash == NULL ||
        pResult == NULL || signatureLen == 0U || hashLen == 0U ||
        wc_HSE_RsaCheckHashAlgo(hashLen, hashAlgo) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSizes[1] = signatureLen;
    segSizes[2] = hashLen;
    segSrcs[0]  = NULL;
    segSrcs[1]  = pSignature;
    segSrcs[2]  = pHash;

    response = wc_HSE_BufferSetup_ex(3U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    totalSz    = segSizes[0] + segSizes[1] + segSizes[2];
    hseSigLen  = (uint32_t*)(void*)segPtrs[0];
    *hseSigLen = signatureLen;
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillRsaSignReq(srvDesc, WC_HSE_AUTH_DIR_VERIFY,
                          wc_hse_context_get_keyhandle(hseCtx), hashAlgo,
                          hashLen, (uint32_t)(uintptr_t)segPtrs[2],
                          (uint32_t)(uintptr_t)segPtrs[1],
                          (uint32_t)(uintptr_t)hseSigLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        if (response == WC_HSE_SRV_RSP_VERIFY_FAILED) {
            return WC_HSE_SRV_RSP_OK;
        }
        return response;
    }

    *pResult = 1;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_RsaVerify_alloc(wc_HSE_Context_t* hseCtx,
                                const uint8_t *pSignature,
                                uint32_t signatureLen, const uint8_t *pHash,
                                uint32_t hashLen, uint8_t hashAlgo,
                                int *pResult)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_RsaVerify_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                    pSignature, signatureLen, pHash, hashLen,
                                    hashAlgo, pResult, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaVerify_native_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    const uint8_t *pSignature,
                                    uint32_t signatureLen, const uint8_t *pHash,
                                    uint32_t hashLen, uint8_t hashAlgo,
                                    int *pResult, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseSigLen;
    uint32_t       segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t*       segPtrs[1];
    uint32_t       response;
    int            sendRet;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (hseCtx == NULL || pSignature == NULL || pHash == NULL ||
        pResult == NULL || signatureLen == 0U || hashLen == 0U ||
        wc_HSE_RsaCheckHashAlgo(hashLen, hashAlgo) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    if (!wc_HSE_CanDma(pSignature, signatureLen) ||
        !wc_HSE_CanDma(pHash, hashLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseSigLen  = (uint32_t*)(void*)segPtrs[0];
    *hseSigLen = signatureLen;
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);
    WC_HSE_CACHE_CLEAN(pSignature, signatureLen);
    WC_HSE_CACHE_CLEAN(pHash, hashLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillRsaSignReq(srvDesc, WC_HSE_AUTH_DIR_VERIFY,
                          wc_hse_context_get_keyhandle(hseCtx), hashAlgo,
                          hashLen, (uint32_t)(uintptr_t)pHash,
                          (uint32_t)(uintptr_t)pSignature,
                          (uint32_t)(uintptr_t)hseSigLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        if (response == WC_HSE_SRV_RSP_VERIFY_FAILED) {
            return WC_HSE_SRV_RSP_OK;
        }
        return response;
    }

    *pResult = 1;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_RsaVerify_native(wc_HSE_Context_t* hseCtx,
                                 const uint8_t *pSignature,
                                 uint32_t signatureLen, const uint8_t *pHash,
                                 uint32_t hashLen, uint8_t hashAlgo,
                                 int *pResult)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_RsaVerify_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                     pSignature, signatureLen, pHash, hashLen,
                                     hashAlgo, pResult, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaVerify_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                             int8_t requestedCh, const uint8_t *pSignature,
                             uint32_t signatureLen, const uint8_t *pHash,
                             uint32_t hashLen, uint8_t hashAlgo, int *pResult,
                             void* heap)
{
    if (pResult != NULL) {
        *pResult = 0;
    }
    if (hseCtx == NULL || pSignature == NULL || pHash == NULL ||
        pResult == NULL || signatureLen == 0U || hashLen == 0U ||
        wc_HSE_RsaCheckHashAlgo(hashLen, hashAlgo) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pSignature, signatureLen) &&
        wc_HSE_CanDma(pHash, hashLen)) {
        return wc_HSE_RsaVerify_native_ex(hseCtx, muInstance, requestedCh,
                                          pSignature, signatureLen, pHash,
                                          hashLen, hashAlgo, pResult, heap);
    }
#endif

    return wc_HSE_RsaVerify_alloc_ex(hseCtx, muInstance, requestedCh,
                                     pSignature, signatureLen, pHash, hashLen,
                                     hashAlgo, pResult, heap);
}

uint32_t wc_HSE_RsaVerify(wc_HSE_Context_t* hseCtx, const uint8_t *pSignature,
                          uint32_t signatureLen, const uint8_t *pHash,
                          uint32_t hashLen, uint8_t hashAlgo, int *pResult)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_RsaVerify_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, pSignature,
                              signatureLen, pHash, hashLen, hashAlgo, pResult,
                              NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  RSA Raw Cipher HAL (Public Decrypt / Private Encrypt)
 * ===========================================================================*/

static uint32_t wc_HSE_RsaCipher_alloc_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh, uint8_t cipherDir,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOut,
                                          uint32_t *pOutLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseOutLen;
    uint32_t       segSizes[3];
    const uint8_t* segSrcs[3];
    uint8_t*       segPtrs[3];
    uint32_t       totalSz;
    uint32_t       outCap;
    uint32_t       response;
    int            sendRet;

    if (hseCtx == NULL || pInput == NULL || pOut == NULL || pOutLen == NULL ||
        inputLen == 0U || *pOutLen == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    outCap      = *pOutLen;
    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSizes[1] = inputLen;
    segSizes[2] = outCap;
    segSrcs[0]  = NULL;
    segSrcs[1]  = pInput;
    segSrcs[2]  = NULL;

    response = wc_HSE_BufferSetup_ex(3U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    totalSz    = segSizes[0] + segSizes[1] + segSizes[2];
    hseOutLen  = (uint32_t*)(void*)segPtrs[0];
    *hseOutLen = outCap;
    WC_HSE_CACHE_CLEAN(hseBuf, totalSz);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_RSA_CIPHER, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillRsaCipherReq(srvDesc, cipherDir,
                            wc_hse_context_get_keyhandle(hseCtx), inputLen,
                            (uint32_t)(uintptr_t)segPtrs[1],
                            (uint32_t)(uintptr_t)segPtrs[2],
                            (uint32_t)(uintptr_t)hseOutLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   totalSz, heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    if (*hseOutLen == 0U || *hseOutLen > outCap) {
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        *pOutLen = *hseOutLen;
        XMEMCPY(pOut, segPtrs[2], *pOutLen);
        response = WC_HSE_SRV_RSP_OK;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
static uint32_t wc_HSE_RsaCipher_native_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint8_t cipherDir,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOut,
                                           uint32_t *pOutLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint32_t*      hseOutLen;
    uint32_t       segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t*       segPtrs[1];
    uint32_t       outCap;
    uint32_t       response;
    int            sendRet;

    if (hseCtx == NULL || pInput == NULL || pOut == NULL || pOutLen == NULL ||
        inputLen == 0U || *pOutLen == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    outCap = *pOutLen;
    if (!wc_HSE_CanDma(pInput, inputLen) || !wc_HSE_CanDma(pOut, outCap)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1U, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseOutLen  = (uint32_t*)(void*)segPtrs[0];
    *hseOutLen = outCap;
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);
    WC_HSE_CACHE_CLEAN(pInput, inputLen);
    WC_HSE_CACHE_CLEAN(pOut, outCap);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_RSA_CIPHER, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillRsaCipherReq(srvDesc, cipherDir,
                            wc_hse_context_get_keyhandle(hseCtx), inputLen,
                            (uint32_t)(uintptr_t)pInput,
                            (uint32_t)(uintptr_t)pOut,
                            (uint32_t)(uintptr_t)hseOutLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response != WC_HSE_SRV_RSP_TIMEOUT) {
            WC_HSE_CACHE_INVALIDATE(pOut, outCap);
            wc_ForceZero(pOut, outCap);
            WC_HSE_CACHE_CLEAN(pOut, outCap);
        }
        wc_HSE_RsaCleanupOrAbandon(muInstance, requestedCh, srvDesc, hseBuf,
                                   segSizes[0], heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, segSizes[0]);
    WC_HSE_CACHE_INVALIDATE(pOut, outCap);
    if (*hseOutLen == 0U || *hseOutLen > outCap) {
        wc_ForceZero(pOut, outCap);
        WC_HSE_CACHE_CLEAN(pOut, outCap);
        response = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        *pOutLen = *hseOutLen;
        response = WC_HSE_SRV_RSP_OK;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPublicDecrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOut,
                                          uint32_t *pOutLen, int *pResult,
                                          void* heap)
{
    uint32_t rsp;

    if (pResult == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *pResult = 0;
    rsp = wc_HSE_RsaCipher_alloc_ex(hseCtx, muInstance, requestedCh,
                                    WC_HSE_CIPHER_DIR_ENCRYPT, pInput,
                                    inputLen, pOut, pOutLen, heap);
    if (rsp == WC_HSE_SRV_RSP_OK) {
        *pResult = 1;
    }
    return rsp;
}

uint32_t wc_HSE_RsaPublicDecrypt_alloc(wc_HSE_Context_t* hseCtx,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pOut, uint32_t *pOutLen,
                                       int *pResult)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_RsaPublicDecrypt_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                           pInput, inputLen, pOut, pOutLen,
                                           pResult, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaPublicDecrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOut,
                                           uint32_t *pOutLen, int *pResult,
                                           void* heap)
{
    uint32_t rsp;

    if (pResult == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *pResult = 0;
    rsp = wc_HSE_RsaCipher_native_ex(hseCtx, muInstance, requestedCh,
                                     WC_HSE_CIPHER_DIR_ENCRYPT, pInput,
                                     inputLen, pOut, pOutLen, heap);
    if (rsp == WC_HSE_SRV_RSP_OK) {
        *pResult = 1;
    }
    return rsp;
}

uint32_t wc_HSE_RsaPublicDecrypt_native(wc_HSE_Context_t* hseCtx,
                                        const uint8_t *pInput,
                                        uint32_t inputLen, uint8_t *pOut,
                                        uint32_t *pOutLen, int *pResult)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_RsaPublicDecrypt_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                            pInput, inputLen, pOut, pOutLen,
                                            pResult, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPublicDecrypt_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    const uint8_t *pInput, uint32_t inputLen,
                                    uint8_t *pOut, uint32_t *pOutLen,
                                    int *pResult, void* heap)
{
    if (hseCtx == NULL || pInput == NULL || pOut == NULL || pOutLen == NULL ||
        pResult == NULL || inputLen == 0U || *pOutLen == 0U) {
        if (pResult != NULL) {
            *pResult = 0;
        }
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pInput, inputLen) && wc_HSE_CanDma(pOut, *pOutLen)) {
        return wc_HSE_RsaPublicDecrypt_native_ex(hseCtx, muInstance,
                                                 requestedCh, pInput, inputLen,
                                                 pOut, pOutLen, pResult, heap);
    }
#endif

    return wc_HSE_RsaPublicDecrypt_alloc_ex(hseCtx, muInstance, requestedCh,
                                            pInput, inputLen, pOut, pOutLen,
                                            pResult, heap);
}

uint32_t wc_HSE_RsaPublicDecrypt(wc_HSE_Context_t* hseCtx,
                                 const uint8_t *pInput, uint32_t inputLen,
                                 uint8_t *pOut, uint32_t *pOutLen,
                                 int *pResult)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    if (pResult != NULL) {
        *pResult = 0;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_RsaPublicDecrypt_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, pInput,
                                     inputLen, pOut, pOutLen, pResult, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_RsaPrivateEncrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOut,
                                           uint32_t *pOutLen, void* heap)
{
    return wc_HSE_RsaCipher_alloc_ex(hseCtx, muInstance, requestedCh,
                                     WC_HSE_CIPHER_DIR_DECRYPT, pInput,
                                     inputLen, pOut, pOutLen, heap);
}

uint32_t wc_HSE_RsaPrivateEncrypt_alloc(wc_HSE_Context_t* hseCtx,
                                        const uint8_t *pInput,
                                        uint32_t inputLen, uint8_t *pOut,
                                        uint32_t *pOutLen)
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
    ret = wc_HSE_RsaPrivateEncrypt_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                            pInput, inputLen, pOut, pOutLen,
                                            NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_RsaPrivateEncrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                            uint8_t muInstance,
                                            int8_t requestedCh,
                                            const uint8_t *pInput,
                                            uint32_t inputLen, uint8_t *pOut,
                                            uint32_t *pOutLen, void* heap)
{
    return wc_HSE_RsaCipher_native_ex(hseCtx, muInstance, requestedCh,
                                      WC_HSE_CIPHER_DIR_DECRYPT, pInput,
                                      inputLen, pOut, pOutLen, heap);
}

uint32_t wc_HSE_RsaPrivateEncrypt_native(wc_HSE_Context_t* hseCtx,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, uint8_t *pOut,
                                         uint32_t *pOutLen)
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
    ret = wc_HSE_RsaPrivateEncrypt_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                             pInput, inputLen, pOut, pOutLen,
                                             NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_RsaPrivateEncrypt_ex(wc_HSE_Context_t* hseCtx,
                                     uint8_t muInstance, int8_t requestedCh,
                                     const uint8_t *pInput, uint32_t inputLen,
                                     uint8_t *pOut, uint32_t *pOutLen,
                                     void* heap)
{
    if (hseCtx == NULL || pInput == NULL || pOut == NULL || pOutLen == NULL ||
        inputLen == 0U || *pOutLen == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    /* Always bounce private-key output through the quarantined DMA buffer so a
     * late HSE completion after timeout cannot write decrypted plaintext into
     * caller memory freed by wolfCrypt. */
    return wc_HSE_RsaCipher_alloc_ex(hseCtx, muInstance, requestedCh,
                                     WC_HSE_CIPHER_DIR_DECRYPT, pInput,
                                     inputLen, pOut, pOutLen, heap);
}

uint32_t wc_HSE_RsaPrivateEncrypt(wc_HSE_Context_t* hseCtx,
                                  const uint8_t *pInput, uint32_t inputLen,
                                  uint8_t *pOut, uint32_t *pOutLen)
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
    ret = wc_HSE_RsaPrivateEncrypt_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                      pInput, inputLen, pOut, pOutLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  RSA CryptoCB Context & Lifecycle Helpers
 * ===========================================================================*/

int wc_s32k3_rsa_ensure_ctx(RsaKey* key)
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
                                   key->id[WC_HSE_ID_CATALOG], key->heap);
}

int wc_s32k3_rsa_ensure_valid_ctx(RsaKey* key)
{
    int ret = wc_s32k3_rsa_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    if (((wc_HSE_Context_t*)key->devCtx)->hseContextValid ==
        WC_HSE_RSA_CTX_FAILED) {
        return MISSING_KEY;
    }
    return 0;
}

int wc_s32k3_rsa_free_ctx(RsaKey* key)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx != NULL && wc_S32K3_IsOwnDevId(key->devId)) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)key->devCtx, key->heap);
        key->devCtx = NULL;
    }
    return 0;
}

/* =============================================================================
 *  RSA CryptoCB SetKey Helpers
 * ===========================================================================*/

#ifdef WOLF_CRYPTO_CB_SETKEY
static int wc_s32k3_rsa_copy_pub_or_erase(RsaKey* obj, RsaKey* tmpKey,
                                          int8_t channel)
{
    int ret;

    ret = mp_copy(&tmpKey->n, &obj->n);
    if (ret == MP_OKAY) {
        ret = mp_copy(&tmpKey->e, &obj->e);
    }
    if (ret != MP_OKAY) {
        wc_HSE_Context_t* ctx = (wc_HSE_Context_t*)obj->devCtx;
        mp_clear(&obj->n);
        mp_clear(&obj->e);
        obj->type = -1;
        ctx->hseContextValid = WC_HSE_RSA_CTX_FAILED;
        if (ctx->hseKeyCatalog == WC_HSE_KEY_CATALOG_ID_RAM) {
            (void)wc_HSE_EraseKey_ex(obj->id[WC_HSE_ID_MU], channel,
                                     wc_hse_context_get_keyhandle(ctx),
                                     obj->heap);
        }
        return ret;
    }
    return 0;
}

static int wc_s32k3_rsa_setkey_skip_ex(RsaKey* obj, RsaKey* tmpKey, int isPriv,
                                       int8_t channel)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        hseRsp;
    int             tmpBits;
    int             ret;

    hseRsp = wc_HSE_GetKeyInfo_ex(
        obj->id[WC_HSE_ID_MU], channel,
        wc_hse_context_get_keyhandle((wc_HSE_Context_t*)obj->devCtx),
        &keyInfo, obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_HSE_RsaRspToRet(hseRsp);
        goto fail;
    }
    if (isPriv) {
        if (keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PAIR) {
            ret = BAD_FUNC_ARG;
            goto fail;
        }
    }
    else {
        if (keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PUB &&
            keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PAIR) {
            ret = BAD_FUNC_ARG;
            goto fail;
        }
    }
    tmpBits = mp_count_bits(&tmpKey->n);
    if (keyInfo.keyBitLen == 0U ||
        (tmpBits > 0 && keyInfo.keyBitLen != (uint16_t)tmpBits)) {
        ret = WC_KEY_SIZE_E;
        goto fail;
    }

    hseRsp = wc_HSE_ExportRsaPublicKey_ex((wc_HSE_Context_t*)obj->devCtx,
                                          obj->id[WC_HSE_ID_MU], channel, obj,
                                          obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_HSE_RsaRspToRet(hseRsp);
        goto fail;
    }
    if ((!mp_iszero(&tmpKey->n) && mp_cmp(&obj->n, &tmpKey->n) != MP_EQ) ||
        (!mp_iszero(&tmpKey->e) && mp_cmp(&obj->e, &tmpKey->e) != MP_EQ)) {
        ret = BAD_FUNC_ARG;
        goto fail;
    }
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = 1U;
    obj->type = isPriv ? RSA_PRIVATE : RSA_PUBLIC;
    return 0;

fail:
    mp_clear(&obj->n);
    mp_clear(&obj->e);
    obj->type = -1;
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_RSA_CTX_FAILED;
    return ret;
}

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
int wc_S32K3_RsaSetKey_Priv_ex(RsaKey* obj, RsaKey* tmpKey, word32 keySz,
                               int8_t channel)
{
    int      ret;
    uint32_t hseRsp;
    (void)keySz;

    if (obj == NULL || tmpKey == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_rsa_ensure_ctx(obj);
    if (ret != 0) {
        return ret;
    }
    wc_s32k3_rsa_clear_sw_priv(obj);

    if ((obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
        return wc_s32k3_rsa_setkey_skip_ex(obj, tmpKey, 1, channel);
    }

    hseRsp = wc_HSE_ImportRsaPrivateKey_ex((wc_HSE_Context_t*)obj->devCtx,
                                           obj->id[WC_HSE_ID_MU], channel,
                                           tmpKey, wc_HSE_IdGetFlags(obj->id),
                                           obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        mp_clear(&obj->n);
        mp_clear(&obj->e);
        obj->type = -1;
        ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid =
            WC_HSE_RSA_CTX_FAILED;
        return wc_HSE_RsaRspToRet(hseRsp);
    }

    ret = wc_s32k3_rsa_copy_pub_or_erase(obj, tmpKey, channel);
    if (ret != 0) {
        return ret;
    }
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = 1U;
    obj->type = RSA_PRIVATE;
    return 0;
}
#endif /* !WOLFSSL_RSA_PUBLIC_ONLY */

int wc_S32K3_RsaSetKey_Pub_ex(RsaKey* obj, RsaKey* tmpKey, word32 keySz,
                              int8_t channel)
{
    int      ret;
    uint32_t hseRsp;
    (void)keySz;

    if (obj == NULL || tmpKey == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_rsa_ensure_ctx(obj);
    if (ret != 0) {
        return ret;
    }
    wc_s32k3_rsa_clear_sw_priv(obj);

    if ((obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
        return wc_s32k3_rsa_setkey_skip_ex(obj, tmpKey, 0, channel);
    }

    hseRsp = wc_HSE_ImportRsaPublicKey_ex((wc_HSE_Context_t*)obj->devCtx,
                                          obj->id[WC_HSE_ID_MU], channel,
                                          tmpKey, wc_HSE_IdGetFlags(obj->id),
                                          obj->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        mp_clear(&obj->n);
        mp_clear(&obj->e);
        obj->type = -1;
        ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid =
            WC_HSE_RSA_CTX_FAILED;
        return wc_HSE_RsaRspToRet(hseRsp);
    }

    ret = wc_s32k3_rsa_copy_pub_or_erase(obj, tmpKey, channel);
    if (ret != 0) {
        return ret;
    }
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = 1U;
    obj->type = RSA_PUBLIC;
    return 0;
}
#endif /* WOLF_CRYPTO_CB_SETKEY */

/* =============================================================================
 *  RSA CryptoCB Sign / Verify / Raw Cipher Wrappers
 * ===========================================================================*/

int wc_s32k3_rsa_verify_wrapper_ex(const byte* sig, word32 sigLen,
                                   const byte* hash, word32 hashLen,
                                   RsaKey* key, int* result, int8_t channel)
{
    int      ret;
    uint8_t  hashAlgo = 0U;
    uint32_t hseRsp;

    if (result != NULL) {
        *result = 0;
    }
    if (key == NULL || sig == NULL || hash == NULL || result == NULL ||
        sigLen == 0U || hashLen == 0U) {
        return BAD_FUNC_ARG;
    }
    if (!wc_S32K3_IsOwnDevId(key->devId) || key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    ret = wc_s32k3_rsa_ensure_valid_ctx(key);
    if (ret != 0) {
        return ret;
    }
    if (wc_HSE_HashLenToAlgo(hashLen, &hashAlgo) != 0) {
        return BAD_FUNC_ARG;
    }

    hseRsp = wc_HSE_RsaVerify_ex((wc_HSE_Context_t*)key->devCtx,
                                 key->id[WC_HSE_ID_MU], channel, sig, sigLen,
                                 hash, hashLen, hashAlgo, result, key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_RsaRspToRet(hseRsp);
    }
    return (*result != 0) ? 0 : SIG_VERIFY_E;
}

int wc_s32k3_rsa_verify_wrapper(const byte* sig, word32 sigLen,
                                const byte* hash, word32 hashLen, RsaKey* key,
                                int* result)
{
    int    ret;
    int8_t channel;

    if (result != NULL) {
        *result = 0;
    }
    if (key == NULL || sig == NULL || hash == NULL || result == NULL ||
        sigLen == 0U || hashLen == 0U) {
        return BAD_FUNC_ARG;
    }
    if (!wc_S32K3_IsOwnDevId(key->devId) || key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HW_E;
    }
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_rsa_verify_wrapper_ex(sig, sigLen, hash, hashLen, key,
                                         result, channel);
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
    return ret;
}

#if defined(WC_S32_CRYPTOCB_RSA_SIGN) || defined(WC_S32_CRYPTOCB_RSA_VERIFY)
int wc_s32k3_rsa_check_in(const byte* in, word32 inLen, const RsaKey* key,
                          int type)
{
    int          nLen;
    int          isDec;
    const byte*  p;
    word32       pLen;
    byte*        nBuf;
    unsigned int carry;
    int          gtOrEq;
    int          i;

    isDec = (type == RSA_PRIVATE_DECRYPT || type == RSA_PUBLIC_DECRYPT);
    nLen  = mp_unsigned_bin_size(&key->n);
    if (nLen > 0 && type == RSA_PUBLIC_DECRYPT && inLen != (word32)nLen) {
        return BAD_FUNC_ARG;
    }
    p    = in;
    pLen = inLen;
    while (pLen > 0U && *p == 0U) {
        p++;
        pLen--;
    }
    if (isDec && (pLen == 0U || (pLen == 1U && p[0] <= 1U))) {
        return RSA_OUT_OF_RANGE_E;
    }
    if (nLen <= 0) {
        return 0;
    }
    if (pLen > (word32)nLen) {
        return RSA_OUT_OF_RANGE_E;
    }
    if (pLen < (word32)nLen) {
        return 0;
    }
    nBuf = (byte*)XMALLOC((size_t)nLen, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (nBuf == NULL) {
        return MEMORY_E;
    }
    (void)mp_to_unsigned_bin(&key->n, nBuf);
    carry  = (unsigned int)isDec;
    gtOrEq = 1;
    for (i = nLen - 1; i >= 0; i--) {
        unsigned int pv = (unsigned int)p[i] + carry;
        carry = pv >> 8;
        pv   &= 0xFFU;
        if (pv != (unsigned int)nBuf[i]) {
            gtOrEq = (pv > (unsigned int)nBuf[i]) ? 1 : 0;
        }
    }
    XFREE(nBuf, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (carry != 0U || gtOrEq != 0) {
        return RSA_OUT_OF_RANGE_E;
    }
    return 0;
}
#endif

#ifdef WC_S32_CRYPTOCB_RSA_VERIFY
int wc_s32k3_rsa_public_decrypt_wrapper_ex(const byte* in, word32 inLen,
                                           byte* out, word32* outLen,
                                           RsaKey* key, int8_t channel)
{
    int      ret;
    int      pubDecRes = 0;
    uint32_t hseOutLen;
    uint32_t hseRsp;

    ret = wc_s32k3_rsa_ensure_valid_ctx(key);
    if (ret != 0) {
        return ret;
    }

    hseOutLen = (uint32_t)(*outLen);
    /* Always bounce CryptoCB output through the quarantined _alloc buffer so a
     * late HSE completion after timeout cannot write into wolfCrypt's freed
     * key->data buffer. */
    hseRsp = wc_HSE_RsaPublicDecrypt_alloc_ex((wc_HSE_Context_t*)key->devCtx,
                                              key->id[WC_HSE_ID_MU], channel,
                                              in, inLen, out, &hseOutLen,
                                              &pubDecRes, key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_RsaRspToRet(hseRsp);
    }
    *outLen = (word32)hseOutLen;
    return 0;
}
#endif /* WC_S32_CRYPTOCB_RSA_VERIFY */

#ifdef WC_S32_CRYPTOCB_RSA_SIGN
int wc_s32k3_rsa_private_encrypt_wrapper_ex(const byte* in, word32 inLen,
                                            byte* out, word32* outLen,
                                            RsaKey* key, int8_t channel)
{
    int      ret;
    int      nLen;
    uint32_t hseOutLen;
    uint32_t hseRsp;

    if (key->type == RSA_PUBLIC) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_rsa_ensure_valid_ctx(key);
    if (ret != 0) {
        return ret;
    }

    /* Resolve modulus size on the held channel to avoid nested acquire. */
    nLen = mp_unsigned_bin_size(&key->n);
    if (nLen <= 0) {
        wc_hseKeyInfo_t keyInfo;
        hseRsp = wc_HSE_GetKeyInfo_ex(
            key->id[WC_HSE_ID_MU], channel,
            wc_hse_context_get_keyhandle((wc_HSE_Context_t*)key->devCtx),
            &keyInfo, key->heap);
        if (hseRsp != WC_HSE_SRV_RSP_OK) {
            return wc_HSE_RsaRspToRet(hseRsp);
        }
        if (keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PAIR ||
            keyInfo.keyBitLen == 0U) {
            return BAD_FUNC_ARG;
        }
        nLen = (int)((keyInfo.keyBitLen + 7U) / 8U);
    }

    if (inLen != (word32)nLen) {
        return BAD_FUNC_ARG;
    }

    hseOutLen = (uint32_t)(*outLen);
    hseRsp = wc_HSE_RsaPrivateEncrypt_ex((wc_HSE_Context_t*)key->devCtx,
                                         key->id[WC_HSE_ID_MU], channel, in,
                                         inLen, out, &hseOutLen, key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_RsaRspToRet(hseRsp);
    }
    *outLen = (word32)hseOutLen;
    return 0;
}
#endif /* WC_S32_CRYPTOCB_RSA_SIGN */

/* =============================================================================
 *  RSA CryptoCB Key Generation
 * ===========================================================================*/

#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)

#ifndef WOLFSSL_S32K3_RSA_NATIVE_KEYGEN
static int wc_s32k3_rsa_keygen_sw(WC_RNG* rng, RsaKey* key, int size, long e)
{
#ifdef WC_NO_RNG
    (void)rng;
    (void)key;
    (void)size;
    (void)e;
    return NOT_COMPILED_IN;
#else
    int     ret;
    int8_t  channel;
    RsaKey* tmpKey;

    if (rng == NULL) {
        return BAD_FUNC_ARG;
    }

    tmpKey = (RsaKey*)XMALLOC(sizeof(RsaKey), key->heap, DYNAMIC_TYPE_RSA);
    if (tmpKey == NULL) {
        return MEMORY_E;
    }
    XMEMSET(tmpKey, 0, sizeof(RsaKey));

    (void)wc_InitRsaKey_ex(tmpKey, key->heap, INVALID_DEVID);
    ret = wc_MakeRsaKey(tmpKey, size, e, rng);
    if (ret == 0) {
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret == 0) {
            ret = wc_S32K3_RsaSetKey_Priv_ex(key, tmpKey, (word32)(size / 8),
                                             channel);
            wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
        }
    }

    wc_FreeRsaKey(tmpKey);
    wc_ForceZero(tmpKey, sizeof(RsaKey));
    XFREE(tmpKey, key->heap, DYNAMIC_TYPE_RSA);
    return ret;
#endif /* WC_NO_RNG */
}
#else
static int wc_s32k3_rsa_keygen_hse_ex(RsaKey* key, int size, long e,
                                      int8_t channel)
{
    uint32_t attempts;
    uint32_t hseRsp;
    int      ret;

    ret = wc_s32k3_rsa_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    wc_s32k3_rsa_clear_sw_priv(key);

    for (attempts = 0U; attempts < (uint32_t)WC_HSE_RSA_KEYGEN_RETRIES;
         attempts++) {
        hseRsp = wc_HSE_GenerateRsaKeyPair_int_ex(
            (wc_HSE_Context_t*)key->devCtx, key->id[WC_HSE_ID_MU], channel,
            (uint32_t)size, e, wc_HSE_IdGetFlags(key->id), key, key->heap);
        if (hseRsp == WC_HSE_SRV_RSP_OK) {
            ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = 1U;
            key->type = RSA_PRIVATE;
            return 0;
        }
        if (hseRsp != WC_HSE_SRV_RSP_GENERAL_ERROR) {
            mp_clear(&key->n);
            mp_clear(&key->e);
            key->type = -1;
            ((wc_HSE_Context_t*)key->devCtx)->hseContextValid =
                WC_HSE_RSA_CTX_FAILED;
            return wc_HSE_RsaRspToRet(hseRsp);
        }
        if (attempts + 1U < (uint32_t)WC_HSE_RSA_KEYGEN_RETRIES) {
#ifdef XYIELD
            XYIELD();
#else
            volatile uint32_t d;
            for (d = 0U; d < (uint32_t)WC_HSE_RSA_KEYGEN_RETRY_DELAY; d++) {
                /* bare-metal spin between prime-generation attempts */
            }
#endif
        }
    }
    mp_clear(&key->n);
    mp_clear(&key->e);
    key->type = -1;
    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = WC_HSE_RSA_CTX_FAILED;
    return WC_HW_E;
}
#endif /* !WOLFSSL_S32K3_RSA_NATIVE_KEYGEN */

static int wc_s32k3_rsa_setup_from_hse_ex(RsaKey* key, int size, long e,
                                          int8_t channel)
{
    wc_hseKeyInfo_t keyInfo;
    byte            eBytes[sizeof(unsigned long)];
    unsigned long   expVal = 0UL;
    uint32_t        hseRsp;
    int             ret;
    int             eLen;
    int             i;

    ret = wc_s32k3_rsa_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    wc_s32k3_rsa_clear_sw_priv(key);

    if (size <= 0 || e < 3L || (e & 1L) == 0L) {
        ret = BAD_FUNC_ARG;
        goto fail;
    }
    hseRsp = wc_HSE_GetKeyInfo_ex(
        key->id[WC_HSE_ID_MU], channel,
        wc_hse_context_get_keyhandle((wc_HSE_Context_t*)key->devCtx),
        &keyInfo, key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_HSE_RsaRspToRet(hseRsp);
        goto fail;
    }
    if (keyInfo.keyType != WC_HSE_KEY_TYPE_RSA_PAIR) {
        ret = BAD_FUNC_ARG;
        goto fail;
    }
    if (keyInfo.keyBitLen != (uint16_t)size) {
        ret = WC_KEY_SIZE_E;
        goto fail;
    }

    hseRsp = wc_HSE_ExportRsaPublicKey_ex((wc_HSE_Context_t*)key->devCtx,
                                          key->id[WC_HSE_ID_MU], channel, key,
                                          key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_HSE_RsaRspToRet(hseRsp);
        goto fail;
    }

    eLen = mp_unsigned_bin_size(&key->e);
    if (eLen <= 0 || eLen > (int)sizeof(unsigned long)) {
        ret = BAD_FUNC_ARG;
        goto fail;
    }
    (void)mp_to_unsigned_bin(&key->e, eBytes);
    for (i = 0; i < eLen; i++) {
        expVal = (expVal << 8) | (unsigned long)eBytes[i];
    }
    if (expVal != (unsigned long)e) {
        ret = BAD_FUNC_ARG;
        goto fail;
    }

    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = 1U;
    key->type = RSA_PRIVATE;
    return 0;

fail:
    mp_clear(&key->n);
    mp_clear(&key->e);
    key->type = -1;
    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = WC_HSE_RSA_CTX_FAILED;
    return ret;
}

int wc_s32k3_rsa_keygen_ex(WC_RNG* rng, RsaKey* key, int size, long e)
{
    int    ret;
    int8_t channel;

    if ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret == 0) {
            ret = wc_s32k3_rsa_setup_from_hse_ex(key, size, e, channel);
            wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
        }
        return ret;
    }

#ifdef WOLFSSL_S32K3_RSA_NATIVE_KEYGEN
    (void)rng;
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret == 0) {
        ret = wc_s32k3_rsa_keygen_hse_ex(key, size, e, channel);
        wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], channel);
    }
    return ret;
#else
    return wc_s32k3_rsa_keygen_sw(rng, key, size, e);
#endif
}

#endif /* WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY */

#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
