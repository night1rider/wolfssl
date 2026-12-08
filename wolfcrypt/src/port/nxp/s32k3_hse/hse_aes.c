/* hse_aes.c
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

/* NXP S32K3 HSE AES HAL (ImportKey, CBC, ECB, GCM, AEAD) and CryptoCB. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC))

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#if defined(WOLFSSL_S32K3_AES)
#if (WC_HSE_CBC_CHUNK_SIZE) < 16 || ((WC_HSE_CBC_CHUNK_SIZE) % 16) != 0
    #error "WC_HSE_CBC_CHUNK_SIZE must be a non-zero multiple of 16"
#endif
#if (WC_HSE_ECB_CHUNK_SIZE) < 16 || ((WC_HSE_ECB_CHUNK_SIZE) % 16) != 0
    #error "WC_HSE_ECB_CHUNK_SIZE must be a non-zero multiple of 16"
#endif
#if (WC_HSE_AEAD_CHUNK_SIZE) < 16 || ((WC_HSE_AEAD_CHUNK_SIZE) % 16) != 0
    #error "WC_HSE_AEAD_CHUNK_SIZE must be a non-zero multiple of 16"
#endif
#endif /* WOLFSSL_S32K3_AES */

/* =============================================================================
 *  AES Key Import HAL
 * ===========================================================================*/

static uint16_t wc_HSE_AesKeyBitLen(uint32_t keyLen)
{
    if (keyLen == 16U) {
        return 128U;
    }
    if (keyLen == 24U) {
        return 192U;
    }
    if (keyLen == 32U) {
        return 256U;
    }
    return 0U;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_ImportAesKey_alloc_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t *pKey, uint32_t keyLen,
                                      uint16_t keyFlags, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    wc_hseKeyInfo_t *hseKeyInfo;
    uint8_t *hseBuf;
    uint32_t response;
    uint16_t keyBitLen;
    uint32_t keyHandle;
    uint32_t totalLen;
    int      sendRet;
    uint32_t segSizes[2];
    const uint8_t *segSrcs[2];
    uint8_t *segPtrs[2];

    if (hseCtx == NULL || pKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    keyBitLen = wc_HSE_AesKeyBitLen(keyLen);
    if (keyBitLen == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    if (hseCtx->hseKeyCatalog == WC_HSE_KEY_CATALOG_ID_RAM) {
        response = wc_HSE_EraseKey_ex(muInstance, requestedCh, keyHandle, heap);
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            return response;
        }
    }

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSizes[1] = keyLen;
    segSrcs[0]  = NULL;
    segSrcs[1]  = pKey;
    totalLen    = segSizes[0] + segSizes[1];
    response = wc_HSE_BufferSetup_ex(2, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    hseKeyInfo = (wc_hseKeyInfo_t*)segPtrs[0];
    XMEMSET(hseKeyInfo, 0, sizeof(wc_hseKeyInfo_t));
    hseKeyInfo->keyFlags  = keyFlags;
    hseKeyInfo->keyBitLen = keyBitLen;
    hseKeyInfo->keyType   = WC_HSE_KEY_TYPE_AES;
    WC_HSE_CACHE_CLEAN(hseBuf, totalLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_SetupImportKeyReq(srvDesc, keyHandle, hseKeyInfo);
    srvDesc->hseSrv.importKeyReq.pKey[2]   = (uint32_t)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.importKeyReq.keyLen[2] = (uint16_t)keyLen;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                 totalLen, heap);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
    return response;
}

uint32_t wc_HSE_ImportAesKey_alloc(wc_HSE_Context_t* hseCtx,
                                   const uint8_t *pKey, uint32_t keyLen,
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
    ret = wc_HSE_ImportAesKey_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                       pKey, keyLen, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ImportAesKey_native_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t *pKey, uint32_t keyLen,
                                       uint16_t keyFlags, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *infoBuf;
    wc_hseKeyInfo_t *hseKeyInfo;
    uint32_t response;
    uint16_t keyBitLen;
    uint32_t keyHandle;
    int      sendRet;
    uint32_t segSizes[1];
    const uint8_t *segSrcs[1];
    uint8_t *segPtrs[1];

    if (hseCtx == NULL || pKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    keyBitLen = wc_HSE_AesKeyBitLen(keyLen);
    if (keyBitLen == 0U || !wc_HSE_CanDma(pKey, keyLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    if (hseCtx->hseKeyCatalog == WC_HSE_KEY_CATALOG_ID_RAM) {
        response = wc_HSE_EraseKey_ex(muInstance, requestedCh, keyHandle, heap);
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            return response;
        }
    }

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1, segSizes, segSrcs, &infoBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    hseKeyInfo = (wc_hseKeyInfo_t*)segPtrs[0];
    XMEMSET(hseKeyInfo, 0, sizeof(wc_hseKeyInfo_t));
    hseKeyInfo->keyFlags  = keyFlags;
    hseKeyInfo->keyBitLen = keyBitLen;
    hseKeyInfo->keyType   = WC_HSE_KEY_TYPE_AES;
    WC_HSE_CACHE_CLEAN(infoBuf, segSizes[0]);
    WC_HSE_CACHE_CLEAN(pKey, keyLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(infoBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    wc_HSE_SetupImportKeyReq(srvDesc, keyHandle, hseKeyInfo);
    srvDesc->hseSrv.importKeyReq.pKey[2]   = (uint32_t)(uintptr_t)pKey;
    srvDesc->hseSrv.importKeyReq.keyLen[2] = (uint16_t)keyLen;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, infoBuf,
                                 segSizes[0], heap);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(infoBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_ImportAesKey_native(wc_HSE_Context_t* hseCtx,
                                    const uint8_t *pKey, uint32_t keyLen,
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
    ret = wc_HSE_ImportAesKey_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                        pKey, keyLen, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_ImportAesKey_ex(wc_HSE_Context_t* hseCtx,
                                uint8_t muInstance, int8_t requestedCh,
                                const uint8_t *pKey, uint32_t keyLen,
                                uint16_t keyFlags, void* heap)
{
    if (hseCtx == NULL || pKey == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pKey, keyLen)) {
        return wc_HSE_ImportAesKey_native_ex(hseCtx, muInstance, requestedCh,
                                             pKey, keyLen, keyFlags, heap);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)muInstance;
    (void)requestedCh;
    (void)keyLen;
    (void)keyFlags;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    return wc_HSE_ImportAesKey_alloc_ex(hseCtx, muInstance, requestedCh,
                                        pKey, keyLen, keyFlags, heap);
#endif
}

uint32_t wc_HSE_ImportAesKey(wc_HSE_Context_t* hseCtx, const uint8_t *pKey,
                             uint32_t keyLen, uint16_t keyFlags)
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
    ret = wc_HSE_ImportAesKey_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                 pKey, keyLen, keyFlags, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  AES Context Helpers
 * ===========================================================================*/

int wc_s32k3_aes_free(Aes* aes)
{
    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->devCtx != NULL) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)aes->devCtx, aes->heap);
        aes->devCtx = NULL;
    }
    return 0;
}

int wc_s32k3_aes_ensure_ctx(Aes* aes)
{
    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->devCtx != NULL) {
        return 0;
    }
    if (aes->idLen == 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (aes->idLen != WC_HSE_ID_MIN_LEN) {
        return BAD_FUNC_ARG;
    }
    return wc_hse_context_init_ext((wc_HSE_Context_t**)&aes->devCtx,
                                   aes->id[WC_HSE_ID_SLOT],
                                   aes->id[WC_HSE_ID_GROUP],
                                   aes->id[WC_HSE_ID_CATALOG],
                                   aes->heap);
}

#if defined(WOLFSSL_S32K3_AES)
/* =============================================================================
 *  AES-CBC / AES-ECB HAL
 * ===========================================================================*/

#define WC_HSE_AES_PATH_DISPATCH 0
#define WC_HSE_AES_PATH_ALLOC    1
#define WC_HSE_AES_PATH_NATIVE   2

static uint32_t wc_HSE_CheckAesArgs(wc_HSE_Context_t* hseCtx, uint8_t mode,
                                    uint8_t cipherDir, const uint8_t *pIV,
                                    const uint8_t *pInput, uint32_t inputLen,
                                    uint8_t *pOutput, uint32_t *pOutputLen)
{
    if (hseCtx == NULL || pInput == NULL || pOutput == NULL ||
        pOutputLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (mode == WC_HSE_CIPHER_BLOCK_MODE_CBC && pIV == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (cipherDir != WC_HSE_CIPHER_DIR_ENCRYPT &&
        cipherDir != WC_HSE_CIPHER_DIR_DECRYPT) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (inputLen == 0U || (inputLen % WC_AES_BLOCK_SIZE) != 0U ||
        *pOutputLen < inputLen) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

static void wc_HSE_FillAesReq(volatile wc_hseSrvDescriptor_t *srvDesc,
                              uint32_t keyHandle, uint8_t mode,
                              uint8_t cipherDir, const uint8_t *pIV,
                              const uint8_t *pInput, uint32_t inputLen,
                              uint8_t *pOutput)
{
    srvDesc->hseSrv.symCipherReq.accessMode = WC_HSE_CIPHER_ACCESS_ONE_PASS;
    srvDesc->hseSrv.symCipherReq.streamId        = 0;
    srvDesc->hseSrv.symCipherReq.cipherAlgo      = WC_HSE_CIPHER_ALGO_AES;
    srvDesc->hseSrv.symCipherReq.cipherBlockMode = mode;
    srvDesc->hseSrv.symCipherReq.cipherDir       = cipherDir;
    srvDesc->hseSrv.symCipherReq.sgtOption       = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.symCipherReq.keyHandle       = keyHandle;
    srvDesc->hseSrv.symCipherReq.pIV             = (uint32_t)(uintptr_t)pIV;
    srvDesc->hseSrv.symCipherReq.inputLength     = inputLen;
    srvDesc->hseSrv.symCipherReq.pInput          = (uint32_t)(uintptr_t)pInput;
    srvDesc->hseSrv.symCipherReq.pOutput         = (uint32_t)(uintptr_t)pOutput;
}

#ifndef WC_HSE_NO_ALLOC
static uint32_t wc_HSE_AesAlloc(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                int8_t requestedCh, uint8_t mode,
                                uint8_t cipherDir, const uint8_t *pIV,
                                const uint8_t *pInput, uint32_t inputLen,
                                uint8_t *pOutput, uint32_t *pOutputLen,
                                void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint8_t *hseIV = NULL;
    uint32_t response;
    uint32_t totalSz;
    int      sendRet;
    uint32_t segSizes[3];
    const uint8_t *segSrcs[3];
    uint8_t *segPtrs[3];

    response = wc_HSE_CheckAesArgs(hseCtx, mode, cipherDir, pIV, pInput,
                                   inputLen, pOutput, pOutputLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    segSizes[0] = (pIV != NULL) ? (uint32_t)WC_AES_BLOCK_SIZE : 0U;
    segSizes[1] = inputLen;
    segSizes[2] = inputLen;
    segSrcs[0]  = pIV;
    segSrcs[1]  = pInput;
    segSrcs[2]  = NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2];

    response = wc_HSE_BufferSetup_ex(3, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (pIV != NULL) {
        hseIV = segPtrs[0];
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SYM_CIPHER, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillAesReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx), mode,
                      cipherDir, hseIV, segPtrs[1], inputLen, segPtrs[2]);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     totalSz, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    XMEMCPY(pOutput, segPtrs[2], inputLen);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    *pOutputLen = inputLen;
    return WC_HSE_SRV_RSP_OK;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int wc_HSE_AesCanZeroCopy(const uint8_t *pIV, const uint8_t *pInput,
                                 uint32_t inputLen, uint8_t *pOutput)
{
    if (!wc_HSE_CanDma(pInput, inputLen) ||
        !wc_HSE_CanDma(pOutput, inputLen)) {
        return 0;
    }
    if (pIV != NULL) {
#ifdef WC_HSE_STRICT_CACHE_ALIGN
        /* 16B IV cannot satisfy 32B cache-line alignment; bounce. */
        return 0;
#else
        if (!wc_HSE_CanDma(pIV, WC_AES_BLOCK_SIZE)) {
            return 0;
        }
#endif
    }
    return 1;
}

static uint32_t wc_HSE_AesNative(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                 int8_t requestedCh, uint8_t mode,
                                 uint8_t cipherDir, const uint8_t *pIV,
                                 const uint8_t *pInput, uint32_t inputLen,
                                 uint8_t *pOutput, uint32_t *pOutputLen,
                                 void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    response = wc_HSE_CheckAesArgs(hseCtx, mode, cipherDir, pIV, pInput,
                                   inputLen, pOutput, pOutputLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (!wc_HSE_AesCanZeroCopy(pIV, pInput, inputLen, pOutput)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SYM_CIPHER, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    wc_HSE_FillAesReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx), mode,
                      cipherDir, pIV, pInput, inputLen, pOutput);

#ifndef WC_HSE_STRICT_CACHE_ALIGN
    if (pIV != NULL) {
        WC_HSE_CACHE_CLEAN(pIV, WC_AES_BLOCK_SIZE);
    }
#endif
    WC_HSE_CACHE_CLEAN(pInput, inputLen);
    WC_HSE_CACHE_CLEAN(pOutput, inputLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                     NULL, 0U, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    *pOutputLen = inputLen;
    return WC_HSE_SRV_RSP_OK;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static uint32_t wc_HSE_AesDispatch(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, uint8_t mode,
                                   uint8_t cipherDir, const uint8_t *pIV,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pOutput, uint32_t *pOutputLen,
                                   void* heap)
{
    uint32_t response;

    response = wc_HSE_CheckAesArgs(hseCtx, mode, cipherDir, pIV, pInput,
                                   inputLen, pOutput, pOutputLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_AesCanZeroCopy(pIV, pInput, inputLen, pOutput)) {
        return wc_HSE_AesNative(hseCtx, muInstance, requestedCh, mode,
                                cipherDir, pIV, pInput, inputLen, pOutput,
                                pOutputLen, heap);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)muInstance;
    (void)requestedCh;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    return wc_HSE_AesAlloc(hseCtx, muInstance, requestedCh, mode, cipherDir,
                           pIV, pInput, inputLen, pOutput, pOutputLen, heap);
#endif
}

static uint32_t wc_HSE_AesDefaultMu(int path, wc_HSE_Context_t* hseCtx,
                                    uint8_t mode, uint8_t cipherDir,
                                    const uint8_t *pIV, const uint8_t *pInput,
                                    uint32_t inputLen, uint8_t *pOutput,
                                    uint32_t *pOutputLen)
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
#ifndef WC_HSE_NO_ALLOC
    if (path == WC_HSE_AES_PATH_ALLOC) {
        ret = wc_HSE_AesAlloc(hseCtx, WC_HSE_MU_DEFAULT, channel, mode,
                              cipherDir, pIV, pInput, inputLen, pOutput,
                              pOutputLen, NULL);
    }
    else
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (path == WC_HSE_AES_PATH_NATIVE) {
        ret = wc_HSE_AesNative(hseCtx, WC_HSE_MU_DEFAULT, channel, mode,
                               cipherDir, pIV, pInput, inputLen, pOutput,
                               pOutputLen, NULL);
    }
    else
#endif
    {
        (void)path;
        ret = wc_HSE_AesDispatch(hseCtx, WC_HSE_MU_DEFAULT, channel, mode,
                                 cipherDir, pIV, pInput, inputLen, pOutput,
                                 pOutputLen, NULL);
    }
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AES_CBC_Encrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance, int8_t requestedCh,
                                         const uint8_t *pIV,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, uint8_t *pOutput,
                                         uint32_t *pOutputLen, void* heap)
{
    return wc_HSE_AesAlloc(hseCtx, muInstance, requestedCh,
                           WC_HSE_CIPHER_BLOCK_MODE_CBC,
                           WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pInput, inputLen,
                           pOutput, pOutputLen, heap);
}

uint32_t wc_HSE_AES_CBC_Decrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance, int8_t requestedCh,
                                         const uint8_t *pIV,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, uint8_t *pOutput,
                                         uint32_t *pOutputLen, void* heap)
{
    return wc_HSE_AesAlloc(hseCtx, muInstance, requestedCh,
                           WC_HSE_CIPHER_BLOCK_MODE_CBC,
                           WC_HSE_CIPHER_DIR_DECRYPT, pIV, pInput, inputLen,
                           pOutput, pOutputLen, heap);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                 int8_t requestedCh, uint8_t cipherDir,
                                 const uint8_t *pInput, uint32_t inputLen,
                                 uint8_t *pOutput, uint32_t *pOutputLen,
                                 void* heap)
{
    return wc_HSE_AesAlloc(hseCtx, muInstance, requestedCh,
                           WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                           pInput, inputLen, pOutput, pOutputLen, heap);
}
#endif

uint32_t wc_HSE_AES_CBC_Encrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t *pIV, const uint8_t *pInput,
                                      uint32_t inputLen, uint8_t *pOutput,
                                      uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_ALLOC, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pInput,
                               inputLen, pOutput, pOutputLen);
}

uint32_t wc_HSE_AES_CBC_Decrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t *pIV, const uint8_t *pInput,
                                      uint32_t inputLen, uint8_t *pOutput,
                                      uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_ALLOC, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, pInput,
                               inputLen, pOutput, pOutputLen);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_alloc(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                              const uint8_t *pInput, uint32_t inputLen,
                              uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_ALLOC, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                               pInput, inputLen, pOutput, pOutputLen);
}
#endif
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AES_CBC_Encrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t *pIV,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          uint32_t *pOutputLen, void* heap)
{
    return wc_HSE_AesNative(hseCtx, muInstance, requestedCh,
                            WC_HSE_CIPHER_BLOCK_MODE_CBC,
                            WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pInput, inputLen,
                            pOutput, pOutputLen, heap);
}

uint32_t wc_HSE_AES_CBC_Decrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t *pIV,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          uint32_t *pOutputLen, void* heap)
{
    return wc_HSE_AesNative(hseCtx, muInstance, requestedCh,
                            WC_HSE_CIPHER_BLOCK_MODE_CBC,
                            WC_HSE_CIPHER_DIR_DECRYPT, pIV, pInput, inputLen,
                            pOutput, pOutputLen, heap);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, uint8_t cipherDir,
                                  const uint8_t *pInput, uint32_t inputLen,
                                  uint8_t *pOutput, uint32_t *pOutputLen,
                                  void* heap)
{
    return wc_HSE_AesNative(hseCtx, muInstance, requestedCh,
                            WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                            pInput, inputLen, pOutput, pOutputLen, heap);
}
#endif

uint32_t wc_HSE_AES_CBC_Encrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t *pIV,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_NATIVE, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pInput,
                               inputLen, pOutput, pOutputLen);
}

uint32_t wc_HSE_AES_CBC_Decrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t *pIV,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_NATIVE, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, pInput,
                               inputLen, pOutput, pOutputLen);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_native(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                               const uint8_t *pInput, uint32_t inputLen,
                               uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_NATIVE, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                               pInput, inputLen, pOutput, pOutputLen);
}
#endif
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AES_CBC_Encrypt_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, const uint8_t *pIV,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pOutput, uint32_t *pOutputLen,
                                   void* heap)
{
    return wc_HSE_AesDispatch(hseCtx, muInstance, requestedCh,
                              WC_HSE_CIPHER_BLOCK_MODE_CBC,
                              WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pInput, inputLen,
                              pOutput, pOutputLen, heap);
}

uint32_t wc_HSE_AES_CBC_Decrypt_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, const uint8_t *pIV,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pOutput, uint32_t *pOutputLen,
                                   void* heap)
{
    return wc_HSE_AesDispatch(hseCtx, muInstance, requestedCh,
                              WC_HSE_CIPHER_BLOCK_MODE_CBC,
                              WC_HSE_CIPHER_DIR_DECRYPT, pIV, pInput, inputLen,
                              pOutput, pOutputLen, heap);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                           int8_t requestedCh, uint8_t cipherDir,
                           const uint8_t *pInput, uint32_t inputLen,
                           uint8_t *pOutput, uint32_t *pOutputLen, void* heap)
{
    return wc_HSE_AesDispatch(hseCtx, muInstance, requestedCh,
                              WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                              pInput, inputLen, pOutput, pOutputLen, heap);
}
#endif

uint32_t wc_HSE_AES_CBC_Encrypt(wc_HSE_Context_t* hseCtx, const uint8_t *pIV,
                                const uint8_t *pInput, uint32_t inputLen,
                                uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_DISPATCH, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pInput,
                               inputLen, pOutput, pOutputLen);
}

uint32_t wc_HSE_AES_CBC_Decrypt(wc_HSE_Context_t* hseCtx, const uint8_t *pIV,
                                const uint8_t *pInput, uint32_t inputLen,
                                uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_DISPATCH, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, pInput,
                               inputLen, pOutput, pOutputLen);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                        const uint8_t *pInput, uint32_t inputLen,
                        uint8_t *pOutput, uint32_t *pOutputLen)
{
    return wc_HSE_AesDefaultMu(WC_HSE_AES_PATH_DISPATCH, hseCtx,
                               WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                               pInput, inputLen, pOutput, pOutputLen);
}
#endif

/* =============================================================================
 *  AES-GCM One-Pass HAL
 * ===========================================================================*/

#ifndef WOLFSSL_MIN_AUTH_TAG_SZ
    #define WOLFSSL_MIN_AUTH_TAG_SZ 12
#endif

static int wc_HSE_IsValidGcmTagLen(uint32_t tagLen)
{
    if (tagLen < (uint32_t)WOLFSSL_MIN_AUTH_TAG_SZ) {
        return 0;
    }
    return (tagLen == 4U || tagLen == 8U ||
            (tagLen >= 12U && tagLen <= 16U));
}

static int wc_HSE_IsValidCipherDir(uint8_t cipherDir)
{
    return (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT ||
            cipherDir == WC_HSE_CIPHER_DIR_DECRYPT);
}

static uint32_t wc_HSE_CheckGcmArgs(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                                    const uint8_t *pIV, uint32_t ivLen,
                                    const uint8_t *pAAD, uint32_t aadLen,
                                    const uint8_t *pInput, uint32_t inputLen,
                                    const uint8_t *pOutput,
                                    const uint8_t *pTagIn, uint8_t *pTagOut,
                                    uint32_t tagLen)
{
    if (hseCtx == NULL || pIV == NULL || ivLen == 0U ||
        (aadLen > 0U && pAAD == NULL) ||
        (inputLen > 0U && (pInput == NULL || pOutput == NULL))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT) {
        if (pTagOut == NULL) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }
    else {
        if (pTagIn == NULL) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }
    if (!wc_HSE_IsValidGcmTagLen(tagLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

#if !defined(WC_HSE_NO_ALLOC) || \
    (defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN))
static void wc_HSE_FillGcmReq(volatile wc_hseSrvDescriptor_t *srvDesc,
                              uint32_t keyHandle, uint8_t cipherDir,
                              const uint8_t *pIV, uint32_t ivLen,
                              const uint8_t *pAAD, uint32_t aadLen,
                              const uint8_t *pInput, uint32_t inputLen,
                              uint8_t *pOutput, const uint8_t *pTag,
                              uint32_t tagLen)
{
    srvDesc->hseSrv.aeadReq.accessMode     = WC_HSE_ACCESS_MODE_ONE_PASS;
    srvDesc->hseSrv.aeadReq.streamId       = 0;
    srvDesc->hseSrv.aeadReq.authCipherMode = WC_HSE_AUTH_CIPHER_MODE_GCM;
    srvDesc->hseSrv.aeadReq.cipherDir      = cipherDir;
    srvDesc->hseSrv.aeadReq.keyHandle      = keyHandle;
    srvDesc->hseSrv.aeadReq.ivLength       = ivLen;
    srvDesc->hseSrv.aeadReq.pIV            = (uint32_t)(uintptr_t)pIV;
    srvDesc->hseSrv.aeadReq.aadLength      = aadLen;
    srvDesc->hseSrv.aeadReq.pAAD =
        (aadLen > 0U) ? (uint32_t)(uintptr_t)pAAD : 0U;
    srvDesc->hseSrv.aeadReq.sgtOption      = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.aeadReq.inputLength    = inputLen;
    srvDesc->hseSrv.aeadReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pInput : 0U;
    srvDesc->hseSrv.aeadReq.pOutput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pOutput : 0U;
    srvDesc->hseSrv.aeadReq.tagLength      = tagLen;
    srvDesc->hseSrv.aeadReq.pTag           = (uint32_t)(uintptr_t)pTag;
}
#endif

#ifndef WC_HSE_NO_ALLOC
static uint32_t wc_HSE_GcmAlloc(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                int8_t requestedCh, uint8_t cipherDir,
                                const uint8_t *pIV, uint32_t ivLen,
                                const uint8_t *pAAD, uint32_t aadLen,
                                const uint8_t *pInput, uint32_t inputLen,
                                uint8_t *pOutput, const uint8_t *pTagIn,
                                uint8_t *pTagOut, uint32_t tagLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    uint32_t totalSz;
    int      sendRet;
    uint32_t segSizes[5];
    const uint8_t *segSrcs[5];
    uint8_t *segPtrs[5];

    response = wc_HSE_CheckGcmArgs(hseCtx, cipherDir, pIV, ivLen, pAAD, aadLen,
                                   pInput, inputLen, pOutput, pTagIn, pTagOut,
                                   tagLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    segSizes[0] = ivLen;
    segSizes[1] = aadLen;
    segSizes[2] = inputLen;
    segSizes[3] = inputLen;
    segSizes[4] = tagLen;
    segSrcs[0]  = pIV;
    segSrcs[1]  = pAAD;
    segSrcs[2]  = pInput;
    segSrcs[3]  = NULL;
    segSrcs[4]  = pTagIn;
    totalSz     = ivLen + aadLen + inputLen + inputLen + tagLen;

    response = wc_HSE_BufferSetup_ex(5, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillGcmReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx), cipherDir,
                      segPtrs[0], ivLen, segPtrs[1], aadLen, segPtrs[2],
                      inputLen, segPtrs[3], segPtrs[4], tagLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     totalSz, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    if (inputLen > 0U) {
        XMEMCPY(pOutput, segPtrs[3], inputLen);
    }
    if (pTagOut != NULL) {
        XMEMCPY(pTagOut, segPtrs[4], tagLen);
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
#ifndef WC_HSE_STRICT_CACHE_ALIGN
static int wc_HSE_GcmCanZeroCopy(const uint8_t *pIV, uint32_t ivLen,
                                 const uint8_t *pAAD, uint32_t aadLen,
                                 const uint8_t *pInput, uint32_t inputLen,
                                 uint8_t *pOutput, const uint8_t *pTag,
                                 uint32_t tagLen)
{
    if (!wc_HSE_CanDma(pIV, ivLen) || !wc_HSE_CanDma(pTag, tagLen)) {
        return 0;
    }
    if (aadLen > 0U && !wc_HSE_CanDma(pAAD, aadLen)) {
        return 0;
    }
    if (inputLen > 0U && (!wc_HSE_CanDma(pInput, inputLen) ||
                          !wc_HSE_CanDma(pOutput, inputLen))) {
        return 0;
    }
    return 1;
}
#endif

static uint32_t wc_HSE_GcmNative(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                 int8_t requestedCh, uint8_t cipherDir,
                                 const uint8_t *pIV, uint32_t ivLen,
                                 const uint8_t *pAAD, uint32_t aadLen,
                                 const uint8_t *pInput, uint32_t inputLen,
                                 uint8_t *pOutput, const uint8_t *pTagIn,
                                 uint8_t *pTagOut, uint32_t tagLen, void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* GCM tag (<= 16B) cannot be safely invalidated in place; bounce. */
    (void)hseCtx;
    (void)muInstance;
    (void)requestedCh;
    (void)cipherDir;
    (void)pIV;
    (void)ivLen;
    (void)pAAD;
    (void)aadLen;
    (void)pInput;
    (void)inputLen;
    (void)pOutput;
    (void)pTagIn;
    (void)pTagOut;
    (void)tagLen;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    const uint8_t *pTag;
    uint32_t response;
    int      sendRet;

    response = wc_HSE_CheckGcmArgs(hseCtx, cipherDir, pIV, ivLen, pAAD, aadLen,
                                   pInput, inputLen, pOutput, pTagIn, pTagOut,
                                   tagLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    pTag = (pTagOut != NULL) ? pTagOut : pTagIn;
    if (!wc_HSE_GcmCanZeroCopy(pIV, ivLen, pAAD, aadLen, pInput, inputLen,
                               pOutput, pTag, tagLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    wc_HSE_FillGcmReq(srvDesc, wc_hse_context_get_keyhandle(hseCtx), cipherDir,
                      pIV, ivLen, pAAD, aadLen, pInput, inputLen, pOutput,
                      pTag, tagLen);

    WC_HSE_CACHE_CLEAN(pIV, ivLen);
    if (aadLen > 0U) {
        WC_HSE_CACHE_CLEAN(pAAD, aadLen);
    }
    if (inputLen > 0U) {
        WC_HSE_CACHE_CLEAN(pInput, inputLen);
        WC_HSE_CACHE_CLEAN(pOutput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(pTag, tagLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                     NULL, 0U, heap);
        }
        else {
            if (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT && inputLen > 0U) {
                WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
                wc_ForceZero(pOutput, inputLen);
                WC_HSE_CACHE_CLEAN(pOutput, inputLen);
            }
            wc_HSE_Cleanup_ex(srvDesc, heap);
        }
        return response;
    }

    if (inputLen > 0U) {
        WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
    }
    if (pTagOut != NULL) {
        WC_HSE_CACHE_INVALIDATE(pTagOut, tagLen);
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return WC_HSE_SRV_RSP_OK;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static uint32_t wc_HSE_GcmDispatch(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, uint8_t cipherDir,
                                   const uint8_t *pIV, uint32_t ivLen,
                                   const uint8_t *pAAD, uint32_t aadLen,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pOutput, const uint8_t *pTagIn,
                                   uint8_t *pTagOut, uint32_t tagLen,
                                   void* heap)
{
    uint32_t response;

    response = wc_HSE_CheckGcmArgs(hseCtx, cipherDir, pIV, ivLen, pAAD, aadLen,
                                   pInput, inputLen, pOutput, pTagIn, pTagOut,
                                   tagLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN)
    if (wc_HSE_GcmCanZeroCopy(pIV, ivLen, pAAD, aadLen, pInput, inputLen,
                              pOutput, (pTagOut != NULL) ? pTagOut : pTagIn,
                              tagLen)) {
        return wc_HSE_GcmNative(hseCtx, muInstance, requestedCh, cipherDir,
                                pIV, ivLen, pAAD, aadLen, pInput, inputLen,
                                pOutput, pTagIn, pTagOut, tagLen, heap);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)muInstance;
    (void)requestedCh;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    return wc_HSE_GcmAlloc(hseCtx, muInstance, requestedCh, cipherDir, pIV,
                           ivLen, pAAD, aadLen, pInput, inputLen, pOutput,
                           pTagIn, pTagOut, tagLen, heap);
#endif
}

static uint32_t wc_HSE_GcmDefaultMu(int path, wc_HSE_Context_t* hseCtx,
                                    uint8_t cipherDir, const uint8_t *pIV,
                                    uint32_t ivLen, const uint8_t *pAAD,
                                    uint32_t aadLen, const uint8_t *pInput,
                                    uint32_t inputLen, uint8_t *pOutput,
                                    const uint8_t *pTagIn, uint8_t *pTagOut,
                                    uint32_t tagLen)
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
#ifndef WC_HSE_NO_ALLOC
    if (path == WC_HSE_AES_PATH_ALLOC) {
        ret = wc_HSE_GcmAlloc(hseCtx, WC_HSE_MU_DEFAULT, channel, cipherDir,
                              pIV, ivLen, pAAD, aadLen, pInput, inputLen,
                              pOutput, pTagIn, pTagOut, tagLen, NULL);
    }
    else
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (path == WC_HSE_AES_PATH_NATIVE) {
        ret = wc_HSE_GcmNative(hseCtx, WC_HSE_MU_DEFAULT, channel, cipherDir,
                               pIV, ivLen, pAAD, aadLen, pInput, inputLen,
                               pOutput, pTagIn, pTagOut, tagLen, NULL);
    }
    else
#endif
    {
        (void)path;
        ret = wc_HSE_GcmDispatch(hseCtx, WC_HSE_MU_DEFAULT, channel, cipherDir,
                                 pIV, ivLen, pAAD, aadLen, pInput, inputLen,
                                 pOutput, pTagIn, pTagOut, tagLen, NULL);
    }
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AES_GCM_Encrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance, int8_t requestedCh,
                                         const uint8_t *pIV, uint32_t ivLen,
                                         const uint8_t *pAAD, uint32_t aadLen,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, uint8_t *pOutput,
                                         uint8_t *pTag, uint32_t tagLen,
                                         void* heap)
{
    return wc_HSE_GcmAlloc(hseCtx, muInstance, requestedCh,
                           WC_HSE_CIPHER_DIR_ENCRYPT, pIV, ivLen, pAAD, aadLen,
                           pInput, inputLen, pOutput, NULL, pTag, tagLen, heap);
}

uint32_t wc_HSE_AES_GCM_Decrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance, int8_t requestedCh,
                                         const uint8_t *pIV, uint32_t ivLen,
                                         const uint8_t *pAAD, uint32_t aadLen,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, uint8_t *pOutput,
                                         const uint8_t *pTag, uint32_t tagLen,
                                         void* heap)
{
    return wc_HSE_GcmAlloc(hseCtx, muInstance, requestedCh,
                           WC_HSE_CIPHER_DIR_DECRYPT, pIV, ivLen, pAAD, aadLen,
                           pInput, inputLen, pOutput, pTag, NULL, tagLen, heap);
}

uint32_t wc_HSE_AES_GCM_Encrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t *pIV, uint32_t ivLen,
                                      const uint8_t *pAAD, uint32_t aadLen,
                                      const uint8_t *pInput, uint32_t inputLen,
                                      uint8_t *pOutput, uint8_t *pTag,
                                      uint32_t tagLen)
{
    return wc_HSE_GcmDefaultMu(WC_HSE_AES_PATH_ALLOC, hseCtx,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, ivLen, pAAD,
                               aadLen, pInput, inputLen, pOutput, NULL, pTag,
                               tagLen);
}

uint32_t wc_HSE_AES_GCM_Decrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t *pIV, uint32_t ivLen,
                                      const uint8_t *pAAD, uint32_t aadLen,
                                      const uint8_t *pInput, uint32_t inputLen,
                                      uint8_t *pOutput, const uint8_t *pTag,
                                      uint32_t tagLen)
{
    return wc_HSE_GcmDefaultMu(WC_HSE_AES_PATH_ALLOC, hseCtx,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, ivLen, pAAD,
                               aadLen, pInput, inputLen, pOutput, pTag, NULL,
                               tagLen);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AES_GCM_Encrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t *pIV, uint32_t ivLen,
                                          const uint8_t *pAAD, uint32_t aadLen,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          uint8_t *pTag, uint32_t tagLen,
                                          void* heap)
{
    return wc_HSE_GcmNative(hseCtx, muInstance, requestedCh,
                            WC_HSE_CIPHER_DIR_ENCRYPT, pIV, ivLen, pAAD, aadLen,
                            pInput, inputLen, pOutput, NULL, pTag, tagLen,
                            heap);
}

uint32_t wc_HSE_AES_GCM_Decrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t *pIV, uint32_t ivLen,
                                          const uint8_t *pAAD, uint32_t aadLen,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          const uint8_t *pTag, uint32_t tagLen,
                                          void* heap)
{
    return wc_HSE_GcmNative(hseCtx, muInstance, requestedCh,
                            WC_HSE_CIPHER_DIR_DECRYPT, pIV, ivLen, pAAD, aadLen,
                            pInput, inputLen, pOutput, pTag, NULL, tagLen,
                            heap);
}

uint32_t wc_HSE_AES_GCM_Encrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t *pIV, uint32_t ivLen,
                                       const uint8_t *pAAD, uint32_t aadLen,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pOutput, uint8_t *pTag,
                                       uint32_t tagLen)
{
    return wc_HSE_GcmDefaultMu(WC_HSE_AES_PATH_NATIVE, hseCtx,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, ivLen, pAAD,
                               aadLen, pInput, inputLen, pOutput, NULL, pTag,
                               tagLen);
}

uint32_t wc_HSE_AES_GCM_Decrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t *pIV, uint32_t ivLen,
                                       const uint8_t *pAAD, uint32_t aadLen,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pOutput, const uint8_t *pTag,
                                       uint32_t tagLen)
{
    return wc_HSE_GcmDefaultMu(WC_HSE_AES_PATH_NATIVE, hseCtx,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, ivLen, pAAD,
                               aadLen, pInput, inputLen, pOutput, pTag, NULL,
                               tagLen);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AES_GCM_Encrypt_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, const uint8_t *pIV,
                                   uint32_t ivLen, const uint8_t *pAAD,
                                   uint32_t aadLen, const uint8_t *pInput,
                                   uint32_t inputLen, uint8_t *pOutput,
                                   uint8_t *pTag, uint32_t tagLen, void* heap)
{
    return wc_HSE_GcmDispatch(hseCtx, muInstance, requestedCh,
                              WC_HSE_CIPHER_DIR_ENCRYPT, pIV, ivLen, pAAD,
                              aadLen, pInput, inputLen, pOutput, NULL, pTag,
                              tagLen, heap);
}

uint32_t wc_HSE_AES_GCM_Decrypt_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, const uint8_t *pIV,
                                   uint32_t ivLen, const uint8_t *pAAD,
                                   uint32_t aadLen, const uint8_t *pInput,
                                   uint32_t inputLen, uint8_t *pOutput,
                                   const uint8_t *pTag, uint32_t tagLen,
                                   void* heap)
{
    return wc_HSE_GcmDispatch(hseCtx, muInstance, requestedCh,
                              WC_HSE_CIPHER_DIR_DECRYPT, pIV, ivLen, pAAD,
                              aadLen, pInput, inputLen, pOutput, pTag, NULL,
                              tagLen, heap);
}

uint32_t wc_HSE_AES_GCM_Encrypt(wc_HSE_Context_t* hseCtx, const uint8_t *pIV,
                                uint32_t ivLen, const uint8_t *pAAD,
                                uint32_t aadLen, const uint8_t *pInput,
                                uint32_t inputLen, uint8_t *pOutput,
                                uint8_t *pTag, uint32_t tagLen)
{
    return wc_HSE_GcmDefaultMu(WC_HSE_AES_PATH_DISPATCH, hseCtx,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, ivLen, pAAD,
                               aadLen, pInput, inputLen, pOutput, NULL, pTag,
                               tagLen);
}

uint32_t wc_HSE_AES_GCM_Decrypt(wc_HSE_Context_t* hseCtx, const uint8_t *pIV,
                                uint32_t ivLen, const uint8_t *pAAD,
                                uint32_t aadLen, const uint8_t *pInput,
                                uint32_t inputLen, uint8_t *pOutput,
                                const uint8_t *pTag, uint32_t tagLen)
{
    return wc_HSE_GcmDefaultMu(WC_HSE_AES_PATH_DISPATCH, hseCtx,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, ivLen, pAAD,
                               aadLen, pInput, inputLen, pOutput, pTag, NULL,
                               tagLen);
}

/* =============================================================================
 *  AEAD Streaming HAL (START / UPDATE / FINISH)
 * ===========================================================================*/

/* Per-(MU, streamId) AEAD direction: 0=unset, 1=encrypt, 2=decrypt. */
static uint8_t s_aeadStreamDir[WC_HSE_NUM_MU_INSTANCES][WC_HSE_STREAMS_PER_MU];

static uint8_t wc_HSE_AeadDirCode(uint8_t cipherDir)
{
    return (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT) ? 1U : 2U;
}

static uint32_t wc_HSE_CheckAeadStartArgs(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          uint8_t streamId, uint8_t cipherDir,
                                          const uint8_t *pIV, uint32_t ivLen,
                                          const uint8_t *pAAD, uint32_t aadLen)
{
    if (hseCtx == NULL || muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        streamId >= WC_HSE_STREAMS_PER_MU ||
        !wc_HSE_IsValidCipherDir(cipherDir) || pIV == NULL || ivLen == 0U ||
        (aadLen > 0U && pAAD == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

static uint32_t wc_HSE_CheckAeadUpdateArgs(uint8_t muInstance,
                                           uint8_t streamId,
                                           const uint8_t *pInput,
                                           uint32_t inputLen,
                                           uint8_t *pOutput)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        streamId >= WC_HSE_STREAMS_PER_MU || pInput == NULL ||
        pOutput == NULL || inputLen == 0U ||
        (inputLen % WC_AES_BLOCK_SIZE) != 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

static uint32_t wc_HSE_CheckAeadFinishArgs(uint8_t muInstance,
                                           uint8_t streamId, uint8_t cipherDir,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOutput,
                                           uint8_t *pTag, uint32_t tagLen)
{
    uint8_t started;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        streamId >= WC_HSE_STREAMS_PER_MU || pTag == NULL ||
        !wc_HSE_IsValidCipherDir(cipherDir) ||
        !wc_HSE_IsValidGcmTagLen(tagLen) ||
        (inputLen > 0U && (pInput == NULL || pOutput == NULL))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    started = s_aeadStreamDir[muInstance][streamId];
    if (started != wc_HSE_AeadDirCode(cipherDir)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Start_alloc_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    uint8_t streamId, uint8_t cipherDir,
                                    const uint8_t *pIV, uint32_t ivLen,
                                    const uint8_t *pAAD, uint32_t aadLen,
                                    void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    uint32_t totalSz;
    int      sendRet;
    uint32_t segSizes[2];
    const uint8_t *segSrcs[2];
    uint8_t *segPtrs[2];

    response = wc_HSE_CheckAeadStartArgs(hseCtx, muInstance, streamId,
                                         cipherDir, pIV, ivLen, pAAD, aadLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    s_aeadStreamDir[muInstance][streamId] = 0U;

    segSizes[0] = ivLen;
    segSizes[1] = aadLen;
    segSrcs[0]  = pIV;
    segSrcs[1]  = pAAD;
    totalSz     = segSizes[0] + segSizes[1];
    response = wc_HSE_BufferSetup_ex(2, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode     = WC_HSE_ACCESS_MODE_START;
    srvDesc->hseSrv.aeadReq.streamId       = streamId;
    srvDesc->hseSrv.aeadReq.authCipherMode = WC_HSE_AUTH_CIPHER_MODE_GCM;
    srvDesc->hseSrv.aeadReq.cipherDir      = cipherDir;
    srvDesc->hseSrv.aeadReq.keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.aeadReq.ivLength       = ivLen;
    srvDesc->hseSrv.aeadReq.pIV            = (uint32_t)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.aeadReq.aadLength      = aadLen;
    srvDesc->hseSrv.aeadReq.pAAD =
        (aadLen > 0U) ? (uint32_t)(uintptr_t)segPtrs[1] : 0U;
    srvDesc->hseSrv.aeadReq.sgtOption      = WC_HSE_SGT_OPTION_NONE;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        s_aeadStreamDir[muInstance][streamId] = 0U;
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                 totalSz, heap);
        return response;
    }

    s_aeadStreamDir[muInstance][streamId] =
        (sendRet == 0) ? wc_HSE_AeadDirCode(cipherDir) : 0U;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return response;
}

uint32_t wc_HSE_AEAD_Start_alloc(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                 uint8_t cipherDir, const uint8_t *pIV,
                                 uint32_t ivLen, const uint8_t *pAAD,
                                 uint32_t aadLen)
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
    ret = wc_HSE_AEAD_Start_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                     streamId, cipherDir, pIV, ivLen, pAAD,
                                     aadLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Start_native_ex(wc_HSE_Context_t* hseCtx,
                                     uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, uint8_t cipherDir,
                                     const uint8_t *pIV, uint32_t ivLen,
                                     const uint8_t *pAAD, uint32_t aadLen,
                                     void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    response = wc_HSE_CheckAeadStartArgs(hseCtx, muInstance, streamId,
                                         cipherDir, pIV, ivLen, pAAD, aadLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    s_aeadStreamDir[muInstance][streamId] = 0U;
    if (!wc_HSE_CanDma(pIV, ivLen) ||
        (aadLen > 0U && !wc_HSE_CanDma(pAAD, aadLen))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode     = WC_HSE_ACCESS_MODE_START;
    srvDesc->hseSrv.aeadReq.streamId       = streamId;
    srvDesc->hseSrv.aeadReq.authCipherMode = WC_HSE_AUTH_CIPHER_MODE_GCM;
    srvDesc->hseSrv.aeadReq.cipherDir      = cipherDir;
    srvDesc->hseSrv.aeadReq.keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.aeadReq.ivLength       = ivLen;
    srvDesc->hseSrv.aeadReq.pIV            = (uint32_t)(uintptr_t)pIV;
    srvDesc->hseSrv.aeadReq.aadLength      = aadLen;
    srvDesc->hseSrv.aeadReq.pAAD =
        (aadLen > 0U) ? (uint32_t)(uintptr_t)pAAD : 0U;
    srvDesc->hseSrv.aeadReq.sgtOption      = WC_HSE_SGT_OPTION_NONE;

    WC_HSE_CACHE_CLEAN(pIV, ivLen);
    if (aadLen > 0U) {
        WC_HSE_CACHE_CLEAN(pAAD, aadLen);
    }

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        s_aeadStreamDir[muInstance][streamId] = 0U;
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                 NULL, 0U, heap);
        return response;
    }

    s_aeadStreamDir[muInstance][streamId] =
        (sendRet == 0) ? wc_HSE_AeadDirCode(cipherDir) : 0U;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return response;
}

uint32_t wc_HSE_AEAD_Start_native(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                  uint8_t cipherDir, const uint8_t *pIV,
                                  uint32_t ivLen, const uint8_t *pAAD,
                                  uint32_t aadLen)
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
    ret = wc_HSE_AEAD_Start_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                      streamId, cipherDir, pIV, ivLen, pAAD,
                                      aadLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Start_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                              int8_t requestedCh, uint8_t streamId,
                              uint8_t cipherDir, const uint8_t *pIV,
                              uint32_t ivLen, const uint8_t *pAAD,
                              uint32_t aadLen, void* heap)
{
    uint32_t response;

    response = wc_HSE_CheckAeadStartArgs(hseCtx, muInstance, streamId,
                                         cipherDir, pIV, ivLen, pAAD, aadLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    s_aeadStreamDir[muInstance][streamId] = 0U;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pIV, ivLen) &&
        (aadLen == 0U || wc_HSE_CanDma(pAAD, aadLen))) {
        return wc_HSE_AEAD_Start_native_ex(hseCtx, muInstance, requestedCh,
                                           streamId, cipherDir, pIV, ivLen,
                                           pAAD, aadLen, heap);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)cipherDir;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    return wc_HSE_AEAD_Start_alloc_ex(hseCtx, muInstance, requestedCh, streamId,
                                      cipherDir, pIV, ivLen, pAAD, aadLen,
                                      heap);
#endif
}

uint32_t wc_HSE_AEAD_Start(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                           uint8_t cipherDir, const uint8_t *pIV,
                           uint32_t ivLen, const uint8_t *pAAD, uint32_t aadLen)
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
    ret = wc_HSE_AEAD_Start_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, streamId,
                               cipherDir, pIV, ivLen, pAAD, aadLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Update_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t *pInput,
                                     uint32_t inputLen, uint8_t *pOutput,
                                     void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    uint32_t totalSz;
    int      sendRet;
    uint32_t segSizes[2];
    const uint8_t *segSrcs[2];
    uint8_t *segPtrs[2];

    response = wc_HSE_CheckAeadUpdateArgs(muInstance, streamId, pInput,
                                          inputLen, pOutput);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    segSizes[0] = inputLen;
    segSizes[1] = inputLen;
    segSrcs[0]  = pInput;
    segSrcs[1]  = NULL;
    totalSz     = inputLen * 2U;
    response = wc_HSE_BufferSetup_ex(2, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
    srvDesc->hseSrv.aeadReq.streamId    = streamId;
    srvDesc->hseSrv.aeadReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.aeadReq.inputLength = inputLen;
    srvDesc->hseSrv.aeadReq.pInput      = (uint32_t)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.aeadReq.pOutput     = (uint32_t)(uintptr_t)segPtrs[1];

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     totalSz, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    XMEMCPY(pOutput, segPtrs[1], inputLen);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_AEAD_Update_alloc(uint8_t streamId, const uint8_t *pInput,
                                  uint32_t inputLen, uint8_t *pOutput)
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
    ret = wc_HSE_AEAD_Update_alloc_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                      pInput, inputLen, pOutput, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Update_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t *pInput,
                                      uint32_t inputLen, uint8_t *pOutput,
                                      void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    response = wc_HSE_CheckAeadUpdateArgs(muInstance, streamId, pInput,
                                          inputLen, pOutput);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (!wc_HSE_CanDma(pInput, inputLen) ||
        !wc_HSE_CanDma(pOutput, inputLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
    srvDesc->hseSrv.aeadReq.streamId    = streamId;
    srvDesc->hseSrv.aeadReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.aeadReq.inputLength = inputLen;
    srvDesc->hseSrv.aeadReq.pInput      = (uint32_t)(uintptr_t)pInput;
    srvDesc->hseSrv.aeadReq.pOutput     = (uint32_t)(uintptr_t)pOutput;

    WC_HSE_CACHE_CLEAN(pInput, inputLen);
    WC_HSE_CACHE_CLEAN(pOutput, inputLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                     NULL, 0U, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_AEAD_Update_native(uint8_t streamId, const uint8_t *pInput,
                                   uint32_t inputLen, uint8_t *pOutput)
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
    ret = wc_HSE_AEAD_Update_native_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                       pInput, inputLen, pOutput, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Update_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t *pInput,
                               uint32_t inputLen, uint8_t *pOutput, void* heap)
{
    uint32_t response;

    response = wc_HSE_CheckAeadUpdateArgs(muInstance, streamId, pInput,
                                          inputLen, pOutput);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pInput, inputLen) && wc_HSE_CanDma(pOutput, inputLen)) {
        return wc_HSE_AEAD_Update_native_ex(muInstance, requestedCh, streamId,
                                            pInput, inputLen, pOutput, heap);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    return wc_HSE_AEAD_Update_alloc_ex(muInstance, requestedCh, streamId,
                                       pInput, inputLen, pOutput, heap);
#endif
}

uint32_t wc_HSE_AEAD_Update(uint8_t streamId, const uint8_t *pInput,
                            uint32_t inputLen, uint8_t *pOutput)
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
    ret = wc_HSE_AEAD_Update_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                pInput, inputLen, pOutput, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Finish_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, uint8_t cipherDir,
                                     const uint8_t *pInput, uint32_t inputLen,
                                     uint8_t *pOutput, uint8_t *pTag,
                                     uint32_t tagLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    uint32_t totalSz;
    int      sendRet;
    uint32_t segSizes[3];
    const uint8_t *segSrcs[3];
    uint8_t *segPtrs[3];

    response = wc_HSE_CheckAeadFinishArgs(muInstance, streamId, cipherDir,
                                          pInput, inputLen, pOutput, pTag,
                                          tagLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    segSizes[0] = inputLen;
    segSizes[1] = inputLen;
    segSizes[2] = tagLen;
    segSrcs[0]  = (inputLen > 0U) ? pInput : NULL;
    segSrcs[1]  = NULL;
    segSrcs[2]  = (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT) ? pTag : NULL;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2];

    response = wc_HSE_BufferSetup_ex(3, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode  = WC_HSE_ACCESS_MODE_FINISH;
    srvDesc->hseSrv.aeadReq.streamId    = streamId;
    srvDesc->hseSrv.aeadReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.aeadReq.inputLength = inputLen;
    srvDesc->hseSrv.aeadReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)segPtrs[0] : 0U;
    srvDesc->hseSrv.aeadReq.pOutput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)segPtrs[1] : 0U;
    srvDesc->hseSrv.aeadReq.tagLength   = tagLen;
    srvDesc->hseSrv.aeadReq.pTag        = (uint32_t)(uintptr_t)segPtrs[2];

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    s_aeadStreamDir[muInstance][streamId] = 0U;
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     totalSz, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
    if (inputLen > 0U) {
        XMEMCPY(pOutput, segPtrs[1], inputLen);
    }
    if (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT) {
        XMEMCPY(pTag, segPtrs[2], tagLen);
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_AEAD_Finish_alloc(uint8_t streamId, uint8_t cipherDir,
                                  const uint8_t *pInput, uint32_t inputLen,
                                  uint8_t *pOutput, uint8_t *pTag,
                                  uint32_t tagLen)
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
    ret = wc_HSE_AEAD_Finish_alloc_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                      cipherDir, pInput, inputLen, pOutput,
                                      pTag, tagLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Finish_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, uint8_t cipherDir,
                                      const uint8_t *pInput, uint32_t inputLen,
                                      uint8_t *pOutput, uint8_t *pTag,
                                      uint32_t tagLen, void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* GCM tag (<= 16B) cannot be safely invalidated in place; bounce. */
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)cipherDir;
    (void)pInput;
    (void)inputLen;
    (void)pOutput;
    (void)pTag;
    (void)tagLen;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    response = wc_HSE_CheckAeadFinishArgs(muInstance, streamId, cipherDir,
                                          pInput, inputLen, pOutput, pTag,
                                          tagLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (!wc_HSE_CanDma(pTag, tagLen) ||
        (inputLen > 0U && (!wc_HSE_CanDma(pInput, inputLen) ||
                           !wc_HSE_CanDma(pOutput, inputLen)))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_AEAD, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.aeadReq.accessMode  = WC_HSE_ACCESS_MODE_FINISH;
    srvDesc->hseSrv.aeadReq.streamId    = streamId;
    srvDesc->hseSrv.aeadReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.aeadReq.inputLength = inputLen;
    srvDesc->hseSrv.aeadReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pInput : 0U;
    srvDesc->hseSrv.aeadReq.pOutput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pOutput : 0U;
    srvDesc->hseSrv.aeadReq.tagLength   = tagLen;
    srvDesc->hseSrv.aeadReq.pTag        = (uint32_t)(uintptr_t)pTag;

    if (inputLen > 0U) {
        WC_HSE_CACHE_CLEAN(pInput, inputLen);
        WC_HSE_CACHE_CLEAN(pOutput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(pTag, tagLen);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    s_aeadStreamDir[muInstance][streamId] = 0U;
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                     NULL, 0U, heap);
        }
        else {
            if (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT && inputLen > 0U) {
                WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
                wc_ForceZero(pOutput, inputLen);
                WC_HSE_CACHE_CLEAN(pOutput, inputLen);
            }
            wc_HSE_Cleanup_ex(srvDesc, heap);
        }
        return response;
    }

    if (inputLen > 0U) {
        WC_HSE_CACHE_INVALIDATE(pOutput, inputLen);
    }
    if (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT) {
        WC_HSE_CACHE_INVALIDATE(pTag, tagLen);
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return WC_HSE_SRV_RSP_OK;
#endif
}

uint32_t wc_HSE_AEAD_Finish_native(uint8_t streamId, uint8_t cipherDir,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pOutput, uint8_t *pTag,
                                   uint32_t tagLen)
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
    ret = wc_HSE_AEAD_Finish_native_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                       cipherDir, pInput, inputLen, pOutput,
                                       pTag, tagLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Finish_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, uint8_t cipherDir,
                               const uint8_t *pInput, uint32_t inputLen,
                               uint8_t *pOutput, uint8_t *pTag,
                               uint32_t tagLen, void* heap)
{
    uint32_t response;

    response = wc_HSE_CheckAeadFinishArgs(muInstance, streamId, cipherDir,
                                          pInput, inputLen, pOutput, pTag,
                                          tagLen);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN)
    if (wc_HSE_CanDma(pTag, tagLen) &&
        (inputLen == 0U || (wc_HSE_CanDma(pInput, inputLen) &&
                            wc_HSE_CanDma(pOutput, inputLen)))) {
        return wc_HSE_AEAD_Finish_native_ex(muInstance, requestedCh, streamId,
                                            cipherDir, pInput, inputLen,
                                            pOutput, pTag, tagLen, heap);
    }
#endif
#ifdef WC_HSE_NO_ALLOC
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)cipherDir;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    return wc_HSE_AEAD_Finish_alloc_ex(muInstance, requestedCh, streamId,
                                       cipherDir, pInput, inputLen, pOutput,
                                       pTag, tagLen, heap);
#endif
}

uint32_t wc_HSE_AEAD_Finish(uint8_t streamId, uint8_t cipherDir,
                            const uint8_t *pInput, uint32_t inputLen,
                            uint8_t *pOutput, uint8_t *pTag, uint32_t tagLen)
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
    ret = wc_HSE_AEAD_Finish_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                cipherDir, pInput, inputLen, pOutput, pTag,
                                tagLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  wolfCrypt AES CryptoCB & SetKey Handlers
 * ===========================================================================*/

static int wc_HSE_MapAesError(uint32_t rsp)
{
    if (rsp == WC_HSE_SRV_RSP_VERIFY_FAILED) {
        return AES_GCM_AUTH_E;
    }
    return (rsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
}

static int wc_s32k3_aes_check_id(const Aes* aes)
{
    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }
    if (aes->idLen == 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (aes->idLen != WC_HSE_ID_MIN_LEN) {
        return BAD_FUNC_ARG;
    }
    return 0;
}

static int wc_s32k3_aes_check_elig(const Aes* aes, word32 sz, int blockSized)
{
    if (aes->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (aes->devCtx == NULL ||
        (aes->keylen != AES_128_KEY_SIZE && aes->keylen != AES_256_KEY_SIZE)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (blockSized && (sz % WC_AES_BLOCK_SIZE) != 0U) {
        return BAD_LENGTH_E;
    }
    return 0;
}

#ifdef HAVE_AES_CBC
static int wc_s32k3_aes_cbc_ex(Aes* aes, byte* out, const byte* in, word32 sz,
                               int enc, int8_t channel)
{
    uint32_t outputLen;
    uint32_t rsp;
    word32   offset;
    word32   chunkSize;
    byte     origIv[WC_AES_BLOCK_SIZE];
    byte     chunkLastCt[WC_AES_BLOCK_SIZE];

    XMEMCPY(origIv, aes->reg, WC_AES_BLOCK_SIZE);
    XMEMSET(chunkLastCt, 0, sizeof(chunkLastCt));
    offset = 0;
    while (offset < sz) {
        chunkSize = sz - offset;
        if (chunkSize > WC_HSE_CBC_CHUNK_SIZE) {
            chunkSize = WC_HSE_CBC_CHUNK_SIZE;
        }
        outputLen = chunkSize;
        if (enc) {
            rsp = wc_HSE_AES_CBC_Encrypt_ex((wc_HSE_Context_t*)aes->devCtx,
                                            aes->id[WC_HSE_ID_MU], channel,
                                            (const uint8_t*)aes->reg,
                                            in + offset, chunkSize,
                                            out + offset, &outputLen,
                                            aes->heap);
            if (rsp != WC_HSE_SRV_RSP_OK) {
                if (rsp != WC_HSE_SRV_RSP_TIMEOUT) {
                    XMEMCPY(aes->reg, origIv, WC_AES_BLOCK_SIZE);
                    if (offset > 0U) {
                        wc_ForceZero(out, offset);
                    }
                }
                wc_ForceZero(origIv, sizeof(origIv));
                return wc_HSE_MapAesError(rsp);
            }
            XMEMCPY(aes->reg, out + offset + chunkSize - WC_AES_BLOCK_SIZE,
                    WC_AES_BLOCK_SIZE);
        }
        else {
            /* Save last ciphertext block before decrypt (in-place safe). */
            XMEMCPY(chunkLastCt, in + offset + chunkSize - WC_AES_BLOCK_SIZE,
                    WC_AES_BLOCK_SIZE);
            rsp = wc_HSE_AES_CBC_Decrypt_ex((wc_HSE_Context_t*)aes->devCtx,
                                            aes->id[WC_HSE_ID_MU], channel,
                                            (const uint8_t*)aes->reg,
                                            in + offset, chunkSize,
                                            out + offset, &outputLen,
                                            aes->heap);
            if (rsp != WC_HSE_SRV_RSP_OK) {
                if (rsp != WC_HSE_SRV_RSP_TIMEOUT) {
                    XMEMCPY(aes->reg, origIv, WC_AES_BLOCK_SIZE);
                    if (offset > 0U) {
                        wc_ForceZero(out, offset);
                    }
                }
                wc_ForceZero(origIv, sizeof(origIv));
                wc_ForceZero(chunkLastCt, sizeof(chunkLastCt));
                return wc_HSE_MapAesError(rsp);
            }
            XMEMCPY(aes->reg, chunkLastCt, WC_AES_BLOCK_SIZE);
        }
        offset += chunkSize;
    }
    wc_ForceZero(origIv, sizeof(origIv));
    wc_ForceZero(chunkLastCt, sizeof(chunkLastCt));
    return 0;
}
#endif /* HAVE_AES_CBC */

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
static int wc_s32k3_aes_ecb_ex(Aes* aes, byte* out, const byte* in, word32 sz,
                               int enc, int8_t channel)
{
    uint32_t outLen;
    uint32_t rsp;
    uint8_t  dir;
    word32   offset;
    word32   chunkSize;

    dir = enc ? WC_HSE_CIPHER_DIR_ENCRYPT : WC_HSE_CIPHER_DIR_DECRYPT;

    offset = 0;
    while (offset < sz) {
        chunkSize = sz - offset;
        if (chunkSize > WC_HSE_ECB_CHUNK_SIZE) {
            chunkSize = WC_HSE_ECB_CHUNK_SIZE;
        }
        outLen = chunkSize;
        rsp = wc_HSE_AES_ECB_ex((wc_HSE_Context_t*)aes->devCtx,
                                aes->id[WC_HSE_ID_MU], channel, dir,
                                in + offset, chunkSize, out + offset, &outLen,
                                aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            return wc_HSE_MapAesError(rsp);
        }
        offset += chunkSize;
    }
    return 0;
}
#endif /* HAVE_AES_ECB || WOLFSSL_AES_DIRECT */

#ifdef HAVE_AESGCM
static int wc_s32k3_gcm_fail(int enc, byte* out, word32 sz, word32 done,
                             uint32_t rsp)
{
    if (!enc && out != NULL) {
        word32 wipeSz = (rsp == WC_HSE_SRV_RSP_TIMEOUT) ? done : sz;
        if (wipeSz > 0U) {
            wc_ForceZero(out, wipeSz);
        }
    }
    return wc_HSE_MapAesError(rsp);
}

static int wc_s32k3_aes_gcm_ex(Aes* aes, byte* out, const byte* in, word32 sz,
                               const byte* iv, word32 ivSz, byte* authTag,
                               word32 authTagSz, const byte* authIn,
                               word32 authInSz, int enc, int8_t channel,
                               int8_t streamId)
{
    uint32_t rsp;
    uint8_t  dir;
    word32   remaining;
    word32   offset;

    dir = enc ? WC_HSE_CIPHER_DIR_ENCRYPT : WC_HSE_CIPHER_DIR_DECRYPT;
    rsp = wc_HSE_AEAD_Start_ex((wc_HSE_Context_t*)aes->devCtx,
                               aes->id[WC_HSE_ID_MU], channel,
                               (uint8_t)streamId, dir, iv, ivSz,
                               authIn, authInSz, aes->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapAesError(rsp);
    }

    remaining = sz;
    offset    = 0;
    while (remaining > WC_HSE_AEAD_CHUNK_SIZE) {
        rsp = wc_HSE_AEAD_Update_ex(aes->id[WC_HSE_ID_MU], channel,
                                    (uint8_t)streamId, in + offset,
                                    WC_HSE_AEAD_CHUNK_SIZE, out + offset,
                                    aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            return wc_s32k3_gcm_fail(enc, out, sz, offset, rsp);
        }
        offset    += WC_HSE_AEAD_CHUNK_SIZE;
        remaining -= WC_HSE_AEAD_CHUNK_SIZE;
    }

    rsp = wc_HSE_AEAD_Finish_ex(aes->id[WC_HSE_ID_MU], channel,
                                (uint8_t)streamId, dir,
                                (remaining > 0U) ? (in + offset) : NULL,
                                remaining,
                                (remaining > 0U) ? (out + offset) : NULL,
                                authTag, authTagSz, aes->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_s32k3_gcm_fail(enc, out, sz, offset, rsp);
    }
    return 0;
}
#endif /* HAVE_AESGCM */

static Aes* wc_s32k3_cipher_aes(const wc_CryptoInfo* info)
{
    switch (info->cipher.type) {
#ifdef HAVE_AES_CBC
        case WC_CIPHER_AES_CBC:
            return info->cipher.aescbc.aes;
#endif
#ifdef HAVE_AESGCM
        case WC_CIPHER_AES_GCM:
            return info->cipher.enc ? info->cipher.aesgcm_enc.aes
                                    : info->cipher.aesgcm_dec.aes;
#endif
#ifdef HAVE_AESCCM
        case WC_CIPHER_AES_CCM:
            return info->cipher.enc ? info->cipher.aesccm_enc.aes
                                    : info->cipher.aesccm_dec.aes;
#endif
#ifdef WOLFSSL_AES_COUNTER
        case WC_CIPHER_AES_CTR:
            return info->cipher.aesctr.aes;
#endif
#ifdef WOLFSSL_AES_CFB
        case WC_CIPHER_AES_CFB:
            return info->cipher.aescfb.aes;
#endif
#ifdef WOLFSSL_AES_OFB
        case WC_CIPHER_AES_OFB:
            return info->cipher.aesofb.aes;
#endif
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
        case WC_CIPHER_AES_ECB:
            return info->cipher.aesecb.aes;
#endif
#ifdef HAVE_AES_KEYWRAP
        case WC_CIPHER_AES_KEYWRAP:
            return info->cipher.aeskeywrap.aes;
#endif
        default:
            return NULL;
    }
}

int wc_S32K3_CryptoCb_Aes(wc_CryptoInfo* info)
{
    int    ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    Aes*   aes;
    int8_t channel;
#ifdef HAVE_AESGCM
    int8_t streamId;
#endif

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    aes = wc_s32k3_cipher_aes(info);
    if (aes != NULL) {
        /* Reject malformed non-zero IDs fail-closed across all AES modes. */
        if (aes->idLen != 0U && aes->idLen != WC_HSE_ID_MIN_LEN) {
            return BAD_FUNC_ARG;
        }
        /* Mark skip-import key unset so any SW fallback fails closed. */
        if (aes->idLen == WC_HSE_ID_MIN_LEN &&
            (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT)) {
            aes->keyInstalled = 0;
        }
    }

    switch (info->cipher.type) {
#ifdef HAVE_AES_CBC
        case WC_CIPHER_AES_CBC:
            if (aes == NULL) {
                return BAD_FUNC_ARG;
            }
            if (aes->idLen == 0U) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (info->cipher.aescbc.sz == 0U) {
                return 0;
            }
            if (info->cipher.aescbc.out == NULL ||
                info->cipher.aescbc.in == NULL) {
                return BAD_FUNC_ARG;
            }
            ret = wc_s32k3_aes_check_elig(aes, info->cipher.aescbc.sz, 1);
            if (ret != 0) {
                return ret;
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(aes->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            ret = wc_s32k3_aes_cbc_ex(aes, info->cipher.aescbc.out,
                                      info->cipher.aescbc.in,
                                      info->cipher.aescbc.sz,
                                      info->cipher.enc, channel);
            wc_MU_ReleaseChannel(aes->id[WC_HSE_ID_MU], channel);
            break;
#endif
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
        case WC_CIPHER_AES_ECB:
            if (aes == NULL) {
                return BAD_FUNC_ARG;
            }
            if (aes->idLen == 0U) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (info->cipher.aesecb.sz == 0U) {
                return 0;
            }
            if (info->cipher.aesecb.out == NULL ||
                info->cipher.aesecb.in == NULL) {
                return BAD_FUNC_ARG;
            }
            ret = wc_s32k3_aes_check_elig(aes, info->cipher.aesecb.sz, 1);
            if (ret != 0) {
                return ret;
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(aes->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                return ret;
            }
            ret = wc_s32k3_aes_ecb_ex(aes, info->cipher.aesecb.out,
                                      info->cipher.aesecb.in,
                                      info->cipher.aesecb.sz,
                                      info->cipher.enc, channel);
            wc_MU_ReleaseChannel(aes->id[WC_HSE_ID_MU], channel);
            break;
#endif
#ifdef HAVE_AESGCM
        case WC_CIPHER_AES_GCM:
        {
            byte*       gOut;
            const byte* gIn;
            word32      gSz;
            const byte* gIv;
            word32      gIvSz;
            byte*       gTag;
            word32      gTagSz;
            const byte* gAad;
            word32      gAadSz;

            if (aes == NULL) {
                return BAD_FUNC_ARG;
            }
            if (aes->idLen == 0U) {
                return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            }
            if (info->cipher.enc) {
                gOut   = info->cipher.aesgcm_enc.out;
                gIn    = info->cipher.aesgcm_enc.in;
                gSz    = info->cipher.aesgcm_enc.sz;
                gIv    = info->cipher.aesgcm_enc.iv;
                gIvSz  = info->cipher.aesgcm_enc.ivSz;
                gTag   = info->cipher.aesgcm_enc.authTag;
                gTagSz = info->cipher.aesgcm_enc.authTagSz;
                gAad   = info->cipher.aesgcm_enc.authIn;
                gAadSz = info->cipher.aesgcm_enc.authInSz;
            }
            else {
                gOut   = info->cipher.aesgcm_dec.out;
                gIn    = info->cipher.aesgcm_dec.in;
                gSz    = info->cipher.aesgcm_dec.sz;
                gIv    = info->cipher.aesgcm_dec.iv;
                gIvSz  = info->cipher.aesgcm_dec.ivSz;
                gTag   = (byte*)info->cipher.aesgcm_dec.authTag;
                gTagSz = info->cipher.aesgcm_dec.authTagSz;
                gAad   = info->cipher.aesgcm_dec.authIn;
                gAadSz = info->cipher.aesgcm_dec.authInSz;
            }
            if (gIv == NULL || gIvSz == 0U || gTag == NULL ||
                (gSz > 0U && (gIn == NULL || gOut == NULL)) ||
                (gAadSz > 0U && gAad == NULL)) {
                return BAD_FUNC_ARG;
            }
            ret = wc_s32k3_aes_check_elig(aes, gSz, 0);
            if (ret != 0) {
                return ret;
            }
            /* Bound AAD bounce size; fall back to SW if schedule exists. */
            if (gAadSz > WC_HSE_AEAD_CHUNK_SIZE) {
                if (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) {
                    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
                }
                return BAD_LENGTH_E;
            }
            if (!wc_HSE_IsValidGcmTagLen(gTagSz)) {
                if (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) {
                    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
                }
                return BAD_FUNC_ARG;
            }
            if (wc_HSE_Init() == 0U) {
                return WC_HW_E;
            }
            ret = wc_HSE_AcquireStream(aes->id[WC_HSE_ID_MU], &streamId);
            if (ret != 0) {
                return ret;
            }
            ret = wc_MU_AcquireChannel(aes->id[WC_HSE_ID_MU],
                                       WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                wc_HSE_ReleaseStream(aes->id[WC_HSE_ID_MU], streamId);
                return ret;
            }
            ret = wc_s32k3_aes_gcm_ex(aes, gOut, gIn, gSz, gIv, gIvSz,
                                      gTag, gTagSz, gAad, gAadSz,
                                      info->cipher.enc, channel, streamId);
            wc_MU_ReleaseChannel(aes->id[WC_HSE_ID_MU], channel);
            wc_HSE_ReleaseStream(aes->id[WC_HSE_ID_MU], streamId);
            break;
        }
#endif
        default:
            break;
    }

    return ret;
}

static void wc_s32k3_aes_wipe_sw_state(Aes* aes)
{
    aes->rounds = 0;
    aes->keyInstalled = 0;
    wc_ForceZero(aes->key, sizeof(aes->key));
#ifdef WC_AES_BITSLICED
    wc_ForceZero(aes->bs_key, sizeof(aes->bs_key));
#endif
    wc_ForceZero(aes->devKey, sizeof(aes->devKey));
    wc_ForceZero(aes->tmp, sizeof(aes->tmp));
#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_AES_CTS)
    aes->left = 0;
#endif
#ifdef HAVE_AESGCM
    wc_ForceZero(&aes->gcm, sizeof(aes->gcm));
#endif
#ifdef WOLFSSL_AESGCM_STREAM
#if !defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_AESNI)
    wc_ForceZero(aes->streamData, sizeof(aes->streamData));
#else
    if (aes->streamData != NULL) {
        wc_ForceZero(aes->streamData, aes->streamData_sz);
    }
#endif
    aes->aSz = 0;
    aes->cSz = 0;
    aes->over = 0;
    aes->aOver = 0;
    aes->cOver = 0;
    aes->gcmKeySet = 0;
    aes->nonceSet = 0;
    aes->ctrSet = 0;
#endif
#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_CMAC)) && !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION)
    aes->tagLen = WC_NO_TAG_ASSOCIATION;
#endif
    aes->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
}

int wc_S32K3_AesSetKey_HSE_ex(Aes* aes, const byte* key, word32 keylen,
                              const byte* iv, int8_t channel)
{
    int      ret;
    int      skipImport;
    uint32_t rsp;

    ret = wc_s32k3_aes_check_id(aes);
    if (ret != 0) {
        return ret;
    }
    skipImport = (aes->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0;
    if (!skipImport &&
        (key == NULL ||
         aes->id[WC_HSE_ID_CATALOG] != WC_HSE_KEY_CATALOG_ID_RAM)) {
        return BAD_FUNC_ARG;
    }
    if ((keylen != AES_128_KEY_SIZE && keylen != AES_256_KEY_SIZE) &&
        (skipImport || keylen != AES_192_KEY_SIZE)) {
        return BAD_FUNC_ARG;
    }

    /* Drop any prior SW state before touching HSE or returning fallback. */
    wc_s32k3_aes_wipe_sw_state(aes);
    aes->keylen = 0;

    if (keylen == AES_192_KEY_SIZE) {
        if (aes->devCtx != NULL) {
            wc_HSE_Context_t* ctx = (wc_HSE_Context_t*)aes->devCtx;
            (void)wc_HSE_EraseKey_ex(aes->id[WC_HSE_ID_MU], channel,
                                     wc_hse_context_get_keyhandle(ctx),
                                     aes->heap);
            wc_hse_context_free_ext(ctx, aes->heap);
            aes->devCtx = NULL;
        }
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    ret = wc_s32k3_aes_ensure_ctx(aes);
    if (ret != 0) {
        return ret;
    }

    if (!skipImport) {
        rsp = wc_HSE_ImportAesKey_ex((wc_HSE_Context_t*)aes->devCtx,
                                     aes->id[WC_HSE_ID_MU], channel,
                                     key, keylen, wc_HSE_IdGetFlags(aes->id),
                                     aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            wc_hse_context_free_ext((wc_HSE_Context_t*)aes->devCtx, aes->heap);
            aes->devCtx = NULL;
            return wc_HSE_MapAesError(rsp);
        }
    }

    if (iv != NULL) {
        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
    }
    else {
        wc_ForceZero(aes->reg, WC_AES_BLOCK_SIZE);
    }
    aes->keylen = keylen;
    return 0;
}

int wc_S32K3_AesSetKey_HSE(Aes* aes, const byte* key, word32 keylen,
                           const byte* iv)
{
    int    ret;
    int8_t channel;

    ret = wc_s32k3_aes_check_id(aes);
    if (ret != 0) {
        return ret;
    }
    if (aes->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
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
    ret = wc_S32K3_AesSetKey_HSE_ex(aes, key, keylen, iv, channel);
    wc_MU_ReleaseChannel(aes->id[WC_HSE_ID_MU], channel);
    return ret;
}

#endif /* WOLFSSL_S32K3_AES */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && (AES || CMAC) */
