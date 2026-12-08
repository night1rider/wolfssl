/* hse_hash.c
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

/* NXP S32K3 HSE Hash HAL (Start/Update/Finish/OnePass) and SHA-256 CryptoCB. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_SHA)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#if (WC_HSE_SHA_CHUNK_SIZE) < WC_SHA256_BLOCK_SIZE
    #error "WC_HSE_SHA_CHUNK_SIZE must be at least WC_SHA256_BLOCK_SIZE"
#endif

/* =============================================================================
 *  HSE Hash HAL (Start / Update / Finish / OnePass)
 * ===========================================================================*/

static uint32_t wc_HSE_Hash_Start_impl(uint8_t muInstance, int8_t requestedCh,
                                       uint8_t hashAlgo, uint8_t streamId,
                                       void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    if (streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_HASH, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.hashReq.accessMode  = WC_HSE_HASH_ACCESS_START;
    srvDesc->hseSrv.hashReq.streamId    = streamId;
    srvDesc->hseSrv.hashReq.hashAlgo    = hashAlgo;
    srvDesc->hseSrv.hashReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.hashReq.inputLength = 0;
    srvDesc->hseSrv.hashReq.pInput      = 0;
    srvDesc->hseSrv.hashReq.pHashLength = 0;
    srvDesc->hseSrv.hashReq.pHash       = 0;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                 NULL, 0U, heap);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    return response;
}

uint32_t wc_HSE_Hash_Start_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t hashAlgo, uint8_t streamId,
                                    void* heap)
{
    return wc_HSE_Hash_Start_impl(muInstance, requestedCh, hashAlgo,
                                  streamId, heap);
}

uint32_t wc_HSE_Hash_Start_alloc(uint8_t hashAlgo, uint8_t streamId)
{
    return wc_HSE_Hash_Start(hashAlgo, streamId);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_Start_native_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t hashAlgo, uint8_t streamId,
                                     void* heap)
{
    return wc_HSE_Hash_Start_impl(muInstance, requestedCh, hashAlgo,
                                  streamId, heap);
}

uint32_t wc_HSE_Hash_Start_native(uint8_t hashAlgo, uint8_t streamId)
{
    return wc_HSE_Hash_Start(hashAlgo, streamId);
}
#endif

uint32_t wc_HSE_Hash_Start_ex(uint8_t muInstance, int8_t requestedCh,
                              uint8_t hashAlgo, uint8_t streamId, void* heap)
{
    return wc_HSE_Hash_Start_impl(muInstance, requestedCh, hashAlgo,
                                  streamId, heap);
}

uint32_t wc_HSE_Hash_Start(uint8_t hashAlgo, uint8_t streamId)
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
    ret = wc_HSE_Hash_Start_ex(WC_HSE_MU_DEFAULT, channel,
                               hashAlgo, streamId, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Hash_Update_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t *pInput,
                                     uint32_t inputLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t paddedSize = 0;
    uint32_t response;
    int      sendRet;

    if (pInput == NULL || inputLen == 0U ||
        streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(inputLen, heap, &paddedSize);
    if (hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(hseBuf, pInput, inputLen);
    WC_HSE_CACHE_CLEAN(hseBuf, paddedSize);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_HASH, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, inputLen, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.hashReq.accessMode  = WC_HSE_HASH_ACCESS_UPDATE;
    srvDesc->hseSrv.hashReq.streamId    = streamId;
    srvDesc->hseSrv.hashReq.hashAlgo    = 0;
    srvDesc->hseSrv.hashReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.hashReq.inputLength = inputLen;
    srvDesc->hseSrv.hashReq.pInput      = (uint32_t)(uintptr_t)hseBuf;
    srvDesc->hseSrv.hashReq.pHashLength = 0;
    srvDesc->hseSrv.hashReq.pHash       = 0;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                 inputLen, heap);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, inputLen, heap);
    return response;
}

uint32_t wc_HSE_Hash_Update_alloc(uint8_t streamId, const uint8_t *pInput,
                                  uint32_t inputLen)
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
    ret = wc_HSE_Hash_Update_alloc_ex(WC_HSE_MU_DEFAULT, channel,
                                      streamId, pInput, inputLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_Update_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t *pInput,
                                      uint32_t inputLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    if (pInput == NULL || inputLen == 0U ||
        streamId >= WC_HSE_STREAMS_PER_MU ||
        !wc_HSE_CanDma(pInput, inputLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_HASH, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.hashReq.accessMode  = WC_HSE_HASH_ACCESS_UPDATE;
    srvDesc->hseSrv.hashReq.streamId    = streamId;
    srvDesc->hseSrv.hashReq.hashAlgo    = 0;
    srvDesc->hseSrv.hashReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.hashReq.inputLength = inputLen;
    srvDesc->hseSrv.hashReq.pInput      = (uint32_t)(uintptr_t)pInput;
    srvDesc->hseSrv.hashReq.pHashLength = 0;
    srvDesc->hseSrv.hashReq.pHash       = 0;

    WC_HSE_CACHE_CLEAN(pInput, inputLen);
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                 NULL, 0U, heap);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    return response;
}

uint32_t wc_HSE_Hash_Update_native(uint8_t streamId, const uint8_t *pInput,
                                   uint32_t inputLen)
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
    ret = wc_HSE_Hash_Update_native_ex(WC_HSE_MU_DEFAULT, channel,
                                       streamId, pInput, inputLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Hash_Update_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t *pInput,
                               uint32_t inputLen, void* heap)
{
    if (pInput == NULL || inputLen == 0U ||
        streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pInput, inputLen)) {
        return wc_HSE_Hash_Update_native_ex(muInstance, requestedCh,
                                            streamId, pInput, inputLen, heap);
    }
#endif
    return wc_HSE_Hash_Update_alloc_ex(muInstance, requestedCh,
                                       streamId, pInput, inputLen, heap);
}

uint32_t wc_HSE_Hash_Update(uint8_t streamId, const uint8_t *pInput,
                            uint32_t inputLen)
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
    ret = wc_HSE_Hash_Update_ex(WC_HSE_MU_DEFAULT, channel,
                                streamId, pInput, inputLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* Shared bounce-buffer worker for Finish and OnePass (flat layout in one
 * DMA allocation: [0]=uint32_t hashLen, [4]=64B hashOut, [68]=inputLen). */
#define WC_HSE_HASH_OUT_OFF ((uint32_t)sizeof(uint32_t))
#define WC_HSE_HASH_IN_OFF  (WC_HSE_HASH_OUT_OFF + WC_HSE_HASH_MAX_DIGEST_SIZE)

static uint32_t wc_HSE_Hash_FinalOrOnePass_alloc(
    uint8_t muInstance, int8_t requestedCh, uint8_t accessMode,
    uint8_t hashAlgo, uint8_t streamId, const uint8_t *pInput,
    uint32_t inputLen, uint8_t *pHash, uint32_t *pHashLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t hashLenValue;
    uint32_t outLen;
    uint32_t totalLen;
    uint32_t paddedSize = 0;
    uint32_t response;
    int      sendRet;

    if (pHash == NULL || pHashLen == NULL || *pHashLen == 0U ||
        (inputLen > 0U && pInput == NULL) ||
        inputLen > (0xFFFFFFFFUL - WC_HSE_HASH_IN_OFF) ||
        (accessMode == WC_HSE_HASH_ACCESS_FINISH &&
         streamId >= WC_HSE_STREAMS_PER_MU)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hashLenValue = (*pHashLen > WC_HSE_HASH_MAX_DIGEST_SIZE) ?
                   WC_HSE_HASH_MAX_DIGEST_SIZE : *pHashLen;
    totalLen = WC_HSE_HASH_IN_OFF + inputLen;
    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(totalLen, heap, &paddedSize);
    if (hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *((uint32_t*)(void*)hseBuf) = hashLenValue;
    if (inputLen > 0U) {
        XMEMCPY(hseBuf + WC_HSE_HASH_IN_OFF, pInput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(hseBuf, paddedSize);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_HASH, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.hashReq.accessMode  = accessMode;
    srvDesc->hseSrv.hashReq.streamId    = streamId;
    srvDesc->hseSrv.hashReq.hashAlgo    = hashAlgo;
    srvDesc->hseSrv.hashReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.hashReq.inputLength = inputLen;
    srvDesc->hseSrv.hashReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)(hseBuf + WC_HSE_HASH_IN_OFF)
                        : 0U;
    srvDesc->hseSrv.hashReq.pHashLength = (uint32_t)(uintptr_t)hseBuf;
    srvDesc->hseSrv.hashReq.pHash =
        (uint32_t)(uintptr_t)(hseBuf + WC_HSE_HASH_OUT_OFF);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     totalLen, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, totalLen);
    outLen = *((uint32_t*)(void*)hseBuf);
    if (outLen > hashLenValue) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(pHash, hseBuf + WC_HSE_HASH_OUT_OFF, outLen);
    *pHashLen = outLen;

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
    return response;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int wc_HSE_HashCanZeroCopy(const uint8_t *pInput, uint32_t inputLen,
                                  uint8_t *pHash, uint32_t *pHashLen)
{
    uint32_t hashBytes;

    if (pHash == NULL || pHashLen == NULL || *pHashLen == 0U) {
        return 0;
    }
    hashBytes = *pHashLen;
    if (inputLen > 0U && (pInput == NULL || !wc_HSE_CanDma(pInput, inputLen))) {
        return 0;
    }
    if (!wc_HSE_CanDma(pHash, hashBytes) ||
        !wc_HSE_CanDma(pHashLen, (uint32_t)sizeof(*pHashLen))) {
        return 0;
    }
    return 1;
}

static uint32_t wc_HSE_Hash_FinalOrOnePass_native(
    uint8_t muInstance, int8_t requestedCh, uint8_t accessMode,
    uint8_t hashAlgo, uint8_t streamId, const uint8_t *pInput,
    uint32_t inputLen, uint8_t *pHash, uint32_t *pHashLen, void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* 4-byte *pHashLen cannot be safely cache-invalidated in place; bounce. */
    (void)muInstance;
    (void)requestedCh;
    (void)accessMode;
    (void)hashAlgo;
    (void)streamId;
    (void)pInput;
    (void)inputLen;
    (void)pHash;
    (void)pHashLen;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    uint32_t hashLenSnapshot;
    int      sendRet;

    if ((accessMode == WC_HSE_HASH_ACCESS_FINISH &&
         streamId >= WC_HSE_STREAMS_PER_MU) ||
        !wc_HSE_HashCanZeroCopy(pInput, inputLen, pHash, pHashLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_HASH, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hashLenSnapshot = *pHashLen;
    srvDesc->hseSrv.hashReq.accessMode  = accessMode;
    srvDesc->hseSrv.hashReq.streamId    = streamId;
    srvDesc->hseSrv.hashReq.hashAlgo    = hashAlgo;
    srvDesc->hseSrv.hashReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.hashReq.inputLength = inputLen;
    srvDesc->hseSrv.hashReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pInput : 0U;
    srvDesc->hseSrv.hashReq.pHashLength = (uint32_t)(uintptr_t)pHashLen;
    srvDesc->hseSrv.hashReq.pHash       = (uint32_t)(uintptr_t)pHash;

    if (inputLen > 0U) {
        WC_HSE_CACHE_CLEAN(pInput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(pHashLen, (uint32_t)sizeof(*pHashLen));
    WC_HSE_CACHE_CLEAN(pHash, hashLenSnapshot);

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

    WC_HSE_CACHE_INVALIDATE(pHashLen, (uint32_t)sizeof(*pHashLen));
    WC_HSE_CACHE_INVALIDATE(pHash, hashLenSnapshot);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    if (*pHashLen > hashLenSnapshot) {
        *pHashLen = 0U;
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Hash_Finish_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t *pInput,
                                     uint32_t inputLen, uint8_t *pHash,
                                     uint32_t *pHashLen, void* heap)
{
    return wc_HSE_Hash_FinalOrOnePass_alloc(
        muInstance, requestedCh, WC_HSE_HASH_ACCESS_FINISH, 0, streamId,
        pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_Finish_alloc(uint8_t streamId, const uint8_t *pInput,
                                  uint32_t inputLen, uint8_t *pHash,
                                  uint32_t *pHashLen)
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
    ret = wc_HSE_Hash_Finish_alloc_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                      pInput, inputLen, pHash, pHashLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_Finish_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t *pInput,
                                      uint32_t inputLen, uint8_t *pHash,
                                      uint32_t *pHashLen, void* heap)
{
    return wc_HSE_Hash_FinalOrOnePass_native(
        muInstance, requestedCh, WC_HSE_HASH_ACCESS_FINISH, 0, streamId,
        pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_Finish_native(uint8_t streamId, const uint8_t *pInput,
                                   uint32_t inputLen, uint8_t *pHash,
                                   uint32_t *pHashLen)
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
    ret = wc_HSE_Hash_Finish_native_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                       pInput, inputLen, pHash, pHashLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif

uint32_t wc_HSE_Hash_Finish_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t *pInput,
                               uint32_t inputLen, uint8_t *pHash,
                               uint32_t *pHashLen, void* heap)
{
    if (pHash == NULL || (inputLen > 0U && pInput == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_HashCanZeroCopy(pInput, inputLen, pHash, pHashLen)) {
        return wc_HSE_Hash_Finish_native_ex(muInstance, requestedCh, streamId,
                                            pInput, inputLen, pHash, pHashLen,
                                            heap);
    }
#endif
    return wc_HSE_Hash_Finish_alloc_ex(muInstance, requestedCh, streamId,
                                       pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_Finish(uint8_t streamId, const uint8_t *pInput,
                            uint32_t inputLen, uint8_t *pHash,
                            uint32_t *pHashLen)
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
    ret = wc_HSE_Hash_Finish_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                pInput, inputLen, pHash, pHashLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Hash_OnePass_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t *pInput, uint32_t inputLen,
                                      uint8_t *pHash, uint32_t *pHashLen,
                                      uint8_t hashAlgo, void* heap)
{
    return wc_HSE_Hash_FinalOrOnePass_alloc(
        muInstance, requestedCh, WC_HSE_HASH_ACCESS_ONE_PASS, hashAlgo, 0,
        pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_OnePass_alloc(const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pHash, uint32_t *pHashLen,
                                   uint8_t hashAlgo)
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
    ret = wc_HSE_Hash_OnePass_alloc_ex(WC_HSE_MU_DEFAULT, channel, pInput,
                                       inputLen, pHash, pHashLen, hashAlgo,
                                       NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Hash_OnePass_native_ex(uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pHash, uint32_t *pHashLen,
                                       uint8_t hashAlgo, void* heap)
{
    return wc_HSE_Hash_FinalOrOnePass_native(
        muInstance, requestedCh, WC_HSE_HASH_ACCESS_ONE_PASS, hashAlgo, 0,
        pInput, inputLen, pHash, pHashLen, heap);
}

uint32_t wc_HSE_Hash_OnePass_native(const uint8_t *pInput, uint32_t inputLen,
                                    uint8_t *pHash, uint32_t *pHashLen,
                                    uint8_t hashAlgo)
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
    ret = wc_HSE_Hash_OnePass_native_ex(WC_HSE_MU_DEFAULT, channel, pInput,
                                        inputLen, pHash, pHashLen, hashAlgo,
                                        NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif

uint32_t wc_HSE_Hash_OnePass_ex(uint8_t muInstance, int8_t requestedCh,
                                const uint8_t *pInput, uint32_t inputLen,
                                uint8_t *pHash, uint32_t *pHashLen,
                                uint8_t hashAlgo, void* heap)
{
    if (pHash == NULL || (inputLen > 0U && pInput == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_HashCanZeroCopy(pInput, inputLen, pHash, pHashLen)) {
        return wc_HSE_Hash_OnePass_native_ex(muInstance, requestedCh, pInput,
                                             inputLen, pHash, pHashLen,
                                             hashAlgo, heap);
    }
#endif
    return wc_HSE_Hash_OnePass_alloc_ex(muInstance, requestedCh, pInput,
                                        inputLen, pHash, pHashLen, hashAlgo,
                                        heap);
}

uint32_t wc_HSE_Hash_OnePass(const uint8_t *pInput, uint32_t inputLen,
                             uint8_t *pHash, uint32_t *pHashLen,
                             uint8_t hashAlgo)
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
    ret = wc_HSE_Hash_OnePass_ex(WC_HSE_MU_DEFAULT, channel, pInput, inputLen,
                                 pHash, pHashLen, hashAlgo, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* =============================================================================
 *  wolfCrypt SHA-256 Streaming & CryptoCB Handlers
 * ===========================================================================*/

static int wc_HSE_MapShaError(uint32_t rsp)
{
    return (rsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
}

/* Mark context failed after a full-block update fails init/acquire/HSE so
 * subsequent Update/Final calls fail closed instead of returning partial
 * state. */
static void wc_s32k3_sha256_mark_failed(wc_Sha256* sha256)
{
    if (sha256->devCtx != NULL) {
        ((wc_HSE_Context_t*)sha256->devCtx)->hseContextValid = 0;
    }
    else {
        wc_ForceZero(sha256->buffer, sizeof(sha256->buffer));
        sha256->buffLen = 0U;
    }
}

/* Validate context and buffer sub-block input without touching HSE. Sets
 * *needsHse = 1 when at least one full 64-byte block is ready to flush. */
static int wc_s32k3_sha256_update_buffer(wc_Sha256* sha256,
                                         const unsigned char* data,
                                         unsigned int len,
                                         const unsigned char** outData,
                                         unsigned int* outLen,
                                         int* needsHse)
{
    word32 add;
    word32 blocks;

    *needsHse = 0;
    if (sha256 == NULL || sha256->devId == INVALID_DEVID ||
        (len > 0U && data == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (sha256->buffLen > WC_SHA256_BLOCK_SIZE) {
        return BUFFER_E;
    }
    if (sha256->devCtx != NULL) {
        if (!((wc_HSE_Context_t*)sha256->devCtx)->hseContextValid) {
            return WC_HW_E;
        }
    }
    else if (sha256->hiLen != 0U || sha256->loLen != sha256->buffLen) {
        return WC_HW_E;
    }
    if (len == 0U) {
        return 0;
    }

    sha256->loLen += len;
    if (sha256->loLen < len) {
        sha256->hiLen++;
    }

    if (sha256->buffLen > 0U) {
        add = (len < (WC_SHA256_BLOCK_SIZE - sha256->buffLen)) ?
              len : (WC_SHA256_BLOCK_SIZE - sha256->buffLen);
        XMEMCPY((byte*)sha256->buffer + sha256->buffLen, data, add);
        sha256->buffLen += add;
        data += add;
        len  -= add;
        if (sha256->buffLen < WC_SHA256_BLOCK_SIZE) {
            return 0;
        }
    }

    blocks = (sha256->buffLen / WC_SHA256_BLOCK_SIZE) +
             (len / WC_SHA256_BLOCK_SIZE);
    if (blocks == 0U) {
        XMEMCPY((byte*)sha256->buffer + sha256->buffLen, data, len);
        sha256->buffLen += len;
        return 0;
    }

    *outData  = data;
    *outLen   = len;
    *needsHse = 1;
    return 0;
}

static int wc_s32k3_sha256_update_hse(wc_Sha256* sha256,
                                      const unsigned char* data,
                                      unsigned int len, uint8_t mu,
                                      int8_t channel, int8_t streamId)
{
    uint32_t rsp;
    word32   chunkSize;
    wc_HSE_Context_t* hseCtx;

    if (mu >= WC_HSE_NUM_MU_INSTANCES || streamId < 0 ||
        (uint8_t)streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        wc_s32k3_sha256_mark_failed(sha256);
        return BAD_FUNC_ARG;
    }

    /* Allocate host-side streaming context on first full block; HSE stream
     * slots are pooled per-call and persisted via Export/Import. */
    if (sha256->devCtx == NULL) {
        hseCtx = NULL;
        if (wc_hse_context_init_ext(&hseCtx, 0, 0, 0, sha256->heap) != 0) {
            wc_s32k3_sha256_mark_failed(sha256);
            return MEMORY_E;
        }
        hseCtx->hseInternalContext = (uint8_t*)XMALLOC(
            WC_MAX_STREAMING_CONTEXT_SIZE, sha256->heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (hseCtx->hseInternalContext == NULL) {
            wc_hse_context_free_ext(hseCtx, sha256->heap);
            wc_s32k3_sha256_mark_failed(sha256);
            return MEMORY_E;
        }
        hseCtx->hseInternalContextSize = WC_MAX_STREAMING_CONTEXT_SIZE;
        hseCtx->hseContextValid        = 0;
        sha256->devCtx = (void*)hseCtx;
    }
    else {
        hseCtx = (wc_HSE_Context_t*)sha256->devCtx;
    }

    /* Always bounce CryptoCB buffers through port-owned allocations so a
     * timeout cannot leave HSE DMA targeting freed ctx or caller memory. */
    if (hseCtx->hseContextValid) {
        rsp = wc_HSE_ImportStreamContext_alloc_ex(mu, channel,
                                                  (uint8_t)streamId,
                                                  hseCtx->hseInternalContext,
                                                  sha256->heap);
    }
    else {
        rsp = wc_HSE_Hash_Start_ex(mu, channel, WC_HSE_HASH_ALGO_SHA2_256,
                                   (uint8_t)streamId, sha256->heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        hseCtx->hseContextValid = 0;
        return wc_HSE_MapShaError(rsp);
    }

    if (sha256->buffLen == WC_SHA256_BLOCK_SIZE) {
        rsp = wc_HSE_Hash_Update_alloc_ex(mu, channel, (uint8_t)streamId,
                                          (const byte*)sha256->buffer,
                                          WC_SHA256_BLOCK_SIZE, sha256->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            hseCtx->hseContextValid = 0;
            return wc_HSE_MapShaError(rsp);
        }
        wc_ForceZero(sha256->buffer, sizeof(sha256->buffer));
        sha256->buffLen = 0;
    }

    while (len >= WC_SHA256_BLOCK_SIZE) {
        chunkSize = (len > WC_HSE_SHA_CHUNK_SIZE) ?
                    WC_HSE_SHA_CHUNK_SIZE : len;
        chunkSize = (chunkSize / WC_SHA256_BLOCK_SIZE) * WC_SHA256_BLOCK_SIZE;

        rsp = wc_HSE_Hash_Update_alloc_ex(mu, channel, (uint8_t)streamId,
                                          data, chunkSize, sha256->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            hseCtx->hseContextValid = 0;
            return wc_HSE_MapShaError(rsp);
        }
        data += chunkSize;
        len  -= chunkSize;
    }

    if (len > 0U) {
        XMEMCPY((byte*)sha256->buffer, data, len);
        sha256->buffLen = len;
    }

    /* Bounce port-owned context so a timeout cannot UAF after wc_Sha256Free. */
    rsp = wc_HSE_ExportStreamContext_alloc_ex(mu, channel, (uint8_t)streamId,
                                              hseCtx->hseInternalContext,
                                              sha256->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        hseCtx->hseContextValid = 0;
        return wc_HSE_MapShaError(rsp);
    }

    hseCtx->hseContextValid = 1;
    return 0;
}

int wc_s32k3_sha256_update_ex(wc_Sha256* sha256, const unsigned char* data,
                              unsigned int len, uint8_t mu, int8_t channel,
                              int8_t streamId)
{
    const unsigned char* remData = NULL;
    unsigned int         remLen  = 0U;
    int                  needsHse = 0;
    int                  ret;

    ret = wc_s32k3_sha256_update_buffer(sha256, data, len, &remData, &remLen,
                                        &needsHse);
    if (ret != 0 || !needsHse) {
        return ret;
    }
    return wc_s32k3_sha256_update_hse(sha256, remData, remLen, mu, channel,
                                      streamId);
}

int wc_s32k3_sha256_final_ex(wc_Sha256* sha256, unsigned char* hash,
                             uint8_t mu, int8_t channel, int8_t streamId)
{
    uint32_t hashLen = WC_SHA256_DIGEST_SIZE;
    uint32_t rsp;
    wc_HSE_Context_t* hseCtx = NULL;

    if (sha256 == NULL || sha256->devId == INVALID_DEVID || hash == NULL ||
        mu >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (sha256->buffLen > WC_SHA256_BLOCK_SIZE) {
        return BUFFER_E;
    }

    if (sha256->devCtx != NULL) {
        hseCtx = (wc_HSE_Context_t*)sha256->devCtx;
        if (!hseCtx->hseContextValid) {
            return WC_HW_E;
        }
        if (streamId < 0 ||
            (uint8_t)streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
            return BAD_FUNC_ARG;
        }
        rsp = wc_HSE_ImportStreamContext_alloc_ex(mu, channel,
                                                  (uint8_t)streamId,
                                                  hseCtx->hseInternalContext,
                                                  sha256->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            return wc_HSE_MapShaError(rsp);
        }
        /* Bounce stack &hashLen so a timeout cannot hit popped stack memory. */
        rsp = wc_HSE_Hash_FinalOrOnePass_alloc(mu, channel,
                                               WC_HSE_HASH_ACCESS_FINISH, 0,
                                               (uint8_t)streamId,
                                               (const byte*)sha256->buffer,
                                               sha256->buffLen, hash, &hashLen,
                                               sha256->heap);
    }
    else {
        if (sha256->hiLen != 0U || sha256->loLen != sha256->buffLen) {
            return WC_HW_E;
        }
        /* No prior blocks streamed: single OnePass avoids Start + Finish. */
        rsp = wc_HSE_Hash_FinalOrOnePass_alloc(mu, channel,
                                               WC_HSE_HASH_ACCESS_ONE_PASS,
                                               WC_HSE_HASH_ALGO_SHA2_256, 0,
                                               (const byte*)sha256->buffer,
                                               sha256->buffLen, hash, &hashLen,
                                               sha256->heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapShaError(rsp);
    }
    if (hashLen != WC_SHA256_DIGEST_SIZE) {
        wc_ForceZero(hash, WC_SHA256_DIGEST_SIZE);
        return WC_HW_E;
    }

    if (hseCtx != NULL) {
        wc_hse_context_free_ext(hseCtx, sha256->heap);
        sha256->devCtx = NULL;
    }

    wc_ForceZero(sha256->buffer, sizeof(sha256->buffer));
    sha256->buffLen = 0;
    sha256->loLen   = 0;
    sha256->hiLen   = 0;
    return 0;
}

int wc_s32k3_sha256_copy(wc_Sha256* src, wc_Sha256* dst)
{
    if (src == NULL || dst == NULL) {
        return BAD_FUNC_ARG;
    }
    if (src == dst) {
        return 0;
    }

    if (dst->devId == src->devId) {
        (void)wc_s32k3_sha256_free(dst);
    }
    wc_Sha256Free(dst);
    XMEMCPY(dst, src, sizeof(wc_Sha256));
    dst->devCtx = NULL;
#ifdef WOLFSSL_HASH_FLAGS
    dst->flags |= WC_HASH_FLAG_ISCOPY;
#endif
#ifdef WOLFSSL_HASH_KEEP
    dst->msg = NULL;
#endif
#if defined(WOLFSSL_SMALL_STACK_CACHE) && !defined(WC_SHA2_NO_SMALL_STACK)
    dst->W = (word32*)XMALLOC(WC_SHA256_TSCRATCH_SIZE,
                              dst->heap, DYNAMIC_TYPE_DIGEST);
    if (dst->W == NULL) {
        wc_Sha256Free(dst);
        return MEMORY_E;
    }
#endif

    if (src->devCtx != NULL) {
        wc_HSE_Context_t* srcCtx = (wc_HSE_Context_t*)src->devCtx;
        wc_HSE_Context_t* dstCtx = NULL;

        if (wc_hse_context_init_ext(&dstCtx, 0, 0, 0, dst->heap) != 0) {
            wc_Sha256Free(dst);
            return MEMORY_E;
        }
        dstCtx->hseInternalContext = (uint8_t*)XMALLOC(
            WC_MAX_STREAMING_CONTEXT_SIZE, dst->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (dstCtx->hseInternalContext == NULL) {
            wc_hse_context_free_ext(dstCtx, dst->heap);
            wc_Sha256Free(dst);
            return MEMORY_E;
        }
        dstCtx->hseInternalContextSize = WC_MAX_STREAMING_CONTEXT_SIZE;
        dstCtx->hseStreamWait          = srcCtx->hseStreamWait;
        if (srcCtx->hseContextValid) {
            XMEMCPY(dstCtx->hseInternalContext, srcCtx->hseInternalContext,
                    srcCtx->hseInternalContextSize);
            dstCtx->hseContextValid = 1;
        }
        else {
            XMEMSET(dstCtx->hseInternalContext, 0,
                    WC_MAX_STREAMING_CONTEXT_SIZE);
            dstCtx->hseContextValid = 0;
        }
        dst->devCtx = (void*)dstCtx;
    }

#ifdef WOLFSSL_HASH_KEEP
    if (src->msg != NULL) {
        dst->msg = (byte*)XMALLOC(src->len, dst->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (dst->msg == NULL) {
            (void)wc_s32k3_sha256_free(dst);
            wc_Sha256Free(dst);
            return MEMORY_E;
        }
        XMEMCPY(dst->msg, src->msg, src->len);
    }
#endif
    return 0;
}

int wc_s32k3_sha256_free(wc_Sha256* sha256)
{
    if (sha256 != NULL && sha256->devCtx != NULL) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)sha256->devCtx,
                                sha256->heap);
        sha256->devCtx = NULL;
    }
    return 0;
}

int wc_s32k3_sha256_update(wc_Sha256* sha256, const unsigned char* data,
                           unsigned int len)
{
    const unsigned char* remData = NULL;
    unsigned int         remLen  = 0U;
    int                  needsHse = 0;
    int                  ret;
    int8_t               channel;
    int8_t               streamId;

    ret = wc_s32k3_sha256_update_buffer(sha256, data, len, &remData, &remLen,
                                        &needsHse);
    if (ret != 0 || !needsHse) {
        return ret;
    }
    if (wc_HSE_Init() == 0U) {
        wc_s32k3_sha256_mark_failed(sha256);
        return WC_HW_E;
    }
    ret = wc_HSE_AcquireStream(WC_DEFAULT_SHA_MU, &streamId);
    if (ret != 0) {
        wc_s32k3_sha256_mark_failed(sha256);
        return ret;
    }
    ret = wc_MU_AcquireChannel(WC_DEFAULT_SHA_MU, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        wc_HSE_ReleaseStream(WC_DEFAULT_SHA_MU, streamId);
        wc_s32k3_sha256_mark_failed(sha256);
        return ret;
    }
    ret = wc_s32k3_sha256_update_hse(sha256, remData, remLen,
                                     WC_DEFAULT_SHA_MU, channel, streamId);
    wc_MU_ReleaseChannel(WC_DEFAULT_SHA_MU, channel);
    wc_HSE_ReleaseStream(WC_DEFAULT_SHA_MU, streamId);
    return ret;
}

int wc_s32k3_sha256_final(wc_Sha256* sha256, unsigned char* hash)
{
    int    ret;
    int    needStream;
    int8_t channel;
    int8_t streamId = 0;

    if (sha256 == NULL || sha256->devId == INVALID_DEVID || hash == NULL) {
        return BAD_FUNC_ARG;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HW_E;
    }
    needStream = (sha256->devCtx != NULL);
    if (needStream) {
        ret = wc_HSE_AcquireStream(WC_DEFAULT_SHA_MU, &streamId);
        if (ret != 0) {
            return ret;
        }
    }
    ret = wc_MU_AcquireChannel(WC_DEFAULT_SHA_MU, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        if (needStream) {
            wc_HSE_ReleaseStream(WC_DEFAULT_SHA_MU, streamId);
        }
        return ret;
    }
    ret = wc_s32k3_sha256_final_ex(sha256, hash, WC_DEFAULT_SHA_MU,
                                   channel, streamId);
    wc_MU_ReleaseChannel(WC_DEFAULT_SHA_MU, channel);
    if (needStream) {
        wc_HSE_ReleaseStream(WC_DEFAULT_SHA_MU, streamId);
    }
    return ret;
}

int wc_S32K3_CryptoCb_Sha(wc_CryptoInfo* info)
{
    return wc_S32K3_CryptoCb_ShaPerMU(WC_DEFAULT_SHA_DEVID, info, NULL);
}

int wc_S32K3_CryptoCb_ShaPerMU(int devId, wc_CryptoInfo* info, void* ctx)
{
    int     ret;
    uint8_t mu;
    int8_t  channel;
    int8_t  streamId;
    (void)ctx;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (devId) {
        case WOLFSSL_S32K3_DEVID_SHA_MU0:
            mu = 0;
            break;
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        case WOLFSSL_S32K3_DEVID_SHA_MU1:
            mu = 1;
            break;
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

#ifdef WOLF_CRYPTO_CB_COPY
    if (info->algo_type == WC_ALGO_TYPE_COPY &&
        info->copy.algo == WC_ALGO_TYPE_HASH &&
        info->copy.type == WC_HASH_TYPE_SHA256) {
        return wc_s32k3_sha256_copy((wc_Sha256*)info->copy.src,
                                    (wc_Sha256*)info->copy.dst);
    }
#endif
#ifdef WOLF_CRYPTO_CB_FREE
    if (info->algo_type == WC_ALGO_TYPE_FREE &&
        info->free.algo == WC_ALGO_TYPE_HASH &&
        info->free.type == WC_HASH_TYPE_SHA256) {
        (void)wc_s32k3_sha256_free((wc_Sha256*)info->free.obj);
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
#endif

    if (info->algo_type != WC_ALGO_TYPE_HASH ||
        info->hash.type != WC_HASH_TYPE_SHA256) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->hash.in == NULL &&
        (info->hash.inSz > 0U || info->hash.digest == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (info->hash.in != NULL && info->hash.inSz == 0U &&
        info->hash.digest == NULL) {
        return 0;
    }

    ret = 0;
    if (info->hash.in != NULL && info->hash.inSz > 0U) {
        const unsigned char* remData = NULL;
        unsigned int         remLen  = 0U;
        int                  needsHse = 0;

        ret = wc_s32k3_sha256_update_buffer(info->hash.sha256, info->hash.in,
                                            info->hash.inSz, &remData, &remLen,
                                            &needsHse);
        if (ret != 0) {
            return ret;
        }
        if (needsHse) {
            if (wc_HSE_Init() == 0U) {
                wc_s32k3_sha256_mark_failed(info->hash.sha256);
                return WC_HW_E;
            }
            ret = wc_HSE_AcquireStream(mu, &streamId);
            if (ret != 0) {
                wc_s32k3_sha256_mark_failed(info->hash.sha256);
                return WC_HW_E;
            }
            ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
            if (ret != 0) {
                wc_HSE_ReleaseStream(mu, streamId);
                wc_s32k3_sha256_mark_failed(info->hash.sha256);
                return WC_HW_E;
            }
            ret = wc_s32k3_sha256_update_hse(info->hash.sha256, remData,
                                             remLen, mu, channel, streamId);
            wc_MU_ReleaseChannel(mu, channel);
            wc_HSE_ReleaseStream(mu, streamId);
            if (ret != 0) {
                return ret;
            }
        }
    }
    if (info->hash.digest != NULL) {
        int needStream;

        if (info->hash.sha256 == NULL ||
            info->hash.sha256->devId == INVALID_DEVID) {
            return BAD_FUNC_ARG;
        }
        if (wc_HSE_Init() == 0U) {
            return WC_HW_E;
        }
        needStream = (info->hash.sha256->devCtx != NULL);
        streamId = 0;
        if (needStream) {
            ret = wc_HSE_AcquireStream(mu, &streamId);
            if (ret != 0) {
                return WC_HW_E;
            }
        }
        ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
        if (ret != 0) {
            if (needStream) {
                wc_HSE_ReleaseStream(mu, streamId);
            }
            return WC_HW_E;
        }
        ret = wc_s32k3_sha256_final_ex(info->hash.sha256, info->hash.digest,
                                       mu, channel, streamId);
        wc_MU_ReleaseChannel(mu, channel);
        if (needStream) {
            wc_HSE_ReleaseStream(mu, streamId);
        }
    }
    return ret;
}

int wc_S32K3_RegisterShaDevices(void)
{
    int rc;

    rc = wc_CryptoCb_RegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU0,
                                    wc_S32K3_CryptoCb_ShaPerMU, NULL);
    if (rc != 0) {
        return rc;
    }
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    rc = wc_CryptoCb_RegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU1,
                                    wc_S32K3_CryptoCb_ShaPerMU, NULL);
    if (rc != 0) {
        wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU0);
        return rc;
    }
#endif
    return 0;
}

void wc_S32K3_UnRegisterShaDevices(void)
{
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU0);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_SHA_MU1);
#endif
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_SHA */
