/* hse_cmac.c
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

/* NXP S32K3 HSE CMAC HAL (streaming, one-pass, Fast CMAC) and CryptoCB. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_CMAC)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#if (WC_HSE_CMAC_INPUT_MAX_SIZE) < 16 || \
    ((WC_HSE_CMAC_INPUT_MAX_SIZE) % 16) != 0
    #error "WC_HSE_CMAC_INPUT_MAX_SIZE must be a non-zero multiple of 16"
#endif
#if (WC_HSE_FAST_CMAC_MAX_SIZE) < 1 || (WC_HSE_FAST_CMAC_MAX_SIZE) > 255
    #error "WC_HSE_FAST_CMAC_MAX_SIZE must be between 1 and 255"
#endif
wc_static_assert(WC_HSE_ID_MIN_LEN <= AES_MAX_ID_LEN);

/* =============================================================================
 *  HSE CMAC HAL: Start / Update / Update_Ex / Finish / OnePass / FastCmac
 * ===========================================================================*/

#define WC_HSE_CMAC_PATH_DISPATCH 0
#define WC_HSE_CMAC_PATH_ALLOC    1
#define WC_HSE_CMAC_PATH_NATIVE   2
#define WC_HSE_CMAC_MIN_TAG_SIZE  8U

static int wc_HSE_CmacValidUpdateLen(uint32_t len)
{
    return (len > 0U && len <= WC_HSE_CMAC_INPUT_MAX_SIZE &&
            (len % WC_AES_BLOCK_SIZE) == 0U);
}

static uint32_t wc_HSE_Cmac_Start_impl(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       uint8_t streamId, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    if (hseCtx == NULL || streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.macReq.accessMode = WC_HSE_ACCESS_MODE_START;
    srvDesc->hseSrv.macReq.streamId   = streamId;
    srvDesc->hseSrv.macReq.authDir    = WC_HSE_AUTH_DIR_GENERATE;
    srvDesc->hseSrv.macReq.sgtOption  = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.macReq.macScheme.macAlgo = WC_HSE_MAC_ALGO_CMAC;
    srvDesc->hseSrv.macReq.macScheme.sch.cmac.cipherAlgo =
        WC_HSE_CIPHER_ALGO_AES;
    srvDesc->hseSrv.macReq.keyHandle   = wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.macReq.inputLength = 0U;
    srvDesc->hseSrv.macReq.pInput      = 0U;
    srvDesc->hseSrv.macReq.pTagLength  = 0U;
    srvDesc->hseSrv.macReq.pTag        = 0U;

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

static uint32_t wc_HSE_Cmac_Start_DefaultMu(wc_HSE_Context_t* hseCtx,
                                            uint8_t streamId, uint32_t keyLen)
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
    ret = wc_HSE_Cmac_Start_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                               streamId, keyLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Cmac_Start_alloc_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    uint8_t streamId, uint32_t keyLen,
                                    void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Start_impl(hseCtx, muInstance, requestedCh, streamId,
                                  heap);
}

uint32_t wc_HSE_Cmac_Start_alloc(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                 uint32_t keyLen)
{
    return wc_HSE_Cmac_Start_DefaultMu(hseCtx, streamId, keyLen);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Start_native_ex(wc_HSE_Context_t* hseCtx,
                                     uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, uint32_t keyLen,
                                     void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Start_impl(hseCtx, muInstance, requestedCh, streamId,
                                  heap);
}

uint32_t wc_HSE_Cmac_Start_native(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                  uint32_t keyLen)
{
    return wc_HSE_Cmac_Start_DefaultMu(hseCtx, streamId, keyLen);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_Start_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                              int8_t requestedCh, uint8_t streamId,
                              uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_Cmac_Start_impl(hseCtx, muInstance, requestedCh, streamId,
                                  heap);
}

uint32_t wc_HSE_Cmac_Start(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                           uint32_t keyLen)
{
    return wc_HSE_Cmac_Start_DefaultMu(hseCtx, streamId, keyLen);
}

uint32_t wc_HSE_Cmac_Update_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t *pInput,
                                     uint32_t inputLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    int      sendRet;
    uint32_t segSizes[1];
    const uint8_t *segSrcs[1];
    uint8_t *segPtrs[1];

    if (streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU || pInput == NULL ||
        !wc_HSE_CmacValidUpdateLen(inputLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = inputLen;
    segSrcs[0]  = pInput;
    response = wc_HSE_BufferSetup_ex(1, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, inputLen, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.macReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
    srvDesc->hseSrv.macReq.streamId    = streamId;
    srvDesc->hseSrv.macReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.macReq.inputLength = inputLen;
    srvDesc->hseSrv.macReq.pInput      = (uint32_t)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.macReq.pTagLength  = 0U;
    srvDesc->hseSrv.macReq.pTag        = 0U;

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

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Update_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t *pInput,
                                      uint32_t inputLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    if (streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU || pInput == NULL ||
        !wc_HSE_CmacValidUpdateLen(inputLen) ||
        !wc_HSE_CanDma(pInput, inputLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.macReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
    srvDesc->hseSrv.macReq.streamId    = streamId;
    srvDesc->hseSrv.macReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.macReq.inputLength = inputLen;
    srvDesc->hseSrv.macReq.pInput      = (uint32_t)(uintptr_t)pInput;
    srvDesc->hseSrv.macReq.pTagLength  = 0U;
    srvDesc->hseSrv.macReq.pTag        = 0U;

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
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_Update_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t *pInput,
                               uint32_t inputLen, void* heap)
{
    if (streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU || pInput == NULL ||
        !wc_HSE_CmacValidUpdateLen(inputLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pInput, inputLen)) {
        return wc_HSE_Cmac_Update_native_ex(muInstance, requestedCh, streamId,
                                            pInput, inputLen, heap);
    }
#endif
    return wc_HSE_Cmac_Update_alloc_ex(muInstance, requestedCh, streamId,
                                       pInput, inputLen, heap);
}

static uint32_t wc_HSE_Cmac_Update_DefaultMu(int path, uint8_t streamId,
                                             const uint8_t *pInput,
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
    if (path == WC_HSE_CMAC_PATH_ALLOC) {
        ret = wc_HSE_Cmac_Update_alloc_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                          pInput, inputLen, NULL);
    }
    else
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (path == WC_HSE_CMAC_PATH_NATIVE) {
        ret = wc_HSE_Cmac_Update_native_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                           pInput, inputLen, NULL);
    }
    else
#endif
    {
        (void)path;
        ret = wc_HSE_Cmac_Update_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                    pInput, inputLen, NULL);
    }
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Cmac_Update(uint8_t streamId, const uint8_t *pInput,
                            uint32_t inputLen)
{
    return wc_HSE_Cmac_Update_DefaultMu(WC_HSE_CMAC_PATH_DISPATCH, streamId,
                                        pInput, inputLen);
}

uint32_t wc_HSE_Cmac_Update_alloc(uint8_t streamId, const uint8_t *pInput,
                                  uint32_t inputLen)
{
    return wc_HSE_Cmac_Update_DefaultMu(WC_HSE_CMAC_PATH_ALLOC, streamId,
                                        pInput, inputLen);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Update_native(uint8_t streamId, const uint8_t *pInput,
                                   uint32_t inputLen)
{
    return wc_HSE_Cmac_Update_DefaultMu(WC_HSE_CMAC_PATH_NATIVE, streamId,
                                        pInput, inputLen);
}
#endif

static uint32_t wc_HSE_Cmac_Update_Ex_bounce_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                const uint8_t *pPrefix,
                                                uint32_t prefixLen,
                                                const uint8_t *pInput,
                                                uint32_t inputLen,
                                                uint32_t totalLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    int      sendRet;
    uint32_t segSizes[1];
    const uint8_t *segSrcs[1];
    uint8_t *segPtrs[1];

    segSizes[0] = totalLen;
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (prefixLen > 0U) {
        XMEMCPY(segPtrs[0], pPrefix, prefixLen);
    }
    if (inputLen > 0U) {
        XMEMCPY(segPtrs[0] + prefixLen, pInput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(hseBuf, totalLen);

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.macReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
    srvDesc->hseSrv.macReq.streamId    = streamId;
    srvDesc->hseSrv.macReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.macReq.inputLength = totalLen;
    srvDesc->hseSrv.macReq.pInput      = (uint32_t)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.macReq.pTagLength  = 0U;
    srvDesc->hseSrv.macReq.pTag        = 0U;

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

uint32_t wc_HSE_Cmac_Update_Ex_ex(uint8_t muInstance, int8_t requestedCh,
                                  uint8_t streamId, const uint8_t *pPrefix,
                                  uint32_t prefixLen, const uint8_t *pInput,
                                  uint32_t inputLen, void* heap)
{
    uint32_t totalLen;

    if (streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU ||
        prefixLen > UINT32_MAX - inputLen) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    totalLen = prefixLen + inputLen;
    if (!wc_HSE_CmacValidUpdateLen(totalLen) ||
        (prefixLen > 0U && pPrefix == NULL) ||
        (inputLen > 0U && pInput == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#if defined(HSE_SPT_SGT_OPTION) && defined(WC_HSE_ZERO_COPY_ENABLED)
    /* Scatter-gather zero-copy input when main input is DMA-reachable. */
    if (prefixLen > 0U && inputLen > 0U && wc_HSE_CanDma(pInput, inputLen)) {
        volatile wc_hseSrvDescriptor_t *srvDesc;
        wc_hseScatterList_t *sgl;
        uint8_t *hseBuf;
        uint32_t bufSz;
        uint32_t response;
        uint32_t prefixAddr;
        int      sendRet;
        int      prefixDma = wc_HSE_CanDma(pPrefix, prefixLen);
        uint32_t segSizes[2];
        const uint8_t *segSrcs[2];
        uint8_t *segPtrs[2];

        segSizes[0] = (uint32_t)(2U * sizeof(wc_hseScatterList_t));
        segSizes[1] = prefixDma ? 0U : prefixLen;
        segSrcs[0]  = NULL;
        segSrcs[1]  = prefixDma ? NULL : pPrefix;
        bufSz       = segSizes[0] + segSizes[1];

        response = wc_HSE_BufferSetup_ex(2, segSizes, segSrcs, &hseBuf,
                                         segPtrs, heap);
        if (response != WC_HSE_SRV_RSP_OK) {
            return response;
        }
        sgl = (wc_hseScatterList_t*)segPtrs[0];
        if (prefixDma) {
            WC_HSE_CACHE_CLEAN(pPrefix, prefixLen);
            prefixAddr = (uint32_t)(uintptr_t)pPrefix;
        }
        else {
            prefixAddr = (uint32_t)(uintptr_t)segPtrs[1];
        }

        sgl[0].length = prefixLen;
        sgl[0].pPtr   = prefixAddr;
        sgl[1].length = inputLen | WC_HSE_SGT_FINAL_CHUNK_BIT_MASK;
        sgl[1].pPtr   = (uint32_t)(uintptr_t)pInput;
        WC_HSE_CACHE_CLEAN(pInput, inputLen);
        WC_HSE_CACHE_CLEAN(hseBuf, bufSz);

        srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                              requestedCh, heap);
        if (srvDesc == NULL) {
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, bufSz, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }

        srvDesc->hseSrv.macReq.accessMode  = WC_HSE_ACCESS_MODE_UPDATE;
        srvDesc->hseSrv.macReq.streamId    = streamId;
        srvDesc->hseSrv.macReq.sgtOption   = WC_HSE_SGT_OPTION_INPUT;
        srvDesc->hseSrv.macReq.inputLength = totalLen;
        srvDesc->hseSrv.macReq.pInput      = (uint32_t)(uintptr_t)sgl;
        srvDesc->hseSrv.macReq.pTagLength  = 0U;
        srvDesc->hseSrv.macReq.pTag        = 0U;

        sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                            (wc_hseSrvDescriptor_t*)srvDesc,
                                            &response);
        if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     bufSz, heap);
            return response;
        }

        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, bufSz, heap);
        return response;
    }
#endif /* HSE_SPT_SGT_OPTION && WC_HSE_ZERO_COPY_ENABLED */
    return wc_HSE_Cmac_Update_Ex_bounce_ex(muInstance, requestedCh, streamId,
                                           pPrefix, prefixLen, pInput, inputLen,
                                           totalLen, heap);
}

uint32_t wc_HSE_Cmac_Update_Ex(uint8_t streamId, const uint8_t *pPrefix,
                               uint32_t prefixLen, const uint8_t *pInput,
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
    ret = wc_HSE_Cmac_Update_Ex_ex(WC_HSE_MU_DEFAULT, channel, streamId,
                                   pPrefix, prefixLen, pInput, inputLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* Shared Finish / OnePass CMAC helpers */
static uint32_t wc_HSE_CheckCmacTagArgs(const wc_HSE_Context_t* hseCtx,
                                        int onePass, uint8_t streamId,
                                        const uint8_t *pInput,
                                        uint32_t inputLen, const uint8_t *pTag,
                                        const uint32_t *pTagLen,
                                        uint32_t minTagBytes,
                                        uint32_t *tagLenOut)
{
    uint32_t tagBytes;

    if ((onePass && hseCtx == NULL) ||
        (!onePass && (streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU ||
                      inputLen == 0U)) ||
        pTag == NULL || (inputLen > 0U && pInput == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    tagBytes = (pTagLen != NULL) ? *pTagLen : WC_HSE_CMAC_TAG_SIZE;
    if (tagBytes < minTagBytes || tagBytes > WC_HSE_CMAC_TAG_SIZE) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *tagLenOut = tagBytes;
    return WC_HSE_SRV_RSP_OK;
}

static void wc_HSE_FillCmacFinalOrOnePass(
    volatile wc_hseSrvDescriptor_t *srvDesc, const wc_HSE_Context_t* hseCtx,
    int onePass, uint8_t streamId, const uint8_t *pInput, uint32_t inputLen,
    uint8_t *pTag, uint32_t *pTagLen)
{
    if (onePass) {
        srvDesc->hseSrv.macReq.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
        srvDesc->hseSrv.macReq.streamId   = 0;
        srvDesc->hseSrv.macReq.authDir    = WC_HSE_AUTH_DIR_GENERATE;
        srvDesc->hseSrv.macReq.macScheme.macAlgo = WC_HSE_MAC_ALGO_CMAC;
        srvDesc->hseSrv.macReq.macScheme.sch.cmac.cipherAlgo =
            WC_HSE_CIPHER_ALGO_AES;
        srvDesc->hseSrv.macReq.keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    }
    else {
        srvDesc->hseSrv.macReq.accessMode = WC_HSE_ACCESS_MODE_FINISH;
        srvDesc->hseSrv.macReq.streamId   = streamId;
    }
    srvDesc->hseSrv.macReq.sgtOption   = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.macReq.inputLength = inputLen;
    srvDesc->hseSrv.macReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pInput : 0U;
    srvDesc->hseSrv.macReq.pTagLength  = (uint32_t)(uintptr_t)pTagLen;
    srvDesc->hseSrv.macReq.pTag        = (uint32_t)(uintptr_t)pTag;
}

static uint32_t wc_HSE_CmacFinalOrOnePassAlloc(
    const wc_HSE_Context_t* hseCtx, int onePass, uint8_t muInstance,
    int8_t requestedCh, uint8_t streamId, const uint8_t *pInput,
    uint32_t inputLen, uint8_t *pTag, uint32_t *pTagLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t  *hseBuf;
    uint32_t *hseTagLen;
    uint32_t  tagLenValue;
    uint32_t  totalSz;
    uint32_t  response;
    int       sendRet;
    uint32_t  segSizes[3];
    const uint8_t *segSrcs[3];
    uint8_t  *segPtrs[3];

    response = wc_HSE_CheckCmacTagArgs(hseCtx, onePass, streamId, pInput,
                                       inputLen, pTag, pTagLen,
                                       WC_HSE_CMAC_MIN_TAG_SIZE, &tagLenValue);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    /* Place uint32_t tag length at offset 0 for 4-byte alignment on M7. */
    segSizes[0] = (uint32_t)sizeof(uint32_t);
    segSizes[1] = tagLenValue;
    segSizes[2] = inputLen;
    segSrcs[0]  = (const uint8_t*)&tagLenValue;
    segSrcs[1]  = NULL;
    segSrcs[2]  = pInput;
    totalSz     = segSizes[0] + segSizes[1] + segSizes[2];

    response = wc_HSE_BufferSetup_ex(3, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    hseTagLen = (uint32_t*)segPtrs[0];

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillCmacFinalOrOnePass(srvDesc, hseCtx, onePass, streamId,
                                  segPtrs[2], inputLen, segPtrs[1], hseTagLen);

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
    if (*hseTagLen != tagLenValue) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(pTag, segPtrs[1], tagLenValue);
    if (pTagLen != NULL) {
        *pTagLen = tagLenValue;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
#ifndef WC_HSE_STRICT_CACHE_ALIGN
static int wc_HSE_CmacCanZeroCopyTag(const uint8_t *pInput, uint32_t inputLen,
                                     uint8_t *pTag, uint32_t tagBytes,
                                     uint32_t *pTagLen)
{
    if (inputLen > 0U && !wc_HSE_CanDma(pInput, inputLen)) {
        return 0;
    }
    if (!wc_HSE_CanDma(pTag, tagBytes)) {
        return 0;
    }
    if (!wc_HSE_CanDma(pTagLen, (uint32_t)sizeof(uint32_t))) {
        return 0;
    }
    return 1;
}
#endif

static uint32_t wc_HSE_CmacFinalOrOnePassNative(
    const wc_HSE_Context_t* hseCtx, int onePass, uint8_t muInstance,
    int8_t requestedCh, uint8_t streamId, const uint8_t *pInput,
    uint32_t inputLen, uint8_t *pTag, uint32_t *pTagLen, void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* Tag (<=16B) & *pTagLen (4B) cannot be safely invalidated in place. */
    (void)hseCtx;
    (void)onePass;
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)pInput;
    (void)inputLen;
    (void)pTag;
    (void)pTagLen;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t tagBytes;
    uint32_t response;
    int      sendRet;

    response = wc_HSE_CheckCmacTagArgs(hseCtx, onePass, streamId, pInput,
                                       inputLen, pTag, pTagLen,
                                       WC_HSE_CMAC_MIN_TAG_SIZE, &tagBytes);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if (pTagLen == NULL ||
        !wc_HSE_CmacCanZeroCopyTag(pInput, inputLen, pTag, tagBytes, pTagLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_MAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_FillCmacFinalOrOnePass(srvDesc, hseCtx, onePass, streamId,
                                  pInput, inputLen, pTag, pTagLen);

    if (inputLen > 0U) {
        WC_HSE_CACHE_CLEAN(pInput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(pTag, tagBytes);
    WC_HSE_CACHE_CLEAN(pTagLen, (uint32_t)sizeof(*pTagLen));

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

    WC_HSE_CACHE_INVALIDATE(pTagLen, (uint32_t)sizeof(*pTagLen));
    WC_HSE_CACHE_INVALIDATE(pTag, tagBytes);
    if (*pTagLen != tagBytes) {
        wc_ForceZero(pTag, tagBytes);
        *pTagLen = 0U;
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return WC_HSE_SRV_RSP_OK;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static uint32_t wc_HSE_CmacFinalOrOnePassDispatch(
    const wc_HSE_Context_t* hseCtx, int onePass, uint8_t muInstance,
    int8_t requestedCh, uint8_t streamId, const uint8_t *pInput,
    uint32_t inputLen, uint8_t *pTag, uint32_t *pTagLen, void* heap)
{
    uint32_t tagBytes;
    uint32_t response;

    response = wc_HSE_CheckCmacTagArgs(hseCtx, onePass, streamId, pInput,
                                       inputLen, pTag, pTagLen,
                                       WC_HSE_CMAC_MIN_TAG_SIZE, &tagBytes);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN)
    if (pTagLen != NULL &&
        wc_HSE_CmacCanZeroCopyTag(pInput, inputLen, pTag, tagBytes, pTagLen)) {
        return wc_HSE_CmacFinalOrOnePassNative(hseCtx, onePass, muInstance,
                                               requestedCh, streamId, pInput,
                                               inputLen, pTag, pTagLen, heap);
    }
#endif
    return wc_HSE_CmacFinalOrOnePassAlloc(hseCtx, onePass, muInstance,
                                          requestedCh, streamId, pInput,
                                          inputLen, pTag, pTagLen, heap);
}

static uint32_t wc_HSE_CmacFinalOrOnePassDefaultMu(
    int path, const wc_HSE_Context_t* hseCtx, int onePass, uint8_t streamId,
    const uint8_t *pInput, uint32_t inputLen, uint8_t *pTag, uint32_t *pTagLen)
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
    if (path == WC_HSE_CMAC_PATH_ALLOC) {
        ret = wc_HSE_CmacFinalOrOnePassAlloc(hseCtx, onePass, WC_HSE_MU_DEFAULT,
                                             channel, streamId, pInput,
                                             inputLen, pTag, pTagLen, NULL);
    }
    else
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (path == WC_HSE_CMAC_PATH_NATIVE) {
        ret = wc_HSE_CmacFinalOrOnePassNative(hseCtx, onePass,
                                              WC_HSE_MU_DEFAULT, channel,
                                              streamId, pInput, inputLen, pTag,
                                              pTagLen, NULL);
    }
    else
#endif
    {
        (void)path;
        ret = wc_HSE_CmacFinalOrOnePassDispatch(hseCtx, onePass,
                                                WC_HSE_MU_DEFAULT, channel,
                                                streamId, pInput, inputLen,
                                                pTag, pTagLen, NULL);
    }
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_Cmac_Finish_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t *pInput,
                                     uint32_t inputLen, uint8_t *pTag,
                                     uint32_t *pTagLen, void* heap)
{
    return wc_HSE_CmacFinalOrOnePassAlloc(NULL, 0, muInstance, requestedCh,
                                          streamId, pInput, inputLen, pTag,
                                          pTagLen, heap);
}

uint32_t wc_HSE_Cmac_Finish_alloc(uint8_t streamId, const uint8_t *pInput,
                                  uint32_t inputLen, uint8_t *pTag,
                                  uint32_t *pTagLen)
{
    return wc_HSE_CmacFinalOrOnePassDefaultMu(WC_HSE_CMAC_PATH_ALLOC, NULL, 0,
                                              streamId, pInput, inputLen, pTag,
                                              pTagLen);
}

uint32_t wc_HSE_Cmac_OnePass_alloc_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t *pInput, uint32_t inputLen,
                                      uint8_t *pTag, uint32_t *pTagLen,
                                      uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_CmacFinalOrOnePassAlloc(hseCtx, 1, muInstance, requestedCh,
                                          0U, pInput, inputLen, pTag, pTagLen,
                                          heap);
}

uint32_t wc_HSE_Cmac_OnePass_alloc(wc_HSE_Context_t* hseCtx,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pTag, uint32_t *pTagLen,
                                   uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_CmacFinalOrOnePassDefaultMu(WC_HSE_CMAC_PATH_ALLOC, hseCtx, 1,
                                              0U, pInput, inputLen, pTag,
                                              pTagLen);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_Cmac_Finish_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t *pInput,
                                      uint32_t inputLen, uint8_t *pTag,
                                      uint32_t *pTagLen, void* heap)
{
    return wc_HSE_CmacFinalOrOnePassNative(NULL, 0, muInstance, requestedCh,
                                           streamId, pInput, inputLen, pTag,
                                           pTagLen, heap);
}

uint32_t wc_HSE_Cmac_Finish_native(uint8_t streamId, const uint8_t *pInput,
                                   uint32_t inputLen, uint8_t *pTag,
                                   uint32_t *pTagLen)
{
    return wc_HSE_CmacFinalOrOnePassDefaultMu(WC_HSE_CMAC_PATH_NATIVE, NULL, 0,
                                              streamId, pInput, inputLen, pTag,
                                              pTagLen);
}

uint32_t wc_HSE_Cmac_OnePass_native_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pTag, uint32_t *pTagLen,
                                       uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_CmacFinalOrOnePassNative(hseCtx, 1, muInstance, requestedCh,
                                           0U, pInput, inputLen, pTag, pTagLen,
                                           heap);
}

uint32_t wc_HSE_Cmac_OnePass_native(wc_HSE_Context_t* hseCtx,
                                    const uint8_t *pInput, uint32_t inputLen,
                                    uint8_t *pTag, uint32_t *pTagLen,
                                    uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_CmacFinalOrOnePassDefaultMu(WC_HSE_CMAC_PATH_NATIVE, hseCtx,
                                              1, 0U, pInput, inputLen, pTag,
                                              pTagLen);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_Cmac_Finish_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t *pInput,
                               uint32_t inputLen, uint8_t *pTag,
                               uint32_t *pTagLen, void* heap)
{
    return wc_HSE_CmacFinalOrOnePassDispatch(NULL, 0, muInstance, requestedCh,
                                             streamId, pInput, inputLen, pTag,
                                             pTagLen, heap);
}

uint32_t wc_HSE_Cmac_Finish(uint8_t streamId, const uint8_t *pInput,
                            uint32_t inputLen, uint8_t *pTag,
                            uint32_t *pTagLen)
{
    return wc_HSE_CmacFinalOrOnePassDefaultMu(WC_HSE_CMAC_PATH_DISPATCH, NULL,
                                              0, streamId, pInput, inputLen,
                                              pTag, pTagLen);
}

uint32_t wc_HSE_Cmac_OnePass_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                int8_t requestedCh, const uint8_t *pInput,
                                uint32_t inputLen, uint8_t *pTag,
                                uint32_t *pTagLen, uint32_t keyLen, void* heap)
{
    (void)keyLen;
    return wc_HSE_CmacFinalOrOnePassDispatch(hseCtx, 1, muInstance, requestedCh,
                                             0U, pInput, inputLen, pTag,
                                             pTagLen, heap);
}

uint32_t wc_HSE_Cmac_OnePass(wc_HSE_Context_t* hseCtx, const uint8_t *pInput,
                             uint32_t inputLen, uint8_t *pTag,
                             uint32_t *pTagLen, uint32_t keyLen)
{
    (void)keyLen;
    return wc_HSE_CmacFinalOrOnePassDefaultMu(WC_HSE_CMAC_PATH_DISPATCH, hseCtx,
                                              1, 0U, pInput, inputLen, pTag,
                                              pTagLen);
}

/* =============================================================================
 *  Fast CMAC (One-shot bit-length service for <= WC_HSE_FAST_CMAC_MAX_SIZE)
 * ===========================================================================*/
#ifdef HSE_SPT_FAST_CMAC

static uint32_t wc_HSE_CheckFastCmacArgs(const wc_HSE_Context_t* hseCtx,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, const uint8_t *pTag,
                                         const uint32_t *pTagLen,
                                         uint32_t *tagBytesOut)
{
    if (inputLen > WC_HSE_FAST_CMAC_MAX_SIZE) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return wc_HSE_CheckCmacTagArgs(hseCtx, 1, 0U, pInput, inputLen, pTag,
                                   pTagLen, WC_CMAC_TAG_MIN_SZ, tagBytesOut);
}

uint32_t wc_HSE_FastCmac_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, const uint8_t *pInput,
                                  uint32_t inputLen, uint8_t *pTag,
                                  uint32_t *pTagLen, uint32_t keyLen,
                                  void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t tagLenBytes;
    uint32_t totalSz;
    uint32_t response;
    int      sendRet;
    uint32_t segSizes[2];
    const uint8_t *segSrcs[2];
    uint8_t *segPtrs[2];
    (void)keyLen;

    response = wc_HSE_CheckFastCmacArgs(hseCtx, pInput, inputLen, pTag, pTagLen,
                                        &tagLenBytes);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    segSizes[0] = inputLen;
    segSizes[1] = tagLenBytes;
    segSrcs[0]  = pInput;
    segSrcs[1]  = NULL;
    totalSz     = segSizes[0] + segSizes[1];

    response = wc_HSE_BufferSetup_ex(2, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_FAST_CMAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.fastCmacReq.keyHandle =
        wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.fastCmacReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)segPtrs[0] : 0U;
    srvDesc->hseSrv.fastCmacReq.inputBitLength = inputLen * 8U;
    srvDesc->hseSrv.fastCmacReq.authDir        = WC_HSE_AUTH_DIR_GENERATE;
    srvDesc->hseSrv.fastCmacReq.tagBitLength   = (uint8_t)(tagLenBytes * 8U);
    srvDesc->hseSrv.fastCmacReq.reserved[0]    = 0U;
    srvDesc->hseSrv.fastCmacReq.reserved[1]    = 0U;
    srvDesc->hseSrv.fastCmacReq.pTag = (uint32_t)(uintptr_t)segPtrs[1];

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
#ifndef WC_HSE_ENABLE_SHARED_MEM
    WC_HSE_CACHE_INVALIDATE((void*)srvDesc, sizeof(*srvDesc));
#endif
    if (srvDesc->hseSrv.fastCmacReq.tagBitLength !=
        (uint8_t)(tagLenBytes * 8U)) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(pTag, segPtrs[1], tagLenBytes);
    if (pTagLen != NULL) {
        *pTagLen = tagLenBytes;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
    return WC_HSE_SRV_RSP_OK;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_FastCmac_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                   int8_t requestedCh, const uint8_t *pInput,
                                   uint32_t inputLen, uint8_t *pTag,
                                   uint32_t *pTagLen, uint32_t keyLen,
                                   void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* Tag (<= 16B) cannot be safely invalidated in place; bounce. */
    (void)keyLen;
    (void)hseCtx;
    (void)muInstance;
    (void)requestedCh;
    (void)pInput;
    (void)inputLen;
    (void)pTag;
    (void)pTagLen;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t tagLenBytes;
    uint32_t response;
    int      sendRet;

    (void)keyLen;
    response = wc_HSE_CheckFastCmacArgs(hseCtx, pInput, inputLen, pTag, pTagLen,
                                        &tagLenBytes);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    if ((inputLen > 0U && !wc_HSE_CanDma(pInput, inputLen)) ||
        !wc_HSE_CanDma(pTag, tagLenBytes)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_FAST_CMAC, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.fastCmacReq.keyHandle =
        wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.fastCmacReq.pInput =
        (inputLen > 0U) ? (uint32_t)(uintptr_t)pInput : 0U;
    srvDesc->hseSrv.fastCmacReq.inputBitLength = inputLen * 8U;
    srvDesc->hseSrv.fastCmacReq.authDir        = WC_HSE_AUTH_DIR_GENERATE;
    srvDesc->hseSrv.fastCmacReq.tagBitLength   = (uint8_t)(tagLenBytes * 8U);
    srvDesc->hseSrv.fastCmacReq.reserved[0]    = 0U;
    srvDesc->hseSrv.fastCmacReq.reserved[1]    = 0U;
    srvDesc->hseSrv.fastCmacReq.pTag           = (uint32_t)(uintptr_t)pTag;

    if (inputLen > 0U) {
        WC_HSE_CACHE_CLEAN(pInput, inputLen);
    }
    WC_HSE_CACHE_CLEAN(pTag, tagLenBytes);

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

    WC_HSE_CACHE_INVALIDATE(pTag, tagLenBytes);
#ifndef WC_HSE_ENABLE_SHARED_MEM
    WC_HSE_CACHE_INVALIDATE((void*)srvDesc, sizeof(*srvDesc));
#endif
    if (srvDesc->hseSrv.fastCmacReq.tagBitLength !=
        (uint8_t)(tagLenBytes * 8U)) {
        wc_ForceZero(pTag, tagLenBytes);
        if (pTagLen != NULL) {
            *pTagLen = 0U;
        }
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (pTagLen != NULL) {
        *pTagLen = tagLenBytes;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return WC_HSE_SRV_RSP_OK;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_FastCmac_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                            int8_t requestedCh, const uint8_t *pInput,
                            uint32_t inputLen, uint8_t *pTag, uint32_t *pTagLen,
                            uint32_t keyLen, void* heap)
{
    uint32_t tagBytes;
    uint32_t response;

    response = wc_HSE_CheckFastCmacArgs(hseCtx, pInput, inputLen, pTag, pTagLen,
                                        &tagBytes);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
#if defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN)
    if ((inputLen == 0U || wc_HSE_CanDma(pInput, inputLen)) &&
        wc_HSE_CanDma(pTag, tagBytes)) {
        return wc_HSE_FastCmac_native_ex(hseCtx, muInstance, requestedCh,
                                         pInput, inputLen, pTag, pTagLen,
                                         keyLen, heap);
    }
#endif
    return wc_HSE_FastCmac_alloc_ex(hseCtx, muInstance, requestedCh, pInput,
                                    inputLen, pTag, pTagLen, keyLen, heap);
}

static uint32_t wc_HSE_FastCmac_DefaultMu(int path, wc_HSE_Context_t* hseCtx,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pTag,
                                          uint32_t *pTagLen, uint32_t keyLen)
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
    if (path == WC_HSE_CMAC_PATH_ALLOC) {
        ret = wc_HSE_FastCmac_alloc_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                       pInput, inputLen, pTag, pTagLen,
                                       keyLen, NULL);
    }
    else
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (path == WC_HSE_CMAC_PATH_NATIVE) {
        ret = wc_HSE_FastCmac_native_ex(hseCtx, WC_HSE_MU_DEFAULT, channel,
                                        pInput, inputLen, pTag, pTagLen,
                                        keyLen, NULL);
    }
    else
#endif
    {
        (void)path;
        ret = wc_HSE_FastCmac_ex(hseCtx, WC_HSE_MU_DEFAULT, channel, pInput,
                                 inputLen, pTag, pTagLen, keyLen, NULL);
    }
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_FastCmac(wc_HSE_Context_t* hseCtx, const uint8_t *pInput,
                         uint32_t inputLen, uint8_t *pTag, uint32_t *pTagLen,
                         uint32_t keyLen)
{
    return wc_HSE_FastCmac_DefaultMu(WC_HSE_CMAC_PATH_DISPATCH, hseCtx, pInput,
                                     inputLen, pTag, pTagLen, keyLen);
}

uint32_t wc_HSE_FastCmac_alloc(wc_HSE_Context_t* hseCtx, const uint8_t *pInput,
                               uint32_t inputLen, uint8_t *pTag,
                               uint32_t *pTagLen, uint32_t keyLen)
{
    return wc_HSE_FastCmac_DefaultMu(WC_HSE_CMAC_PATH_ALLOC, hseCtx, pInput,
                                     inputLen, pTag, pTagLen, keyLen);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_FastCmac_native(wc_HSE_Context_t* hseCtx, const uint8_t *pInput,
                                uint32_t inputLen, uint8_t *pTag,
                                uint32_t *pTagLen, uint32_t keyLen)
{
    return wc_HSE_FastCmac_DefaultMu(WC_HSE_CMAC_PATH_NATIVE, hseCtx, pInput,
                                     inputLen, pTag, pTagLen, keyLen);
}
#endif
#endif /* HSE_SPT_FAST_CMAC */

/* =============================================================================
 *  wolfCrypt CMAC Streaming & CryptoCB Handlers
 * ===========================================================================*/

#define WC_HSE_CMAC_CTX_FAILED  2U

static int wc_HSE_MapCmacError(uint32_t rsp)
{
    return (rsp == WC_HSE_SRV_RSP_TIMEOUT) ? WC_TIMEOUT_E : WC_HW_E;
}

#ifdef WOLFSSL_HASH_KEEP
static void wc_s32k3_cmac_clear_msg(Cmac* cmac)
{
    if (cmac->msg != NULL) {
        wc_ForceZero(cmac->msg, cmac->len);
        XFREE(cmac->msg, cmac->aes.heap, DYNAMIC_TYPE_TMP_BUFFER);
        cmac->msg = NULL;
    }
    cmac->used = 0U;
    cmac->len  = 0U;
}
#endif

static void wc_s32k3_cmac_release_stream_ctx(wc_HSE_Context_t* hseCtx,
                                             void* heap)
{
    if (hseCtx->hseInternalContext != NULL) {
        wc_ForceZero(hseCtx->hseInternalContext,
                     hseCtx->hseInternalContextSize);
        XFREE(hseCtx->hseInternalContext, heap, DYNAMIC_TYPE_TMP_BUFFER);
        hseCtx->hseInternalContext     = NULL;
        hseCtx->hseInternalContextSize = 0U;
    }
    if (hseCtx->hseContextValid == 1U) {
        hseCtx->hseContextValid = 0U;
    }
}

/* Poison context after any mid-stream HSE failure so later calls fail closed
 * until re-initialization; keeps aes->devCtx bound so Free cleans up state. */
static void wc_s32k3_cmac_mark_failed(Cmac* cmac, wc_HSE_Context_t* hseCtx)
{
    wc_s32k3_cmac_release_stream_ctx(hseCtx, cmac->aes.heap);
    hseCtx->hseContextValid = WC_HSE_CMAC_CTX_FAILED;
    wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
    cmac->bufferSz = 0U;
    cmac->totalSz  = 0U;
#ifdef WOLFSSL_HASH_KEEP
    wc_s32k3_cmac_clear_msg(cmac);
#endif
}

static int wc_s32k3_cmac_is_failed(const Cmac* cmac)
{
    return (((const wc_HSE_Context_t*)cmac->aes.devCtx)->hseContextValid ==
            WC_HSE_CMAC_CTX_FAILED);
}

/* Lock-free table of currently HSE-bound Cmac* pointers so keyed one-shot
 * wc_AesCmacGenerate_ex() can detect pre-bound Cmac contexts without reading
 * uninitialized memory on unbound/fresh caller Cmac structs. */
#define WC_HSE_CMAC_BOUND_SLOTS 32U
static const Cmac* s_cmacBound[WC_HSE_CMAC_BOUND_SLOTS];

static void wc_s32k3_cmac_track_unbind(const Cmac* cmac)
{
    uint32_t i;
    for (i = 0U; i < WC_HSE_CMAC_BOUND_SLOTS; i++) {
#ifdef WC_HSE_SINGLE_THREADED
        if (s_cmacBound[i] == cmac) {
            s_cmacBound[i] = NULL;
        }
#else
        const Cmac* expected = cmac;
        (void)__atomic_compare_exchange_n(&s_cmacBound[i], &expected, NULL,
                                          0, __ATOMIC_ACQ_REL,
                                          __ATOMIC_RELAXED);
#endif
    }
}

static void wc_s32k3_cmac_track_bind(const Cmac* cmac)
{
    uint32_t i;
    wc_s32k3_cmac_track_unbind(cmac);
    for (i = 0U; i < WC_HSE_CMAC_BOUND_SLOTS; i++) {
#ifdef WC_HSE_SINGLE_THREADED
        if (s_cmacBound[i] == NULL) {
            s_cmacBound[i] = cmac;
            return;
        }
#else
        const Cmac* expected = NULL;
        if (__atomic_compare_exchange_n(&s_cmacBound[i], &expected, cmac,
                                        0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED)) {
            return;
        }
#endif
    }
}

static int wc_s32k3_cmac_is_tracked(const Cmac* cmac)
{
    uint32_t i;
    for (i = 0U; i < WC_HSE_CMAC_BOUND_SLOTS; i++) {
#ifdef WC_HSE_SINGLE_THREADED
        if (s_cmacBound[i] == cmac) {
            return 1;
        }
#else
        if (__atomic_load_n(&s_cmacBound[i], __ATOMIC_ACQUIRE) == cmac) {
            return 1;
        }
#endif
    }
    return 0;
}

int wc_s32k3_cmac_free(Cmac* cmac)
{
    int ret;
#ifndef WOLFSSL_AES_DIRECT
    int hadCtx;
#endif
    if (cmac == NULL) {
        return BAD_FUNC_ARG;
    }
    wc_s32k3_cmac_track_unbind(cmac);
#ifdef WOLFSSL_HASH_KEEP
    wc_s32k3_cmac_clear_msg(cmac);
#endif
    wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
    cmac->bufferSz = 0U;
    cmac->totalSz  = 0U;
#ifndef WOLFSSL_AES_DIRECT
    hadCtx = (cmac->aes.devCtx != NULL);
#endif
    ret = wc_s32k3_aes_free(&cmac->aes);
#ifndef WOLFSSL_AES_DIRECT
    if (hadCtx) {
        wc_AesFree(&cmac->aes);
    }
#endif
    return ret;
}

static int wc_s32k3_cmac_setup_context(Cmac* cmac, wc_HSE_Context_t** hseCtxOut,
                                       int needStream)
{
    wc_HSE_Context_t* hseCtx;

    if (cmac->aes.idLen != WC_HSE_ID_MIN_LEN ||
        cmac->idLen != WC_HSE_ID_MIN_LEN || cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }

    hseCtx = (wc_HSE_Context_t*)cmac->aes.devCtx;
    if (hseCtx->hseContextValid == WC_HSE_CMAC_CTX_FAILED) {
        return WC_HW_E;
    }

    if (needStream && hseCtx->hseInternalContext == NULL) {
        hseCtx->hseInternalContext = (uint8_t*)XMALLOC(
            WC_MAX_STREAMING_CONTEXT_SIZE, cmac->aes.heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (hseCtx->hseInternalContext == NULL) {
            wc_s32k3_cmac_mark_failed(cmac, hseCtx);
            return MEMORY_E;
        }
        hseCtx->hseInternalContextSize = WC_MAX_STREAMING_CONTEXT_SIZE;
        hseCtx->hseContextValid        = 0;
        hseCtx->hseStreamWait          = 0;
    }

    *hseCtxOut = hseCtx;
    return 0;
}

static int wc_s32k3_cmac_start_or_import_ex(Cmac* cmac,
                                            wc_HSE_Context_t* hseCtx,
                                            uint8_t streamId, word32 keyLen,
                                            int8_t channel)
{
    uint32_t rsp;

    if (hseCtx->hseContextValid == 1U) {
        rsp = wc_HSE_ImportStreamContext_ex(cmac->id[WC_HSE_ID_MU],
                                            channel, streamId,
                                            hseCtx->hseInternalContext,
                                            cmac->aes.heap);
    }
    else {
        rsp = wc_HSE_Cmac_Start_ex(hseCtx, cmac->id[WC_HSE_ID_MU],
                                   channel, streamId, keyLen,
                                   cmac->aes.heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        wc_s32k3_cmac_mark_failed(cmac, hseCtx);
        return wc_HSE_MapCmacError(rsp);
    }
    return 0;
}

#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
static int wc_s32k3_cmac_is_streaming(const Cmac* cmac)
{
    if (((const wc_HSE_Context_t*)cmac->aes.devCtx)->hseContextValid == 1U) {
        return 1;
    }
    return (cmac->bufferSz != 0U);
}

/* Fixed-size single allocation avoids XREALLOC leaving unwiped heap copies. */
static int wc_s32k3_cmac_buffer_msg(Cmac* cmac, const byte* in, word32 inSz)
{
    if (cmac->msg == NULL) {
        cmac->msg = (byte*)XMALLOC(WC_HSE_FAST_CMAC_MAX_SIZE, cmac->aes.heap,
                                   DYNAMIC_TYPE_TMP_BUFFER);
        if (cmac->msg == NULL) {
            return MEMORY_E;
        }
        cmac->len  = WC_HSE_FAST_CMAC_MAX_SIZE;
        cmac->used = 0U;
    }
    if (cmac->used > cmac->len || inSz > cmac->len - cmac->used) {
        return BAD_STATE_E;
    }
    XMEMCPY(cmac->msg + cmac->used, in, inSz);
    cmac->used += inSz;
    return 0;
}
#endif

static int wc_s32k3_cmac_feed_blocks_ex(Cmac* cmac, wc_HSE_Context_t* hseCtx,
                                        const byte* in, word32 inSz,
                                        int8_t channel, uint8_t streamId)
{
    uint32_t rsp;
    word32   totalAvail;
    word32   processLen;
    word32   fromInput;

    /* Keep at least 1..16 bytes buffered for Final (HSE requires non-empty). */
    for (;;) {
        totalAvail = cmac->bufferSz + inSz;
        processLen = (totalAvail / WC_AES_BLOCK_SIZE) * WC_AES_BLOCK_SIZE;
        if (processLen == totalAvail) {
            processLen -= WC_AES_BLOCK_SIZE;
        }
        if (processLen == 0U) {
            XMEMCPY(cmac->buffer + cmac->bufferSz, in, inSz);
            cmac->bufferSz += inSz;
            break;
        }
        if (processLen > WC_HSE_CMAC_INPUT_MAX_SIZE) {
            processLen = WC_HSE_CMAC_INPUT_MAX_SIZE;
        }

        fromInput = processLen - cmac->bufferSz;
        if (cmac->bufferSz > 0U) {
            rsp = wc_HSE_Cmac_Update_Ex_ex(
                cmac->id[WC_HSE_ID_MU], channel, streamId,
                cmac->buffer, cmac->bufferSz, in, fromInput,
                cmac->aes.heap);
        }
        else {
            rsp = wc_HSE_Cmac_Update_ex(cmac->id[WC_HSE_ID_MU], channel,
                                        streamId, in, fromInput,
                                        cmac->aes.heap);
        }
        if (rsp != WC_HSE_SRV_RSP_OK) {
            wc_s32k3_cmac_mark_failed(cmac, hseCtx);
            return wc_HSE_MapCmacError(rsp);
        }
        cmac->bufferSz = 0U;
        in            += fromInput;
        inSz          -= fromInput;
        cmac->totalSz += processLen;
    }
    return 0;
}

static int wc_s32k3_cmac_stream_process_ex(Cmac* cmac, const byte* in,
                                           word32 inSz, word32 keyLen,
                                           int8_t channel, int8_t streamId)
{
    wc_HSE_Context_t* hseCtx = NULL;
    uint32_t rsp;
    int      ret;

    ret = wc_s32k3_cmac_setup_context(cmac, &hseCtx, 0);
    if (ret != 0) {
        return ret;
    }

    /* Buffer-only update (<= 16B total): avoid HSE Start/Import/Export. */
#ifdef WOLFSSL_HASH_KEEP
    if (cmac->used == 0U && inSz <= WC_AES_BLOCK_SIZE - cmac->bufferSz) {
#else
    if (inSz <= WC_AES_BLOCK_SIZE - cmac->bufferSz) {
#endif
        XMEMCPY(cmac->buffer + cmac->bufferSz, in, inSz);
        cmac->bufferSz += inSz;
        return 0;
    }

    ret = wc_s32k3_cmac_setup_context(cmac, &hseCtx, 1);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_cmac_start_or_import_ex(cmac, hseCtx, (uint8_t)streamId,
                                           keyLen, channel);
    if (ret != 0) {
        return ret;
    }

#ifdef WOLFSSL_HASH_KEEP
    if (cmac->used > 0U) {
        ret = wc_s32k3_cmac_feed_blocks_ex(cmac, hseCtx, cmac->msg, cmac->used,
                                           channel, (uint8_t)streamId);
        if (ret != 0) {
            return ret;
        }
        wc_s32k3_cmac_clear_msg(cmac);
    }
#endif
    ret = wc_s32k3_cmac_feed_blocks_ex(cmac, hseCtx, in, inSz, channel,
                                       (uint8_t)streamId);
    if (ret != 0) {
        return ret;
    }

    rsp = wc_HSE_ExportStreamContext_ex(cmac->id[WC_HSE_ID_MU], channel,
                                        (uint8_t)streamId,
                                        hseCtx->hseInternalContext,
                                        cmac->aes.heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        wc_s32k3_cmac_mark_failed(cmac, hseCtx);
        return wc_HSE_MapCmacError(rsp);
    }
    hseCtx->hseContextValid = 1;
    return 0;
}

int wc_s32k3_cmac_update_ex(Cmac* cmac, const byte* in, word32 inSz,
                            int8_t channel, int8_t streamId)
{
    word32 keyLen = 0U;
#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
    wc_HSE_Context_t* hseCtx = NULL;
    int               ret;
#endif

    if (cmac == NULL || streamId < 0 ||
        (uint8_t)streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return BAD_FUNC_ARG;
    }
    if ((in == NULL && inSz != 0U) ||
        inSz > UINT32_MAX - WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (cmac->aes.devCtx != NULL && wc_s32k3_cmac_is_failed(cmac)) {
        return WC_HW_E;
    }
    if (inSz == 0U) {
        return 0;
    }
    if (wc_AesGetKeySize(&cmac->aes, &keyLen) != 0) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
    ret = wc_s32k3_cmac_setup_context(cmac, &hseCtx, 0);
    if (ret != 0) {
        return ret;
    }
    if (!wc_s32k3_cmac_is_streaming(cmac) &&
        inSz <= WC_HSE_FAST_CMAC_MAX_SIZE &&
        cmac->used <= WC_HSE_FAST_CMAC_MAX_SIZE - inSz) {
        ret = wc_s32k3_cmac_buffer_msg(cmac, in, inSz);
        if (ret != 0) {
            wc_s32k3_cmac_mark_failed(cmac, hseCtx);
        }
        return ret;
    }
#endif
    return wc_s32k3_cmac_stream_process_ex(cmac, in, inSz, keyLen,
                                           channel, streamId);
}

int wc_s32k3_cmac_update(Cmac* cmac, const byte* in, word32 inSz)
{
    int    ret;
    int8_t channel;
    int8_t streamId;

    if (cmac == NULL) {
        return BAD_FUNC_ARG;
    }
    if (cmac->idLen != WC_HSE_ID_MIN_LEN || cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if ((in == NULL && inSz != 0U) ||
        inSz > UINT32_MAX - WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (wc_s32k3_cmac_is_failed(cmac)) {
        return WC_HW_E;
    }
    if (inSz == 0U) {
        return 0;
    }
    if (wc_HSE_Init() == 0U) {
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return WC_HW_E;
    }
#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
    /* Fast-CMAC or 16B tail buffering needs no HSE stream or MU channel. */
    if ((!wc_s32k3_cmac_is_streaming(cmac) &&
         inSz <= WC_HSE_FAST_CMAC_MAX_SIZE &&
         cmac->used <= WC_HSE_FAST_CMAC_MAX_SIZE - inSz) ||
        (cmac->used == 0U && inSz <= WC_AES_BLOCK_SIZE - cmac->bufferSz)) {
        return wc_s32k3_cmac_update_ex(cmac, in, inSz, 0, 0);
    }
#elif defined(WOLFSSL_HASH_KEEP)
    if (cmac->used == 0U && inSz <= WC_AES_BLOCK_SIZE - cmac->bufferSz) {
        return wc_s32k3_cmac_update_ex(cmac, in, inSz, 0, 0);
    }
#else
    if (inSz <= WC_AES_BLOCK_SIZE - cmac->bufferSz) {
        return wc_s32k3_cmac_update_ex(cmac, in, inSz, 0, 0);
    }
#endif
    ret = wc_HSE_AcquireStream(cmac->id[WC_HSE_ID_MU], &streamId);
    if (ret != 0) {
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return ret;
    }
    ret = wc_MU_AcquireChannel(cmac->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        wc_HSE_ReleaseStream(cmac->id[WC_HSE_ID_MU], streamId);
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return ret;
    }
    ret = wc_s32k3_cmac_update_ex(cmac, in, inSz, channel, streamId);
    wc_MU_ReleaseChannel(cmac->id[WC_HSE_ID_MU], channel);
    wc_HSE_ReleaseStream(cmac->id[WC_HSE_ID_MU], streamId);
    return ret;
}

#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
int wc_s32k3_cmac_fast_final_ex(Cmac* cmac, byte* out, word32* outSz,
                                int8_t channel)
{
    wc_HSE_Context_t* hseCtx = NULL;
    byte     fullTag[WC_AES_BLOCK_SIZE];
    uint32_t rsp;
    uint32_t tagLen;
    word32   reqSz;
    word32   keyLen = 0U;
    int      ret;

    if (cmac == NULL || out == NULL || outSz == NULL ||
        *outSz < WC_CMAC_TAG_MIN_SZ || *outSz > WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (wc_AesGetKeySize(&cmac->aes, &keyLen) != 0) {
        return BAD_FUNC_ARG;
    }

    ret = wc_s32k3_cmac_setup_context(cmac, &hseCtx, 0);
    if (ret != 0) {
        return ret;
    }
    if (wc_s32k3_cmac_is_streaming(cmac)) {
        return BAD_STATE_E;
    }

    reqSz  = *outSz;
    tagLen = WC_AES_BLOCK_SIZE;
    rsp = wc_HSE_FastCmac_alloc_ex(hseCtx, cmac->id[WC_HSE_ID_MU], channel,
                                   cmac->msg, cmac->used, fullTag, &tagLen,
                                   keyLen, cmac->aes.heap);
    wc_s32k3_cmac_clear_msg(cmac);

    if (rsp != WC_HSE_SRV_RSP_OK) {
        wc_ForceZero(fullTag, sizeof(fullTag));
        wc_ForceZero(out, reqSz);
        wc_s32k3_cmac_mark_failed(cmac, hseCtx);
        return wc_HSE_MapCmacError(rsp);
    }
    XMEMCPY(out, fullTag, reqSz);
    wc_ForceZero(fullTag, sizeof(fullTag));
    wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
    cmac->bufferSz = 0U;
    cmac->totalSz  = 0U;
    *outSz = reqSz;
    return 0;
}

int wc_s32k3_cmac_fast_final(Cmac* cmac, byte* out, word32* outSz)
{
    int    ret;
    int8_t channel;

    if (cmac == NULL || out == NULL || outSz == NULL ||
        *outSz < WC_CMAC_TAG_MIN_SZ || *outSz > WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (cmac->idLen != WC_HSE_ID_MIN_LEN || cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (wc_s32k3_cmac_is_failed(cmac)) {
        return WC_HW_E;
    }
    if (wc_HSE_Init() == 0U) {
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return WC_HW_E;
    }
    ret = wc_MU_AcquireChannel(cmac->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return ret;
    }
    ret = wc_s32k3_cmac_fast_final_ex(cmac, out, outSz, channel);
    wc_MU_ReleaseChannel(cmac->id[WC_HSE_ID_MU], channel);
    return ret;
}
#endif /* WOLFSSL_HASH_KEEP && HSE_SPT_FAST_CMAC */

int wc_s32k3_cmac_stream_final_ex(Cmac* cmac, byte* out, word32* outSz,
                                  int8_t channel, int8_t streamId)
{
    wc_HSE_Context_t* hseCtx = NULL;
    byte     fullTag[WC_AES_BLOCK_SIZE];
    uint32_t rsp;
    uint32_t tagLen;
    word32   reqSz;
    word32   keyLen = 0U;
    int      ret;

    if (cmac == NULL || out == NULL || outSz == NULL ||
        *outSz < WC_CMAC_TAG_MIN_SZ || *outSz > WC_AES_BLOCK_SIZE ||
        streamId < 0 || (uint8_t)streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return BAD_FUNC_ARG;
    }
    if (wc_AesGetKeySize(&cmac->aes, &keyLen) != 0) {
        return BAD_FUNC_ARG;
    }

    ret = wc_s32k3_cmac_setup_context(cmac, &hseCtx, 0);
    if (ret != 0) {
        return ret;
    }

    reqSz  = *outSz;
    tagLen = WC_AES_BLOCK_SIZE;
    if (hseCtx->hseContextValid == 1U) {
#ifdef WOLFSSL_HASH_KEEP
        if (cmac->used > 0U) {
            wc_ForceZero(out, reqSz);
            wc_s32k3_cmac_mark_failed(cmac, hseCtx);
            return BAD_STATE_E;
        }
#endif
        ret = wc_s32k3_cmac_start_or_import_ex(cmac, hseCtx, (uint8_t)streamId,
                                               keyLen, channel);
        if (ret != 0) {
            return ret;
        }
        rsp = wc_HSE_Cmac_Finish_alloc_ex(cmac->id[WC_HSE_ID_MU], channel,
                                          (uint8_t)streamId, cmac->buffer,
                                          cmac->bufferSz, fullTag, &tagLen,
                                          cmac->aes.heap);
        wc_s32k3_cmac_release_stream_ctx(hseCtx, cmac->aes.heap);
    }
    else {
#ifdef WOLFSSL_HASH_KEEP
        if (cmac->used > 0U) {
            if (cmac->bufferSz > 0U) {
                wc_ForceZero(out, reqSz);
                wc_s32k3_cmac_mark_failed(cmac, hseCtx);
                return BAD_STATE_E;
            }
            rsp = wc_HSE_Cmac_OnePass_alloc_ex(hseCtx, cmac->id[WC_HSE_ID_MU],
                                               channel, cmac->msg, cmac->used,
                                               fullTag, &tagLen, keyLen,
                                               cmac->aes.heap);
            wc_s32k3_cmac_clear_msg(cmac);
        }
        else
#endif
        {
            rsp = wc_HSE_Cmac_OnePass_alloc_ex(hseCtx, cmac->id[WC_HSE_ID_MU],
                                               channel, cmac->buffer,
                                               cmac->bufferSz, fullTag,
                                               &tagLen, keyLen,
                                               cmac->aes.heap);
        }
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        wc_ForceZero(fullTag, sizeof(fullTag));
        wc_ForceZero(out, reqSz);
        wc_s32k3_cmac_mark_failed(cmac, hseCtx);
        return wc_HSE_MapCmacError(rsp);
    }
    XMEMCPY(out, fullTag, reqSz);
    wc_ForceZero(fullTag, sizeof(fullTag));
    wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
    cmac->bufferSz = 0U;
    cmac->totalSz  = 0U;
    *outSz = reqSz;
    return 0;
}

int wc_s32k3_cmac_stream_final(Cmac* cmac, byte* out, word32* outSz)
{
    int    ret;
    int    needStream;
    int8_t channel;
    int8_t streamId = 0;

    if (cmac == NULL || out == NULL || outSz == NULL ||
        *outSz < WC_CMAC_TAG_MIN_SZ || *outSz > WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (cmac->idLen != WC_HSE_ID_MIN_LEN || cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (wc_s32k3_cmac_is_failed(cmac)) {
        return WC_HW_E;
    }
    if (wc_HSE_Init() == 0U) {
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return WC_HW_E;
    }
    needStream = (((const wc_HSE_Context_t*)cmac->aes.devCtx)->hseContextValid
                  == 1U);
    if (needStream) {
        ret = wc_HSE_AcquireStream(cmac->id[WC_HSE_ID_MU], &streamId);
        if (ret != 0) {
            wc_s32k3_cmac_mark_failed(cmac,
                                      (wc_HSE_Context_t*)cmac->aes.devCtx);
            return ret;
        }
    }
    ret = wc_MU_AcquireChannel(cmac->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        if (needStream) {
            wc_HSE_ReleaseStream(cmac->id[WC_HSE_ID_MU], streamId);
        }
        wc_s32k3_cmac_mark_failed(cmac, (wc_HSE_Context_t*)cmac->aes.devCtx);
        return ret;
    }
    ret = wc_s32k3_cmac_stream_final_ex(cmac, out, outSz, channel, streamId);
    wc_MU_ReleaseChannel(cmac->id[WC_HSE_ID_MU], channel);
    if (needStream) {
        wc_HSE_ReleaseStream(cmac->id[WC_HSE_ID_MU], streamId);
    }
    return ret;
}

static int wc_S32K3_CmacSetKey_HSE_ex(Cmac* cmac, const byte* key, word32 keySz,
                                      int8_t channel)
{
    Aes*              aes = &cmac->aes;
    wc_HSE_Context_t* hseCtx;
    uint32_t          rsp;
    int               skipImport;
    int               ret;
    void*             heap = aes->heap;

    if (keySz != AES_128_KEY_SIZE && keySz != AES_192_KEY_SIZE &&
        keySz != AES_256_KEY_SIZE) {
        cmac->type = WC_CMAC_NONE;
        return BAD_FUNC_ARG;
    }
    skipImport = (cmac->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0;
    if (!skipImport &&
        (cmac->id[WC_HSE_ID_CATALOG] != WC_HSE_KEY_CATALOG_ID_RAM ||
         key == NULL)) {
        cmac->type = WC_CMAC_NONE;
        return BAD_FUNC_ARG;
    }
    wc_ForceZero(cmac->buffer, sizeof(cmac->buffer));
    cmac->bufferSz = 0U;
    cmac->totalSz  = 0U;

    ret = wc_AesInit_Id(aes, cmac->id, cmac->idLen, heap, INVALID_DEVID);
    if (ret != 0) {
        cmac->type = WC_CMAC_NONE;
        return ret;
    }
    ret = wc_s32k3_aes_ensure_ctx(aes);
    if (ret != 0) {
        wc_AesFree(aes);
        cmac->type = WC_CMAC_NONE;
        return ret;
    }
    hseCtx = (wc_HSE_Context_t*)aes->devCtx;

    if (!skipImport) {
        /* Bounce caller key so WC_TIMEOUT_E never pins caller memory. */
        rsp = wc_HSE_ImportAesKey_alloc_ex(hseCtx, aes->id[WC_HSE_ID_MU],
                                           channel, key, keySz,
                                           wc_HSE_IdGetFlags(aes->id),
                                           aes->heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
                /* HSE may finish import; keep bound & poisoned for Free. */
                hseCtx->hseContextValid = WC_HSE_CMAC_CTX_FAILED;
                aes->keylen = keySz;
                aes->rounds = 0U;
                cmac->type  = WC_CMAC_AES;
                return WC_TIMEOUT_E;
            }
            wc_hse_context_free_ext(hseCtx, aes->heap);
            aes->devCtx = NULL;
            wc_AesFree(aes);
            cmac->type = WC_CMAC_NONE;
            return WC_HW_E;
        }
    }

    /* HSE-owned key: rounds == 0 so wc_AesGetKeySize works even with
     * NO_AES_128 / NO_AES_192 / NO_AES_256. devCtx stays bound until Free. */
    aes->keylen = keySz;
    aes->rounds = 0U;
    cmac->type  = WC_CMAC_AES;
    wc_s32k3_cmac_track_bind(cmac);
    return 0;
}

int wc_S32K3_CryptoCb_Cmac(wc_CryptoInfo* info)
{
    int    ret;
    int8_t channel;
    Cmac*  cmac;

    if (info == NULL || info->cmac.cmac == NULL) {
        return BAD_FUNC_ARG;
    }
    if (info->cmac.type != WC_CMAC_AES) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    /* Keyed one-shot: run on HSE only if Cmac* is tracked as bound by
     * wc_InitCmac_Id(); never dereference *cmac on unbound/fresh structs. */
    cmac = info->cmac.cmac;
    if (info->cmac.key != NULL &&
        (info->cmac.in != NULL || info->cmac.out != NULL)) {
        if (wc_s32k3_cmac_is_tracked(cmac) &&
            cmac->idLen == WC_HSE_ID_MIN_LEN &&
            cmac->aes.idLen == WC_HSE_ID_MIN_LEN &&
            cmac->type == WC_CMAC_AES &&
            cmac->aes.rounds == 0U &&
            cmac->aes.devCtx != NULL &&
            info->cmac.in != NULL && info->cmac.out != NULL) {
            ret = wc_CmacUpdate(cmac, info->cmac.in, info->cmac.inSz);
            if (ret == 0) {
                ret = wc_CmacFinal(cmac, info->cmac.out, info->cmac.outSz);
            }
            else {
                (void)wc_CmacFree(cmac);
            }
            return ret;
        }
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->idLen == 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    /* Init: in == NULL, out == NULL, key or keySz supplied */
    if (info->cmac.in == NULL && info->cmac.out == NULL &&
        (info->cmac.key != NULL || info->cmac.keySz > 0U)) {
        /* Direct-callback guard; wc_InitCmac_Id zeroes cmac first, so callers
         * must still call wc_CmacFree before re-initializing a bound Cmac. */
        if (cmac->aes.devCtx != NULL) {
            return BAD_STATE_E;
        }
        if (cmac->idLen != WC_HSE_ID_MIN_LEN ||
            cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
            cmac->type = WC_CMAC_NONE;
            return BAD_FUNC_ARG;
        }
        if (wc_HSE_Init() == 0U) {
            cmac->type = WC_CMAC_NONE;
            return WC_HW_E;
        }
        ret = wc_MU_AcquireChannel(cmac->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
                                   &channel);
        if (ret != 0) {
            cmac->type = WC_CMAC_NONE;
            return ret;
        }
        ret = wc_S32K3_CmacSetKey_HSE_ex(cmac, info->cmac.key,
                                         info->cmac.keySz, channel);
        wc_MU_ReleaseChannel(cmac->id[WC_HSE_ID_MU], channel);
        return ret;
    }

    /* Non-Init (Update/Final): unbound Cmac stays in software unchanged. */
    if (cmac->aes.devCtx == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (cmac->idLen != WC_HSE_ID_MIN_LEN ||
        cmac->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }

    /* Update: out == NULL (incl. in==NULL, inSz==0 no-op on bound Cmac) */
    if (info->cmac.out == NULL) {
        if (info->cmac.outSz != NULL || info->cmac.keySz != 0U) {
            return BAD_FUNC_ARG;
        }
        return wc_s32k3_cmac_update(cmac, info->cmac.in, info->cmac.inSz);
    }

    /* Final: in == NULL, out != NULL (key == NULL guaranteed above) */
    if (info->cmac.in == NULL) {
        if (info->cmac.inSz != 0U || info->cmac.keySz != 0U) {
            return BAD_FUNC_ARG;
        }
#if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
        if (!wc_s32k3_cmac_is_streaming(cmac) && cmac->used > 0U) {
            return wc_s32k3_cmac_fast_final(cmac, info->cmac.out,
                                            info->cmac.outSz);
        }
#endif
        return wc_s32k3_cmac_stream_final(cmac, info->cmac.out,
                                          info->cmac.outSz);
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_CMAC */
