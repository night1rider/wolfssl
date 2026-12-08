/* hse_rng.c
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

/* NXP S32K3 HSE RNG (TRNG/DRNG) HAL and wolfCrypt RNG/SEED crypto callbacks. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_TRNG)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

/* =============================================================================
 *  Low-Level HSE RNG HAL Services
 * ===========================================================================*/

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandomNumbers_alloc_ex(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t *pOutput, uint32_t numBytes,
                                          uint8_t rngClass, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t response;
    int      sendRet;
    uint32_t segSizes[1];
    const uint8_t *segSrcs[1];
    uint8_t *segPtrs[1];

    if (pOutput == NULL || numBytes == 0U ||
        numBytes > WC_HSE_RNG_MAX_SIZE) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    /* Allocate descriptor BEFORE bounce buffer so WC_HSE_CACHE_CLEAN(hseBuf)
     * inside wc_HSE_BufferSetup_ex() executes after all XMALLOC metadata writes
     * (belt-and-suspenders alongside WC_HSE_STRICT_CACHE_ALIGN). */
    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_RANDOM_NUM,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = numBytes;
    segSrcs[0]  = NULL;

    response = wc_HSE_BufferSetup_ex(1, segSizes, segSrcs, &hseBuf, segPtrs,
                                     heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return response;
    }

    srvDesc->hseSrv.getRandomNumReq.rngClass        = rngClass;
    srvDesc->hseSrv.getRandomNumReq.randomNumLength = numBytes;
    srvDesc->hseSrv.getRandomNumReq.pRandomNum =
        (uint32_t)(uintptr_t)hseBuf;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);

    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            /* HSE may still own srvDesc and hseBuf; park them until drained. */
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     segSizes[0], heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            wc_HSE_BufferCleanup_ex(hseBuf, segSizes[0], heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, numBytes);
    XMEMCPY(pOutput, hseBuf, numBytes);

    wc_HSE_Cleanup_ex(srvDesc, heap);
    wc_HSE_BufferCleanup_ex(hseBuf, segSizes[0], heap);
    return WC_HSE_SRV_RSP_OK;
}
#else /* WC_HSE_NO_ALLOC */
/* Static per-(MU, channel) non-cacheable bounce slots used when dynamic
 * allocation is disabled. Each 64B slot (2 cache lines) stays quarantined via
 * s_abandoned[mu][ch] on timeout until drained, so HSE DMA never targets
 * caller-owned or DRBG seed memory. */
#define WC_HSE_RNG_STATIC_CHUNK 64U

static uint8_t s_rngBounce[WC_HSE_NUM_MU_INSTANCES]
                          [WC_HSE_MU_NUM_CHANNELS]
                          [WC_HSE_RNG_STATIC_CHUNK] WC_HSE_NC_ATTR;

static uint32_t wc_HSE_GetRandomNumbers_static_ex(uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  uint8_t *pOutput,
                                                  uint32_t numBytes,
                                                  uint8_t rngClass,
                                                  void* heap)
{
    uint32_t offset = 0U;
    uint32_t remaining;

    if (pOutput == NULL ||
        numBytes > WC_HSE_RNG_MAX_SIZE ||
        muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        requestedCh < 0 ||
        requestedCh >= WC_HSE_MU_NUM_CHANNELS) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    remaining = numBytes;
    while (remaining > 0U) {
        volatile wc_hseSrvDescriptor_t *srvDesc;
        uint8_t *bounce;
        uint32_t chunk = (remaining > WC_HSE_RNG_STATIC_CHUNK)
                         ? WC_HSE_RNG_STATIC_CHUNK : remaining;
        uint32_t response;
        int      sendRet;

        srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_RANDOM_NUM,
                                              muInstance, requestedCh, heap);
        if (srvDesc == NULL) {
            wc_ForceZero(pOutput, offset);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }

        bounce = s_rngBounce[muInstance][requestedCh];
        srvDesc->hseSrv.getRandomNumReq.rngClass        = rngClass;
        srvDesc->hseSrv.getRandomNumReq.randomNumLength = chunk;
        srvDesc->hseSrv.getRandomNumReq.pRandomNum =
            (uint32_t)(uintptr_t)bounce;

        WC_HSE_CACHE_CLEAN(bounce, WC_HSE_RNG_STATIC_CHUNK);
        sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                            (wc_hseSrvDescriptor_t*)srvDesc,
                                            &response);
        if (sendRet != 0) {
            wc_ForceZero(pOutput, offset);
            if (response == WC_HSE_SRV_RSP_TIMEOUT) {
                /* Channel stays quarantined in s_abandoned until late reply
                 * drains, keeping this s_rngBounce slot HSE-owned and zeroized
                 * on reclaim without freeing static storage. */
                wc_HSE_AbandonChannelStatic_ex(muInstance, requestedCh, srvDesc,
                                               bounce, WC_HSE_RNG_STATIC_CHUNK,
                                               heap);
            }
            else {
                wc_HSE_Cleanup_ex(srvDesc, heap);
            }
            return response;
        }

        WC_HSE_CACHE_INVALIDATE(bounce, WC_HSE_RNG_STATIC_CHUNK);
        XMEMCPY(pOutput + offset, bounce, chunk);
        wc_ForceZero(bounce, chunk);
        WC_HSE_CACHE_CLEAN(bounce, WC_HSE_RNG_STATIC_CHUNK);
        wc_HSE_Cleanup_ex(srvDesc, heap);
        offset    += chunk;
        remaining -= chunk;
    }

    return WC_HSE_SRV_RSP_OK;
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandomNumbers_native_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint8_t *pOutput, uint32_t numBytes,
                                           uint8_t rngClass, void* heap)
{
    if (pOutput == NULL || numBytes == 0U ||
        !wc_HSE_CanDma(pOutput, numBytes)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    /* Always DMA into a port-owned quarantined bounce buffer (never caller
     * memory) so a timeout cannot leave late HSE DMA writing into freed or
     * out-of-scope caller storage. */
#ifdef WC_HSE_NO_ALLOC
    return wc_HSE_GetRandomNumbers_static_ex(muInstance, requestedCh,
                                             pOutput, numBytes, rngClass, heap);
#else
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh,
                                            pOutput, numBytes, rngClass, heap);
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_GetRandomNumbers_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t *pOutput, uint32_t numBytes,
                                    uint8_t rngClass, void* heap)
{
    if (pOutput == NULL || numBytes == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_NO_ALLOC
    return wc_HSE_GetRandomNumbers_static_ex(muInstance, requestedCh,
                                             pOutput, numBytes, rngClass, heap);
#else
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh,
                                            pOutput, numBytes, rngClass, heap);
#endif
}

uint32_t wc_HSE_GetRandomNumbers(uint8_t *pOutput, uint32_t numBytes,
                                 uint8_t rngClass)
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
    ret = wc_HSE_GetRandomNumbers_ex(WC_HSE_MU_DEFAULT, channel,
                                     pOutput, numBytes, rngClass, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandomNumbers_alloc(uint8_t *pOutput, uint32_t numBytes,
                                       uint8_t rngClass)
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
    ret = wc_HSE_GetRandomNumbers_alloc_ex(WC_HSE_MU_DEFAULT, channel,
                                           pOutput, numBytes, rngClass, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandomNumbers_native(uint8_t *pOutput, uint32_t numBytes,
                                        uint8_t rngClass)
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
    ret = wc_HSE_GetRandomNumbers_native_ex(WC_HSE_MU_DEFAULT, channel,
                                            pOutput, numBytes, rngClass, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif

uint32_t wc_HSE_GetRandom_Fast_ex(uint8_t muInstance, int8_t requestedCh,
                                  uint8_t *pOutput, uint32_t numBytes,
                                  void* heap)
{
    return wc_HSE_GetRandomNumbers_ex(muInstance, requestedCh,
                                      pOutput, numBytes,
                                      WC_HSE_RNG_CLASS_DRG3, heap);
}

uint32_t wc_HSE_GetRandom_Fast(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers(pOutput, numBytes, WC_HSE_RNG_CLASS_DRG3);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandom_Fast_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                        uint8_t *pOutput, uint32_t numBytes,
                                        void* heap)
{
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh,
                                            pOutput, numBytes,
                                            WC_HSE_RNG_CLASS_DRG3, heap);
}

uint32_t wc_HSE_GetRandom_Fast_alloc(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_alloc(pOutput, numBytes,
                                         WC_HSE_RNG_CLASS_DRG3);
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandom_Fast_native_ex(uint8_t muInstance,
                                         int8_t requestedCh,
                                         uint8_t *pOutput, uint32_t numBytes,
                                         void* heap)
{
    return wc_HSE_GetRandomNumbers_native_ex(muInstance, requestedCh,
                                             pOutput, numBytes,
                                             WC_HSE_RNG_CLASS_DRG3, heap);
}

uint32_t wc_HSE_GetRandom_Fast_native(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_native(pOutput, numBytes,
                                          WC_HSE_RNG_CLASS_DRG3);
}
#endif

uint32_t wc_HSE_GetRandom_Secure_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t *pOutput, uint32_t numBytes,
                                    void* heap)
{
    return wc_HSE_GetRandomNumbers_ex(muInstance, requestedCh,
                                      pOutput, numBytes,
                                      WC_HSE_RNG_CLASS_DRG4, heap);
}

uint32_t wc_HSE_GetRandom_Secure(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers(pOutput, numBytes, WC_HSE_RNG_CLASS_DRG4);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandom_Secure_alloc_ex(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t *pOutput, uint32_t numBytes,
                                          void* heap)
{
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh,
                                            pOutput, numBytes,
                                            WC_HSE_RNG_CLASS_DRG4, heap);
}

uint32_t wc_HSE_GetRandom_Secure_alloc(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_alloc(pOutput, numBytes,
                                         WC_HSE_RNG_CLASS_DRG4);
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandom_Secure_native_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint8_t *pOutput, uint32_t numBytes,
                                           void* heap)
{
    return wc_HSE_GetRandomNumbers_native_ex(muInstance, requestedCh,
                                             pOutput, numBytes,
                                             WC_HSE_RNG_CLASS_DRG4, heap);
}

uint32_t wc_HSE_GetRandom_Secure_native(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_native(pOutput, numBytes,
                                          WC_HSE_RNG_CLASS_DRG4);
}
#endif

uint32_t wc_HSE_GetRandom_MostSecure_ex(uint8_t muInstance, int8_t requestedCh,
                                        uint8_t *pOutput, uint32_t numBytes,
                                        void* heap)
{
    return wc_HSE_GetRandomNumbers_ex(muInstance, requestedCh,
                                      pOutput, numBytes,
                                      WC_HSE_RNG_CLASS_PTG3, heap);
}

uint32_t wc_HSE_GetRandom_MostSecure(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers(pOutput, numBytes, WC_HSE_RNG_CLASS_PTG3);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandom_MostSecure_alloc_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint8_t *pOutput,
                                              uint32_t numBytes, void* heap)
{
    return wc_HSE_GetRandomNumbers_alloc_ex(muInstance, requestedCh,
                                            pOutput, numBytes,
                                            WC_HSE_RNG_CLASS_PTG3, heap);
}

uint32_t wc_HSE_GetRandom_MostSecure_alloc(uint8_t *pOutput, uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_alloc(pOutput, numBytes,
                                         WC_HSE_RNG_CLASS_PTG3);
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandom_MostSecure_native_ex(uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint8_t *pOutput,
                                               uint32_t numBytes, void* heap)
{
    return wc_HSE_GetRandomNumbers_native_ex(muInstance, requestedCh,
                                             pOutput, numBytes,
                                             WC_HSE_RNG_CLASS_PTG3, heap);
}

uint32_t wc_HSE_GetRandom_MostSecure_native(uint8_t *pOutput,
                                            uint32_t numBytes)
{
    return wc_HSE_GetRandomNumbers_native(pOutput, numBytes,
                                          WC_HSE_RNG_CLASS_PTG3);
}
#endif

/* =============================================================================
 *  wolfCrypt RNG / SEED CryptoCB Handlers
 * ===========================================================================*/

int wc_S32K3_CryptoCb_Rng(wc_CryptoInfo* info)
{
    return wc_S32K3_CryptoCb_RngPerTuple(WC_DEFAULT_RNG_DEVID, info, NULL);
}

int wc_s32k3_trng_ex(byte* output, word32 sz,
                     uint8_t rngClass, uint8_t mu,
                     int8_t channel, void* heap)
{
    uint32_t hse_response;
    uint32_t bytesRemaining;
    uint32_t offset;
    uint32_t chunkSize;
#ifdef WC_HSE_NO_ALLOC
    #if (WC_HSE_RNG_STATIC_CHUNK < WC_HSE_RNG_MAX_SIZE)
    const uint32_t maxChunk = WC_HSE_RNG_STATIC_CHUNK;
    #else
    const uint32_t maxChunk = WC_HSE_RNG_MAX_SIZE;
    #endif
#else
    const uint32_t maxChunk = WC_HSE_RNG_MAX_SIZE;
#endif

    if (sz == 0) {
        return 0;
    }

    bytesRemaining = sz;
    offset = 0;

    while (bytesRemaining > 0) {
        if (bytesRemaining > maxChunk) {
            chunkSize = maxChunk;
        }
        else {
            chunkSize = bytesRemaining;
        }

        /* Always DMA into a port-owned bounce buffer (never caller/seed RAM)
         * so a timeout cannot leave late HSE DMA writing into freed DRBG seed
         * or popped stack memory. */
#ifdef WC_HSE_NO_ALLOC
        hse_response = wc_HSE_GetRandomNumbers_static_ex(
            mu, channel, output + offset, chunkSize, rngClass, heap);
#else
        hse_response = wc_HSE_GetRandomNumbers_alloc_ex(
            mu, channel, output + offset, chunkSize, rngClass, heap);
#endif
        if (hse_response != WC_HSE_SRV_RSP_OK) {
            WOLFSSL_S32K3_DEBUG_PRINTF(
                "HSE RNG failed (mu=%u class=%u): 0x%08X\r\n",
                (unsigned)mu, (unsigned)rngClass,
                (unsigned int)hse_response);
            /* Scrub any already-completed chunks [0, offset) before error. */
            wc_ForceZero(output, offset);
            if (hse_response == WC_HSE_SRV_RSP_TIMEOUT) {
                return WC_TIMEOUT_E;
            }
            return RNG_FAILURE_E;
        }

        offset += chunkSize;
        bytesRemaining -= chunkSize;
    }

    return 0;
}

int wc_s32k3_trng(byte* output, word32 sz, void* heap)
{
    int     ret;
    int8_t  channel;
    uint8_t rngClass;

    if (wc_HSE_Init() == 0U) {
        return WC_HW_E;
    }

#if WC_HSE_DEFAULT_RNG_IS_DRG3
    rngClass = WC_HSE_RNG_CLASS_DRG3;
#elif (WC_DEFAULT_RNG_CLASS == WC_HSE_RNG_CLASS_DRG4_NUM)
    rngClass = WC_HSE_RNG_CLASS_DRG4;
#elif (WC_DEFAULT_RNG_CLASS == WC_HSE_RNG_CLASS_PTG3_NUM)
    rngClass = WC_HSE_RNG_CLASS_PTG3;
#else
    #error "Unsupported WC_DEFAULT_RNG_CLASS"
#endif

    ret = wc_MU_AcquireChannel(WC_DEFAULT_RNG_MU, WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_trng_ex(output, sz, rngClass,
                           WC_DEFAULT_RNG_MU, channel, heap);
    wc_MU_ReleaseChannel(WC_DEFAULT_RNG_MU, channel);
    return ret;
}

int wc_S32K3_CryptoCb_RngPerTuple(int devId, wc_CryptoInfo* info, void* ctx)
{
    uint8_t rngClass;
    uint8_t mu;
    int ret;
    int8_t channel;
    byte*   out  = NULL;
    word32  sz   = 0;
    void*   heap = NULL;
    (void)ctx;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (devId) {
        case WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0:
            rngClass = WC_HSE_RNG_CLASS_DRG3;
            mu = 0;
            break;
        case WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1:
            rngClass = WC_HSE_RNG_CLASS_DRG3;
            mu = 1;
            break;
        case WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0:
            rngClass = WC_HSE_RNG_CLASS_DRG4;
            mu = 0;
            break;
        case WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1:
            rngClass = WC_HSE_RNG_CLASS_DRG4;
            mu = 1;
            break;
        case WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0:
            rngClass = WC_HSE_RNG_CLASS_PTG3;
            mu = 0;
            break;
        case WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1:
            rngClass = WC_HSE_RNG_CLASS_PTG3;
            mu = 1;
            break;
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    if (info->algo_type == WC_ALGO_TYPE_SEED) {
        out = info->seed.seed;
        sz  = info->seed.sz;
    }
    else if (info->algo_type == WC_ALGO_TYPE_RNG) {
#ifndef WOLFSSL_S32K3_RNG_DIRECT
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#else
        out = info->rng.out;
        sz  = info->rng.sz;
        if (info->rng.rng != NULL) {
            heap = info->rng.rng->heap;
        }
#endif
    }
    else {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    if (sz == 0) {
        return 0;
    }

    if (wc_HSE_Init() == 0U) {
        return WC_HW_E;
    }

#ifndef WOLFSSL_S32K3_NO_RNG_PRINT
    WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
        "\t==> CryptoCB: RNG - Generating %u bytes (devId=%d)\r\n",
        (unsigned)sz, devId);
#endif
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return WC_HW_E;
    }
    ret = wc_s32k3_trng_ex(out, sz, rngClass, mu, channel, heap);
    wc_MU_ReleaseChannel(mu, channel);
#ifndef WOLFSSL_S32K3_NO_RNG_PRINT
    WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
        "\t<== CryptoCB: RNG - Complete (ret=%d)\r\n", ret);
#endif
    return ret;
}

int wc_S32K3_RegisterRngDevices(void)
{
    static const int devIds[] = {
        WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0,
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1,
#endif
        WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0,
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1,
#endif
        WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0,
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
        WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1,
#endif
    };
    int rc;
    int registered;
    int i;

    registered = 0;
    for (i = 0; i < (int)(sizeof(devIds) / sizeof(devIds[0])); i++) {
        rc = wc_CryptoCb_RegisterDevice(devIds[i],
                                        wc_S32K3_CryptoCb_RngPerTuple, NULL);
        if (rc != 0) {
            while (registered > 0) {
                registered--;
                wc_CryptoCb_UnRegisterDevice(devIds[registered]);
            }
            return rc;
        }
        registered++;
    }
    return 0;
}

void wc_S32K3_UnRegisterRngDevices(void)
{
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1);
#endif
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1);
#endif
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    wc_CryptoCb_UnRegisterDevice(WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1);
#endif
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_TRNG */
