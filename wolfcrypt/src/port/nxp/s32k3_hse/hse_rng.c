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

/* =============================================================================
 *  Low-Level HSE RNG HAL Services
 * ===========================================================================*/

/* Acquire a channel on WC_HSE_MU_DEFAULT, run fn, release (requires HSE
 * initialized via wolfCrypt_Init() or wc_HSE_Init()). Placed here (cross-TU
 * from hse_rng_api.c) so -O2 does not inline it into all 12 API wrappers. */
uint32_t wc_HSE_RngAutoChannel(uint8_t *pOutput, uint32_t numBytes,
                               uint8_t rngClass, wc_HSE_RngExFn fn)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = fn(WC_HSE_MU_DEFAULT, channel, pOutput, numBytes, rngClass, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

/* RNG buffer mode for wc_HSE_GetRandomInternal(). */
#define WC_HSE_RNG_MODE_AUTO    0
#define WC_HSE_RNG_MODE_BOUNCE  1
#define WC_HSE_RNG_MODE_NATIVE  2

#ifdef WC_HSE_ZERO_COPY_ENABLED
    #define WC_HSE_RNG_IS_BOUNCE(b)  (b)
#else
    /* Zero-copy disabled: always bounce so dead zero-copy branches drop out. */
    #define WC_HSE_RNG_IS_BOUNCE(b)  1
#endif

/* Run one HSE RNG DMA transfer of chunk bytes (bounce or zero-copy). */
static uint32_t wc_HSE_RngRunChunk(uint8_t muInstance, int8_t requestedCh,
                                   uint8_t *pOut, uint32_t chunk,
                                   uint8_t rngClass, void* heap, int useBounce)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *dmaBuf;
    uint32_t cleanSize = 0U;
    uint32_t response;
    int      sendRet;

    (void)useBounce;
    /* Allocate descriptor BEFORE bounce buffer so WC_HSE_CACHE_CLEAN inside
     * wc_HSE_BounceAcquire() runs after all XMALLOC metadata writes. */
    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_RANDOM_NUM,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    if (WC_HSE_RNG_IS_BOUNCE(useBounce)) {
        dmaBuf = wc_HSE_BounceAcquire(muInstance, requestedCh, chunk, heap,
                                      &cleanSize);
        if (dmaBuf == NULL) {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }
    else {
        /* Clean pOut before HSE DMA so dirty D-Cache lines cannot later evict
         * over HSE's output. */
        dmaBuf    = pOut;
        cleanSize = chunk;
        WC_HSE_CACHE_CLEAN(dmaBuf, cleanSize);
    }

    srvDesc->hseSrv.getRandomNumReq.rngClass        = rngClass;
    srvDesc->hseSrv.getRandomNumReq.randomNumLength = chunk;
    srvDesc->hseSrv.getRandomNumReq.pRandomNum =
        (uint32_t)(uintptr_t)dmaBuf;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        /* HSE may still own srvDesc/bounce; park until drained. */
        if (WC_HSE_RNG_IS_BOUNCE(useBounce)) {
            WC_HSE_ABANDON_CHANNEL_BOUNCE(muInstance, requestedCh, srvDesc,
                                          dmaBuf, chunk, heap);
        }
        else {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc,
                                     NULL, 0U, heap);
        }
        return response;
    }

    if (sendRet == 0) {
        WC_HSE_CACHE_INVALIDATE(dmaBuf, cleanSize);
        if (WC_HSE_RNG_IS_BOUNCE(useBounce)) {
            XMEMCPY(pOut, dmaBuf, chunk);
        }
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    if (WC_HSE_RNG_IS_BOUNCE(useBounce)) {
        WC_HSE_BOUNCE_RELEASE(dmaBuf, chunk, cleanSize, heap);
    }
    return response;
}

/* Generate up to WC_HSE_RNG_MAX_SIZE random bytes. mode selects bounce vs
 * zero-copy (AUTO uses zero-copy when pOutput is DMA-eligible, BOUNCE always
 * uses port-owned bounce memory, NATIVE requires DMA-eligible pOutput). */
static uint32_t wc_HSE_GetRandomInternal(uint8_t muInstance,
                                         int8_t requestedCh,
                                         uint8_t *pOutput, uint32_t numBytes,
                                         uint8_t rngClass, void* heap,
                                         int mode)
{
    int useBounce = 1;

    if (pOutput == NULL || numBytes == 0U ||
        numBytes > WC_HSE_RNG_MAX_SIZE) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (mode != WC_HSE_RNG_MODE_BOUNCE) {
        if (wc_HSE_CanDma(pOutput, numBytes)) {
            useBounce = 0;
        }
        else if (mode == WC_HSE_RNG_MODE_NATIVE) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }
#else
    (void)mode;
#endif

#if (WC_HSE_BOUNCE_MAX_CHUNK < WC_HSE_RNG_MAX_SIZE)
    if (useBounce && numBytes > WC_HSE_BOUNCE_MAX_CHUNK) {
        uint32_t offset    = 0U;
        uint32_t remaining = numBytes;

        while (remaining > 0U) {
            uint32_t chunk = remaining;
            uint32_t rsp;

            if (chunk > WC_HSE_BOUNCE_MAX_CHUNK) {
                chunk = WC_HSE_BOUNCE_MAX_CHUNK;
            }
            rsp = wc_HSE_RngRunChunk(muInstance, requestedCh,
                                     pOutput + offset, chunk, rngClass, heap,
                                     1);
            if (rsp != WC_HSE_SRV_RSP_OK) {
                wc_ForceZero(pOutput, offset);
                return rsp;
            }
            offset    += chunk;
            remaining -= chunk;
        }
        return WC_HSE_SRV_RSP_OK;
    }
#endif

    return wc_HSE_RngRunChunk(muInstance, requestedCh, pOutput, numBytes,
                              rngClass, heap, useBounce);
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_GetRandomNumbers_native_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint8_t *pOutput, uint32_t numBytes,
                                           uint8_t rngClass, void* heap)
{
    return wc_HSE_GetRandomInternal(muInstance, requestedCh, pOutput, numBytes,
                                    rngClass, heap, WC_HSE_RNG_MODE_NATIVE);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_GetRandomNumbers_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t *pOutput, uint32_t numBytes,
                                    uint8_t rngClass, void* heap)
{
    return wc_HSE_GetRandomInternal(muInstance, requestedCh, pOutput, numBytes,
                                    rngClass, heap, WC_HSE_RNG_MODE_AUTO);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_GetRandomNumbers_alloc_ex(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t *pOutput, uint32_t numBytes,
                                          uint8_t rngClass, void* heap)
{
    return wc_HSE_GetRandomInternal(muInstance, requestedCh, pOutput, numBytes,
                                    rngClass, heap, WC_HSE_RNG_MODE_BOUNCE);
}
#endif /* !WC_HSE_NO_ALLOC */

/* =============================================================================
 *  wolfCrypt RNG / SEED CryptoCB Handlers
 * ===========================================================================*/

#ifndef WOLFSSL_S32K3_NO_RNG_PRINT
    #define WC_HSE_RNG_CB_PRINTF  WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF
#else
    /* RNG CryptoCB logging suppressed: compiles to no-op. */
    #define WC_HSE_RNG_CB_PRINTF(...)  ((void)0)
#endif

int wc_S32K3_CryptoCb_Rng(wc_CryptoInfo* info)
{
    return wc_S32K3_CryptoCb_RngPerTuple(WC_DEFAULT_RNG_DEVID, info, NULL);
}

static int wc_s32k3_trng_core(byte* output, word32 sz,
                              uint8_t rngClass, uint8_t mu,
                              int8_t channel, void* heap, int mode)
{
    uint32_t hse_response;
    uint32_t bytesRemaining;
    uint32_t offset;
    uint32_t chunkSize;

    if (sz == 0) {
        return 0;
    }

    bytesRemaining = sz;
    offset = 0;

    while (bytesRemaining > 0) {
        if (bytesRemaining > WC_HSE_RNG_MAX_SIZE) {
            chunkSize = WC_HSE_RNG_MAX_SIZE;
        }
        else {
            chunkSize = bytesRemaining;
        }

        hse_response = wc_HSE_GetRandomInternal(
            mu, channel, output + offset, chunkSize, rngClass, heap, mode);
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

int wc_s32k3_trng_ex(byte* output, word32 sz,
                     uint8_t rngClass, uint8_t mu,
                     int8_t channel, void* heap)
{
    return wc_s32k3_trng_core(output, sz, rngClass, mu, channel, heap,
                              WC_HSE_RNG_MODE_AUTO);
}

int wc_s32k3_trng(byte* output, word32 sz, void* heap)
{
    int    ret;
    int8_t channel;

    ret = wc_MU_AcquireChannel(WC_DEFAULT_RNG_MU, WC_HSE_CHANNEL_ANY,
                               &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_trng_ex(output, sz, WC_HSE_DEFAULT_RNG_CLASS,
                           WC_DEFAULT_RNG_MU, channel, heap);
    wc_MU_ReleaseChannel(WC_DEFAULT_RNG_MU, channel);
    return ret;
}

int wc_S32K3_CryptoCb_RngPerTuple(int devId, wc_CryptoInfo* info, void* ctx)
{
    uint8_t rngClass;
    uint8_t mu;
    int     ret;
    int     mode;
    int8_t  channel;
    byte*   out  = NULL;
    word32  sz   = 0;
    void*   heap = NULL;
    (void)ctx;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Switch compiles to compact CSWTCH byte tables on contiguous devIds. */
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
        /* DRBG seed buffer is ephemeral (freed immediately on error in
         * wc_InitRng_ex); bounce so HSE never DMAs into freed seed memory. */
        out  = info->seed.seed;
        sz   = info->seed.sz;
        mode = WC_HSE_RNG_MODE_BOUNCE;
    }
    else if (info->algo_type == WC_ALGO_TYPE_RNG) {
#ifndef WOLFSSL_S32K3_RNG_DIRECT
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#else
        out  = info->rng.out;
        sz   = info->rng.sz;
        mode = WC_HSE_RNG_MODE_AUTO;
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

    if (wc_HSE_IsInitialized() == 0U) {
        return WC_HW_E;
    }

    WC_HSE_RNG_CB_PRINTF(
        "\t==> CryptoCB: RNG - Generating %u bytes (devId=%d)\r\n",
        (unsigned)sz, devId);
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return WC_HW_E;
    }
    ret = wc_s32k3_trng_core(out, sz, rngClass, mu, channel, heap, mode);
    wc_MU_ReleaseChannel(mu, channel);
    WC_HSE_RNG_CB_PRINTF(
        "\t<== CryptoCB: RNG - Complete (ret=%d)\r\n", ret);
    return ret;
}

static const int s_rngDevIds[] = {
    WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0,
    WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0,
    WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0,
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1,
    WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1,
    WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1,
#endif
};

int wc_S32K3_RegisterRngDevices(void)
{
    int rc;
    int registered;
    int i;

    registered = 0;
    for (i = 0; i < (int)(sizeof(s_rngDevIds) / sizeof(s_rngDevIds[0])); i++) {
        rc = wc_CryptoCb_RegisterDevice(s_rngDevIds[i],
                                        wc_S32K3_CryptoCb_RngPerTuple, NULL);
        if (rc != 0) {
            while (registered > 0) {
                registered--;
                wc_CryptoCb_UnRegisterDevice(s_rngDevIds[registered]);
            }
            return rc;
        }
        registered++;
    }
    return 0;
}

void wc_S32K3_UnRegisterRngDevices(void)
{
    int i;

    for (i = 0; i < (int)(sizeof(s_rngDevIds) / sizeof(s_rngDevIds[0])); i++) {
        wc_CryptoCb_UnRegisterDevice(s_rngDevIds[i]);
    }
    return;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_TRNG */
