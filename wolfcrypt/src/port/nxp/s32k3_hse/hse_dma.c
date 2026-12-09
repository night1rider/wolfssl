/* hse_dma.c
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

/* DMA buffer allocation, cache-line alignment, zero-copy bounds validation,
 * heap/static bounce buffers, and service descriptor storage for NXP S32K3 HSE.
 * Pure Level-0 leaf module: makes no calls into MU transport or crypto layers.
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

/* =============================================================================
 *  DMA Heap Allocation (Cache-Line Aligned vs Standard)
 * ===========================================================================*/

#define WC_HSE_ALIGN_UP(sz) \
    (((sz) + (WC_HSE_CACHE_LINE_BYTES - 1U)) & ~(WC_HSE_CACHE_LINE_BYTES - 1U))

#ifdef WC_HSE_STRICT_CACHE_ALIGN
/* Allocate a cache-line aligned and padded buffer from XMALLOC so DCIMVAC
 * never touches allocator headers or neighboring heap objects; raw pointer is
 * stored immediately below alignedAddr in the preceding cache line. */
void* wc_HSE_DmaAlloc(uint32_t size, void* heap, uint32_t* outPaddedSize)
{
    const uint32_t align = WC_HSE_CACHE_LINE_BYTES;
    uint32_t  paddedSize;
    uint32_t  allocSize;
    uint8_t*  raw;
    uintptr_t alignedAddr;
    void**    rawSlot;

    if (size > (0xFFFFFFFFUL - (align * 2U) - (uint32_t)sizeof(void*))) {
        return NULL;
    }

    paddedSize = WC_HSE_ALIGN_UP(size);
    allocSize  = paddedSize + align + (uint32_t)sizeof(void*);
    raw = (uint8_t*)XMALLOC(allocSize, heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (raw == NULL) {
        return NULL;
    }

    alignedAddr = ((uintptr_t)raw + sizeof(void*) + (uintptr_t)(align - 1U)) &
                  ~(uintptr_t)(align - 1U);
    rawSlot = (void**)(alignedAddr - sizeof(void*));
    *rawSlot = (void*)raw;

    *outPaddedSize = paddedSize;
    return (void*)alignedAddr;
}
#define WC_HSE_DMA_CLEAN_SZ(sz)  WC_HSE_ALIGN_UP(sz)
#define WC_HSE_DMA_RAW_PTR(ptr)  (*((void**)((uintptr_t)(ptr) - sizeof(void*))))
#else /* !WC_HSE_STRICT_CACHE_ALIGN */
void* wc_HSE_DmaAlloc(uint32_t size, void* heap, uint32_t* outPaddedSize)
{
    void* ptr = XMALLOC(size, heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (ptr != NULL) {
        *outPaddedSize = size;
    }
    return ptr;
}
#define WC_HSE_DMA_CLEAN_SZ(sz)  (sz)
#define WC_HSE_DMA_RAW_PTR(ptr)  (ptr)
#endif /* WC_HSE_STRICT_CACHE_ALIGN */

void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize, void* heap)
{
    void* raw;

    if (alignedPtr == NULL) {
        return;
    }
    if (origSize > 0U) {
        wc_ForceZero(alignedPtr, origSize);
        /* Flush wiped lines back to SRAM so HSE-written seed/RNG bytes do not
         * linger in physical memory after XFREE. */
        WC_HSE_CACHE_CLEAN(alignedPtr, WC_HSE_DMA_CLEAN_SZ(origSize));
    }
    raw = WC_HSE_DMA_RAW_PTR(alignedPtr);
    XFREE(raw, heap, DYNAMIC_TYPE_TMP_BUFFER);
    return;
}

/* =============================================================================
 *  Zero-Copy Eligibility & Multi-Segment Bounce Buffers
 * ===========================================================================*/

#ifdef WC_HSE_ZERO_COPY_ENABLED
int wc_HSE_CanDma(const void *p, uint32_t len)
{
    uint32_t a;
    uint32_t e;

    /* Reject pointers above 32-bit address space (e.g. LP64 host stack
     * buffers) before truncating to a 32-bit HSE DMA address. */
    if ((uintptr_t)p != (uintptr_t)(uint32_t)(uintptr_t)p) {
        return 0;
    }

    a = (uint32_t)(uintptr_t)p;
    e = a + len;

    if (e < a) {
        return 0;
    }
    if (a < (uint32_t)WC_HSE_DMA_REACHABLE_BASE) {
        return 0;
    }
    if (e > (uint32_t)WC_HSE_DMA_REACHABLE_END) {
        return 0;
    }
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* Zero-copy buffers undergo DCIMVAC per whole cache line; require both
     * start address and length to be cache-line aligned, otherwise bounce. */
    if (((a & (WC_HSE_CACHE_LINE_BYTES - 1U)) != 0U) ||
        ((len & (WC_HSE_CACHE_LINE_BYTES - 1U)) != 0U)) {
        return 0;
    }
#endif
    return 1;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_BufferSetup_ex(uint32_t numSegments,
                               const uint32_t *segmentSizes,
                               const uint8_t **segmentSources,
                               uint8_t **hseBuf,
                               uint8_t **segmentPtrs,
                               void* heap)
{
    uint32_t totalSize;
    uint32_t paddedSize = 0;
    uint32_t offset;
    uint32_t i;

    totalSize = 0;
    for (i = 0; i < numSegments; i++) {
        if (segmentSizes[i] > 0xFFFFFFFFUL - totalSize) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        totalSize += segmentSizes[i];
    }

    if (totalSize == 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    *hseBuf = (uint8_t*)wc_HSE_DmaAlloc(totalSize, heap, &paddedSize);
    if (*hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    offset = 0;
    for (i = 0; i < numSegments; i++) {
        segmentPtrs[i] = *hseBuf + offset;
        if (segmentSources[i] != NULL && segmentSizes[i] > 0) {
            XMEMCPY(segmentPtrs[i], segmentSources[i], segmentSizes[i]);
        }
        offset += segmentSizes[i];
    }

    WC_HSE_CACHE_CLEAN(*hseBuf, paddedSize);

    return WC_HSE_SRV_RSP_OK;
}

/* =============================================================================
 *  Port-Owned Bounce Buffers (Static WC_HSE_NO_ALLOC vs Heap)
 * ===========================================================================*/

#ifdef WC_HSE_NO_ALLOC
/* Static per-(MU, channel) non-cacheable bounce slots used when dynamic
 * allocation is disabled. Each 64B slot (2 cache lines) stays quarantined via
 * s_abandoned[mu][ch] on timeout until drained, so HSE DMA never targets
 * caller-owned or DRBG seed memory. */
static uint8_t s_staticBounce[WC_HSE_NUM_MU_INSTANCES]
                             [WC_HSE_MU_NUM_CHANNELS]
                             [WC_HSE_STATIC_BOUNCE_SIZE] WC_HSE_NC_ATTR;

uint8_t* wc_HSE_BounceAcquire(uint8_t muInstance, int8_t channel,
                              uint32_t size, void* heap,
                              uint32_t* outCleanSize)
{
    uint8_t* bounce;

    (void)size;
    (void)heap;
#ifndef WC_HSE_ENABLE_SHARED_MEM
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return NULL;
    }
#endif
    bounce = s_staticBounce[muInstance][channel];
    *outCleanSize = WC_HSE_STATIC_BOUNCE_SIZE;
    WC_HSE_CACHE_CLEAN(bounce, WC_HSE_STATIC_BOUNCE_SIZE);
    return bounce;
}

void wc_HSE_BounceRelease(uint8_t* buf, uint32_t origSize,
                          uint32_t cleanSize, void* heap)
{
    (void)heap;
    wc_ForceZero(buf, origSize);
    WC_HSE_CACHE_CLEAN(buf, cleanSize);
    return;
}

/* Reclaim a parked DMA buffer after late HSE completion: static bounce slots
 * are invalidated, zeroized, and cleaned; heap buffers are freed. */
void wc_HSE_DmaReclaimBuf(uint8_t* buf, uint32_t origSize, void* heap,
                          uint8_t bufStatic)
{
    if (bufStatic) {
        WC_HSE_CACHE_INVALIDATE(buf, origSize);
        wc_ForceZero(buf, origSize);
        WC_HSE_CACHE_CLEAN(buf, origSize);
        return;
    }
    wc_HSE_DmaFree(buf, origSize, heap);
    return;
}
#else /* !WC_HSE_NO_ALLOC (heap bounce buffers) */
uint8_t* wc_HSE_BounceAcquire(uint8_t muInstance, int8_t channel,
                              uint32_t size, void* heap,
                              uint32_t* outCleanSize)
{
    uint8_t* hseBuf;

    (void)muInstance;
    (void)channel;
    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(size, heap, outCleanSize);
    if (hseBuf != NULL) {
        WC_HSE_CACHE_CLEAN(hseBuf, *outCleanSize);
    }
    return hseBuf;
}
#endif /* WC_HSE_NO_ALLOC */

/* =============================================================================
 *  Service Descriptor Storage (Shared-Memory vs Heap)
 * ===========================================================================*/

#ifdef WC_HSE_ENABLE_SHARED_MEM
#define WC_HSE_DATA_CHANNELS    (WC_HSE_MU_NUM_CHANNELS - 1)

typedef union {
    wc_hseSrvDescriptor_t desc;
    uint8_t pad[WC_HSE_ALIGN_UP(sizeof(wc_hseSrvDescriptor_t))];
} wc_hseDescSlot_t;

static wc_hseDescSlot_t
    wc_hse_desc[WC_HSE_NUM_MU_INSTANCES][WC_HSE_DATA_CHANNELS]
    WC_HSE_NC_ATTR;

#ifdef WC_HSE_ADMIN_CHANNEL
static wc_hseDescSlot_t
    wc_hse_admin_desc[WC_HSE_NUM_MU_INSTANCES][1]
    WC_HSE_NC_ATTR;
#endif

static volatile wc_hseSrvDescriptor_t* wc_HSE_GetDescriptor(uint8_t muInstance,
                                                            int8_t channel)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return NULL;
    }
    if (channel == 0) {
#ifdef WC_HSE_ADMIN_CHANNEL
        return &wc_hse_admin_desc[muInstance][0].desc;
#else
        return NULL;
#endif
    }
    return &wc_hse_desc[muInstance][channel - 1].desc;
}

void wc_HSE_ZeroSharedDescriptors(void)
{
    wc_ForceZero((void*)wc_hse_desc, sizeof(wc_hse_desc));
#ifdef WC_HSE_ADMIN_CHANNEL
    wc_ForceZero((void*)wc_hse_admin_desc, sizeof(wc_hse_admin_desc));
#endif
    return;
}

volatile wc_hseSrvDescriptor_t*
    wc_HSE_AllocDescriptor(uint32_t serviceId, uint8_t muInstance,
                           int8_t channel, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;

    (void)heap;
    srvDesc = wc_HSE_GetDescriptor(muInstance, channel);
    if (srvDesc == NULL) {
        WOLFSSL_HSE_DEBUG_PRINTF("HSE: no shared-memory descriptor for MU %u"
                                 " channel %d\n", (unsigned)muInstance,
                                 (int)channel);
        return NULL;
    }
    XMEMSET((void*)srvDesc, 0, sizeof(wc_hseSrvDescriptor_t));
    srvDesc->srvId = serviceId;
    return srvDesc;
}

void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc, void* heap)
{
    (void)heap;
    if (srvDesc == NULL) {
        return;
    }
    wc_ForceZero((void*)srvDesc, sizeof(wc_hseSrvDescriptor_t));
    return;
}
#else /* !WC_HSE_ENABLE_SHARED_MEM (heap descriptors) */
volatile wc_hseSrvDescriptor_t*
    wc_HSE_AllocDescriptor(uint32_t serviceId, uint8_t muInstance,
                           int8_t channel, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t descPadded;

    (void)muInstance;
    (void)channel;
    srvDesc = (volatile wc_hseSrvDescriptor_t*)wc_HSE_DmaAlloc(
        (uint32_t)sizeof(wc_hseSrvDescriptor_t), heap, &descPadded);
    (void)descPadded;
    if (srvDesc == NULL) {
        return NULL;
    }
    XMEMSET((void*)srvDesc, 0, sizeof(wc_hseSrvDescriptor_t));
    srvDesc->srvId = serviceId;
    return srvDesc;
}

void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc, void* heap)
{
    if (srvDesc == NULL) {
        return;
    }
    wc_HSE_DmaFree((void*)srvDesc, (uint32_t)sizeof(wc_hseSrvDescriptor_t),
                   heap);
    return;
}
#endif /* WC_HSE_ENABLE_SHARED_MEM */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
