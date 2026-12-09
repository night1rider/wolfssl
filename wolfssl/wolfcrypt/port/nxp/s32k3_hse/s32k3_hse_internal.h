/* s32k3_hse_internal.h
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

/* Internal cross-translation-unit helpers for the S32K3 HSE port.
 * Not public API - application code should include s32k3_hse_port.h. */

#ifndef S32K3_HSE_INTERNAL_H
#define S32K3_HSE_INTERNAL_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Require 32B cache-line isolation in MT builds with D-cache active
 * (single-threaded builds clean before DMA so no concurrent thread can dirty
 * neighboring bytes on the same 32B cache line before DCIMVAC). */
#if !defined(WC_HSE_DISABLE_CACHE_MANAGEMENT) && \
    !defined(WC_HSE_SINGLE_THREADED)
    #define WC_HSE_STRICT_CACHE_ALIGN
#endif

#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL) && \
    (WC_HSE_AUTO_SCAN_FIRST < 1)
    #error "WC_HSE_AUTO_SCAN_FIRST must be at least 1 unless ADMIN_CHANNEL set"
#endif

/* Port-local yield hook: delegates to optional user XYIELD() without defining
 * the shared XYIELD macro when the integrator leaves it unset. */
#ifdef XYIELD
    #define WC_HSE_YIELD()  XYIELD()
#else
    #define WC_HSE_YIELD()  ((void)0)
#endif

/* Per-(MU, channel) quarantine record for timed-out requests whose DMA
 * descriptor and bounce/attribute buffer may still be owned by HSE until
 * the late response is drained in wc_MU_AcquireChannel(). */
typedef struct {
    volatile wc_hseSrvDescriptor_t* desc;
    uint8_t*  buf;
    uint32_t  bufOrigSize;
    void*     heap;
    uint8_t   bufStatic;
    uint8_t   active;
} wc_HSE_AbandonedSlot_t;

/* --- Level 0: defined in hse_dma.c (pure leaf - zero upward calls) ------- */
WC_HSE_LOCAL void* wc_HSE_DmaAlloc(uint32_t size, void* heap,
                                   uint32_t* outPaddedSize);
WC_HSE_LOCAL void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize,
                                 void* heap);

#ifdef WC_HSE_ENABLE_SHARED_MEM
WC_HSE_LOCAL void wc_HSE_ZeroSharedDescriptors(void);
#define WC_HSE_ZERO_SHARED_DESCRIPTORS()  wc_HSE_ZeroSharedDescriptors()
/* Shared-mem descriptors are static per-(MU, ch); reject quarantined slots. */
#define WC_HSE_DESC_IS_STATIC             1
#else
/* Heap descriptor mode: no static shared-memory descriptor table to zero. */
#define WC_HSE_ZERO_SHARED_DESCRIPTORS()  ((void)0)
#define WC_HSE_DESC_IS_STATIC             0
#endif

#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL)
/* Shared-mem without admin descriptor: reject channel 0. */
#define WC_HSE_IS_CHANNEL_ALLOWED(ch)  ((ch) != 0)
#else
/* Heap or admin-enabled shared-mem: all MU channels are permitted. */
#define WC_HSE_IS_CHANNEL_ALLOWED(ch)  1
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Return 1 if [p, p+len) is within [WC_HSE_DMA_REACHABLE_BASE, _END) without
 * wraparound and (under WC_HSE_STRICT_CACHE_ALIGN) both p and len are
 * 32-byte (WC_HSE_CACHE_LINE_BYTES) aligned; otherwise return 0. */
WC_HSE_LOCAL int wc_HSE_CanDma(const void *p, uint32_t len);
#endif

/* Zeroize totalLen bytes (skipped if totalLen == 0), clean D-cache lines back
 * to SRAM, and free a cache-line-aligned bounce buffer allocated by
 * wc_HSE_BufferSetup_ex(). Safe on NULL hseBuf. */
#define WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalLen, heap) \
    wc_HSE_DmaFree((hseBuf), (totalLen), (heap))

/* Allocate one 32B-aligned DMA bounce buffer for numSegments segments, copy
 * non-NULL sources, and clean D-cache. Returns WC_HSE_SRV_RSP_OK or
 * WC_HSE_SRV_RSP_INVALID_PARAM on invalid args, overflow, or OOM. */
WC_HSE_LOCAL uint32_t wc_HSE_BufferSetup_ex(uint32_t numSegments,
                                         const uint32_t *segmentSizes,
                                         const uint8_t **segmentSources,
                                         uint8_t **hseBuf,
                                         uint8_t **segmentPtrs,
                                         void* heap);

/* Allocate (heap) or select (shared-mem) a zeroed descriptor with srvId set. */
WC_HSE_LOCAL volatile wc_hseSrvDescriptor_t*
    wc_HSE_AllocDescriptor(uint32_t serviceId, uint8_t muInstance,
                           int8_t channel, void* heap);

/* Zeroize and release a descriptor from wc_HSE_PrepareDescriptor_ex() (safe on
 * NULL; frees in heap mode). On timeout, call wc_HSE_AbandonChannel_ex(). */
WC_HSE_LOCAL void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc,
                                 void* heap);

/* Bounce buffer helpers for port-owned DMA staging (heap or static under
 * WC_HSE_NO_ALLOC). */
WC_HSE_LOCAL uint8_t* wc_HSE_BounceAcquire(uint8_t muInstance, int8_t channel,
                                           uint32_t size, void* heap,
                                           uint32_t* outCleanSize);
#ifdef WC_HSE_NO_ALLOC
#define WC_HSE_STATIC_BOUNCE_SIZE      64U
#define WC_HSE_BOUNCE_IS_STATIC        1U
#define WC_HSE_BOUNCE_ABANDON_SZ(sz)   WC_HSE_STATIC_BOUNCE_SIZE
#if (WC_HSE_STATIC_BOUNCE_SIZE < WC_HSE_RNG_MAX_SIZE)
    #define WC_HSE_BOUNCE_MAX_CHUNK    WC_HSE_STATIC_BOUNCE_SIZE
#else
    #define WC_HSE_BOUNCE_MAX_CHUNK    WC_HSE_RNG_MAX_SIZE
#endif
WC_HSE_LOCAL void wc_HSE_BounceRelease(uint8_t* buf, uint32_t origSize,
                                       uint32_t cleanSize, void* heap);
WC_HSE_LOCAL void wc_HSE_DmaReclaimBuf(uint8_t* buf, uint32_t origSize,
                                       void* heap, uint8_t bufStatic);
#define WC_HSE_BOUNCE_RELEASE(buf, origSize, cleanSize, heap) \
    wc_HSE_BounceRelease((buf), (origSize), (cleanSize), (heap))
#define WC_HSE_DMA_RECLAIM_BUF(buf, origSize, heap, bufStatic) \
    wc_HSE_DmaReclaimBuf((buf), (origSize), (heap), (bufStatic))
#else
/* Heap bounce mode: max chunk is WC_HSE_RNG_MAX_SIZE; release/reclaim free. */
#define WC_HSE_BOUNCE_IS_STATIC        0U
#define WC_HSE_BOUNCE_ABANDON_SZ(sz)   (sz)
#define WC_HSE_BOUNCE_MAX_CHUNK        WC_HSE_RNG_MAX_SIZE
#define WC_HSE_BOUNCE_RELEASE(buf, origSize, cleanSize, heap) \
    do { (void)(cleanSize); wc_HSE_DmaFree((buf), (origSize), (heap)); } \
    while (0)
#define WC_HSE_DMA_RECLAIM_BUF(buf, origSize, heap, bufStatic) \
    do { (void)(bufStatic); wc_HSE_DmaFree((buf), (origSize), (heap)); } \
    while (0)
#endif /* WC_HSE_NO_ALLOC */

/* --- Level 1: defined in hse_mu.c / hse_mu_{st,mt}.c --------------------- */
/* Allocate (heap) or select (shared-mem) a zeroed descriptor with srvId set
 * for caller-owned (muInstance, channel). Returns NULL on invalid/quarantined
 * channel or OOM. */
WC_HSE_LOCAL volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap);

/* Internal quarantine/pool glue between hse_mu.c and hse_mu_{st,mt}.c. */
WC_HSE_LOCAL int wc_HSE_ValidateChannelAcquire(
    uint8_t muInstance, int8_t requestedCh, const int8_t* outChannel,
    int8_t* outScanStart, int8_t* outScanEnd);
WC_HSE_LOCAL int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                                        wc_HSE_AbandonedSlot_t* reclaimedOut,
                                        int checkClean);
WC_HSE_LOCAL void wc_HSE_FreeReclaimed(wc_HSE_AbandonedSlot_t* slot);
WC_HSE_LOCAL void wc_HSE_RecordAbandonedChannel(
    uint8_t muInstance, int8_t channel,
    volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap, uint8_t bufStatic);

#ifdef WC_HSE_SINGLE_THREADED
/* Single-threaded build: no per-MU mutexes to init/destroy; DeInit already
 * holds wolfSSL_CryptHwMutex so lockHeld=1 skips re-locking. */
#define WC_HSE_INIT_MU_MUTEXES()           0
#define WC_HSE_DEINIT_MU_MUTEXES()         ((void)0)
WC_HSE_LOCAL void wc_HSE_ReclaimAll(int lockHeld);
#define WC_HSE_RECLAIM_ALL_ABANDONED()     wc_HSE_ReclaimAll(0)
#define WC_HSE_DEINIT_RECLAIM_ABANDONED()  wc_HSE_ReclaimAll(1)
#define WC_HSE_ABANDON_CHANNEL_IMPL        wc_HSE_RecordAbandonedChannel
#else
WC_HSE_LOCAL int  wc_HSE_InitMuMutexes(void);
WC_HSE_LOCAL void wc_HSE_DeInitMuMutexes(void);
WC_HSE_LOCAL void wc_HSE_ReclaimAllAbandoned(void);
WC_HSE_LOCAL void wc_HSE_AbandonChannelImpl(
    uint8_t muInstance, int8_t channel,
    volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap, uint8_t bufStatic);
#define WC_HSE_INIT_MU_MUTEXES()           wc_HSE_InitMuMutexes()
#define WC_HSE_DEINIT_MU_MUTEXES()         wc_HSE_DeInitMuMutexes()
#define WC_HSE_RECLAIM_ALL_ABANDONED()     wc_HSE_ReclaimAllAbandoned()
#define WC_HSE_DEINIT_RECLAIM_ABANDONED()  wc_HSE_ReclaimAllAbandoned()
#define WC_HSE_ABANDON_CHANNEL_IMPL        wc_HSE_AbandonChannelImpl
#endif

#ifdef WC_HSE_NO_ALLOC
#define WC_HSE_ABANDON_CHANNEL_BOUNCE(mu, ch, desc, buf, origSize, heap) \
    WC_HSE_ABANDON_CHANNEL_IMPL((mu), (ch), (desc), (buf),               \
                                WC_HSE_BOUNCE_ABANDON_SZ(origSize),      \
                                (heap), WC_HSE_BOUNCE_IS_STATIC)
#else
/* Heap bounce mode: bufStatic is always 0, delegate to AbandonChannel_ex. */
#define WC_HSE_ABANDON_CHANNEL_BOUNCE(mu, ch, desc, buf, origSize, heap) \
    wc_HSE_AbandonChannel_ex((mu), (ch), (desc), (buf), (origSize), (heap))
#endif

/* --- Level 2: defined in hse_rng.c (used by hse_rng_api.c) --------------- */
#ifdef WOLFSSL_S32K3_TRNG
typedef uint32_t (*wc_HSE_RngExFn)(uint8_t muInstance, int8_t requestedCh,
                                   uint8_t *pOutput, uint32_t numBytes,
                                   uint8_t rngClass, void* heap);
WC_HSE_LOCAL uint32_t wc_HSE_RngAutoChannel(uint8_t *pOutput, uint32_t numBytes,
                                            uint8_t rngClass,
                                            wc_HSE_RngExFn fn);
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
#endif /* S32K3_HSE_INTERNAL_H */
