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

/* --- defined in hse_mu.c ------------------------------------------------- */
#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Return 1 if [p, p+len) is within [WC_HSE_DMA_REACHABLE_BASE, _END) without
 * wraparound and (under WC_HSE_STRICT_CACHE_ALIGN) both p and len are
 * 32-byte (WC_HSE_CACHE_LINE_BYTES) aligned; otherwise return 0. */
WC_HSE_LOCAL int wc_HSE_CanDma(const void *p, uint32_t len);
#endif

/* Zeroize totalLen bytes (skipped if totalLen == 0), clean D-cache lines back
 * to SRAM, and free a cache-line-aligned bounce buffer allocated by
 * wc_HSE_BufferSetup_ex(). Safe on NULL hseBuf. */
WC_HSE_LOCAL void wc_HSE_BufferCleanup_ex(uint8_t *hseBuf, uint32_t totalLen,
                                       void* heap);

/* Allocate one 32B-aligned DMA bounce buffer for numSegments segments, copy
 * non-NULL sources, and clean D-cache. Returns WC_HSE_SRV_RSP_OK or
 * WC_HSE_SRV_RSP_INVALID_PARAM on invalid args, overflow, or OOM. */
WC_HSE_LOCAL uint32_t wc_HSE_BufferSetup_ex(uint32_t numSegments,
                                         const uint32_t *segmentSizes,
                                         const uint8_t **segmentSources,
                                         uint8_t **hseBuf,
                                         uint8_t **segmentPtrs,
                                         void* heap);

/* Allocate (heap) or select (shared-mem) a zeroed descriptor with srvId set
 * for caller-owned (muInstance, channel). Returns NULL on invalid/quarantined
 * channel or OOM. */
WC_HSE_LOCAL volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap);

/* Zeroize and release a descriptor from wc_HSE_PrepareDescriptor_ex() (safe on
 * NULL; frees in heap mode). On timeout, call wc_HSE_AbandonChannel_ex(). */
WC_HSE_LOCAL void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc,
                                 void* heap);

/* Best-effort non-blocking reclaim sweep of all completed quarantined channels
 * (called during device unregister). */
WC_HSE_LOCAL void wc_HSE_ReclaimAllAbandoned(void);

#ifdef WC_HSE_NO_ALLOC
/* Quarantine a timed-out channel whose DMA target is port-owned static storage
 * (never XFREE'd): on late-response reclaim, invalidate, zeroize staticBufSize
 * bytes, and clean D-cache. */
WC_HSE_LOCAL void wc_HSE_AbandonChannelStatic_ex(
    uint8_t muInstance, int8_t channel,
    volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *staticBuf, uint32_t staticBufSize, void* heap);
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
#endif /* S32K3_HSE_INTERNAL_H */
