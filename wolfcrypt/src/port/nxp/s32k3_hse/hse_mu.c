/* hse_mu.c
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

/* Low-level Messaging Unit (MU) transport, channel/stream pool, IRQ/polling
 * response handling, D-flash wait, descriptor & bounce-buffer tooling, and
 * core HSE bring-up/attribute queries for NXP S32K3 HSE. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

/* Port-local yield hook: delegates to optional user XYIELD() without defining
 * the shared XYIELD macro when the integrator leaves it unset. */
#ifdef XYIELD
    #define WC_HSE_YIELD()  XYIELD()
#else
    #define WC_HSE_YIELD()  ((void)0)
#endif

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif
#ifndef WC_HSE_DISABLE_IRQ
    #include <IntCtrl_Ip.h>
#endif

/* GHS #68-D: sign change when converting negative wolfSSL error codes to
 * uint32_t HSE response returns. */
#if defined(__ghs__)
    #pragma ghs nowarning 68
#endif

/* =============================================================================
 *  HSE CORE FUNCTIONS - Context Management
 * ===========================================================================*/

int wc_hse_context_init_ext(wc_HSE_Context_t** hseCtx, uint32_t hseKeySlot,
                            uint32_t hseKeyGroup, uint32_t hseKeyCatalog,
                            void* heap)
{
    if (hseCtx == NULL) {
        return BAD_FUNC_ARG;
    }

    *hseCtx = (wc_HSE_Context_t*)XMALLOC(sizeof(wc_HSE_Context_t), heap,
                                         DYNAMIC_TYPE_TMP_BUFFER);
    if (*hseCtx == NULL) {
        return MEMORY_E;
    }

    XMEMSET(*hseCtx, 0, sizeof(wc_HSE_Context_t));

    (*hseCtx)->hseKeySlot    = hseKeySlot;
    (*hseCtx)->hseKeyGroup   = hseKeyGroup;
    (*hseCtx)->hseKeyCatalog = hseKeyCatalog;

    return 0;
}

int wc_hse_context_free_ext(wc_HSE_Context_t* hseCtx, void* heap)
{
    if (hseCtx == NULL) {
        return 0;
    }

    if (hseCtx->hseInternalContext != NULL) {
        if (hseCtx->hseInternalContextSize > 0U) {
            wc_ForceZero(hseCtx->hseInternalContext,
                         hseCtx->hseInternalContextSize);
        }
        XFREE(hseCtx->hseInternalContext, heap, DYNAMIC_TYPE_TMP_BUFFER);
        hseCtx->hseInternalContext = NULL;
        hseCtx->hseInternalContextSize = 0U;
    }
    wc_ForceZero(hseCtx, sizeof(wc_HSE_Context_t));
    XFREE(hseCtx, heap, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}

int wc_hse_context_set_stream_wait(wc_HSE_Context_t* hseCtx, int waitForStream)
{
    if (hseCtx == NULL) {
        return BAD_FUNC_ARG;
    }

    hseCtx->hseStreamWait = waitForStream ? 1 : 0;
    return 0;
}

int wc_HSE_IdSetFlags(byte* id, word16 flags)
{
    if (id == NULL) {
        return BAD_FUNC_ARG;
    }
    id[WC_HSE_ID_FLAGS_LO] = (byte)(flags & 0xFFU);
    id[WC_HSE_ID_FLAGS_HI] = (byte)((flags >> 8) & 0xFFU);
    return 0;
}

word16 wc_HSE_IdGetFlags(const byte* id)
{
    if (id == NULL) {
        return 0;
    }
    return (word16)((word16)id[WC_HSE_ID_FLAGS_LO] |
                    ((word16)id[WC_HSE_ID_FLAGS_HI] << 8));
}

/* =============================================================================
 *  MU (Messaging Unit) State Tables
 * ===========================================================================*/

#ifndef WC_HSE_SINGLE_THREADED
#define WC_HSE_MAX_TICKET_QUEUE  64U

/* Per-MU FIFO ticket lock. Trailing pad + alignment keep locks[0] and
 * locks[1] on different cache lines. cancelled_mask bit k (1..63) marks a
 * timed-out waiter at ticket (now_serving + k) so head retirement skips it. */
typedef struct {
    volatile uint32_t next_ticket;
    volatile uint32_t now_serving;
    uint64_t          cancelled_mask;
    uint8_t           _pad[WC_HSE_CACHE_LINE_BYTES -
                           (2U * sizeof(uint32_t)) - sizeof(uint64_t)];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_TicketLock_t;

/* Per-channel claim byte (0=free, 1=claimed). */
typedef struct {
    volatile uint8_t claims[WC_HSE_MU_NUM_CHANNELS];
    uint8_t          _pad[WC_HSE_CACHE_LINE_BYTES - WC_HSE_MU_NUM_CHANNELS];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_ChannelClaimRow_t;

/* Per-stream-slot claim byte. */
typedef struct {
    volatile uint8_t claims[WC_HSE_STREAMS_PER_MU];
    uint8_t          _pad[WC_HSE_CACHE_LINE_BYTES - WC_HSE_STREAMS_PER_MU];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_StreamClaimRow_t;

static wolfSSL_Mutex             s_mu_mutex[WC_HSE_NUM_MU_INSTANCES];
static int                       s_mu_mutex_init = 0;
static wc_HSE_TicketLock_t       s_channel_locks[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_ChannelClaimRow_t  s_channel_claims[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_TicketLock_t       s_stream_locks[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_StreamClaimRow_t   s_stream_claims[WC_HSE_NUM_MU_INSTANCES];

static wc_HSE_TicketLock_t* wc_HSE_GetTicketLock(uint8_t muInstance)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return NULL;
    }
    return &s_channel_locks[muInstance];
}

static volatile uint8_t* wc_HSE_GetChannelClaim(uint8_t muInstance,
                                                int8_t channel)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 ||
        channel >= WC_HSE_MU_NUM_CHANNELS) {
        return NULL;
    }
    return &s_channel_claims[muInstance].claims[channel];
}

static wc_HSE_TicketLock_t* wc_HSE_GetStreamTicketLock(uint8_t muInstance)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return NULL;
    }
    return &s_stream_locks[muInstance];
}

static volatile uint8_t* wc_HSE_GetStreamClaim(uint8_t muInstance,
                                               uint8_t streamId)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        streamId >= WC_HSE_STREAMS_PER_MU) {
        return NULL;
    }
    return &s_stream_claims[muInstance].claims[streamId];
}
#endif /* !WC_HSE_SINGLE_THREADED */

#ifndef WC_HSE_DISABLE_IRQ
/* Per-(mu, ch) IRQ completion flag (1=ready, 0=idle). Only this core's task
 * and ISR touch it, so no cache op is performed on it. */
typedef struct {
    volatile uint8_t flags[WC_HSE_MU_NUM_CHANNELS];
    uint8_t          _pad[WC_HSE_CACHE_LINE_BYTES - WC_HSE_MU_NUM_CHANNELS];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_SignalFlagRow_t;

/* Per-(mu, ch) response slot - ISR drains RR here before setting the flag. */
typedef struct {
    volatile uint32_t resp[WC_HSE_MU_NUM_CHANNELS];
    uint8_t           _pad[WC_HSE_CACHE_LINE_BYTES -
                          (WC_HSE_MU_NUM_CHANNELS * sizeof(uint32_t))];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_ChannelResponseRow_t;

static wc_HSE_SignalFlagRow_t      s_signal_flags[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_ChannelResponseRow_t s_channel_resp[WC_HSE_NUM_MU_INSTANCES];
#endif /* !WC_HSE_DISABLE_IRQ */

/* Shared-memory non-cacheable descriptor table (per MU channel). */
#ifdef WC_HSE_ENABLE_SHARED_MEM
#if !defined(WC_HSE_ADMIN_CHANNEL) && (WC_HSE_AUTO_SCAN_FIRST < 1)
    #error "WC_HSE_AUTO_SCAN_FIRST must be at least 1 unless ADMIN_CHANNEL set"
#endif

#define WC_HSE_DATA_CHANNELS    (WC_HSE_MU_NUM_CHANNELS - 1)

typedef union {
    wc_hseSrvDescriptor_t desc;
    uint8_t pad[((sizeof(wc_hseSrvDescriptor_t) + WC_HSE_CACHE_LINE_BYTES - 1U)
                 / WC_HSE_CACHE_LINE_BYTES) * WC_HSE_CACHE_LINE_BYTES];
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
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return NULL;
    }
    switch (channel) {
        case 0:
#ifdef WC_HSE_ADMIN_CHANNEL
            return &wc_hse_admin_desc[muInstance][0].desc;
#else
            return NULL;
#endif
        default:
            if (channel < 1 || channel >= WC_HSE_MU_NUM_CHANNELS) {
                return NULL;
            }
            return &wc_hse_desc[muInstance][channel - 1].desc;
    }
}
#endif /* WC_HSE_ENABLE_SHARED_MEM */

/* =============================================================================
 *  MU Channel & Stream Pools
 * ===========================================================================*/

static int wc_HSE_InitMuMutexes(void)
{
#ifdef WC_HSE_SINGLE_THREADED
    return 0;
#else
    int ret;
    uint8_t i;

    if (s_mu_mutex_init) {
        return 0;
    }
    for (i = 0; i < WC_HSE_NUM_MU_INSTANCES; i++) {
        ret = wc_InitMutex(&s_mu_mutex[i]);
        if (ret != 0) {
            while (i > 0U) {
                i--;
                (void)wc_FreeMutex(&s_mu_mutex[i]);
            }
            return ret;
        }
    }
    s_mu_mutex_init = 1;
    return 0;
#endif
}

#ifndef WC_HSE_SINGLE_THREADED
static int wc_HSE_EnsureMuMutexes(void)
{
    int initRet;

    if (s_mu_mutex_init) {
        return 0;
    }
    if (wolfSSL_CryptHwMutexLock() != 0) {
        return BAD_MUTEX_E;
    }
    initRet = wc_HSE_InitMuMutexes();
    wolfSSL_CryptHwMutexUnLock();
    if (initRet != 0) {
        return initRet;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_S32K3_DEBUG_TICKETS) && !defined(WC_HSE_SINGLE_THREADED)
static void wc_HSE_ProbeChannelSaturation(uint8_t muInstance)
{
    int8_t            scan_ch;
    int               all_claimed;
    volatile uint8_t *peer_claim;

    all_claimed = 1;
    for (scan_ch = (int8_t)WC_HSE_AUTO_SCAN_FIRST;
         scan_ch <= (int8_t)WC_HSE_AUTO_SCAN_LAST;
         scan_ch++) {
        peer_claim = &s_channel_claims[muInstance].claims[scan_ch];
        if (*peer_claim == 0) {
            all_claimed = 0;
            break;
        }
    }
    if (all_claimed) {
        (void)wc_debug_channel_flight_hse(muInstance,
                                          WC_HSE_DEBUG_FLIGHT_INCREMENT,
                                          NULL);
    }
}
#endif

/* Per-(MU, channel) quarantine for timed-out requests whose DMA descriptor
 * and bounce/attribute buffer may still be owned by HSE until the late
 * response is drained in wc_MU_AcquireChannel(). */
typedef struct {
    volatile wc_hseSrvDescriptor_t* desc;
    uint8_t*  buf;
    uint32_t  bufOrigSize;
    void*     heap;
#ifdef WC_HSE_NO_ALLOC
    uint8_t   bufStatic;
#endif
    uint8_t   active;
} wc_HSE_AbandonedSlot_t;

static wc_HSE_AbandonedSlot_t
    s_abandoned[WC_HSE_NUM_MU_INSTANCES][WC_HSE_MU_NUM_CHANNELS];

static void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize, void* heap);

/* Drain/reclaim a timed-out channel (caller holds CryptHwMutex or s_mu_mutex).
 * Moves parked pointers to *reclaimedOut for deferred free outside the mutex.
 * Returns 1 if not quarantined or just reclaimed, 0 if still busy. */
static int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                                      wc_HSE_AbandonedSlot_t* reclaimedOut)
{
    wc_HSE_AbandonedSlot_t* slot = &s_abandoned[muInstance][channel];
    uint32_t muBase;
    uint32_t mask;
    uint32_t fsr;
    uint32_t tsr;
    uint32_t rsr;
    int      drained = 0;

    if (!slot->active) {
        return 1;
    }

    muBase = wc_MU_GetBaseAddr(muInstance);
    mask   = 1UL << (uint32_t)channel;
    fsr    = WC_MU_REG_READ32(muBase + WC_MU_FSR_OFFSET);
    tsr    = WC_MU_REG_READ32(muBase + WC_MU_TSR_OFFSET);
    if ((fsr & mask) != 0UL || (tsr & mask) == 0UL) {
        return 0;
    }

#ifndef WC_HSE_DISABLE_IRQ
    {
        volatile uint8_t* flag = &s_signal_flags[muInstance].flags[channel];
        uint32_t primask;

        WC_HSE_IRQ_SAVE_DISABLE(primask);
        rsr = WC_MU_REG_READ32(muBase + WC_MU_RSR_OFFSET);
        if ((rsr & mask) != 0UL) {
            (void)WC_MU_REG_READ32(muBase + WC_MU_RR_OFFSET +
                                   ((uint32_t)channel * 4U));
            wc_MU_DisableInterrupts(muInstance, WC_MU_INT_RESPONSE, mask);
            *flag = 0;
            drained = 1;
        }
        else if (*flag != 0) {
            /* Late ISR already drained RR and masked RCR. */
            *flag = 0;
            drained = 1;
        }
        WC_HSE_IRQ_RESTORE(primask);
    }
#else
    rsr = WC_MU_REG_READ32(muBase + WC_MU_RSR_OFFSET);
    if ((rsr & mask) != 0UL) {
        (void)WC_MU_REG_READ32(muBase + WC_MU_RR_OFFSET +
                               ((uint32_t)channel * 4U));
        drained = 1;
    }
#endif

    if (!drained) {
        return 0;
    }

    *reclaimedOut     = *slot;
    slot->desc        = NULL;
    slot->buf         = NULL;
    slot->bufOrigSize = 0U;
    slot->heap        = NULL;
#ifdef WC_HSE_NO_ALLOC
    slot->bufStatic   = 0U;
#endif
    slot->active      = 0U;
    return 1;
}

static void wc_HSE_FreeReclaimed(wc_HSE_AbandonedSlot_t* slot)
{
    if (slot->active) {
        wc_HSE_Cleanup_ex(slot->desc, slot->heap);
#ifdef WC_HSE_NO_ALLOC
        if (slot->bufStatic) {
            WC_HSE_CACHE_INVALIDATE(slot->buf, slot->bufOrigSize);
            wc_ForceZero(slot->buf, slot->bufOrigSize);
            WC_HSE_CACHE_CLEAN(slot->buf, slot->bufOrigSize);
        }
        else
#endif
        {
            wc_HSE_DmaFree(slot->buf, slot->bufOrigSize, slot->heap);
        }
        slot->desc        = NULL;
        slot->buf         = NULL;
        slot->bufOrigSize = 0U;
        slot->heap        = NULL;
#ifdef WC_HSE_NO_ALLOC
        slot->bufStatic   = 0U;
#endif
        slot->active      = 0U;
    }
}

static WC_INLINE void wc_HSE_RecordAbandonedSlot(
    wc_HSE_AbandonedSlot_t* slot,
    volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap, uint8_t bufStatic)
{
#ifndef WC_HSE_NO_ALLOC
    (void)bufStatic;
#endif
    if (!slot->active) {
        slot->desc        = srvDesc;
        slot->buf         = dmaBuf;
        slot->bufOrigSize = dmaBufOrigSize;
        slot->heap        = heap;
#ifdef WC_HSE_NO_ALLOC
        slot->bufStatic   = bufStatic;
#endif
        WC_HSE_MEMORY_BARRIER();
        slot->active      = 1U;
    }
}

static void wc_HSE_AbandonChannelImpl(uint8_t muInstance, int8_t channel,
                                      volatile wc_hseSrvDescriptor_t *srvDesc,
                                      uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                                      void* heap, uint8_t bufStatic)
{
    wc_HSE_AbandonedSlot_t* slot;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return;
    }

    slot = &s_abandoned[muInstance][channel];
#ifndef WC_HSE_SINGLE_THREADED
    if (wc_HSE_EnsureMuMutexes() == 0 &&
        wc_LockMutex(&s_mu_mutex[muInstance]) == 0) {
        wc_HSE_RecordAbandonedSlot(slot, srvDesc, dmaBuf, dmaBufOrigSize, heap,
                                   bufStatic);
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
    }
    else {
        /* Caller still holds *claim == 1 on (muInstance, channel); record
         * with a barrier before release so pointers are never dropped. */
        wc_HSE_RecordAbandonedSlot(slot, srvDesc, dmaBuf, dmaBufOrigSize, heap,
                                   bufStatic);
        WC_HSE_MEMORY_BARRIER();
    }
#else
    wc_HSE_RecordAbandonedSlot(slot, srvDesc, dmaBuf, dmaBufOrigSize, heap,
                               bufStatic);
#endif
}

void wc_HSE_AbandonChannel_ex(uint8_t muInstance, int8_t channel,
                              volatile wc_hseSrvDescriptor_t *srvDesc,
                              uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                              void* heap)
{
    wc_HSE_AbandonChannelImpl(muInstance, channel, srvDesc, dmaBuf,
                              dmaBufOrigSize, heap, 0U);
}

#ifdef WC_HSE_NO_ALLOC
void wc_HSE_AbandonChannelStatic_ex(uint8_t muInstance, int8_t channel,
                                    volatile wc_hseSrvDescriptor_t *srvDesc,
                                    uint8_t *staticBuf, uint32_t staticBufSize,
                                    void* heap)
{
    wc_HSE_AbandonChannelImpl(muInstance, channel, srvDesc, staticBuf,
                              staticBufSize, heap, 1U);
}
#endif

void wc_HSE_ReclaimAllAbandoned(void)
{
    uint8_t mu;
    int8_t  ch;

    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        for (ch = 0; ch < WC_HSE_MU_NUM_CHANNELS; ch++) {
            wc_HSE_AbandonedSlot_t reclaimed;
            XMEMSET(&reclaimed, 0, sizeof(reclaimed));
#ifdef WC_HSE_SINGLE_THREADED
            if (wolfSSL_CryptHwMutexLock() == 0) {
                (void)wc_HSE_TryReclaimAbandoned(mu, ch, &reclaimed);
                /* Keep wolfSSL_CryptHwMutex held while wiping a static
                 * shared-memory descriptor slot. */
                wc_HSE_FreeReclaimed(&reclaimed);
                wolfSSL_CryptHwMutexUnLock();
            }
#else
            {
                int claimedForFree = 0;
                if (s_mu_mutex_init && wc_LockMutex(&s_mu_mutex[mu]) == 0) {
                    volatile uint8_t* claim = &s_channel_claims[mu].claims[ch];
                    if (*claim == 0) {
                        (void)wc_HSE_TryReclaimAbandoned(mu, ch, &reclaimed);
                        if (reclaimed.active) {
                            /* Hold channel claim across wc_HSE_FreeReclaimed
                             * so no concurrent acquirer reuses a static slot
                             * while wc_ForceZero() runs outside the lock. */
                            *claim = 1;
                            claimedForFree = 1;
                        }
                    }
                    wc_UnLockMutex(&s_mu_mutex[mu]);
                }
                wc_HSE_FreeReclaimed(&reclaimed);
                if (claimedForFree) {
                    wc_MU_ReleaseChannel(mu, ch);
                }
            }
#endif
        }
    }
}

#ifndef WC_HSE_SINGLE_THREADED
static WC_INLINE void wc_HSE_TicketAdvance(volatile uint32_t* counter)
{
    if (*counter == 0xFFFFFFFFUL) {
        *counter = 0;
    }
    else {
        (*counter)++;
    }
}
/* Caller holds s_mu_mutex[muInstance] and owns head-of-queue ticket (or is the
 * sole head owner retiring under a broken mutex). Advance now_serving past our
 * ticket and any already-cancelled successor tickets. */
static void wc_HSE_TicketRetireHeadLocked(wc_HSE_TicketLock_t* tl)
{
    do {
        wc_HSE_TicketAdvance(&tl->now_serving);
        tl->cancelled_mask >>= 1;
    } while ((tl->cancelled_mask & 1ULL) != 0ULL);
}

/* Caller holds s_mu_mutex[muInstance]. Issue a FIFO ticket if queue depth is
 * below WC_HSE_MAX_TICKET_QUEUE (64, so every non-head offset fits in the
 * 64-bit cancelled_mask). Returns 0 on success, -1 if queue is full. */
static int wc_HSE_TakeTicketLocked(wc_HSE_TicketLock_t* tl,
                                   uint32_t* outTicket)
{
    if ((uint32_t)(tl->next_ticket - tl->now_serving) >=
        WC_HSE_MAX_TICKET_QUEUE) {
        return -1;
    }
    *outTicket = tl->next_ticket;
    wc_HSE_TicketAdvance(&tl->next_ticket);
    return 0;
}

/* Spin-yield until my_ticket reaches head of queue, counting queue residence
 * toward the caller's single WC_HSE_MU_TIMEOUT budget (*waitCountIO). If the
 * budget expires while still queued, mark our bit in cancelled_mask so head
 * retirement skips us without stranding later waiters. */
static int wc_HSE_WaitForTicketTurn(uint8_t muInstance,
                                    wc_HSE_TicketLock_t* tl,
                                    uint32_t my_ticket,
                                    uint32_t* waitCountIO)
{
    uint32_t waitCount = *waitCountIO;

    while (1) {
        if (wc_LockMutex(&s_mu_mutex[muInstance]) == 0) {
            if (tl->now_serving == my_ticket) {
                wc_UnLockMutex(&s_mu_mutex[muInstance]);
                *waitCountIO = waitCount;
                return 0;
            }
            waitCount++;
            if (waitCount >= WC_HSE_MU_TIMEOUT) {
                uint32_t delta = (uint32_t)(my_ticket - tl->now_serving);
                tl->cancelled_mask |= (1ULL << delta);
                wc_UnLockMutex(&s_mu_mutex[muInstance]);
                return WC_HW_E;
            }
            wc_UnLockMutex(&s_mu_mutex[muInstance]);
        }
        else {
            waitCount++;
            if (waitCount >= WC_HSE_MU_TIMEOUT) {
                /* Broken mutex: wait until our ticket reaches head of queue
                 * (polling volatile now_serving with barriers) and retire it
                 * so later waiters are never stranded. */
                WC_HSE_MEMORY_BARRIER();
                while (tl->now_serving != my_ticket) {
                    WC_HSE_YIELD();
                    WC_HSE_MEMORY_BARRIER();
                }
                wc_HSE_TicketRetireHeadLocked(tl);
                WC_HSE_MEMORY_BARRIER();
                return BAD_MUTEX_E;
            }
        }
        WC_HSE_YIELD();
    }
}

/* Caller holds s_mu_mutex[muInstance] and owns head-of-queue ticket.
 * Claims a clean (or newly reclaimed) channel and advances now_serving. */
static int8_t wc_HSE_TryClaimChannelLocked(
    uint8_t muInstance, int8_t scanStart, int8_t scanEnd,
    wc_HSE_TicketLock_t* tl, wc_HSE_AbandonedSlot_t* reclaimedOut)
{
    int8_t ch;
    volatile uint8_t* claim;

    reclaimedOut->active = 0U;
    for (ch = scanStart; ch < scanEnd; ch++) {
        claim = &s_channel_claims[muInstance].claims[ch];
        if (*claim == 0 &&
            (s_abandoned[muInstance][ch].active
                ? wc_HSE_TryReclaimAbandoned(muInstance, ch, reclaimedOut)
                : wc_MU_IsChannelClean(muInstance, ch))) {
            *claim = 1;
            wc_HSE_TicketRetireHeadLocked(tl);
#if defined(WOLFSSL_S32K3_DEBUG_TICKETS) && !defined(WC_HSE_SINGLE_THREADED)
            wc_HSE_ProbeChannelSaturation(muInstance);
#endif
            return ch;
        }
    }
    return -1;
}

/* Caller holds s_mu_mutex[muInstance] and owns head-of-queue stream ticket. */
static int8_t wc_HSE_TryClaimStreamLocked(uint8_t muInstance,
                                          wc_HSE_TicketLock_t* tl)
{
    uint8_t sid;
    volatile uint8_t* claim;

    for (sid = 0; sid < WC_HSE_STREAMS_PER_MU; sid++) {
        claim = &s_stream_claims[muInstance].claims[sid];
        if (*claim == 0) {
            *claim = 1;
            wc_HSE_TicketRetireHeadLocked(tl);
            return (int8_t)sid;
        }
    }
    return -1;
}
#endif

int wc_MU_AcquireChannel(uint8_t muInstance, int8_t requestedCh,
                         int8_t* outChannel)
{
#ifdef WC_HSE_SINGLE_THREADED
    int ret;
    int8_t ch;
    int8_t scanStart;
    int8_t scanEnd;
    uint32_t waitCount = 0;

    if (outChannel == NULL || muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (requestedCh != WC_HSE_CHANNEL_ANY &&
        (requestedCh < 0 ||
         (uint8_t)requestedCh >= WC_HSE_MU_NUM_CHANNELS)) {
        return BAD_FUNC_ARG;
    }
#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL)
    if (requestedCh == 0) {
        return BAD_FUNC_ARG;
    }
#endif
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }
    if (requestedCh == WC_HSE_CHANNEL_ANY) {
        scanStart = (int8_t)WC_HSE_AUTO_SCAN_FIRST;
        scanEnd   = (int8_t)(WC_HSE_AUTO_SCAN_LAST + 1);
    }
    else {
        scanStart = requestedCh;
        scanEnd   = (int8_t)(requestedCh + 1);
    }
    while (1) {
        for (ch = scanStart; ch < scanEnd; ch++) {
            wc_HSE_AbandonedSlot_t reclaimed;
            reclaimed.active = 0U;
            if (s_abandoned[muInstance][ch].active
                    ? wc_HSE_TryReclaimAbandoned(muInstance, ch, &reclaimed)
                    : wc_MU_IsChannelClean(muInstance, ch)) {
                wc_HSE_FreeReclaimed(&reclaimed);
                *outChannel = ch;
                return 0;
            }
        }
        waitCount++;
        if (waitCount >= WC_HSE_MU_TIMEOUT) {
            wolfSSL_CryptHwMutexUnLock();
            return WC_HW_E;
        }
        WC_HSE_YIELD();
    }
#else
    wc_HSE_TicketLock_t* tl;
    wc_HSE_AbandonedSlot_t reclaimed;
    uint32_t my_ticket;
    uint32_t waitCount;
    int8_t   ch;
    int8_t   scanStart;
    int8_t   scanEnd;
    int      atHead = 0;
    int      ret;

    if (outChannel == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_HSE_EnsureMuMutexes();
    if (ret != 0) {
        return ret;
    }

    tl = wc_HSE_GetTicketLock(muInstance);
    if (tl == NULL) {
        return BAD_FUNC_ARG;
    }
    if (requestedCh != WC_HSE_CHANNEL_ANY &&
        (requestedCh < 0 ||
         (uint8_t)requestedCh >= WC_HSE_MU_NUM_CHANNELS)) {
        return BAD_FUNC_ARG;
    }
#if defined(WC_HSE_ENABLE_SHARED_MEM) && !defined(WC_HSE_ADMIN_CHANNEL)
    if (requestedCh == 0) {
        return BAD_FUNC_ARG;
    }
#endif

    if (requestedCh == WC_HSE_CHANNEL_ANY) {
        scanStart = (int8_t)WC_HSE_AUTO_SCAN_FIRST;
        scanEnd   = (int8_t)(WC_HSE_AUTO_SCAN_LAST + 1);
    }
    else {
        scanStart = requestedCh;
        scanEnd   = (int8_t)(requestedCh + 1);
    }

    /* (1) Take a FIFO ticket; if already at head, claim under the same lock. */
    if (wc_LockMutex(&s_mu_mutex[muInstance]) != 0) {
        return BAD_MUTEX_E;
    }
    if (wc_HSE_TakeTicketLocked(tl, &my_ticket) != 0) {
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
        return WC_HW_E;
    }
    if (tl->now_serving == my_ticket) {
        ch = wc_HSE_TryClaimChannelLocked(muInstance, scanStart, scanEnd,
                                          tl, &reclaimed);
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
        wc_HSE_FreeReclaimed(&reclaimed);
        if (ch >= 0) {
            *outChannel = ch;
            return 0;
        }
        atHead = 1;
    }
    else {
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
    }

    /* (2) Spin-yield until it is our turn, counting toward the total budget. */
    waitCount = 0;
    if (!atHead) {
        ret = wc_HSE_WaitForTicketTurn(muInstance, tl, my_ticket, &waitCount);
        if (ret != 0) {
            return ret;
        }
    }

    /* (3) Head of queue: claim a clean channel and retire our ticket.
     * Remaining budget is (WC_HSE_MU_TIMEOUT - waitCount). */
    while (1) {
        if (wc_LockMutex(&s_mu_mutex[muInstance]) == 0) {
            ch = wc_HSE_TryClaimChannelLocked(muInstance, scanStart, scanEnd,
                                              tl, &reclaimed);
            wc_UnLockMutex(&s_mu_mutex[muInstance]);
            wc_HSE_FreeReclaimed(&reclaimed);
            if (ch >= 0) {
                *outChannel = ch;
                return 0;
            }
        }
        waitCount++;
        if (waitCount >= WC_HSE_MU_TIMEOUT) {
            if (wc_LockMutex(&s_mu_mutex[muInstance]) == 0) {
                wc_HSE_TicketRetireHeadLocked(tl);
                wc_UnLockMutex(&s_mu_mutex[muInstance]);
                return WC_HW_E;
            }
            /* Head-of-queue owner retires its own ticket with a barrier so
             * later waiters are not stranded by a broken mutex. */
            WC_HSE_MEMORY_BARRIER();
            wc_HSE_TicketRetireHeadLocked(tl);
            WC_HSE_MEMORY_BARRIER();
            return BAD_MUTEX_E;
        }
        WC_HSE_YIELD();
    }
#endif /* WC_HSE_SINGLE_THREADED */
}

void wc_MU_ReleaseChannel(uint8_t muInstance, int8_t channel)
{
#ifdef WC_HSE_SINGLE_THREADED
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 ||
        (uint8_t)channel >= WC_HSE_MU_NUM_CHANNELS) {
        return;
    }
    wolfSSL_CryptHwMutexUnLock();
    return;
#else
    volatile uint8_t* claim = wc_HSE_GetChannelClaim(muInstance, channel);

    if (claim == NULL) {
        return;
    }
    if (wc_LockMutex(&s_mu_mutex[muInstance]) != 0) {
        WC_HSE_MEMORY_BARRIER();
        *claim = 0;
        WC_HSE_MEMORY_BARRIER();
        return;
    }
    *claim = 0;
    wc_UnLockMutex(&s_mu_mutex[muInstance]);
#endif
}

int wc_HSE_AcquireStream(uint8_t muInstance, int8_t* outStreamId)
{
#ifdef WC_HSE_SINGLE_THREADED
    if (outStreamId == NULL || muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    *outStreamId = 0;
    return 0;
#else
    wc_HSE_TicketLock_t* tl;
    uint32_t my_ticket;
    uint32_t waitCount;
    int8_t   sid;
    int      atHead = 0;
    int      ret;

    if (outStreamId == NULL) {
        return BAD_FUNC_ARG;
    }
    tl = wc_HSE_GetStreamTicketLock(muInstance);
    if (tl == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_HSE_EnsureMuMutexes();
    if (ret != 0) {
        return ret;
    }

    if (wc_LockMutex(&s_mu_mutex[muInstance]) != 0) {
        return BAD_MUTEX_E;
    }
    if (wc_HSE_TakeTicketLocked(tl, &my_ticket) != 0) {
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
        return WC_HW_E;
    }
    if (tl->now_serving == my_ticket) {
        sid = wc_HSE_TryClaimStreamLocked(muInstance, tl);
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
        if (sid >= 0) {
            *outStreamId = sid;
            return 0;
        }
        atHead = 1;
    }
    else {
        wc_UnLockMutex(&s_mu_mutex[muInstance]);
    }

    waitCount = 0;
    if (!atHead) {
        ret = wc_HSE_WaitForTicketTurn(muInstance, tl, my_ticket, &waitCount);
        if (ret != 0) {
            return ret;
        }
    }

    while (1) {
        if (wc_LockMutex(&s_mu_mutex[muInstance]) == 0) {
            sid = wc_HSE_TryClaimStreamLocked(muInstance, tl);
            wc_UnLockMutex(&s_mu_mutex[muInstance]);
            if (sid >= 0) {
                *outStreamId = sid;
                return 0;
            }
        }
        waitCount++;
        if (waitCount >= WC_HSE_MU_TIMEOUT) {
            if (wc_LockMutex(&s_mu_mutex[muInstance]) == 0) {
                wc_HSE_TicketRetireHeadLocked(tl);
                wc_UnLockMutex(&s_mu_mutex[muInstance]);
                return WC_HW_E;
            }
            /* Head-of-queue owner retires its own ticket with a barrier so
             * later waiters are not stranded by a broken mutex. */
            WC_HSE_MEMORY_BARRIER();
            wc_HSE_TicketRetireHeadLocked(tl);
            WC_HSE_MEMORY_BARRIER();
            return BAD_MUTEX_E;
        }
        WC_HSE_YIELD();
    }
#endif /* WC_HSE_SINGLE_THREADED */
}

void wc_HSE_ReleaseStream(uint8_t muInstance, int8_t streamId)
{
#ifdef WC_HSE_SINGLE_THREADED
    (void)muInstance;
    (void)streamId;
    return;
#else
    volatile uint8_t* claim;

    if (streamId < 0) {
        return;
    }
    claim = wc_HSE_GetStreamClaim(muInstance, (uint8_t)streamId);
    if (claim == NULL) {
        return;
    }
    if (wc_LockMutex(&s_mu_mutex[muInstance]) != 0) {
        WC_HSE_MEMORY_BARRIER();
        *claim = 0;
        WC_HSE_MEMORY_BARRIER();
        return;
    }
    *claim = 0;
    wc_UnLockMutex(&s_mu_mutex[muInstance]);
#endif
}

#if defined(WOLFSSL_S32K3_DEBUG_TICKETS) && !defined(WC_HSE_SINGLE_THREADED)
uint32_t wc_HSE_DebugChannelTickets(uint8_t muInstance)
{
    wc_HSE_TicketLock_t *lock;

    lock = wc_HSE_GetTicketLock(muInstance);
    if (lock == NULL) {
        return 0U;
    }
    return lock->next_ticket;
}

uint32_t wc_HSE_DebugStreamTickets(uint8_t muInstance)
{
    wc_HSE_TicketLock_t *lock;

    lock = wc_HSE_GetStreamTicketLock(muInstance);
    if (lock == NULL) {
        return 0U;
    }
    return lock->next_ticket;
}

/* Cache-line isolated flight counter so DCIMVAC never clobbers adjacent .bss */
typedef struct {
    uint32_t count;
    uint8_t  _pad[WC_HSE_CACHE_LINE_BYTES - sizeof(uint32_t)];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_FlightCounter_t;

static wc_HSE_FlightCounter_t s_channel_flight_count[WC_HSE_NUM_MU_INSTANCES];

int wc_debug_channel_flight_hse(uint8_t muInstance, int cmd, uint32_t *out)
{
    uint32_t value;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (cmd == WC_HSE_DEBUG_FLIGHT_INCREMENT) {
        s_channel_flight_count[muInstance].count++;
        return 0;
    }
    if (cmd == WC_HSE_DEBUG_FLIGHT_READ) {
        if (out == NULL) {
            return BAD_FUNC_ARG;
        }
        value = s_channel_flight_count[muInstance].count;
        *out = value;
        return 0;
    }
    return BAD_FUNC_ARG;
}

void wc_HSE_DebugSeedTickets(uint8_t muInstance, uint32_t value)
{
    wc_HSE_TicketLock_t *lock;
    unsigned int         i;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return;
    }
    if (wc_HSE_EnsureMuMutexes() != 0) {
        return;
    }
    if (wc_LockMutex(&s_mu_mutex[muInstance]) != 0) {
        return;
    }

    for (i = 0; i < WC_HSE_MU_NUM_CHANNELS; i++) {
        s_channel_claims[muInstance].claims[i] = 0;
    }
    for (i = 0; i < WC_HSE_STREAMS_PER_MU; i++) {
        s_stream_claims[muInstance].claims[i] = 0;
    }

    lock = &s_channel_locks[muInstance];
    lock->next_ticket    = value;
    lock->now_serving    = value;
    lock->cancelled_mask = 0ULL;
    lock = &s_stream_locks[muInstance];
    lock->next_ticket    = value;
    lock->now_serving    = value;
    lock->cancelled_mask = 0ULL;

    wc_UnLockMutex(&s_mu_mutex[muInstance]);
}
#endif /* WOLFSSL_S32K3_DEBUG_TICKETS && !WC_HSE_SINGLE_THREADED */

/* =============================================================================
 *  MU Register Access, Interrupts & Request Dispatch
 * ===========================================================================*/

uint8_t wc_MU_IsTransmitReady(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase;
    uint32_t tsr;

    if (channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return 0;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return 0;
    }
    tsr = WC_MU_REG_READ32(muBase + WC_MU_TSR_OFFSET);
    return ((tsr & (1UL << (uint32_t)channel)) != 0UL) ? 1U : 0U;
}

uint8_t wc_MU_IsReceiveReady(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase;
    uint32_t rsr;

    if (channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return 0;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return 0;
    }
    rsr = WC_MU_REG_READ32(muBase + WC_MU_RSR_OFFSET);
    return ((rsr & (1UL << (uint32_t)channel)) != 0UL) ? 1U : 0U;
}

uint8_t wc_MU_IsChannelClean(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase;
    uint32_t mask;
    uint32_t fsr;
    uint32_t tsr;
    uint32_t rsr;

    if (channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return 0;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return 0;
    }
    mask   = 1UL << (uint32_t)channel;
    fsr    = WC_MU_REG_READ32(muBase + WC_MU_FSR_OFFSET);
    tsr    = WC_MU_REG_READ32(muBase + WC_MU_TSR_OFFSET);
    rsr    = WC_MU_REG_READ32(muBase + WC_MU_RSR_OFFSET);

    if ((fsr & mask) != 0UL) {
        return 0;
    }
    if ((tsr & mask) == 0UL) {
        return 0;
    }
    if ((rsr & mask) != 0UL) {
        return 0;
    }
    return 1;
}

static uint32_t wc_MU_IE_RegOffset(wc_MU_InterruptType_t type)
{
    switch (type) {
        case WC_MU_INT_ACK_REQUEST: return WC_MU_TCR_OFFSET;
        case WC_MU_INT_RESPONSE:    return WC_MU_RCR_OFFSET;
        case WC_MU_INT_SYS_EVENT:   return WC_MU_GIER_OFFSET;
        default:                    return 0U;
    }
}

void wc_MU_EnableInterrupts(uint8_t muInstance,
                            wc_MU_InterruptType_t type,
                            uint32_t mask)
{
    uint32_t muBase;
    uint32_t offset;
    uint32_t reg;
    uint32_t primask;

    offset = wc_MU_IE_RegOffset(type);
    if (offset == 0U) {
        return;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return;
    }
    if (type == WC_MU_INT_ACK_REQUEST || type == WC_MU_INT_RESPONSE) {
        mask &= WC_MU_CHANNEL_MASK;
    }

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    reg = WC_MU_REG_READ32(muBase + offset);
    reg |= mask;
    WC_MU_REG_WRITE32(muBase + offset, reg);
    WC_HSE_IRQ_RESTORE(primask);
}

void wc_MU_DisableInterrupts(uint8_t muInstance,
                             wc_MU_InterruptType_t type,
                             uint32_t mask)
{
    uint32_t muBase;
    uint32_t offset;
    uint32_t reg;
    uint32_t primask;

    offset = wc_MU_IE_RegOffset(type);
    if (offset == 0U) {
        return;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return;
    }
    if (type == WC_MU_INT_ACK_REQUEST || type == WC_MU_INT_RESPONSE) {
        mask &= WC_MU_CHANNEL_MASK;
    }

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    reg = WC_MU_REG_READ32(muBase + offset);
    reg &= ~mask;
    WC_MU_REG_WRITE32(muBase + offset, reg);
    WC_HSE_IRQ_RESTORE(primask);
}

int wc_MU_SendRequest(uint8_t muInstance, int8_t channel,
                      wc_hseSrvDescriptor_t *pDescriptor)
{
    uint32_t muBase;
    uint32_t fsr_addr;
    uint32_t tsr_addr;
    uint32_t tr_addr;
    uint32_t chMask;
#ifndef WC_HSE_DISABLE_IRQ
    volatile uint8_t* flag;
#endif
    uint32_t count = 0;

    if (channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return -1;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return -1;
    }
    chMask   = 1UL << (uint32_t)channel;
    fsr_addr = muBase + WC_MU_FSR_OFFSET;
    tsr_addr = muBase + WC_MU_TSR_OFFSET;
    tr_addr  = muBase + WC_MU_TR_OFFSET + ((uint32_t)channel * 4U);

    /* Wait for both TX register empty (TSR) and channel not busy (FSR) before
     * submitting, which is required when reusing a channel across multi-chunk
     * calls or transient retries. */
    while (((WC_MU_REG_READ32(tsr_addr) & chMask) == 0UL) ||
           ((WC_MU_REG_READ32(fsr_addr) & chMask) != 0UL)) {
        count++;
        if (count >= WC_HSE_MU_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "ERROR: MU Transmit timeout on channel %d\n", channel);
            return -1;
        }
        WC_HSE_YIELD();
    }

#ifndef WC_HSE_DISABLE_IRQ
    /* Pre-arm the IRQ wait before writing TR to prevent a missed-edge race. */
    flag = &s_signal_flags[muInstance].flags[channel];
    *flag = 0;
    WC_HSE_BARRIER_DSB();
    wc_MU_EnableInterrupts(muInstance, WC_MU_INT_RESPONSE, chMask);
    WC_HSE_BARRIER_DSB();
#endif

    WC_MU_REG_WRITE32(tr_addr, (uint32_t)(uintptr_t)pDescriptor);

    return 0;
}

uint32_t wc_MU_ReceiveResponse(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase;
#ifndef WC_HSE_DISABLE_IRQ
    volatile uint8_t*  flag;
    volatile uint32_t* respSlot;
    uint32_t           response;
    uint32_t           count = 0;
#else
    uint32_t rsr_addr;
    uint32_t rr_addr;
    uint32_t chMask;
    uint32_t count = 0;
#endif

    if (channel < 0 || channel >= WC_HSE_MU_NUM_CHANNELS) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }

#ifndef WC_HSE_DISABLE_IRQ
    flag     = &s_signal_flags[muInstance].flags[channel];
    respSlot = &s_channel_resp[muInstance].resp[channel];
    while (*flag == 0) {
        count++;
        if (count >= WC_HSE_MU_IRQ_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "ERROR: MU IRQ Receive timeout on channel %d\n", channel);
            (void)muBase;
            return WC_HSE_SRV_RSP_TIMEOUT;
        }
        WC_HSE_YIELD();
    }
    response = *respSlot;
    *flag = 0;
    (void)muBase;
    return response;
#else
    chMask   = 1UL << (uint32_t)channel;
    rsr_addr = muBase + WC_MU_RSR_OFFSET;
    rr_addr  = muBase + WC_MU_RR_OFFSET + ((uint32_t)channel * 4U);
    while ((WC_MU_REG_READ32(rsr_addr) & chMask) == 0UL) {
        count++;
        if (count >= WC_HSE_MU_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "ERROR: MU Receive timeout on channel %d\n", channel);
            return WC_HSE_SRV_RSP_TIMEOUT;
        }
        WC_HSE_YIELD();
    }
    return WC_MU_REG_READ32(rr_addr);
#endif
}

#ifndef WC_HSE_DISABLE_IRQ
void wc_HSE_MU_IRQHandler(uint8_t muInstance)
{
    uint32_t muBase;
    uint32_t rsr;
    int8_t   ch;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    /* Only drain channels whose RX interrupt this port enabled in RCR so we
     * never steal polled responses owned by another driver (e.g. channel 0). */
    rsr    = WC_MU_REG_READ32(muBase + WC_MU_RSR_OFFSET) &
             WC_MU_REG_READ32(muBase + WC_MU_RCR_OFFSET);
    if (rsr == 0UL) {
        return;
    }

    for (ch = 0; ch < WC_HSE_MU_NUM_CHANNELS; ch++) {
        if ((rsr & (1UL << (uint32_t)ch)) != 0UL) {
            s_channel_resp[muInstance].resp[ch] =
                WC_MU_REG_READ32(muBase + WC_MU_RR_OFFSET +
                                 ((uint32_t)ch * 4U));
        }
    }
    WC_HSE_BARRIER_DSB();
    wc_MU_DisableInterrupts(muInstance, WC_MU_INT_RESPONSE, rsr);
    for (ch = 0; ch < WC_HSE_MU_NUM_CHANNELS; ch++) {
        if ((rsr & (1UL << (uint32_t)ch)) != 0UL) {
            s_signal_flags[muInstance].flags[ch] = 1;
        }
    }
}

void wc_HSE_MU0_IRQHandler(void)
{
    wc_HSE_MU_IRQHandler(0);
}

#if (WC_HSE_NUM_MU_INSTANCES >= 2)
void wc_HSE_MU1_IRQHandler(void)
{
    wc_HSE_MU_IRQHandler(1);
}
#endif
#endif /* !WC_HSE_DISABLE_IRQ */

uint16_t wc_HSE_MU_GetHseStatus(uint8_t muInstance)
{
    uint32_t muBase = wc_MU_GetBaseAddr(muInstance);
    uint32_t fsr;

    if (muBase == 0U) {
        return 0U;
    }
    fsr = WC_MU_REG_READ32(muBase + WC_MU_FSR_OFFSET);
    return (uint16_t)((fsr & WC_HSE_FSR_HSE_STATUS_MASK) >>
                      WC_HSE_FSR_HSE_STATUS_SHIFT);
}

static int wc_HSE_SrvUsesRng(uint32_t srvId)
{
#ifdef WC_HSE_RNG_RETRY_SRV_USES_RNG
    return WC_HSE_RNG_RETRY_SRV_USES_RNG(srvId) ? 1 : 0;
#else
    switch (srvId) {
        case WC_HSE_SRV_ID_GET_RANDOM_NUM:
#ifdef HSE_SRV_ID_SIGN
        case HSE_SRV_ID_SIGN:
#endif
#ifdef HSE_SRV_ID_KEY_GENERATE
        case HSE_SRV_ID_KEY_GENERATE:
#endif
#ifdef HSE_SRV_ID_IMPORT_KEY
        case HSE_SRV_ID_IMPORT_KEY:
#endif
#ifdef HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET
        case HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET:
#endif
            return 1;
        default:
            return 0;
    }
#endif
}

static int wc_HSE_RNG_retry(uint8_t muInstance, uint32_t response,
                            uint32_t srvId)
{
    if (!wc_HSE_SrvUsesRng(srvId)) {
        return 0;
    }
#ifdef WC_HSE_SRV_RSP_RNG_INIT_IN_PROGRESS
    if (response == WC_HSE_SRV_RSP_RNG_INIT_IN_PROGRESS) {
        uint32_t tries = WC_HSE_RNG_INIT_TIMEOUT;
        while ((wc_HSE_MU_GetHseStatus(muInstance) &
                WC_HSE_STATUS_RNG_INIT_OK) == 0U) {
            if (tries == 0U) {
                return 0;
            }
            tries--;
            WC_HSE_YIELD();
        }
        return 1;
    }
#else
    (void)muInstance;
#endif
    if (response == WC_HSE_SRV_RSP_GENERAL_ERROR) {
        return 1;
    }
    return 0;
}

#ifndef WC_HSE_NO_DFLASH_WAIT
/* Returns 1 if this request may access NVM/data flash (wait on
 * FLASH->MCRS[DONE] per NXP AN13388, hal_nxp S32K344_FLASH.h, and
 * mcux-devices-mcx MCXE31B_COMMON.h; service IDs from public hal_nxp /
 * nxp-mcuxpresso/ele_hseb hse_interface.h, including KHTT/PUSH_MSC_KEYS). */
static int wc_HSE_SrvUsesDflash(const wc_hseSrvDescriptor_t *pDescriptor)
{
    hseKeyHandle_t keyHandle = HSE_INVALID_KEY_HANDLE;

    switch (pDescriptor->srvId) {
#ifdef HSE_SRV_ID_SET_ATTR
        case HSE_SRV_ID_SET_ATTR:
#endif
#ifdef HSE_SRV_ID_GET_ATTR
        case HSE_SRV_ID_GET_ATTR:
#endif
#ifdef HSE_SRV_ID_SBAF_UPDATE
        case HSE_SRV_ID_SBAF_UPDATE:
#endif
#ifdef HSE_SRV_ID_ERASE_HSE_NVM_DATA
        case HSE_SRV_ID_ERASE_HSE_NVM_DATA:
#endif
#ifdef HSE_SRV_ID_ERASE_FW
        case HSE_SRV_ID_ERASE_FW:
#endif
#ifdef HSE_SRV_ID_ACTIVATE_PASSIVE_BLOCK
        case HSE_SRV_ID_ACTIVATE_PASSIVE_BLOCK:
#endif
#ifdef HSE_SRV_ID_PUBLISH_NVM_KEYSTORE_RAM_TO_FLASH
        case HSE_SRV_ID_PUBLISH_NVM_KEYSTORE_RAM_TO_FLASH:
#endif
#ifdef HSE_SRV_ID_CONFIG_KHTT
        case HSE_SRV_ID_CONFIG_KHTT:
#endif
#ifdef HSE_SRV_ID_PUSH_MSC_KEYS
        case HSE_SRV_ID_PUSH_MSC_KEYS:
#endif
#ifdef HSE_SRV_ID_LOAD_ECC_CURVE
        case HSE_SRV_ID_LOAD_ECC_CURVE:
#endif
#ifdef HSE_SRV_ID_FORMAT_KEY_CATALOGS
        case HSE_SRV_ID_FORMAT_KEY_CATALOGS:
#endif
#ifdef HSE_SRV_ID_ERASE_KEY
        case HSE_SRV_ID_ERASE_KEY:
#endif
#ifdef HSE_SRV_ID_GET_KEY_INFO
        case HSE_SRV_ID_GET_KEY_INFO:
#endif
#ifdef HSE_SRV_ID_IMPORT_KEY
        case HSE_SRV_ID_IMPORT_KEY:
#endif
#ifdef HSE_SRV_ID_EXPORT_KEY
        case HSE_SRV_ID_EXPORT_KEY:
#endif
#ifdef HSE_SRV_ID_KEY_GENERATE
        case HSE_SRV_ID_KEY_GENERATE:
#endif
#ifdef HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET
        case HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET:
#endif
#ifdef HSE_SRV_ID_KEY_DERIVE
        case HSE_SRV_ID_KEY_DERIVE:
#endif
#ifdef HSE_SRV_ID_KEY_DERIVE_COPY
        case HSE_SRV_ID_KEY_DERIVE_COPY:
#endif
#ifdef HSE_SRV_ID_KEY_VERIFY
        case HSE_SRV_ID_KEY_VERIFY:
#endif
#ifdef HSE_SRV_ID_SHE_LOAD_KEY
        case HSE_SRV_ID_SHE_LOAD_KEY:
#endif
#ifdef HSE_SRV_ID_INCREMENT_COUNTER
        case HSE_SRV_ID_INCREMENT_COUNTER:
#endif
#ifdef HSE_SRV_ID_CONFIG_COUNTER
        case HSE_SRV_ID_CONFIG_COUNTER:
#endif
#ifdef HSE_SRV_ID_SMR_ENTRY_INSTALL
        case HSE_SRV_ID_SMR_ENTRY_INSTALL:
#endif
#ifdef HSE_SRV_ID_SMR_VERIFY
        case HSE_SRV_ID_SMR_VERIFY:
#endif
#ifdef HSE_SRV_ID_CORE_RESET_ENTRY_INSTALL
        case HSE_SRV_ID_CORE_RESET_ENTRY_INSTALL:
#endif
#ifdef HSE_SRV_ID_SMR_ENTRY_ERASE
        case HSE_SRV_ID_SMR_ENTRY_ERASE:
#endif
#ifdef HSE_SRV_ID_CORE_RESET_ENTRY_ERASE
        case HSE_SRV_ID_CORE_RESET_ENTRY_ERASE:
#endif
            return 1;
#ifdef HSE_SRV_ID_MAC
        case HSE_SRV_ID_MAC:
            keyHandle = pDescriptor->hseSrv.macReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_FAST_CMAC
        case HSE_SRV_ID_FAST_CMAC:
            keyHandle = pDescriptor->hseSrv.fastCmacReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_SYM_CIPHER
        case HSE_SRV_ID_SYM_CIPHER:
            keyHandle = pDescriptor->hseSrv.symCipherReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_AEAD
        case HSE_SRV_ID_AEAD:
            keyHandle = pDescriptor->hseSrv.aeadReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_SIGN
        case HSE_SRV_ID_SIGN:
            keyHandle = pDescriptor->hseSrv.signReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_RSA_CIPHER
        case HSE_SRV_ID_RSA_CIPHER:
            keyHandle = pDescriptor->hseSrv.rsaCipherReq.keyHandle;
            break;
#endif
        default:
#ifdef WC_HSE_DFLASH_SRV_EXTRA
            return WC_HSE_DFLASH_SRV_EXTRA(pDescriptor->srvId) ? 1 : 0;
#else
            return 0;
#endif
    }

    if (keyHandle == HSE_INVALID_KEY_HANDLE) {
        return 0;
    }
    if (GET_CATALOG_ID(keyHandle) == HSE_KEY_CATALOG_ID_NVM) {
        return 1;
    }
    return 0;
}

static int wc_HSE_WaitDflashDone(void)
{
    uint32_t count = 0;

    while ((WC_MU_REG_READ32(WC_HSE_FLASH_MCRS_ADDR) &
            WC_HSE_FLASH_MCRS_DONE) == 0U) {
        count++;
        if (count >= WC_HSE_DFLASH_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF("ERROR: Data Flash busy timeout\n");
            return -1;
        }
        WC_HSE_YIELD();
    }
    return 0;
}
#endif /* !WC_HSE_NO_DFLASH_WAIT */

int wc_HSE_SendServiceRequest(uint8_t muInstance,
                              int8_t  requestedCh,
                              wc_hseSrvDescriptor_t *pDescriptor,
                              uint32_t *pResponse)
{
    int sendStatus;
    int retry;

    if (pResponse == NULL) {
        return -1;
    }
    *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
    if (pDescriptor == NULL) {
        return -1;
    }
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        requestedCh < 0 ||
        (uint8_t)requestedCh >= WC_HSE_MU_NUM_CHANNELS) {
        return -1;
    }
    /* Fail closed if this channel is quarantined after a prior timeout so a
     * retry on a still-held channel cannot match a stale response or alias
     * in-flight HSE DMA. */
    WC_HSE_MEMORY_BARRIER();
    if (s_abandoned[muInstance][requestedCh].active) {
        return -1;
    }

    retry = 0;
    while (1) {
        /* Always maintain the cache. External callers passing cacheable
         * descriptors must ensure WC_HSE_CACHE_LINE_BYTES alignment and
         * line-isolated storage (see hse_port.h). */
        WC_HSE_CACHE_CLEAN(pDescriptor, sizeof(wc_hseSrvDescriptor_t));
        WC_HSE_MEMORY_BARRIER();

#ifndef WC_HSE_NO_DFLASH_WAIT
        if (wc_HSE_SrvUsesDflash(pDescriptor) &&
            wc_HSE_WaitDflashDone() != 0) {
            *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
            return -1;
        }
#endif
        sendStatus = wc_MU_SendRequest(muInstance, requestedCh, pDescriptor);
        if (sendStatus != 0) {
            *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
            return -1;
        }
        *pResponse = wc_MU_ReceiveResponse(muInstance, requestedCh);

        WC_HSE_MEMORY_BARRIER();
        if (*pResponse == WC_HSE_SRV_RSP_TIMEOUT) {
            /* Leave descriptor untouched while HSE may still own it. */
            return -1;
        }
        WC_HSE_CACHE_INVALIDATE(pDescriptor, sizeof(wc_hseSrvDescriptor_t));

        if ((retry + 1 >= WC_HSE_RNG_RETRY_MAX) ||
            !wc_HSE_RNG_retry(muInstance, *pResponse, pDescriptor->srvId)) {
            break;
        }
        retry++;
        WOLFSSL_HSE_DEBUG_PRINTF(
            "HSE srv 0x%08X RNG-busy on MU%u: retry %d/%d\n",
            (unsigned)pDescriptor->srvId, (unsigned)muInstance,
            retry, WC_HSE_RNG_RETRY_MAX);
    }

    WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF(
        "HSE srv 0x%08X on MU%u: response=0x%08X\n",
        (unsigned)pDescriptor->srvId, (unsigned)muInstance,
        (unsigned)*pResponse);

    if (*pResponse == WC_HSE_SRV_RSP_OK) {
        return 0;
    }
    return -1;
}

/* =============================================================================
 *  Internal DMA / Bounce-Buffer / Descriptor Helpers
 * ===========================================================================*/

/* Allocate a cache-line aligned and padded buffer from XMALLOC so DCIMVAC
 * never touches allocator headers or neighboring heap objects; raw pointer is
 * stored immediately below alignedAddr in the preceding cache line. */
static void* wc_HSE_DmaAlloc(uint32_t size, void* heap, uint32_t* outPaddedSize)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    const uint32_t align = WC_HSE_CACHE_LINE_BYTES;
    uint32_t  paddedSize;
    uint32_t  allocSize;
    uint8_t*  raw;
    uintptr_t alignedAddr;
    void**    rawSlot;

    if (size > (0xFFFFFFFFUL - (align * 2U) - (uint32_t)sizeof(void*))) {
        return NULL;
    }

    paddedSize = (size + (align - 1U)) & ~(align - 1U);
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
#else
    void* ptr = XMALLOC(size, heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (ptr != NULL) {
        *outPaddedSize = size;
    }
    return ptr;
#endif
}

static void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize, void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    void* raw;
#endif

    if (alignedPtr == NULL) {
        return;
    }
    if (origSize > 0U) {
#ifdef WC_HSE_STRICT_CACHE_ALIGN
        const uint32_t align = WC_HSE_CACHE_LINE_BYTES;
        uint32_t cleanSz = (origSize + (align - 1U)) & ~(align - 1U);
#else
        uint32_t cleanSz = origSize;
#endif
        wc_ForceZero(alignedPtr, origSize);
        /* Flush wiped lines back to SRAM so HSE-written seed/RNG bytes do not
         * linger in physical memory after XFREE. */
        WC_HSE_CACHE_CLEAN(alignedPtr, cleanSz);
    }
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    raw = *((void**)((uintptr_t)alignedPtr - sizeof(void*)));
    XFREE(raw, heap, DYNAMIC_TYPE_TMP_BUFFER);
#else
    XFREE(alignedPtr, heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
}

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
#endif

void wc_HSE_BufferCleanup_ex(uint8_t *hseBuf, uint32_t totalLen, void* heap)
{
    wc_HSE_DmaFree(hseBuf, totalLen, heap);
}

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

volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
#ifdef WC_HSE_ENABLE_SHARED_MEM
    (void)heap;
    srvDesc = wc_HSE_GetDescriptor(muInstance, channel);
    if (srvDesc == NULL) {
        WOLFSSL_HSE_DEBUG_PRINTF("HSE: no shared-memory descriptor for MU %u"
                                 " channel %d\n", (unsigned)muInstance,
                                 (int)channel);
        return NULL;
    }
    /* Do not overwrite a static descriptor slot still owned by HSE after a
     * prior timeout until wc_MU_AcquireChannel() reclaims it. */
    WC_HSE_MEMORY_BARRIER();
    if (s_abandoned[muInstance][channel].active) {
        return NULL;
    }
#else
    uint32_t descPadded;
    (void)muInstance;
    (void)channel;
    srvDesc = (volatile wc_hseSrvDescriptor_t*)wc_HSE_DmaAlloc(
        (uint32_t)sizeof(wc_hseSrvDescriptor_t), heap, &descPadded);
    (void)descPadded;
    if (srvDesc == NULL) {
        return NULL;
    }
#endif
    XMEMSET((void*)srvDesc, 0, sizeof(wc_hseSrvDescriptor_t));
    srvDesc->srvId = serviceId;
    return srvDesc;
}

void wc_HSE_Cleanup_ex(volatile wc_hseSrvDescriptor_t *srvDesc, void* heap)
{
    if (srvDesc == NULL) {
        return;
    }
#ifndef WC_HSE_ENABLE_SHARED_MEM
    wc_HSE_DmaFree((void*)srvDesc, (uint32_t)sizeof(wc_hseSrvDescriptor_t),
                   heap);
#else
    wc_ForceZero((void*)srvDesc, sizeof(wc_hseSrvDescriptor_t));
    (void)heap;
#endif
}

/* =============================================================================
 *  HSE Core Attributes & Initialization
 * ===========================================================================*/

static uint32_t wc_HSE_GetAttr(uint16_t attrId, void* outBuf, uint32_t outLen)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t* attrBuf;
    uint32_t paddedSize = 0;
    uint32_t response;
    int      sendRet;
    int8_t   channel;

    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }

    attrBuf = (uint8_t*)wc_HSE_DmaAlloc(outLen, NULL, &paddedSize);
    if (attrBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    XMEMSET(attrBuf, 0, outLen);
    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        wc_HSE_DmaFree(attrBuf, outLen, NULL);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_ATTR,
                                          WC_HSE_MU_DEFAULT, channel, NULL);
    if (srvDesc == NULL) {
        wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
        wc_HSE_DmaFree(attrBuf, outLen, NULL);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.getAttrReq.attrId  = attrId;
    srvDesc->hseSrv.getAttrReq.attrLen = outLen;
    srvDesc->hseSrv.getAttrReq.pAttr   = (HOST_ADDR)(uintptr_t)attrBuf;

    WC_HSE_CACHE_CLEAN(attrBuf, paddedSize);
    WC_HSE_MEMORY_BARRIER();
    sendRet = wc_HSE_SendServiceRequest(WC_HSE_MU_DEFAULT, channel,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(WC_HSE_MU_DEFAULT, channel, srvDesc, attrBuf,
                                 outLen, NULL);
        wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
        return response;
    }
    WC_HSE_CACHE_INVALIDATE(attrBuf, paddedSize);
    wc_HSE_Cleanup_ex(srvDesc, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    WC_HSE_MEMORY_BARRIER();
    if (sendRet != 0) {
        WOLFSSL_HSE_DEBUG_PRINTF("wc_HSE_GetAttr(0x%04X) failed: 0x%08X\r\n",
                                 (unsigned)attrId, (unsigned)response);
        wc_HSE_DmaFree(attrBuf, outLen, NULL);
        return response;
    }

    XMEMCPY(outBuf, attrBuf, outLen);
    wc_HSE_DmaFree(attrBuf, outLen, NULL);

    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_GetFwVersion(uint8_t* pMajor, uint8_t* pMinor, uint16_t* pPatch)
{
    wc_hseAttrFwVersion_t fwVersion;
    uint32_t rsp;

    if ((pMajor == NULL) || (pMinor == NULL) || (pPatch == NULL)) {
        return (uint32_t)BAD_FUNC_ARG;
    }

    rsp = wc_HSE_GetAttr(HSE_FW_VERSION_ATTR_ID, &fwVersion,
                         (uint32_t)sizeof(fwVersion));
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }

    *pMajor = fwVersion.majorVersion;
    *pMinor = fwVersion.minorVersion;
    *pPatch = fwVersion.patchVersion;
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_GetLifecycle(uint8_t* lifecycleState)
{
    wc_hseAttrSecureLifecycle_t lifecycle;
    uint32_t rsp;

    if (lifecycleState == NULL) {
        return (uint32_t)BAD_FUNC_ARG;
    }

    rsp = wc_HSE_GetAttr(HSE_SECURE_LIFECYCLE_ATTR_ID, &lifecycle,
                         (uint32_t)sizeof(lifecycle));
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }

    *lifecycleState = lifecycle;
    return WC_HSE_SRV_RSP_OK;
}

unsigned int wc_HSE_Init(void)
{
    static volatile unsigned int is_hse_initialized = 0;
    uint8_t  mu;
    uint32_t tries;

    /* Lock-free fast path once initialized (avoids global HW mutex on hot
     * paths while keeping idempotent init checks cheap). */
    if (is_hse_initialized) {
        return 1U;
    }

    if (wolfSSL_CryptHwMutexLock() != 0) {
        return 0U;
    }

    if (is_hse_initialized) {
        wolfSSL_CryptHwMutexUnLock();
        return 1U;
    }

    tries = WC_HSE_INIT_TIMEOUT;
    while ((WC_HSE_STATUS_INIT_OK & wc_HSE_MU_GetHseStatus(0)) == 0U) {
        if (tries == 0U) {
            wolfSSL_CryptHwMutexUnLock();
            return 0U;
        }
        tries--;
        WC_HSE_YIELD();
    }

#ifdef WC_HSE_ENABLE_SHARED_MEM
    wc_ForceZero((void*)wc_hse_desc, sizeof(wc_hse_desc));
#ifdef WC_HSE_ADMIN_CHANNEL
    wc_ForceZero((void*)wc_hse_admin_desc, sizeof(wc_hse_admin_desc));
#endif
#endif

    if (wc_HSE_InitMuMutexes() != 0) {
        wolfSSL_CryptHwMutexUnLock();
        return 0U;
    }

    {
        for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
            wc_MU_DisableInterrupts(mu, WC_MU_INT_ACK_REQUEST,
                                    WC_MU_CHANNEL_MASK);
            wc_MU_DisableInterrupts(mu, WC_MU_INT_SYS_EVENT,
                                    0xFFFFFFFFUL);
            wc_MU_DisableInterrupts(mu, WC_MU_INT_RESPONSE,
                                    WC_MU_CHANNEL_MASK);
        }
#ifndef WC_HSE_DISABLE_IRQ
        {
            uint32_t responseMask =
                ((1UL << (WC_HSE_AUTO_SCAN_LAST + 1)) - 1UL) &
                ~((1UL << WC_HSE_AUTO_SCAN_FIRST) - 1UL);

            /* Install handlers and set NVIC priority before unmasking any MU
             * RCR bits so stale responses cannot dispatch to a prior vector. */
            IntCtrl_Ip_InstallHandler(HSE_MU0_RX_IRQn,
                                      &wc_HSE_MU0_IRQHandler, NULL_PTR);
            IntCtrl_Ip_SetPriority(HSE_MU0_RX_IRQn, WC_HSE_MU_IRQ_PRIO);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
            IntCtrl_Ip_InstallHandler(HSE_MU1_RX_IRQn,
                                      &wc_HSE_MU1_IRQHandler, NULL_PTR);
            IntCtrl_Ip_SetPriority(HSE_MU1_RX_IRQn, WC_HSE_MU_IRQ_PRIO);
#endif
            for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
                wc_MU_EnableInterrupts(mu, WC_MU_INT_RESPONSE, responseMask);
            }
            IntCtrl_Ip_EnableIrq(HSE_MU0_RX_IRQn);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
            IntCtrl_Ip_EnableIrq(HSE_MU1_RX_IRQn);
#endif
        }
#endif /* !WC_HSE_DISABLE_IRQ */
    }

    WC_HSE_MEMORY_BARRIER();
    is_hse_initialized = 1;

    wolfSSL_CryptHwMutexUnLock();
    return 1U;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
