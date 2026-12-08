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

/* Low-level Messaging Unit (MU) transport, IRQ/polling response handling,
 * D-flash wait, and core HSE bring-up/attribute queries for NXP S32K3 HSE. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#ifndef WC_HSE_DISABLE_IRQ
    #include <IntCtrl_Ip.h>
#endif

/* GHS #68-D: sign change when converting negative wolfSSL error codes to
 * uint32_t HSE response returns. */
#if defined(__ghs__)
    #pragma ghs nowarning 68
#endif

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_MU_CH_MASK(ch)        (1UL << (uint32_t)(ch))
#define WC_MU_TR_ADDR(base, ch)  ((base) + WC_MU_TR_OFFSET + \
                                  ((uint32_t)(ch) * 4U))
#define WC_MU_RR_ADDR(base, ch)  ((base) + WC_MU_RR_OFFSET + \
                                  ((uint32_t)(ch) * 4U))
/* True when TX register is empty (TSR set) and channel is not busy (FSR 0). */
#define WC_MU_TX_IDLE(base, mask) \
    (((WC_MU_REG_READ32((base) + WC_MU_TSR_OFFSET) & (mask)) != 0UL) && \
     ((WC_MU_REG_READ32((base) + WC_MU_FSR_OFFSET) & (mask)) == 0UL))
/* True when a receive response is pending in RSR for mask. */
#define WC_MU_RX_READY(base, mask) \
    ((WC_MU_REG_READ32((base) + WC_MU_RSR_OFFSET) & (mask)) != 0UL)
/* Extract bit ch (0 or 1) from 32-bit MU register at (base + offset). */
#define WC_MU_REG_BIT(base, offset, ch) \
    ((uint8_t)((WC_MU_REG_READ32((base) + (offset)) >> (uint32_t)(ch)) & 1UL))
#define WC_MU_REG_SET_BITS(addr, mask) \
    WC_MU_REG_WRITE32((addr), WC_MU_REG_READ32(addr) | (mask))
#define WC_MU_REG_CLEAR_BITS(addr, mask) \
    WC_MU_REG_WRITE32((addr), WC_MU_REG_READ32(addr) & ~(mask))
#define WC_MU_CLIP_CHANNEL_MASK(mask)  ((mask) & WC_MU_CHANNEL_MASK)
#define WC_HSE_FSR_GET_STATUS(fsr) \
    ((uint16_t)(((fsr) & WC_HSE_FSR_HSE_STATUS_MASK) >> \
                WC_HSE_FSR_HSE_STATUS_SHIFT))
/* Wait for a bit in the HSE status field (upper 16 bits of MU FSR). */
#define WC_HSE_WAIT_STATUS_BIT(mu, statusBit, timeout) \
    wc_HSE_WaitRegBitsSet( \
        wc_MU_GetBaseAddr(mu) + WC_MU_FSR_OFFSET, \
        ((uint32_t)(statusBit)) << WC_HSE_FSR_HSE_STATUS_SHIFT, (timeout))

#define WC_MU_INT_MASK_ALL   0xFFFFFFFFUL
#define WC_MU_INT_TYPE_COUNT 3U

/* Indexed by wc_MU_InterruptType_t (ACK_REQUEST=0, RESPONSE=1, SYS_EVENT=2). */
static const uint16_t s_muIntRegOffset[WC_MU_INT_TYPE_COUNT] = {
    WC_MU_TCR_OFFSET,
    WC_MU_RCR_OFFSET,
    WC_MU_GIER_OFFSET
};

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

typedef struct {
    IRQn_Type                 irqn;
    IntCtrl_Ip_IrqHandlerType handler;
} wc_HSE_MuIrqMap_t;

static struct {
    wc_HSE_SignalFlagRow_t      flags[WC_HSE_NUM_MU_INSTANCES];
    wc_HSE_ChannelResponseRow_t resp[WC_HSE_NUM_MU_INSTANCES];
} s_muRx;

static const wc_HSE_MuIrqMap_t s_muIrqs[WC_HSE_NUM_MU_INSTANCES] = {
    { HSE_MU0_RX_IRQn, &wc_HSE_MU0_IRQHandler }
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    , { HSE_MU1_RX_IRQn, &wc_HSE_MU1_IRQHandler }
#endif
};

#define WC_HSE_RX_FLAG(mu, ch)              (s_muRx.flags[(mu)].flags[(ch)])
#define WC_HSE_RX_RESP(mu, ch)              (s_muRx.resp[(mu)].resp[(ch)])
/* Bitmask of auto-allocated MU channels enabled for RX interrupts at init. */
#define WC_HSE_MU_RX_INIT_MASK \
    (((1UL << (WC_HSE_AUTO_SCAN_LAST + 1)) - 1UL) & \
     ~((1UL << WC_HSE_AUTO_SCAN_FIRST) - 1UL))
#define WC_HSE_MU_RX_PRE_ARM(mu, ch, mask)  wc_HSE_MuRxPreArm(mu, ch, mask)
#define WC_HSE_MU_RX_INIT()                 wc_HSE_MuRxInit()
#define WC_HSE_MU_RX_DEINIT() \
    wc_ForceZero((void*)&s_muRx, sizeof(s_muRx))
#else
/* Polling mode: responses are read directly from RSR/RR, no IRQ to arm. */
#define WC_HSE_MU_RX_PRE_ARM(mu, ch, mask)  ((void)0)
#define WC_HSE_MU_RX_INIT()                 ((void)0)
#define WC_HSE_MU_RX_DEINIT()               ((void)0)
#endif /* !WC_HSE_DISABLE_IRQ */

#ifndef WC_HSE_NO_DFLASH_WAIT
#define WC_HSE_WAIT_DFLASH_IF_NEEDED(pDesc)  wc_HSE_WaitDflashIfNeeded(pDesc)
#else
/* Data-flash busy wait disabled: nothing to poll before MU TX. */
#define WC_HSE_WAIT_DFLASH_IF_NEEDED(pDesc)  0
#endif /* !WC_HSE_NO_DFLASH_WAIT */

static volatile unsigned int s_hseInitialized = 0U;
static wc_HSE_AbandonedSlot_t
    s_abandoned[WC_HSE_NUM_MU_INSTANCES][WC_HSE_MU_NUM_CHANNELS];

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_MU_GetChannelBase(uint8_t muInstance, int8_t channel);
static int      wc_HSE_WaitRegBitsSet(uint32_t regAddr, uint32_t mask,
                                      uint32_t timeout);
static int      wc_HSE_MuRxTryDrain(uint8_t muInstance, int8_t channel,
                                    uint32_t muBase, uint32_t mask);
static uint32_t wc_HSE_MuRxWait(uint8_t muInstance, int8_t channel,
                                uint32_t muBase);
#ifndef WC_HSE_DISABLE_IRQ
static WC_INLINE void wc_HSE_MuRxPreArm(uint8_t muInstance, int8_t channel,
                                        uint32_t chMask);
static void     wc_HSE_MuRxInit(void);
#endif
static int      wc_MU_WaitTxReady(uint32_t muBase, uint32_t chMask);
static int      wc_HSE_SrvUsesRng(uint32_t srvId);
static int      wc_HSE_RNG_retry(uint8_t muInstance, uint32_t response,
                                 uint32_t srvId);
#ifndef WC_HSE_NO_DFLASH_WAIT
static int      wc_HSE_SrvUsesDflash(const wc_hseSrvDescriptor_t *pDescriptor);
static int      wc_HSE_WaitDflashIfNeeded(
                    const wc_hseSrvDescriptor_t *pDescriptor);
#endif
static uint32_t wc_HSE_GetAttrOnChannel(int8_t channel, uint16_t attrId,
                                        void* outBuf, uint32_t outLen,
                                        uint8_t* attrBuf, uint32_t paddedSize);
static uint32_t wc_HSE_GetAttr(uint16_t attrId, void* outBuf, uint32_t outLen);
static void     wc_HSE_DisableAllMuInterrupts(void);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

#ifndef WC_HSE_DISABLE_IRQ
WC_NO_INLINE void wc_HSE_MU_IRQHandler(uint8_t muInstance)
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

    wc_MU_DisableInterrupts(muInstance, WC_MU_INT_RESPONSE, rsr);
    for (ch = 0; ch < WC_HSE_MU_NUM_CHANNELS; ch++) {
        if ((rsr & WC_MU_CH_MASK(ch)) != 0UL) {
            WC_HSE_RX_RESP(muInstance, ch) =
                WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, ch));
            WC_HSE_BARRIER_DSB();
            WC_HSE_RX_FLAG(muInstance, ch) = 1;
        }
    }
    return;
}

void wc_HSE_MU0_IRQHandler(void)
{
    wc_HSE_MU_IRQHandler(0);
    return;
}

#if (WC_HSE_NUM_MU_INSTANCES >= 2)
void wc_HSE_MU1_IRQHandler(void)
{
    wc_HSE_MU_IRQHandler(1);
    return;
}
#endif
#endif /* !WC_HSE_DISABLE_IRQ */

int wc_HSE_ValidateChannelAcquire(uint8_t muInstance, int8_t requestedCh,
                                  const int8_t* outChannel, int8_t outScan[2])
{
    if (!WC_HSE_VALID_MU_OUT(muInstance, outChannel)) {
        return BAD_FUNC_ARG;
    }
    if (requestedCh == WC_HSE_CHANNEL_ANY) {
        outScan[WC_HSE_SCAN_START] = (int8_t)WC_HSE_AUTO_SCAN_FIRST;
        outScan[WC_HSE_SCAN_END]   = (int8_t)(WC_HSE_AUTO_SCAN_LAST + 1);
    }
    else {
        if ((uint8_t)requestedCh >= WC_HSE_MU_NUM_CHANNELS ||
            !WC_HSE_IS_CHANNEL_ALLOWED(requestedCh)) {
            return BAD_FUNC_ARG;
        }
        outScan[WC_HSE_SCAN_START] = requestedCh;
        outScan[WC_HSE_SCAN_END]   = (int8_t)(requestedCh + 1);
    }
    if (s_hseInitialized == 0U) {
        return WC_HW_E;
    }
    return 0;
}

/* Drain/reclaim a timed-out channel (caller holds CryptHwMutex or s_mu_mutex).
 * Moves parked pointers to *reclaimedOut for deferred free outside the mutex.
 * When not quarantined, checks wc_MU_IsChannelClean if checkClean != 0, else
 * returns 1. Returns 1 if usable/reclaimed, 0 if still busy. */
int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                               wc_HSE_AbandonedSlot_t* reclaimedOut,
                               int checkClean)
{
    wc_HSE_AbandonedSlot_t* slot = &s_abandoned[muInstance][channel];
    uint32_t muBase;
    uint32_t mask;

    if (!slot->active) {
        if (checkClean) {
            return (int)wc_MU_IsChannelClean(muInstance, channel);
        }
        return 1;
    }

    muBase = wc_MU_GetBaseAddr(muInstance);
    mask   = WC_MU_CH_MASK(channel);
    if (!WC_MU_TX_IDLE(muBase, mask)) {
        return 0;
    }

    if (!wc_HSE_MuRxTryDrain(muInstance, channel, muBase, mask)) {
        return 0;
    }

    *reclaimedOut = *slot;
    wc_ForceZero(slot, sizeof(*slot));
    return 1;
}

void wc_HSE_FreeReclaimed(wc_HSE_AbandonedSlot_t* slot)
{
    if (slot->active) {
        wc_HSE_Cleanup_ex(slot->desc, slot->heap);
        wc_HSE_DmaFree(slot->buf, slot->bufOrigSize, slot->heap);
        wc_ForceZero(slot, sizeof(*slot));
    }
    return;
}

void wc_HSE_AbandonChannel(uint8_t muInstance, int8_t channel)
{
    wc_HSE_AbandonChannel_ex(muInstance, channel, NULL, NULL, 0U, NULL);
    return;
}

void wc_HSE_AbandonChannel_ex(uint8_t muInstance, int8_t channel,
                              volatile wc_hseSrvDescriptor_t *srvDesc,
                              uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                              void* heap)
{
    wc_HSE_AbandonedSlot_t* slot;
    int locked;

    if (wc_MU_GetChannelBase(muInstance, channel) == 0U) {
        return;
    }
    locked = WC_HSE_LOCK_MU_IF_INIT(muInstance);
    slot = &s_abandoned[muInstance][channel];
    if (!slot->active) {
        slot->desc        = srvDesc;
        slot->buf         = dmaBuf;
        slot->bufOrigSize = dmaBufOrigSize;
        slot->heap        = heap;
        WC_HSE_MEMORY_BARRIER();
        slot->active      = WC_HSE_SLOT_ACTIVE;
    }
    WC_HSE_UNLOCK_MU(muInstance, locked);
    return;
}

void wc_HSE_CleanupOrAbandon_ex(uint8_t muInstance, int8_t channel,
                                volatile wc_hseSrvDescriptor_t *srvDesc,
                                uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                                void* heap, uint32_t response)
{
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, channel, srvDesc, dmaBuf,
                                 dmaBufOrigSize, heap);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        wc_HSE_DmaFree(dmaBuf, dmaBufOrigSize, heap);
    }
    return;
}

volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap)
{
#ifdef WC_HSE_ENABLE_SHARED_MEM
    if (wc_MU_GetChannelBase(muInstance, channel) != 0U) {
        WC_HSE_MEMORY_BARRIER();
        if (s_abandoned[muInstance][channel].active) {
            return NULL;
        }
    }
#endif
    return wc_HSE_AllocDescriptor(serviceId, muInstance, channel, heap);
}

uint8_t wc_MU_ReadChannelBit(uint8_t muInstance, int8_t channel,
                             uint32_t regOffset)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);

    if (muBase == 0U) {
        return 0U;
    }
    return WC_MU_REG_BIT(muBase, regOffset, channel);
}

uint8_t wc_MU_IsChannelClean(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);
    uint32_t mask;

    if (muBase == 0U) {
        return 0;
    }
    mask = WC_MU_CH_MASK(channel);
    if (!WC_MU_TX_IDLE(muBase, mask) || WC_MU_RX_READY(muBase, mask)) {
        return 0;
    }
    return 1;
}

void wc_MU_SetInterruptMask(uint8_t muInstance,
                            wc_MU_InterruptType_t type,
                            uint32_t mask, int enable)
{
    uint32_t muBase;
    uint32_t regAddr;
    uint32_t primask;

    if ((unsigned int)type >= WC_MU_INT_TYPE_COUNT) {
        return;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return;
    }
    if (enable && type != WC_MU_INT_SYS_EVENT) {
        mask = WC_MU_CLIP_CHANNEL_MASK(mask);
    }

    regAddr = muBase + (uint32_t)s_muIntRegOffset[type];
    WC_HSE_IRQ_SAVE_DISABLE(primask);
    if (enable) {
        WC_MU_REG_SET_BITS(regAddr, mask);
    }
    else {
        WC_MU_REG_CLEAR_BITS(regAddr, mask);
    }
    WC_HSE_IRQ_RESTORE(primask);
    return;
}

int wc_MU_SendRequest(uint8_t muInstance, int8_t channel,
                      wc_hseSrvDescriptor_t *pDescriptor)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);
    uint32_t chMask;

    if (muBase == 0U) {
        return -1;
    }
    chMask = WC_MU_CH_MASK(channel);

    if (wc_MU_WaitTxReady(muBase, chMask) != 0) {
        WOLFSSL_HSE_DEBUG_PRINTF(
            "ERROR: MU Transmit timeout on channel %d\n", channel);
        return -1;
    }

    WC_HSE_MU_RX_PRE_ARM(muInstance, channel, chMask);
    WC_MU_REG_WRITE32(WC_MU_TR_ADDR(muBase, channel),
                      (uint32_t)(uintptr_t)pDescriptor);

    return 0;
}

uint32_t wc_MU_ReceiveResponse(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);

    if (muBase == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    return wc_HSE_MuRxWait(muInstance, channel, muBase);
}

uint16_t wc_HSE_MU_GetHseStatus(uint8_t muInstance)
{
    uint32_t muBase = wc_MU_GetBaseAddr(muInstance);

    if (muBase == 0U) {
        return 0U;
    }
    return WC_HSE_FSR_GET_STATUS(WC_MU_REG_READ32(muBase + WC_MU_FSR_OFFSET));
}

int wc_HSE_SendServiceRequest(uint8_t muInstance,
                              int8_t  requestedCh,
                              wc_hseSrvDescriptor_t *pDescriptor,
                              uint32_t *pResponse)
{
    int retry;

    if (pResponse == NULL) {
        return -1;
    }
    *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
    if (pDescriptor == NULL ||
        wc_MU_GetChannelBase(muInstance, requestedCh) == 0U ||
        s_hseInitialized == 0U) {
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
    do {
        if (retry > 0) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "HSE srv 0x%08X RNG-busy on MU%u: retry %d/%d\n",
                (unsigned)pDescriptor->srvId, (unsigned)muInstance,
                retry, WC_HSE_RNG_RETRY_MAX);
        }

        /* Always maintain the cache. External callers passing cacheable
         * descriptors must ensure WC_HSE_CACHE_LINE_BYTES alignment and
         * line-isolated storage (see hse_port.h). */
        WC_HSE_CACHE_CLEAN(pDescriptor, sizeof(wc_hseSrvDescriptor_t));
        WC_HSE_MEMORY_BARRIER();

        *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
        if (WC_HSE_WAIT_DFLASH_IF_NEEDED(pDescriptor) != 0 ||
            wc_MU_SendRequest(muInstance, requestedCh, pDescriptor) != 0) {
            return -1;
        }
        *pResponse = wc_MU_ReceiveResponse(muInstance, requestedCh);

        WC_HSE_MEMORY_BARRIER();
        if (*pResponse == WC_HSE_SRV_RSP_TIMEOUT) {
            /* Leave descriptor untouched while HSE may still own it. */
            return -1;
        }
        WC_HSE_CACHE_INVALIDATE(pDescriptor, sizeof(wc_hseSrvDescriptor_t));

        retry++;
    } while ((retry < WC_HSE_RNG_RETRY_MAX) &&
             wc_HSE_RNG_retry(muInstance, *pResponse, pDescriptor->srvId));

    WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF(
        "HSE srv 0x%08X on MU%u: response=0x%08X\n",
        (unsigned)pDescriptor->srvId, (unsigned)muInstance,
        (unsigned)*pResponse);

    if (*pResponse == WC_HSE_SRV_RSP_OK) {
        return 0;
    }
    return -1;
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
    if (lifecycleState == NULL) {
        return (uint32_t)BAD_FUNC_ARG;
    }
    return wc_HSE_GetAttr(HSE_SECURE_LIFECYCLE_ATTR_ID, lifecycleState,
                          (uint32_t)sizeof(wc_hseAttrSecureLifecycle_t));
}

unsigned int wc_HSE_IsInitialized(void)
{
    return s_hseInitialized;
}

unsigned int wc_HSE_Init(void)
{
    unsigned int ok = 0U;

    /* Lock-free fast path once initialized. */
    if (s_hseInitialized) {
        return 1U;
    }
    if (wolfSSL_CryptHwMutexLock() != 0) {
        return 0U;
    }
    if (s_hseInitialized) {
        ok = 1U;
    }
    else if (WC_HSE_WAIT_STATUS_BIT(0, WC_HSE_STATUS_INIT_OK,
                                    WC_HSE_INIT_TIMEOUT) == 0) {
        if (WC_HSE_INIT_MU_MUTEXES() == 0) {
            wc_HSE_DisableAllMuInterrupts();
            WC_HSE_MU_RX_INIT();
            WC_HSE_MEMORY_BARRIER();
            s_hseInitialized = 1U;
            ok = 1U;
        }
    }

    wolfSSL_CryptHwMutexUnLock();
    return ok;
}

void wc_HSE_DeInit(void)
{
    if (wolfSSL_CryptHwMutexLock() != 0) {
        return;
    }
    if (s_hseInitialized) {
        wc_HSE_DisableAllMuInterrupts();
        WC_HSE_DEINIT_RECLAIM_ABANDONED();
        WC_HSE_MU_RX_DEINIT();
        WC_HSE_DEINIT_MU_MUTEXES();
        WC_HSE_MEMORY_BARRIER();
        s_hseInitialized = 0U;
    }
    wolfSSL_CryptHwMutexUnLock();
    return;
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static uint32_t wc_MU_GetChannelBase(uint8_t muInstance, int8_t channel)
{
    if ((uint8_t)channel >= WC_HSE_MU_NUM_CHANNELS) {
        return 0U;
    }
    return wc_MU_GetBaseAddr(muInstance);
}

/* Poll a 32-bit MMIO register until any bit in mask sets, yielding each lap. */
static int wc_HSE_WaitRegBitsSet(uint32_t regAddr, uint32_t mask,
                                 uint32_t timeout)
{
    uint32_t count = 0;

    while ((WC_MU_REG_READ32(regAddr) & mask) == 0UL) {
        count++;
        if (count >= timeout) {
            return -1;
        }
        WC_HSE_YIELD();
    }
    return 0;
}

#ifndef WC_HSE_DISABLE_IRQ
static int wc_HSE_MuRxTryDrain(uint8_t muInstance, int8_t channel,
                               uint32_t muBase, uint32_t mask)
{
    uint32_t primask;
    int      drained = 0;

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    if (WC_MU_RX_READY(muBase, mask)) {
        (void)WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
        WC_MU_REG_CLEAR_BITS(muBase + WC_MU_RCR_OFFSET, mask);
        drained = 1;
    }
    else if (WC_HSE_RX_FLAG(muInstance, channel) != 0) {
        /* Late ISR already drained RR and masked RCR. */
        drained = 1;
    }
    if (drained) {
        WC_HSE_RX_FLAG(muInstance, channel) = 0;
    }
    WC_HSE_IRQ_RESTORE(primask);
    return drained;
}

static WC_INLINE void wc_HSE_MuRxPreArm(uint8_t muInstance, int8_t channel,
                                        uint32_t chMask)
{
    /* Pre-arm the IRQ wait before writing TR to prevent a missed-edge race. */
    WC_HSE_RX_FLAG(muInstance, channel) = 0;
    WC_HSE_BARRIER_DSB();
    wc_MU_EnableInterrupts(muInstance, WC_MU_INT_RESPONSE, chMask);
    WC_HSE_BARRIER_DSB();
    return;
}

static uint32_t wc_HSE_MuRxWait(uint8_t muInstance, int8_t channel,
                                uint32_t muBase)
{
    uint32_t count = 0;

    (void)muBase;
    while (WC_HSE_RX_FLAG(muInstance, channel) == 0) {
        count++;
        if (count >= WC_HSE_MU_IRQ_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "ERROR: MU IRQ Receive timeout on channel %d\n", channel);
            return WC_HSE_SRV_RSP_TIMEOUT;
        }
        WC_HSE_YIELD();
    }
    WC_HSE_RX_FLAG(muInstance, channel) = 0;
    return WC_HSE_RX_RESP(muInstance, channel);
}

static void wc_HSE_MuRxInit(void)
{
    uint8_t mu;

    /* Install handlers and set NVIC priority before unmasking MU RCR bits so
     * stale responses cannot dispatch to a prior vector. */
    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        IntCtrl_Ip_InstallHandler(s_muIrqs[mu].irqn, s_muIrqs[mu].handler,
                                  NULL_PTR);
        IntCtrl_Ip_SetPriority(s_muIrqs[mu].irqn, WC_HSE_MU_IRQ_PRIO);
        wc_MU_EnableInterrupts(mu, WC_MU_INT_RESPONSE, WC_HSE_MU_RX_INIT_MASK);
        IntCtrl_Ip_EnableIrq(s_muIrqs[mu].irqn);
    }
    return;
}
#else /* WC_HSE_DISABLE_IRQ (polling mode) */
static int wc_HSE_MuRxTryDrain(uint8_t muInstance, int8_t channel,
                               uint32_t muBase, uint32_t mask)
{
    (void)muInstance;
    if (WC_MU_RX_READY(muBase, mask)) {
        (void)WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
        return 1;
    }
    return 0;
}

static uint32_t wc_HSE_MuRxWait(uint8_t muInstance, int8_t channel,
                                uint32_t muBase)
{
    (void)muInstance;
    if (wc_HSE_WaitRegBitsSet(muBase + WC_MU_RSR_OFFSET,
                              WC_MU_CH_MASK(channel),
                              WC_HSE_MU_TIMEOUT) != 0) {
        WOLFSSL_HSE_DEBUG_PRINTF(
            "ERROR: MU Receive timeout on channel %d\n", channel);
        return WC_HSE_SRV_RSP_TIMEOUT;
    }
    return WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
}
#endif /* !WC_HSE_DISABLE_IRQ */

/* Wait for both TX register empty (TSR) and channel not busy (FSR) before
 * submitting, which is required when reusing a channel across multi-chunk
 * calls or transient retries. */
static int wc_MU_WaitTxReady(uint32_t muBase, uint32_t chMask)
{
    uint32_t count = 0;

    while (!WC_MU_TX_IDLE(muBase, chMask)) {
        count++;
        if (count >= WC_HSE_MU_TIMEOUT) {
            return -1;
        }
        WC_HSE_YIELD();
    }
    return 0;
}

static int wc_HSE_SrvUsesRng(uint32_t srvId)
{
#ifdef WC_HSE_RNG_RETRY_SRV_USES_RNG
    if (WC_HSE_RNG_RETRY_SRV_USES_RNG(srvId)) {
        return 1;
    }
    return 0;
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
        if (WC_HSE_WAIT_STATUS_BIT(muInstance, WC_HSE_STATUS_RNG_INIT_OK,
                                   WC_HSE_RNG_INIT_TIMEOUT) != 0) {
            return 0;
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
            if (WC_HSE_DFLASH_SRV_EXTRA(pDescriptor->srvId)) {
                return 1;
            }
            return 0;
#else
            return 0;
#endif
    }

    if (GET_CATALOG_ID(keyHandle) == HSE_KEY_CATALOG_ID_NVM) {
        return 1;
    }
    return 0;
}

static int wc_HSE_WaitDflashIfNeeded(const wc_hseSrvDescriptor_t *pDescriptor)
{
    if (!wc_HSE_SrvUsesDflash(pDescriptor)) {
        return 0;
    }
    if (wc_HSE_WaitRegBitsSet(WC_HSE_FLASH_MCRS_ADDR,
                              WC_HSE_FLASH_MCRS_DONE,
                              WC_HSE_DFLASH_TIMEOUT) != 0) {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: Data Flash busy timeout\n");
        return -1;
    }
    return 0;
}
#endif /* !WC_HSE_NO_DFLASH_WAIT */

static uint32_t wc_HSE_GetAttrOnChannel(int8_t channel, uint16_t attrId,
                                        void* outBuf, uint32_t outLen,
                                        uint8_t* attrBuf, uint32_t paddedSize)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response = WC_HSE_SRV_RSP_INVALID_PARAM;
    int      sendRet;

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_ATTR,
                                          WC_HSE_MU_DEFAULT, channel, NULL);
    if (srvDesc == NULL) {
        wc_HSE_DmaFree(attrBuf, outLen, NULL);
        return response;
    }

    srvDesc->hseSrv.getAttrReq.attrId  = attrId;
    srvDesc->hseSrv.getAttrReq.attrLen = outLen;
    srvDesc->hseSrv.getAttrReq.pAttr   = (HOST_ADDR)(uintptr_t)attrBuf;

    WC_HSE_CACHE_CLEAN(attrBuf, paddedSize);
    sendRet = wc_HSE_SendServiceRequest(WC_HSE_MU_DEFAULT, channel,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (response != WC_HSE_SRV_RSP_TIMEOUT) {
        WC_HSE_CACHE_INVALIDATE(attrBuf, paddedSize);
        if (sendRet == 0) {
            XMEMCPY(outBuf, attrBuf, outLen);
        }
        else {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "wc_HSE_GetAttr(0x%04X) failed: 0x%08X\r\n",
                (unsigned)attrId, (unsigned)response);
        }
    }
    wc_HSE_CleanupOrAbandon_ex(WC_HSE_MU_DEFAULT, channel, srvDesc,
                               attrBuf, outLen, NULL, response);
    return response;
}

static uint32_t wc_HSE_GetAttr(uint16_t attrId, void* outBuf, uint32_t outLen)
{
    uint8_t* attrBuf;
    uint32_t paddedSize = 0;
    uint32_t response;
    int8_t   channel;

    if (s_hseInitialized == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }

    attrBuf = (uint8_t*)wc_HSE_DmaAlloc(outLen, NULL, &paddedSize);
    if (attrBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        wc_HSE_DmaFree(attrBuf, outLen, NULL);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_GetAttrOnChannel(channel, attrId, outBuf, outLen,
                                       attrBuf, paddedSize);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return response;
}

static void wc_HSE_DisableAllMuInterrupts(void)
{
    uint8_t mu;
    int     t;

    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        for (t = (int)WC_MU_INT_ACK_REQUEST;
             t <= (int)WC_MU_INT_SYS_EVENT; t++) {
            wc_MU_SetInterruptMask(mu, (wc_MU_InterruptType_t)t,
                                   WC_MU_INT_MASK_ALL, WC_MU_INT_DISABLE);
        }
    }
    return;
}

#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)
/* =============================================================================
 *  Streaming Context Export / Import (SHA-256 / CMAC)
 * ===========================================================================*/

uint32_t wc_HSE_ExportStreamContext_alloc_ex(uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t streamId,
                                             uint8_t *pStreamContext,
                                             void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t paddedSize = 0;
    uint32_t response;
    int      sendRet;

    if (pStreamContext == NULL || streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(WC_MAX_STREAMING_CONTEXT_SIZE, heap,
                                       &paddedSize);
    if (hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    WC_HSE_CACHE_CLEAN(hseBuf, paddedSize);

    srvDesc = wc_HSE_PrepareDescriptor_ex(
        WC_HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.importExportStreamCtx.operation =
        WC_HSE_EXPORT_STREAMING_CONTEXT;
    srvDesc->hseSrv.importExportStreamCtx.streamId    = streamId;
    srvDesc->hseSrv.importExportStreamCtx.reserved[0] = 0;
    srvDesc->hseSrv.importExportStreamCtx.reserved[1] = 0;
    srvDesc->hseSrv.importExportStreamCtx.pStreamContext =
        (uint32_t)(uintptr_t)hseBuf;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     WC_MAX_STREAMING_CONTEXT_SIZE, heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE,
                                    heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE);
    XMEMCPY(pStreamContext, hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE, heap);
    return response;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ExportStreamContext_native_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint8_t streamId,
                                              uint8_t *pStreamContext,
                                              void* heap)
{
#if defined(WC_HSE_STRICT_CACHE_ALIGN) && \
    ((WC_MAX_STREAMING_CONTEXT_SIZE) % (WC_HSE_CACHE_LINE_BYTES) != 0U)
    /* Fixed context size is not cache-line aligned; force bounce path. */
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)pStreamContext;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    if (pStreamContext == NULL || streamId >= WC_HSE_STREAMS_PER_MU ||
        !wc_HSE_CanDma(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(
        WC_HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.importExportStreamCtx.operation =
        WC_HSE_EXPORT_STREAMING_CONTEXT;
    srvDesc->hseSrv.importExportStreamCtx.streamId    = streamId;
    srvDesc->hseSrv.importExportStreamCtx.reserved[0] = 0;
    srvDesc->hseSrv.importExportStreamCtx.reserved[1] = 0;
    srvDesc->hseSrv.importExportStreamCtx.pStreamContext =
        (uint32_t)(uintptr_t)pStreamContext;

    WC_HSE_CACHE_CLEAN(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE);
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

    WC_HSE_CACHE_INVALIDATE(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return response;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_ExportStreamContext_ex(uint8_t muInstance, int8_t requestedCh,
                                       uint8_t streamId,
                                       uint8_t *pStreamContext, void* heap)
{
    if (pStreamContext == NULL || streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE)) {
        return wc_HSE_ExportStreamContext_native_ex(muInstance, requestedCh,
                                                    streamId, pStreamContext,
                                                    heap);
    }
#endif
    return wc_HSE_ExportStreamContext_alloc_ex(muInstance, requestedCh,
                                               streamId, pStreamContext, heap);
}

uint32_t wc_HSE_ExportStreamContext(uint8_t streamId, uint8_t *pStreamContext)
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
    ret = wc_HSE_ExportStreamContext_ex(WC_HSE_MU_DEFAULT, channel,
                                        streamId, pStreamContext, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_ImportStreamContext_alloc_ex(uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t streamId,
                                             const uint8_t *pStreamContext,
                                             void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    uint32_t paddedSize = 0;
    uint32_t response;
    int      sendRet;

    if (pStreamContext == NULL || streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hseBuf = (uint8_t*)wc_HSE_DmaAlloc(WC_MAX_STREAMING_CONTEXT_SIZE, heap,
                                       &paddedSize);
    if (hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(hseBuf, pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE);
    WC_HSE_CACHE_CLEAN(hseBuf, paddedSize);

    srvDesc = wc_HSE_PrepareDescriptor_ex(
        WC_HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.importExportStreamCtx.operation =
        WC_HSE_IMPORT_STREAMING_CONTEXT;
    srvDesc->hseSrv.importExportStreamCtx.streamId    = streamId;
    srvDesc->hseSrv.importExportStreamCtx.reserved[0] = 0;
    srvDesc->hseSrv.importExportStreamCtx.reserved[1] = 0;
    srvDesc->hseSrv.importExportStreamCtx.pStreamContext =
        (uint32_t)(uintptr_t)hseBuf;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                 WC_MAX_STREAMING_CONTEXT_SIZE, heap);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, WC_MAX_STREAMING_CONTEXT_SIZE, heap);
    return response;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_ImportStreamContext_native_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint8_t streamId,
                                              const uint8_t *pStreamContext,
                                              void* heap)
{
#if defined(WC_HSE_STRICT_CACHE_ALIGN) && \
    ((WC_MAX_STREAMING_CONTEXT_SIZE) % (WC_HSE_CACHE_LINE_BYTES) != 0U)
    /* Fixed context size is not cache-line aligned; force bounce path. */
    (void)muInstance;
    (void)requestedCh;
    (void)streamId;
    (void)pStreamContext;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    if (pStreamContext == NULL || streamId >= WC_HSE_STREAMS_PER_MU ||
        !wc_HSE_CanDma(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(
        WC_HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.importExportStreamCtx.operation =
        WC_HSE_IMPORT_STREAMING_CONTEXT;
    srvDesc->hseSrv.importExportStreamCtx.streamId    = streamId;
    srvDesc->hseSrv.importExportStreamCtx.reserved[0] = 0;
    srvDesc->hseSrv.importExportStreamCtx.reserved[1] = 0;
    srvDesc->hseSrv.importExportStreamCtx.pStreamContext =
        (uint32_t)(uintptr_t)pStreamContext;

    WC_HSE_CACHE_CLEAN(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE);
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
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_ImportStreamContext_ex(uint8_t muInstance, int8_t requestedCh,
                                       uint8_t streamId,
                                       const uint8_t *pStreamContext,
                                       void* heap)
{
    if (pStreamContext == NULL || streamId >= WC_HSE_STREAMS_PER_MU) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (wc_HSE_CanDma(pStreamContext, WC_MAX_STREAMING_CONTEXT_SIZE)) {
        return wc_HSE_ImportStreamContext_native_ex(muInstance, requestedCh,
                                                    streamId, pStreamContext,
                                                    heap);
    }
#endif
    return wc_HSE_ImportStreamContext_alloc_ex(muInstance, requestedCh,
                                               streamId, pStreamContext, heap);
}

uint32_t wc_HSE_ImportStreamContext(uint8_t streamId,
                                    const uint8_t *pStreamContext)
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
    ret = wc_HSE_ImportStreamContext_ex(WC_HSE_MU_DEFAULT, channel,
                                        streamId, pStreamContext, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WOLFSSL_S32K3_SHA || WOLFSSL_S32K3_CMAC */

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_ECC)
/* =============================================================================
 *  Key Management Helpers
 * ===========================================================================*/

void wc_HSE_SetupImportKeyReq(volatile wc_hseSrvDescriptor_t *srvDesc,
                              uint32_t targetKeyHandle,
                              volatile void *pKeyInfo)
{
    srvDesc->hseSrv.importKeyReq.targetKeyHandle = targetKeyHandle;
    srvDesc->hseSrv.importKeyReq.pKeyInfo = (uint32_t)(uintptr_t)pKeyInfo;
    srvDesc->hseSrv.importKeyReq.cipher.cipherKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.importKeyReq.keyContainer.authKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
}

uint32_t wc_HSE_EraseKey_ex(uint8_t muInstance, int8_t requestedCh,
                            uint32_t keyHandle, void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response;
    int      sendRet;

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_ERASE_KEY, muInstance,
                                          requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.eraseKeyReq.keyHandle       = keyHandle;
    srvDesc->hseSrv.eraseKeyReq.eraseKeyOptions = 0;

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

uint32_t wc_HSE_EraseKey(uint32_t keyHandle)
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
    ret = wc_HSE_EraseKey_ex(WC_HSE_MU_DEFAULT, channel, keyHandle, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

WC_HSE_LOCAL uint32_t wc_HSE_GetKeyInfo_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint32_t keyHandle,
                                           wc_hseKeyInfo_t* pKeyInfo,
                                           void* heap)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint8_t *hseBuf;
    wc_hseKeyInfo_t *keyInfoBuf;
    uint32_t response;
    int      sendRet;
    uint32_t segSizes[1];
    const uint8_t *segSrcs[1];
    uint8_t *segPtrs[1];

    segSizes[0] = (uint32_t)sizeof(wc_hseKeyInfo_t);
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    keyInfoBuf = (wc_hseKeyInfo_t*)segPtrs[0];

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_KEY_INFO,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.getKeyInfoReq.keyHandle = keyHandle;
    srvDesc->hseSrv.getKeyInfoReq.pKeyInfo  = (uint32_t)(uintptr_t)keyInfoBuf;

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     segSizes[0], heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        }
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, segSizes[0]);
    *pKeyInfo = *keyInfoBuf;
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_GetKeyBitLen_ex(uint8_t muInstance, int8_t requestedCh,
                                uint32_t keyHandle, uint16_t* pKeyBitLen,
                                void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    uint32_t        response;

    if (pKeyBitLen == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh, keyHandle,
                                    &keyInfo, heap);
    if (response == WC_HSE_SRV_RSP_OK) {
        *pKeyBitLen = keyInfo.keyBitLen;
    }
    return response;
}

uint32_t wc_HSE_GetKeyBitLen(uint32_t keyHandle, uint16_t* pKeyBitLen)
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
    ret = wc_HSE_GetKeyBitLen_ex(WC_HSE_MU_DEFAULT, channel, keyHandle,
                                 pKeyBitLen, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WOLFSSL_S32K3_AES || WOLFSSL_S32K3_CMAC || WOLFSSL_S32K3_ECC */

#if defined(WOLFSSL_S32K3_ECC) || defined(WOLFSSL_S32K3_RSA)
WC_HSE_LOCAL int wc_HSE_HashLenToAlgo(word32 hashLen, uint8_t* hseAlgo)
{
    /* HSE signs/verifies pre-hashed digests (bInputIsHashed=1), so all five
     * FIPS 180-4 digest lengths are supported regardless of SW SHA options. */
    switch (hashLen) {
        case 20U: /* SHA-1 */
            *hseAlgo = WC_HSE_HASH_ALGO_SHA_1;
            break;
        case 28U: /* SHA-224 */
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_224;
            break;
        case 32U: /* SHA-256 */
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_256;
            break;
        case 48U: /* SHA-384 */
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_384;
            break;
        case 64U: /* SHA-512 */
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_512;
            break;
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    return 0;
}
#endif /* ECC || RSA */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
