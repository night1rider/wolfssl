/* hse_mu_st.c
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

/* Single-threaded MU channel/stream pool and quarantine helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WC_HSE_SINGLE_THREADED)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

static volatile uint8_t s_stStreamClaim[WC_HSE_NUM_MU_INSTANCES]
                                       [WC_HSE_STREAMS_PER_MU];

/* Sweep all completed quarantined channels. When lockHeld == 0 (unregister),
 * acquires wolfSSL_CryptHwMutex once around the sweep; when lockHeld != 0
 * (wc_HSE_DeInit), caller already holds wolfSSL_CryptHwMutex. */
void wc_HSE_ReclaimAll(int lockHeld)
{
    uint8_t mu;
    int8_t  ch;

    if (!lockHeld && wolfSSL_CryptHwMutexLock() != 0) {
        return;
    }
    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        for (ch = 0; ch < WC_HSE_MU_NUM_CHANNELS; ch++) {
            wc_HSE_AbandonedSlot_t reclaimed;
            reclaimed.active = WC_HSE_SLOT_INACTIVE;
            (void)wc_HSE_TryReclaimAbandoned(mu, ch, &reclaimed,
                                             WC_HSE_RECLAIM_ONLY);
            wc_HSE_FreeReclaimed(&reclaimed);
        }
    }
    if (!lockHeld) {
        wolfSSL_CryptHwMutexUnLock();
    }
    return;
}

int wc_MU_AcquireChannel(uint8_t muInstance, int8_t requestedCh,
                         int8_t* outChannel)
{
    int ret;
    int8_t ch;
    int8_t scan[2];
    uint32_t waitCount = 0;

    ret = wc_HSE_ValidateChannelAcquire(muInstance, requestedCh, outChannel,
                                        scan);
    if (ret != 0) {
        return ret;
    }
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }
    while (1) {
        for (ch = scan[WC_HSE_SCAN_START]; ch < scan[WC_HSE_SCAN_END]; ch++) {
            wc_HSE_AbandonedSlot_t reclaimed;
            reclaimed.active = WC_HSE_SLOT_INACTIVE;
            if (wc_HSE_TryReclaimAbandoned(muInstance, ch, &reclaimed,
                                           WC_HSE_RECLAIM_CHECK_CLEAN)) {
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
}

void wc_MU_ReleaseChannel(uint8_t muInstance, int8_t channel)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 ||
        (uint8_t)channel >= WC_HSE_MU_NUM_CHANNELS) {
        return;
    }
    wolfSSL_CryptHwMutexUnLock();
    return;
}

int wc_HSE_AcquireStream(uint8_t muInstance, int8_t* outStreamId)
{
    int ret;
    uint8_t s;
#ifndef SINGLE_THREADED
    uint32_t waitCount = 0;
#endif

    if (outStreamId == NULL || muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (wc_HSE_IsInitialized() == 0U) {
        return WC_HW_E;
    }
#ifndef SINGLE_THREADED
    while (1) {
#endif
        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }
        for (s = 0U; s < (uint8_t)WC_HSE_STREAMS_PER_MU; s++) {
            if (s_stStreamClaim[muInstance][s] == 0U) {
                s_stStreamClaim[muInstance][s] = 1U;
                wolfSSL_CryptHwMutexUnLock();
                *outStreamId = (int8_t)s;
                return 0;
            }
        }
        wolfSSL_CryptHwMutexUnLock();
#ifdef SINGLE_THREADED
        return WC_HW_E;
#else
        waitCount++;
        if (waitCount >= WC_HSE_MU_TIMEOUT) {
            return WC_HW_E;
        }
        WC_HSE_YIELD();
    }
#endif
}

void wc_HSE_ReleaseStream(uint8_t muInstance, int8_t streamId)
{
    int locked;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES || streamId < 0 ||
        (uint8_t)streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return;
    }
    locked = (wolfSSL_CryptHwMutexLock() == 0);
    s_stStreamClaim[muInstance][(uint8_t)streamId] = 0U;
    if (locked) {
        wolfSSL_CryptHwMutexUnLock();
    }
    else {
        WC_HSE_MEMORY_BARRIER();
    }
    return;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WC_HSE_SINGLE_THREADED */
