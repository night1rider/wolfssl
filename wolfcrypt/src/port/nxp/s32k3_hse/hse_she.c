/* hse_she.c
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

/* S32K3 HSE SHE (Secure Hardware Extension) HAL and CryptoCB backend. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE) && defined(HSE_SPT_SHE)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_she_source_cb.h>

#ifndef WOLFSSL_SHE_EXTENDED
    #error "WOLFSSL_S32K3_SHE requires WOLFSSL_SHE_EXTENDED"
#endif
#ifndef WOLF_PRIVATE_KEY_ID
    #error "WOLFSSL_S32K3_SHE requires WOLF_PRIVATE_KEY_ID"
#endif

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#define WC_HSE_SHE_CHALL_SZ  16U
#define WC_HSE_SHE_SREG_SZ   1U
#define WC_HSE_SHE_MAC_SZ    16U

/* Clean up or quarantine a channel/descriptor/buffer after an HSE request. */
static void wc_HSE_SheCleanupOrAbandon(uint8_t muInstance, int8_t ch,
                                       volatile wc_hseSrvDescriptor_t* srvDesc,
                                       uint8_t* hseBuf, uint32_t bufSz,
                                       uint32_t response, void* heap)
{
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, ch, srvDesc, hseBuf, bufSz, heap);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        if (hseBuf != NULL) {
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, bufSz, heap);
        }
    }
}

/* =============================================================================
 *  SHE HAL: GetId & LoadKey
 * ===========================================================================*/

uint32_t wc_HSE_SheGetId_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                  const byte* challenge, byte* uid,
                                  byte* sreg, byte* mac, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t* hseBuf;
    uint8_t* segPtrs[4];
    uint32_t segSizes[4];
    const uint8_t* segSrcs[4];
    uint32_t totalSz;
    uint32_t response;

    if (challenge == NULL || uid == NULL || sreg == NULL || mac == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = WC_HSE_SHE_CHALL_SZ;
    segSizes[1] = WC_SHE_UID_SZ;
    segSizes[2] = WC_HSE_SHE_SREG_SZ;
    segSizes[3] = WC_HSE_SHE_MAC_SZ;
    segSrcs[0] = challenge;
    segSrcs[1] = NULL;
    segSrcs[2] = NULL;
    segSrcs[3] = NULL;
    totalSz = WC_HSE_SHE_CHALL_SZ + WC_SHE_UID_SZ +
              WC_HSE_SHE_SREG_SZ + WC_HSE_SHE_MAC_SZ;

    response = wc_HSE_BufferSetup_ex(4U, segSizes, segSrcs,
                                     &hseBuf, segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SHE_GET_ID,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.sheGetIdReq.pChallenge = (HOST_ADDR)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.sheGetIdReq.pId        = (HOST_ADDR)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.sheGetIdReq.pSreg      = (HOST_ADDR)(uintptr_t)segPtrs[2];
    srvDesc->hseSrv.sheGetIdReq.pMac       = (HOST_ADDR)(uintptr_t)segPtrs[3];

    wc_HSE_SendServiceRequest(muInstance, requestedCh,
                              (wc_hseSrvDescriptor_t*)srvDesc, &response);

    if (response == WC_HSE_SRV_RSP_OK) {
        /* Invalidate from 32B-aligned hseBuf base so DCIMVAC stays aligned. */
        WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
        XMEMCPY(uid,  segPtrs[1], WC_SHE_UID_SZ);
        XMEMCPY(sreg, segPtrs[2], WC_HSE_SHE_SREG_SZ);
        XMEMCPY(mac,  segPtrs[3], WC_HSE_SHE_MAC_SZ);
    }
    else {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: SHE Get ID failed: 0x%08X\n",
                                 (unsigned int)response);
    }

    wc_HSE_SheCleanupOrAbandon(muInstance, requestedCh, srvDesc,
                               hseBuf, totalSz, response, heap);
    return response;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheGetId_native_ex(uint8_t muInstance, int8_t requestedCh,
                                   const byte* challenge, byte* uid,
                                   byte* sreg, byte* mac, void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* SHE buffers (1-16B) are < 32B cache line; bounce under strict align. */
    (void)muInstance;
    (void)requestedCh;
    (void)challenge;
    (void)uid;
    (void)sreg;
    (void)mac;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t response;

    if (challenge == NULL || uid == NULL || sreg == NULL || mac == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    if (!wc_HSE_CanDma(challenge, WC_HSE_SHE_CHALL_SZ) ||
        !wc_HSE_CanDma(uid, WC_SHE_UID_SZ) ||
        !wc_HSE_CanDma(sreg, WC_HSE_SHE_SREG_SZ) ||
        !wc_HSE_CanDma(mac, WC_HSE_SHE_MAC_SZ)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SHE_GET_ID,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.sheGetIdReq.pChallenge = (HOST_ADDR)(uintptr_t)challenge;
    srvDesc->hseSrv.sheGetIdReq.pId        = (HOST_ADDR)(uintptr_t)uid;
    srvDesc->hseSrv.sheGetIdReq.pSreg      = (HOST_ADDR)(uintptr_t)sreg;
    srvDesc->hseSrv.sheGetIdReq.pMac       = (HOST_ADDR)(uintptr_t)mac;

    WC_HSE_CACHE_CLEAN(challenge, WC_HSE_SHE_CHALL_SZ);
    WC_HSE_CACHE_CLEAN(uid, WC_SHE_UID_SZ);
    WC_HSE_CACHE_CLEAN(sreg, WC_HSE_SHE_SREG_SZ);
    WC_HSE_CACHE_CLEAN(mac, WC_HSE_SHE_MAC_SZ);

    wc_HSE_SendServiceRequest(muInstance, requestedCh,
                              (wc_hseSrvDescriptor_t*)srvDesc, &response);

    if (response == WC_HSE_SRV_RSP_OK) {
        WC_HSE_CACHE_INVALIDATE(uid, WC_SHE_UID_SZ);
        WC_HSE_CACHE_INVALIDATE(sreg, WC_HSE_SHE_SREG_SZ);
        WC_HSE_CACHE_INVALIDATE(mac, WC_HSE_SHE_MAC_SZ);
    }
    else {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: SHE GetId_native failed: 0x%08X\n",
                                 (unsigned int)response);
    }

    wc_HSE_SheCleanupOrAbandon(muInstance, requestedCh, srvDesc,
                               NULL, 0U, response, heap);
    return response;
#endif /* WC_HSE_STRICT_CACHE_ALIGN */
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_SheGetId_ex(uint8_t muInstance, int8_t requestedCh,
                            const byte* challenge, byte* uid,
                            byte* sreg, byte* mac, void* heap)
{
    if (challenge == NULL || uid == NULL || sreg == NULL || mac == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#if defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN)
    if (wc_HSE_CanDma(challenge, WC_HSE_SHE_CHALL_SZ) &&
        wc_HSE_CanDma(uid, WC_SHE_UID_SZ) &&
        wc_HSE_CanDma(sreg, WC_HSE_SHE_SREG_SZ) &&
        wc_HSE_CanDma(mac, WC_HSE_SHE_MAC_SZ)) {
        return wc_HSE_SheGetId_native_ex(muInstance, requestedCh,
                                         challenge, uid, sreg, mac, heap);
    }
#endif

    return wc_HSE_SheGetId_alloc_ex(muInstance, requestedCh,
                                    challenge, uid, sreg, mac, heap);
}

uint32_t wc_HSE_SheGetId(const byte* challenge, byte* uid,
                         byte* sreg, byte* mac)
{
    int8_t channel;
    int acqRet;
    uint32_t ret;

    if (!wc_HSE_Init()) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_SheGetId_ex(WC_HSE_MU_DEFAULT, channel,
                             challenge, uid, sreg, mac, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_SheGetId_alloc(const byte* challenge, byte* uid,
                               byte* sreg, byte* mac)
{
    int8_t channel;
    int acqRet;
    uint32_t ret;

    if (!wc_HSE_Init()) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_SheGetId_alloc_ex(WC_HSE_MU_DEFAULT, channel,
                                   challenge, uid, sreg, mac, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheGetId_native(const byte* challenge, byte* uid,
                                byte* sreg, byte* mac)
{
    int8_t channel;
    int acqRet;
    uint32_t ret;

    if (!wc_HSE_Init()) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_SheGetId_native_ex(WC_HSE_MU_DEFAULT, channel,
                                    challenge, uid, sreg, mac, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_SheLoadKey_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                    uint8_t sheGroupIndex,
                                    const byte* m1, const byte* m2,
                                    const byte* m3, byte* m4, byte* m5,
                                    void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t* hseBuf;
    uint8_t* segPtrs[5];
    uint32_t segSizes[5];
    const uint8_t* segSrcs[5];
    uint32_t totalSz;
    uint32_t response;

    if (m1 == NULL || m2 == NULL || m3 == NULL || m4 == NULL || m5 == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    segSizes[0] = WC_SHE_M1_SZ;
    segSizes[1] = WC_SHE_M2_SZ;
    segSizes[2] = WC_SHE_M3_SZ;
    segSizes[3] = WC_SHE_M4_SZ;
    segSizes[4] = WC_SHE_M5_SZ;
    segSrcs[0] = m1;
    segSrcs[1] = m2;
    segSrcs[2] = m3;
    segSrcs[3] = NULL;
    segSrcs[4] = NULL;
    totalSz = WC_SHE_M1_SZ + WC_SHE_M2_SZ + WC_SHE_M3_SZ +
              WC_SHE_M4_SZ + WC_SHE_M5_SZ;

    response = wc_HSE_BufferSetup_ex(5U, segSizes, segSrcs,
                                     &hseBuf, segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SHE_LOAD_KEY,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.sheLoadKeyReq.sheGroupIndex = sheGroupIndex;
    srvDesc->hseSrv.sheLoadKeyReq.pM1 = (HOST_ADDR)(uintptr_t)segPtrs[0];
    srvDesc->hseSrv.sheLoadKeyReq.pM2 = (HOST_ADDR)(uintptr_t)segPtrs[1];
    srvDesc->hseSrv.sheLoadKeyReq.pM3 = (HOST_ADDR)(uintptr_t)segPtrs[2];
    srvDesc->hseSrv.sheLoadKeyReq.pM4 = (HOST_ADDR)(uintptr_t)segPtrs[3];
    srvDesc->hseSrv.sheLoadKeyReq.pM5 = (HOST_ADDR)(uintptr_t)segPtrs[4];

    wc_HSE_SendServiceRequest(muInstance, requestedCh,
                              (wc_hseSrvDescriptor_t*)srvDesc, &response);

    if (response == WC_HSE_SRV_RSP_OK) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, totalSz);
        XMEMCPY(m4, segPtrs[3], WC_SHE_M4_SZ);
        XMEMCPY(m5, segPtrs[4], WC_SHE_M5_SZ);
    }
    else {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: SHE Load Key failed: 0x%08X\n",
                                 (unsigned int)response);
    }

    wc_HSE_SheCleanupOrAbandon(muInstance, requestedCh, srvDesc,
                               hseBuf, totalSz, response, heap);
    return response;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheLoadKey_native_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t sheGroupIndex,
                                     const byte* m1, const byte* m2,
                                     const byte* m3, byte* m4, byte* m5,
                                     void* heap)
{
#ifdef WC_HSE_STRICT_CACHE_ALIGN
    /* SHE buffers (16B) are < 32B cache line; bounce under strict align. */
    (void)muInstance;
    (void)requestedCh;
    (void)sheGroupIndex;
    (void)m1;
    (void)m2;
    (void)m3;
    (void)m4;
    (void)m5;
    (void)heap;
    return WC_HSE_SRV_RSP_INVALID_PARAM;
#else
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t response;

    if (m1 == NULL || m2 == NULL || m3 == NULL || m4 == NULL || m5 == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    if (!wc_HSE_CanDma(m1, WC_SHE_M1_SZ) || !wc_HSE_CanDma(m2, WC_SHE_M2_SZ) ||
        !wc_HSE_CanDma(m3, WC_SHE_M3_SZ) || !wc_HSE_CanDma(m4, WC_SHE_M4_SZ) ||
        !wc_HSE_CanDma(m5, WC_SHE_M5_SZ)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SHE_LOAD_KEY,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.sheLoadKeyReq.sheGroupIndex = sheGroupIndex;
    srvDesc->hseSrv.sheLoadKeyReq.pM1 = (HOST_ADDR)(uintptr_t)m1;
    srvDesc->hseSrv.sheLoadKeyReq.pM2 = (HOST_ADDR)(uintptr_t)m2;
    srvDesc->hseSrv.sheLoadKeyReq.pM3 = (HOST_ADDR)(uintptr_t)m3;
    srvDesc->hseSrv.sheLoadKeyReq.pM4 = (HOST_ADDR)(uintptr_t)m4;
    srvDesc->hseSrv.sheLoadKeyReq.pM5 = (HOST_ADDR)(uintptr_t)m5;

    WC_HSE_CACHE_CLEAN(m1, WC_SHE_M1_SZ);
    WC_HSE_CACHE_CLEAN(m2, WC_SHE_M2_SZ);
    WC_HSE_CACHE_CLEAN(m3, WC_SHE_M3_SZ);
    WC_HSE_CACHE_CLEAN(m4, WC_SHE_M4_SZ);
    WC_HSE_CACHE_CLEAN(m5, WC_SHE_M5_SZ);

    wc_HSE_SendServiceRequest(muInstance, requestedCh,
                              (wc_hseSrvDescriptor_t*)srvDesc, &response);

    if (response == WC_HSE_SRV_RSP_OK) {
        WC_HSE_CACHE_INVALIDATE(m4, WC_SHE_M4_SZ);
        WC_HSE_CACHE_INVALIDATE(m5, WC_SHE_M5_SZ);
    }
    else {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: SHE LoadKey_native failed: 0x%08X\n",
                                 (unsigned int)response);
    }

    wc_HSE_SheCleanupOrAbandon(muInstance, requestedCh, srvDesc,
                               NULL, 0U, response, heap);
    return response;
#endif /* WC_HSE_STRICT_CACHE_ALIGN */
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_SheLoadKey_ex(uint8_t muInstance, int8_t requestedCh,
                              uint8_t sheGroupIndex,
                              const byte* m1, const byte* m2, const byte* m3,
                              byte* m4, byte* m5, void* heap)
{
    if (m1 == NULL || m2 == NULL || m3 == NULL || m4 == NULL || m5 == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

#if defined(WC_HSE_ZERO_COPY_ENABLED) && !defined(WC_HSE_STRICT_CACHE_ALIGN)
    if (wc_HSE_CanDma(m1, WC_SHE_M1_SZ) && wc_HSE_CanDma(m2, WC_SHE_M2_SZ) &&
        wc_HSE_CanDma(m3, WC_SHE_M3_SZ) && wc_HSE_CanDma(m4, WC_SHE_M4_SZ) &&
        wc_HSE_CanDma(m5, WC_SHE_M5_SZ)) {
        return wc_HSE_SheLoadKey_native_ex(muInstance, requestedCh,
                                           sheGroupIndex,
                                           m1, m2, m3, m4, m5, heap);
    }
#endif

    return wc_HSE_SheLoadKey_alloc_ex(muInstance, requestedCh,
                                      sheGroupIndex,
                                      m1, m2, m3, m4, m5, heap);
}

uint32_t wc_HSE_SheLoadKey(uint8_t sheGroupIndex,
                           const byte* m1, const byte* m2, const byte* m3,
                           byte* m4, byte* m5)
{
    int8_t channel;
    int acqRet;
    uint32_t ret;

    if (!wc_HSE_Init()) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_SheLoadKey_ex(WC_HSE_MU_DEFAULT, channel,
                               sheGroupIndex, m1, m2, m3, m4, m5, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_SheLoadKey_alloc(uint8_t sheGroupIndex,
                                 const byte* m1, const byte* m2, const byte* m3,
                                 byte* m4, byte* m5)
{
    int8_t channel;
    int acqRet;
    uint32_t ret;

    if (!wc_HSE_Init()) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_SheLoadKey_alloc_ex(WC_HSE_MU_DEFAULT, channel,
                                     sheGroupIndex, m1, m2, m3, m4, m5, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_SheLoadKey_native(uint8_t sheGroupIndex,
                                  const byte* m1, const byte* m2,
                                  const byte* m3, byte* m4, byte* m5)
{
    int8_t channel;
    int acqRet;
    uint32_t ret;

    if (!wc_HSE_Init()) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_SheLoadKey_native_ex(WC_HSE_MU_DEFAULT, channel,
                                      sheGroupIndex, m1, m2, m3, m4, m5, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* =============================================================================
 *  SHE CryptoCB Backend
 * ===========================================================================*/

/* Map (catalog, group, slot) to SHE protocol key ID:
 * - RAM catalog (group 0..4 = auth-key sheGroupIndex, slot 0) -> 0x0E (RAM_KEY)
 * - NVM catalog (group 0..4, slot) -> 0x01, 0x02, 0x03 (slot 0xFF), or
 *   0x04..0x0D. */
static int wc_s32k3_she_slot_to_keyid(uint8_t catalog, uint8_t group,
                                      uint8_t slot)
{
    if (catalog == WC_HSE_KEY_CATALOG_ID_RAM) {
        if (group < WC_S32K3_SHE_NUM_GROUPS && slot == 0U) {
            return WC_S32K3_SHE_RAM_KEY_ID;
        }
        return -1;
    }
    if (catalog != WC_HSE_KEY_CATALOG_ID_NVM) {
        return -1;
    }
    if (group == 0U) {
        if (slot == 0U) {
            return WC_S32K3_SHE_MASTER_ECU_KEY_ID;
        }
        if (slot == 1U) {
            return WC_S32K3_SHE_BOOT_MAC_KEY_ID;
        }
        if (slot == WC_S32K3_SHE_BOOT_MAC_SLOT) {
            return WC_S32K3_SHE_BOOT_MAC_ID;
        }
        if (slot <= 11U) {
            return WC_S32K3_SHE_KEY_1_ID + (int)(slot - 2U);
        }
        return -1;
    }
    if (group < WC_S32K3_SHE_NUM_GROUPS && slot <= 9U) {
        return WC_S32K3_SHE_KEY_1_ID + (int)slot;
    }
    return -1;
}

/* Verify optional non-zero targetKeyId matches id[]'s decoded (targetId,
 * groupIdx); returns 1 if reqTargetId == 0 or matches, else 0. */
static int wc_s32k3_she_target_matches(byte reqTargetId, int targetId,
                                       uint8_t groupIdx)
{
    int reqSheId;
    int reqGrp;

    if (reqTargetId == 0U) {
        return 1;
    }
    if (wc_s32k3_she_decode_keyid(reqTargetId, &reqSheId, &reqGrp) != 0 ||
        reqSheId != targetId ||
        (targetId != WC_S32K3_SHE_RAM_KEY_ID && reqGrp != (int)groupIdx)) {
        return 0;
    }
    return 1;
}

/* Generate M1/M2/M3 with group KDF + 6-bit FID header overrides in software. */
static int wc_S32K3_SheGenerateM1M2M3(wc_SHE* she, wc_CryptoInfo* info)
{
    uint8_t catalog = she->id[WC_HSE_ID_CATALOG];
    uint8_t groupIdx = she->id[WC_HSE_ID_GROUP];
    uint8_t slot = she->id[WC_HSE_ID_SLOT];
    byte reqTargetId = info->she.op.generateM1M2M3.targetKeyId;
    byte reqAuthId = info->she.op.generateM1M2M3.authKeyId;
    byte sheFlags = info->she.op.generateM1M2M3.flags;
    word32 counter = info->she.op.generateM1M2M3.counter;
    int targetId;
    int authSheId;
    int authGrp;

    targetId = wc_s32k3_she_slot_to_keyid(catalog, groupIdx, slot);
    if (targetId < 0 ||
        wc_s32k3_she_decode_keyid(reqAuthId, &authSheId, &authGrp) != 0 ||
        sheFlags > WC_HSE_SHE_FLAGS_MAX ||
        counter > WC_SHE_COUNTER_MAX) {
        return BAD_FUNC_ARG;
    }

    /* For RAM_KEY, id[GROUP] selects the auth key's sheGroupIndex (0..4). */
    if (targetId == WC_S32K3_SHE_RAM_KEY_ID && authGrp != (int)groupIdx) {
        return BAD_FUNC_ARG;
    }

    if (!wc_s32k3_she_target_matches(reqTargetId, targetId, groupIdx)) {
        return BAD_FUNC_ARG;
    }

    return wc_s32k3_she_gen_m1m2m3_sw(she, info, targetId, (int)groupIdx,
                                      authSheId, 1);
}

/* Send imported M1-M3 to HSE via SHE_LOAD_KEY and return M4/M5 proof. */
static int wc_S32K3_SheGenerateM4M5(wc_SHE* she, wc_CryptoInfo* info)
{
    uint8_t catalog = she->id[WC_HSE_ID_CATALOG];
    uint8_t groupIdx = she->id[WC_HSE_ID_GROUP];
    uint8_t slot = she->id[WC_HSE_ID_SLOT];
    uint8_t mu = she->id[WC_HSE_ID_MU];
    byte reqTargetId = info->she.op.generateM4M5.targetKeyId;
    int targetId;
    int m1Auth;
    int8_t channel;
    uint32_t status;
    int ret;

    targetId = wc_s32k3_she_slot_to_keyid(catalog, groupIdx, slot);
    if (targetId < 0 ||
        !wc_s32k3_she_target_matches(reqTargetId, targetId, groupIdx) ||
        info->she.op.generateM4M5.m4 == NULL ||
        info->she.op.generateM4M5.m4Sz < WC_SHE_M4_SZ ||
        info->she.op.generateM4M5.m5 == NULL ||
        info->she.op.generateM4M5.m5Sz < WC_SHE_M5_SZ) {
        return BAD_FUNC_ARG;
    }

    if (!she->generated) {
        return BAD_STATE_E;
    }

    if (((she->m1[WC_SHE_M1_SZ - 1U] >> 4) & 0x0FU) != (byte)targetId) {
        return BAD_FUNC_ARG;
    }
    /* Non-zero RAM_KEY sheGroupIndex is valid only for KEY_1..50 authIDs. */
    m1Auth = (int)(she->m1[WC_SHE_M1_SZ - 1U] & 0x0FU);
    if (targetId == WC_S32K3_SHE_RAM_KEY_ID && groupIdx > 0U &&
        (m1Auth < WC_S32K3_SHE_KEY_1_ID || m1Auth > WC_S32K3_SHE_KEY_10_ID)) {
        return BAD_FUNC_ARG;
    }

    if (!wc_HSE_Init()) {
        return WC_HW_E;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }

    WOLFSSL_S32K3_DEBUG_PRINTF("SHE LoadKey: group=%u, slot=%u\n",
                               (unsigned)groupIdx,
                               (unsigned)she->id[WC_HSE_ID_SLOT]);
    WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
        "\tHSE on MU_%u (SHE LoadKey)\n", (unsigned)mu);

    /* Always bounce through quarantined _alloc_ex so a late HSE completion
     * after timeout cannot DMA into caller m4/m5 or freed wc_SHE memory. */
    status = wc_HSE_SheLoadKey_alloc_ex(mu, channel, groupIdx,
                                        she->m1, she->m2, she->m3,
                                        info->she.op.generateM4M5.m4,
                                        info->she.op.generateM4M5.m5,
                                        she->heap);
    wc_MU_ReleaseChannel(mu, channel);

    if (status == WC_HSE_SRV_RSP_TIMEOUT) {
        return WC_TIMEOUT_E;
    }
    if (status != WC_HSE_SRV_RSP_OK) {
        WOLFSSL_S32K3_DEBUG_PRINTF("SHE LoadKey failed: 0x%08X\n",
                                   (unsigned int)status);
        return WC_HW_E;
    }
    return 0;
}

/* Retrieve device UID from HSE via SHE_GET_ID using 16B challenge in ctx. */
static int wc_S32K3_SheGetUid(wc_SHE* she, wc_CryptoInfo* info)
{
    uint8_t mu = she->id[WC_HSE_ID_MU];
    byte challenge[WC_HSE_SHE_CHALL_SZ];
    byte hseUid[WC_SHE_UID_SZ];
    byte sreg;
    byte mac[WC_HSE_SHE_MAC_SZ];
    int8_t channel;
    uint32_t status;
    int ret;

    if (info->she.ctx == NULL ||
        info->she.op.getUid.uid == NULL ||
        info->she.op.getUid.uidSz < WC_SHE_UID_SZ) {
        return BAD_FUNC_ARG;
    }

    if (!wc_HSE_Init()) {
        return WC_HW_E;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }

    XMEMCPY(challenge, info->she.ctx, sizeof(challenge));
    WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
        "\tHSE on MU_%u (SHE GetId)\n", (unsigned)mu);

    /* Always bounce through quarantined _alloc_ex so a late HSE completion
     * after timeout cannot DMA into popped stack locals. */
    status = wc_HSE_SheGetId_alloc_ex(mu, channel, challenge, hseUid,
                                      &sreg, mac, she->heap);
    wc_MU_ReleaseChannel(mu, channel);

    if (status == WC_HSE_SRV_RSP_TIMEOUT) {
        return WC_TIMEOUT_E;
    }
    if (status != WC_HSE_SRV_RSP_OK) {
        return WC_HW_E;
    }

    XMEMCPY((byte*)info->she.op.getUid.uid, hseUid, WC_SHE_UID_SZ);
    return 0;
}

int wc_S32K3_CryptoCb_SHE(wc_CryptoInfo* info)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    wc_SHE* she;

    if (info == NULL || info->algo_type != WC_ALGO_TYPE_SHE ||
        info->she.she == NULL) {
        return BAD_FUNC_ARG;
    }

    she = (wc_SHE*)info->she.she;

    /* Require exact 7-byte HSE id[]; other lengths fall back to SW. */
    if (she->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    switch (info->she.type) {
        case WC_SHE_GENERATE_M1M2M3:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE GenerateM1M2M3\n");
            ret = wc_S32K3_SheGenerateM1M2M3(she, info);
            break;

        case WC_SHE_GENERATE_M4M5:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE GenerateM4M5\n");
            ret = wc_S32K3_SheGenerateM4M5(she, info);
            break;

        case WC_SHE_GET_UID:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE GetUID\n");
            ret = wc_S32K3_SheGetUid(she, info);
            break;

        case WC_SHE_GET_COUNTER:
        case WC_SHE_EXPORT_KEY:
        default:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE unsupported type=%d\n", info->she.type);
            ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
            break;
    }

    return ret;
}

#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE && HSE_SPT_SHE */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
