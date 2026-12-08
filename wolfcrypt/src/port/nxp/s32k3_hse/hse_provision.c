/* hse_provision.c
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

/* Optional S32K3 HSE manufacturing provisioning: key catalogs & MU init. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_provision.h>
#include <wolfssl/wolfcrypt/memory.h>

#ifdef WC_HSE_USE_RTD_CACHE_IP
    #include <Cache_Ip.h>
#endif

#ifdef WC_TEST_FORMAT_KEY_CATALOGS
wc_static_assert(WC_HSE_TEST_CATALOG_NVM == HSE_KEY_CATALOG_ID_NVM);
wc_static_assert(WC_HSE_TEST_CATALOG_RAM == HSE_KEY_CATALOG_ID_RAM);
wc_static_assert(WC_HSE_TEST_FLAGS_ALL_OPS ==
    (HSE_KF_USAGE_ENCRYPT | HSE_KF_USAGE_DECRYPT |
     HSE_KF_USAGE_SIGN | HSE_KF_USAGE_VERIFY));

/* Test catalog layouts (not for production); omit file if unused. */
#ifdef WC_HSE_TEST_CATALOG_COMPACT
const wc_hseKeyGroupCfgEntry_t NVM_Catalog[] = {
#ifdef WC_HSE_CATALOG_SHE
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 12U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
#endif
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_RSA_PAIR, 6U,
      WC_HSE_KEY2048_BITS, { 0U, 0U } },
    { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }
};

const wc_hseKeyGroupCfgEntry_t RAM_Catalog[] = {
#ifdef WC_HSE_CATALOG_SHE
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 1U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
#endif
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 12U,
      WC_HSE_KEY256_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PAIR, 12U,
      WC_HSE_KEY256_BITS, { 0U, 0U } },
#ifdef WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
    WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
#endif
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 2U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }
};
#else
const wc_hseKeyGroupCfgEntry_t NVM_Catalog[] = {
#ifdef WC_HSE_CATALOG_SHE
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 12U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
#endif
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_RSA_PAIR, 2U,
      WC_HSE_KEY2048_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_RSA_PAIR, 2U,
      WC_HSE_KEY4096_BITS, { 0U, 0U } },
    { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }
};

const wc_hseKeyGroupCfgEntry_t RAM_Catalog[] = {
#ifdef WC_HSE_CATALOG_SHE
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 1U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
#endif
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 4U,
      WC_HSE_KEY256_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PAIR, 2U,
      WC_HSE_KEY256_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PUB, 2U,
      WC_HSE_KEY256_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PAIR, 2U,
      WC_HSE_KEY521_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PUB, 2U,
      WC_HSE_KEY521_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_RSA_PUB, 2U,
      WC_HSE_KEY2048_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_RSA_PUB, 2U,
      WC_HSE_KEY4096_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHARED_SECRET,
      2U, WC_HSE_KEY256_BITS, { 0U, 0U } },
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHARED_SECRET,
      2U, WC_HSE_KEY521_BITS, { 0U, 0U } },
#ifdef WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
    WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
#endif
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 2U,
      WC_HSE_KEY128_BITS, { 0U, 0U } },
    { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }
};
#endif /* WC_HSE_TEST_CATALOG_COMPACT */
#endif /* WC_TEST_FORMAT_KEY_CATALOGS */

static uint32_t wc_HSE_CatalogByteLen(const wc_hseKeyGroupCfgEntry_t* cat)
{
    uint32_t count = 0U;
    while ((cat[count].muMask | cat[count].groupOwner | cat[count].keyType |
            cat[count].numOfKeySlots | cat[count].maxKeyBitLen) != 0U) {
        count++;
    }
    return (count + 1U) * (uint32_t)sizeof(wc_hseKeyGroupCfgEntry_t);
}

uint32_t wc_HSE_FormatKeyCatalogs_ex(uint8_t muInstance, int8_t requestedCh,
                                     const wc_hseKeyGroupCfgEntry_t* pNvmCat,
                                     const wc_hseKeyGroupCfgEntry_t* pRamCat,
                                     void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t response;
    int      sendRet;

    if (pNvmCat == NULL || pRamCat == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_FORMAT_KEY_CATALOGS,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    WC_HSE_CACHE_CLEAN(pNvmCat, wc_HSE_CatalogByteLen(pNvmCat));
    WC_HSE_CACHE_CLEAN(pRamCat, wc_HSE_CatalogByteLen(pRamCat));
    srvDesc->hseSrv.formatKeyCatalogsReq.pNvmKeyCatalogCfg =
        (uint32_t)(uintptr_t)pNvmCat;
    srvDesc->hseSrv.formatKeyCatalogsReq.pRamKeyCatalogCfg =
        (uint32_t)(uintptr_t)pRamCat;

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

uint32_t wc_HSE_FormatKeyCatalogs_heap(
    const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
    const wc_hseKeyGroupCfgEntry_t* pRamCatalog, void* heap)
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
    ret = wc_HSE_FormatKeyCatalogs_ex(WC_HSE_MU_DEFAULT, channel,
                                      pNvmCatalog, pRamCatalog, heap);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_FormatKeyCatalogs(const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
                                  const wc_hseKeyGroupCfgEntry_t* pRamCatalog)
{
    return wc_HSE_FormatKeyCatalogs_heap(pNvmCatalog, pRamCatalog, NULL);
}

#ifdef WC_TEST_FORMAT_KEY_CATALOGS
uint32_t wc_HSE_FormatNvmKeyCatalog(void)
{
    return wc_HSE_FormatKeyCatalogs_heap(NVM_Catalog, RAM_Catalog, NULL);
}
#endif

#define WC_HSE_MU_CFG_SLOTS \
    (sizeof(((wc_hseAttrMUConfig_t*)0)->muInstances) / \
     sizeof(((wc_hseAttrMUConfig_t*)0)->muInstances[0]))

uint32_t wc_HSE_MuInit_heap(uint8_t muToEnable, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t* hseBuf;
    wc_hseAttrMUConfig_t* config;
    uint32_t response;
    int      sendRet;
    int      acqRet;
    int8_t   channel;
    uint32_t segSizes[1];
    const uint8_t* segSrcs[1];
    uint8_t* segPtrs[1];

    if (muToEnable == 0U || muToEnable >= WC_HSE_MU_CFG_SLOTS ||
        muToEnable >= WC_HSE_NUM_MU_INSTANCES) {
        return (uint32_t)BAD_FUNC_ARG;
    }
    if (wc_HSE_Init() == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }

    segSizes[0] = (uint32_t)sizeof(wc_hseAttrMUConfig_t);
    segSrcs[0]  = NULL;
    response = wc_HSE_BufferSetup_ex(1, segSizes, segSrcs, &hseBuf,
                                     segPtrs, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }
    config = (wc_hseAttrMUConfig_t*)segPtrs[0];
    XMEMSET(config, 0, sizeof(*config));
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);

    acqRet = wc_MU_AcquireChannel(0, WC_HSE_CHANNEL_ANY, &channel);
    if (acqRet != 0) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return (uint32_t)acqRet;
    }
    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_GET_ATTR, 0,
                                          channel, heap);
    if (srvDesc == NULL) {
        wc_MU_ReleaseChannel(0, channel);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    srvDesc->hseSrv.getAttrReq.attrId  = HSE_MU_CONFIG_ATTR_ID;
    srvDesc->hseSrv.getAttrReq.attrLen = (uint32_t)sizeof(*config);
    srvDesc->hseSrv.getAttrReq.pAttr   = (uint32_t)(uintptr_t)config;

    sendRet = wc_HSE_SendServiceRequest(0, channel,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannel_ex(0, channel, srvDesc, hseBuf,
                                     segSizes[0], heap);
        }
        else {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        }
        wc_MU_ReleaseChannel(0, channel);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, segSizes[0]);
    if (config->muInstances[muToEnable].muConfig == HSE_MU_ACTIVATED) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        wc_MU_ReleaseChannel(0, channel);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
        return WC_HSE_SRV_RSP_OK;
    }

    config->muInstances[muToEnable].muConfig = HSE_MU_ACTIVATED;
    WC_HSE_CACHE_CLEAN(hseBuf, segSizes[0]);

    XMEMSET((void*)srvDesc, 0, sizeof(wc_hseSrvDescriptor_t));
    srvDesc->srvId                     = WC_HSE_SRV_ID_SET_ATTR;
    srvDesc->hseSrv.setAttrReq.attrId  = HSE_MU_CONFIG_ATTR_ID;
    srvDesc->hseSrv.setAttrReq.attrLen = (uint32_t)sizeof(*config);
    srvDesc->hseSrv.setAttrReq.pAttr   = (uint32_t)(uintptr_t)config;

    sendRet = wc_HSE_SendServiceRequest(0, channel,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0 && response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(0, channel, srvDesc, hseBuf,
                                 segSizes[0], heap);
        wc_MU_ReleaseChannel(0, channel);
        return response;
    }

    wc_HSE_Cleanup_ex(srvDesc, heap);
    wc_MU_ReleaseChannel(0, channel);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, segSizes[0], heap);
    return response;
}

uint32_t wc_HSE_MuInit(uint8_t muToEnable)
{
    return wc_HSE_MuInit_heap(muToEnable, NULL);
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
