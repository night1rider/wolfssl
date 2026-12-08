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

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
    #include <wolfssl/wolfcrypt/aes.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Require 32B cache-line isolation whenever D-cache management is active so
 * post-DMA DCIMVAC never discards concurrent ISR or RTOS task writes to
 * neighboring data sharing the same cache line. */
#ifndef WC_HSE_DISABLE_CACHE_MANAGEMENT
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

#define WC_HSE_SLOT_INACTIVE  0U
#define WC_HSE_SLOT_ACTIVE    1U
#define WC_HSE_SLOT_IS_CLAIMED(s)  ((s) != WC_HSE_SLOT_INACTIVE)
#define WC_HSE_TOTAL_CHANNELS \
    ((uint32_t)(WC_HSE_NUM_MU_INSTANCES * WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_SLOT_MU(idx)   ((uint8_t)((idx) / WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_SLOT_CH(idx)   ((int8_t)((idx) % WC_HSE_MU_NUM_CHANNELS))
#define WC_HSE_VALID_MU_OUT(mu, outPtr) \
    (((outPtr) != NULL) && ((mu) < WC_HSE_NUM_MU_INSTANCES))

/* Per-(MU, channel) quarantine record for timed-out requests whose DMA
 * descriptor and bounce/attribute buffer may still be owned by HSE until
 * the late response is drained in wc_MU_AcquireChannel(). */
typedef struct {
    volatile wc_hseSrvDescriptor_t* desc;
    uint8_t*  buf;
    uint32_t  bufOrigSize;
    void*     heap;
    uint8_t   active;
} wc_HSE_AbandonedSlot_t;

/* --- Level 0: defined in hse_dma.c (pure leaf - zero upward calls) ------- */
WC_HSE_LOCAL void* wc_HSE_DmaAlloc(uint32_t size, void* heap,
                                   uint32_t* outPaddedSize);
WC_HSE_LOCAL void wc_HSE_DmaFree(void* alignedPtr, uint32_t origSize,
                                 void* heap);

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
#define WC_HSE_IS_BOUNCE(b)             (b)
#else
/* Zero-copy disabled: always bounce so dead zero-copy branches drop out. */
#define WC_HSE_IS_BOUNCE(b)             ((void)(b), 1)
#endif

/* Allocate a 32B-aligned, cache-line-padded DMA bounce buffer from XMALLOC.
 * Stores the padded byte length in *outPaddedSize when non-NULL; returns NULL
 * on overflow or OOM. Free with wc_HSE_BufferCleanup_ex(). */
WC_HSE_LOCAL void* wc_HSE_DmaAlloc(uint32_t size, void* heap,
                                   uint32_t* outPaddedSize);

/* Zeroize totalLen bytes (skipped if totalLen == 0), clean D-cache lines back
 * to SRAM, and free a cache-line-aligned bounce buffer allocated by
 * wc_HSE_DmaAlloc() or wc_HSE_BufferSetup_ex(). Safe on NULL hseBuf. */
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
#define WC_HSE_BOUNCE_ABANDON_SZ(sz)   WC_HSE_STATIC_BOUNCE_SIZE
#if (WC_HSE_STATIC_BOUNCE_SIZE < WC_HSE_RNG_MAX_SIZE)
    #define WC_HSE_BOUNCE_MAX_CHUNK    WC_HSE_STATIC_BOUNCE_SIZE
#else
    #define WC_HSE_BOUNCE_MAX_CHUNK    WC_HSE_RNG_MAX_SIZE
#endif
#else
#define WC_HSE_BOUNCE_ABANDON_SZ(sz)   (sz)
#define WC_HSE_BOUNCE_MAX_CHUNK        WC_HSE_RNG_MAX_SIZE
#endif /* WC_HSE_NO_ALLOC */

/* --- Level 1: defined in hse_mu.c / hse_mu_{st,mt}.c --------------------- */
/* Allocate (heap) or select (shared-mem) a zeroed descriptor with srvId set
 * for caller-owned (muInstance, channel). Returns NULL on invalid/quarantined
 * channel or OOM. */
WC_HSE_LOCAL volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap);

/* Park port-allocated srvDesc/dmaBuf on a timed-out channel until late HSE
 * response drains (no-op if already quarantined). */
WC_HSE_LOCAL void wc_HSE_AbandonChannel_ex(
    uint8_t muInstance, int8_t channel, volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap);

/* Abandon (muInstance, channel) on WC_HSE_SRV_RSP_TIMEOUT; otherwise wipe and
 * free srvDesc and dmaBuf (safe when dmaBuf is NULL). */
WC_HSE_LOCAL void wc_HSE_CleanupOrAbandon_ex(
    uint8_t muInstance, int8_t channel, volatile wc_hseSrvDescriptor_t *srvDesc,
    uint8_t *dmaBuf, uint32_t dmaBufOrigSize, void* heap, uint32_t response);

/* Scan range array indices for wc_HSE_ValidateChannelAcquire(). */
#define WC_HSE_SCAN_START               0
#define WC_HSE_SCAN_END                 1

/* checkClean modes for wc_HSE_TryReclaimAbandoned(). */
#define WC_HSE_RECLAIM_ONLY             0
#define WC_HSE_RECLAIM_CHECK_CLEAN      1

/* Internal quarantine/pool glue between hse_mu.c and hse_mu_{st,mt}.c. */
WC_HSE_LOCAL int wc_HSE_ValidateChannelAcquire(
    uint8_t muInstance, int8_t requestedCh, const int8_t* outChannel,
    int8_t outScan[2]);
WC_HSE_LOCAL int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                                        wc_HSE_AbandonedSlot_t* reclaimedOut,
                                        int checkClean);
WC_HSE_LOCAL void wc_HSE_FreeReclaimed(wc_HSE_AbandonedSlot_t* slot);

#ifdef WC_HSE_SINGLE_THREADED
/* Single-threaded build: no per-MU mutexes to init/lock/destroy; DeInit
 * already holds wolfSSL_CryptHwMutex so lockHeld=1 skips re-locking. */
#define WC_HSE_INIT_MU_MUTEXES()           0
#define WC_HSE_DEINIT_MU_MUTEXES()         ((void)0)
#define WC_HSE_LOCK_MU_IF_INIT(mu)         0
#define WC_HSE_UNLOCK_MU(mu, locked)       do { (void)(mu); (void)(locked); } \
                                           while (0)
#define WC_HSE_LOCK_ACQUIRE                0
#define WC_HSE_LOCK_HELD                   1
WC_HSE_LOCAL void wc_HSE_ReclaimAll(int lockHeld);
#define WC_HSE_RECLAIM_ALL_ABANDONED()    wc_HSE_ReclaimAll(WC_HSE_LOCK_ACQUIRE)
#define WC_HSE_DEINIT_RECLAIM_ABANDONED() wc_HSE_ReclaimAll(WC_HSE_LOCK_HELD)
#else
WC_HSE_LOCAL int  wc_HSE_InitMuMutexes(void);
WC_HSE_LOCAL void wc_HSE_DeInitMuMutexes(void);
WC_HSE_LOCAL int  wc_HSE_LockMuIfInit(uint8_t muInstance);
WC_HSE_LOCAL void wc_HSE_UnlockMu(uint8_t muInstance, int locked);
WC_HSE_LOCAL void wc_HSE_ReclaimAllAbandoned(void);
#define WC_HSE_INIT_MU_MUTEXES()           wc_HSE_InitMuMutexes()
#define WC_HSE_DEINIT_MU_MUTEXES()         wc_HSE_DeInitMuMutexes()
#define WC_HSE_LOCK_MU_IF_INIT(mu)         wc_HSE_LockMuIfInit(mu)
#define WC_HSE_UNLOCK_MU(mu, locked)       wc_HSE_UnlockMu((mu), (locked))
#define WC_HSE_RECLAIM_ALL_ABANDONED()     wc_HSE_ReclaimAllAbandoned()
#define WC_HSE_DEINIT_RECLAIM_ABANDONED()  wc_HSE_ReclaimAllAbandoned()
#endif

/* --- Level 2: defined in hse_rng.c (used by hse_rng_api.c) --------------- */
#ifdef WOLFSSL_S32K3_TRNG
#define WC_HSE_RNG_MODE_AUTO    0
#define WC_HSE_RNG_MODE_BOUNCE  1
#define WC_HSE_RNG_MODE_NATIVE  2

WC_HSE_LOCAL uint32_t wc_HSE_RngAutoChannel(uint8_t *pOutput, uint32_t numBytes,
                                            uint8_t rngClass, int mode);
#endif

/* Pack catalog, group, and slot into an HSE key handle (evaluates ctx 3x). */
#define wc_hse_context_get_keyhandle(ctx) \
    WC_HSE_KEY_HANDLE((ctx)->hseKeyCatalog, (ctx)->hseKeyGroup, \
                      (ctx)->hseKeySlot)

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_ECC) || defined(WOLFSSL_S32K3_RSA)
/* Fill common targetKeyHandle / pKeyInfo / invalid cipher&auth fields. */
WC_HSE_LOCAL void wc_HSE_SetupImportKeyReq(
    volatile wc_hseSrvDescriptor_t *srvDesc, uint32_t targetKeyHandle,
    volatile void *pKeyInfo);
/* Query full wc_hseKeyInfo_t on caller-owned (muInstance, requestedCh).
 * Returns OK, INVALID_PARAM, TIMEOUT, or HSE service response. */
WC_HSE_LOCAL uint32_t wc_HSE_GetKeyInfo_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint32_t keyHandle,
                                           wc_hseKeyInfo_t* pKeyInfo,
                                           void* heap);
#endif

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
/* Allocate aes->devCtx from aes->id[] if unset; returns 0,
 * CRYPTOCB_UNAVAILABLE (idLen==0), BAD_FUNC_ARG, or MEMORY_E. */
WC_HSE_LOCAL int wc_s32k3_aes_ensure_ctx(Aes* aes);
#endif

#if defined(WOLFSSL_S32K3_ECC) || defined(WOLFSSL_S32K3_RSA)
/* Map hash digest byte length (20/28/32/48/64) to HSE hash algorithm ID.
 * Returns 0 on match or CRYPTOCB_UNAVAILABLE if unmapped. */
WC_HSE_LOCAL int wc_HSE_HashLenToAlgo(word32 hashLen, uint8_t* hseAlgo);
#endif

#if (defined(WOLFSSL_S32K3_ECC) && defined(HAVE_ECC_DHE) && \
     defined(WOLFSSL_S32K3_ECDH) && defined(WC_RETURN_ECDH_HSE_KEY_HANDLE)) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
/* Return 1 if devId matches the active registered S32K3 devId (or default
 * WOLFSSL_S32_DEVID before registration), else 0. */
WC_HSE_LOCAL int wc_S32K3_IsOwnDevId(int devId);
#endif

#if defined(WOLFSSL_S32K3_ECC)
/* Marker stored in wc_HSE_Context_t::hseContextValid after a failed re-import
 * so stale RAM slots cannot be used until a subsequent SetKey/KeyGen succeeds.
 */
#define WC_HSE_ECC_CTX_FAILED 2U
/* Validate HSE ECC key info (bitLen + curveId) for NIST P-256/P-521.
 * Returns WC_HSE_SRV_RSP_OK or WC_HSE_SRV_RSP_NOT_SUPPORTED. */
WC_HSE_LOCAL uint32_t wc_HSE_EccKeyInfoToCurve(const wc_hseKeyInfo_t* ki,
                                               int* wolfCurveId,
                                               uint32_t* keyByteSize);
/* Allocate key->devCtx from 7B key->id[] if unset; returns 0,
 * CRYPTOCB_UNAVAILABLE (idLen != 7), BAD_FUNC_ARG, or MEMORY_E. */
WC_HSE_LOCAL int wc_s32k3_ecc_ensure_ctx(ecc_key* key);
/* Guard SW fallback on HSE-id keys: returns CRYPTOCB_UNAVAILABLE if key is
 * NULL, idLen != 7, or SW_KEY is set; otherwise MISSING_KEY. */
WC_HSE_LOCAL int wc_s32k3_ecc_sw_check(const ecc_key* key);
#ifdef WOLF_CRYPTO_CB_SETKEY
/* SetKey helpers (caller owns channel on obj->id[MU]; keySz ignored).
 * Validates P-256/P-521 first; clears SW_KEY & zeroizes old SW scalar;
 * IMPORT loads RAM slot (+ pubkey, + priv/SW_KEY under KEEP_SW_PRIV) and
 * invalidates stale state/RAM slot on HSE failure; SKIP_IMPORT validates
 * keyBitLen, eccCurveId, and keyType. Returns 0, BAD_FUNC_ARG, MEMORY_E,
 * CRYPTOCB_UNAVAILABLE, ECC_BAD_ARG_E, MP_VAL, WC_HW_E, or WC_TIMEOUT_E. */
WC_HSE_LOCAL int wc_S32K3_EccSetKey_Priv_ex(ecc_key* obj, ecc_key* tmpKey,
                                            word32 keySz, int8_t channel);
WC_HSE_LOCAL int wc_S32K3_EccSetKey_Pub_ex(ecc_key* obj, ecc_key* tmpKey,
                                           word32 keySz, int8_t channel);
#endif
#ifdef WC_S32_CRYPTOCB_ECDSA_SIGN
/* ECDSA sign on caller-owned channel (single GET_KEY_INFO; fails closed with
 * WC_HW_E/MISSING_KEY on HSE-only keys). Returns 0, BAD_FUNC_ARG, BUFFER_E,
 * MEMORY_E, CRYPTOCB_UNAVAILABLE (SW_KEY/no-id), MISSING_KEY, WC_HW_E,
 * WC_TIMEOUT_E. */
WC_HSE_LOCAL int wc_s32k3_ecdsa_sign_wrapper_ex(const byte* hash,
                                                word32 hashLen, byte* sig,
                                                word32* sigLen, ecc_key* key,
                                                int8_t channel);
#endif
#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
/* ECDSA verify on caller-owned channel (single GET_KEY_INFO; sets *result=0/1;
 * fails closed on HSE-only keys). Returns 0, BAD_FUNC_ARG, MEMORY_E,
 * CRYPTOCB_UNAVAILABLE (SW_KEY/no-id), MISSING_KEY, WC_HW_E, WC_TIMEOUT_E. */
WC_HSE_LOCAL int wc_s32k3_ecdsa_verify_wrapper_ex(const byte* sig,
                                                  word32 sigLen,
                                                  const byte* hash,
                                                  word32 hashLen, int* result,
                                                  ecc_key* key, int8_t channel);
#endif
/* Keygen/SKIP-export on key->id[MU] (acquires its own channels; SW keygen uses
 * caller rng or local DRBG if NULL; SKIP_IMPORT verifies curve and ECC_PAIR).
 * Returns 0, BAD_FUNC_ARG, ECC_BAD_ARG_E, ECC_CURVE_OID_E, MP_VAL,
 * NOT_COMPILED_IN, MEMORY_E, or acq/HW/TIMEOUT/rng err. */
WC_HSE_LOCAL int wc_s32k3_ecc_keygen_ex(WC_RNG* rng, ecc_key* key, int size,
                                        int curveId);
#endif /* WOLFSSL_S32K3_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
/* Marker stored in wc_HSE_Context_t::hseContextValid after a failed bind or
 * keygen so a rejected slot cannot be used until re-bound cleanly. */
#define WC_HSE_RSA_CTX_FAILED 2U
/* Allocate key->devCtx from 7B key->id[] if unset; returns 0,
 * CRYPTOCB_UNAVAILABLE (idLen != 7), BAD_FUNC_ARG, or MEMORY_E. */
WC_HSE_LOCAL int wc_s32k3_rsa_ensure_ctx(RsaKey* key);
/* Same as wc_s32k3_rsa_ensure_ctx(), but also rejects a failed binding
 * (hseContextValid == WC_HSE_RSA_CTX_FAILED) with MISSING_KEY. */
WC_HSE_LOCAL int wc_s32k3_rsa_ensure_valid_ctx(RsaKey* key);
#ifdef WOLF_CRYPTO_CB_SETKEY
/* SetKey helpers (caller owns channel on obj->id[MU]; keySz ignored).
 * Clears stale SW private components; IMPORT loads HSE slot and copies n/e
 * into obj (erasing orphaned RAM slot on copy fail); SKIP_IMPORT validates
 * keyType (RSA_PAIR for Priv, RSA_PAIR/RSA_PUB for Pub), keyBitLen, and
 * non-zero tmpKey n/e against exported HSE n/e. Returns 0, BAD_FUNC_ARG,
 * WC_KEY_SIZE_E, MEMORY_E, CRYPTOCB_UNAVAILABLE, MP_VAL, WC_HW_E, or
 * WC_TIMEOUT_E. */
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
WC_HSE_LOCAL int wc_S32K3_RsaSetKey_Priv_ex(RsaKey* obj, RsaKey* tmpKey,
                                            word32 keySz, int8_t channel);
#endif
WC_HSE_LOCAL int wc_S32K3_RsaSetKey_Pub_ex(RsaKey* obj, RsaKey* tmpKey,
                                           word32 keySz, int8_t channel);
#endif
#if defined(WC_S32_CRYPTOCB_RSA_SIGN) || defined(WC_S32_CRYPTOCB_RSA_VERIFY)
/* Validate CryptoCB raw RSA input representative: enforces in > 1 on decrypt
 * types (including OAEP, since CryptoCB does not carry checkSmallCt) even when
 * key->n is empty; when key->n is populated, also enforces inLen == nLen on
 * RSA_PUBLIC_DECRYPT, in < n - 1 on decrypt types, and in < n on encrypt
 * types. Returns 0, BAD_FUNC_ARG, MEMORY_E, or RSA_OUT_OF_RANGE_E. */
WC_HSE_LOCAL int wc_s32k3_rsa_check_in(const byte* in, word32 inLen,
                                       const RsaKey* key, int type);
#endif
#ifdef WC_S32_CRYPTOCB_RSA_SIGN
/* Raw NO_PADDING RSA private modexp on caller-owned channel (requires
 * inLen == modulus byte length; resolves length from key->n or GET_KEY_INFO
 * validating RSA_PAIR). Returns 0, BAD_FUNC_ARG, MEMORY_E,
 * CRYPTOCB_UNAVAILABLE, WC_HW_E, or WC_TIMEOUT_E. */
WC_HSE_LOCAL int wc_s32k3_rsa_private_encrypt_wrapper_ex(const byte* in,
                                                         word32 inLen,
                                                         byte* out,
                                                         word32* outLen,
                                                         RsaKey* key,
                                                         int8_t channel);
#endif
#ifdef WC_S32_CRYPTOCB_RSA_VERIFY
/* Raw NO_PADDING RSA public modexp on caller-owned channel. Returns 0,
 * BAD_FUNC_ARG, MEMORY_E, CRYPTOCB_UNAVAILABLE, WC_HW_E, or WC_TIMEOUT_E. */
WC_HSE_LOCAL int wc_s32k3_rsa_public_decrypt_wrapper_ex(const byte* in,
                                                        word32 inLen, byte* out,
                                                        word32* outLen,
                                                        RsaKey* key,
                                                        int8_t channel);
#endif
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
/* Keygen/SKIP-export on key->id[MU] (acquires its own channels; SW keygen
 * generates in software then imports; native keygen retries GENERAL_ERROR up
 * to WC_HSE_RSA_KEYGEN_RETRIES; SKIP_IMPORT verifies RSA_PAIR, bitlen == size,
 * and exponent == e). Populates key->n/e and sets type = RSA_PRIVATE.
 * Returns 0, BAD_FUNC_ARG, WC_KEY_SIZE_E, NOT_COMPILED_IN, MEMORY_E,
 * acq err, WC_HW_E, WC_TIMEOUT_E, or SW keygen errors. */
WC_HSE_LOCAL int wc_s32k3_rsa_keygen_ex(WC_RNG* rng, RsaKey* key, int size,
                                        long e);
#endif
#endif /* WOLFSSL_S32K3_RSA */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
#endif /* S32K3_HSE_INTERNAL_H */
