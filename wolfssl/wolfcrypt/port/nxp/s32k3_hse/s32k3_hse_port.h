/* s32k3_hse_port.h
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

#ifndef _WOLFSSL_S32K3_HSE_PORT_H_
#define _WOLFSSL_S32K3_HSE_PORT_H_

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#ifdef WOLFSSL_S32

#if !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB is not defined, S32K3 HSE Port is not supported"
#endif

#ifdef WOLFSSL_S32K3

#ifdef __cplusplus
extern "C" {
#endif

/* -----------------------------------------------------------------------------
 *  S32K3 Debug & Utility Macros
 * ---------------------------------------------------------------------------*/
#ifdef WOLFSSL_S32K3_DEBUG
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_S32K3_DEBUG is defined, but WOLFSSL_S32K3_PRINTF is not"
    #endif
    #define WOLFSSL_S32K3_DEBUG_PRINTF XPRINTF
#else
    #define WOLFSSL_S32K3_DEBUG_PRINTF(...) do { } while (0)
#endif

#if defined(WOLFSSL_S32K3_DEBUG) && !defined(WOLFSSL_S32K3_WARN_SW_FALLBACK)
    #define WOLFSSL_S32K3_WARN_SW_FALLBACK
#endif
#ifdef WOLFSSL_S32K3_WARN_SW_FALLBACK
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_S32K3_WARN_SW_FALLBACK requires WOLFSSL_S32K3_PRINTF"
    #endif
    #define WOLFSSL_S32K3_SW_FALLBACK_PRINTF XPRINTF
#else
    #define WOLFSSL_S32K3_SW_FALLBACK_PRINTF(...) do { } while (0)
#endif

#ifdef WOLFSSL_HSE_DEBUG
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_HSE_DEBUG requires WOLFSSL_S32K3_PRINTF to be defined"
    #endif
    #define WOLFSSL_HSE_DEBUG_PRINTF XPRINTF
#else
    #define WOLFSSL_HSE_DEBUG_PRINTF(...) do { } while (0)
#endif

#if defined(WOLFSSL_HSE_SRVRSP_DEBUG) || defined(WOLFSSL_HSE_DEBUG)
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_HSE_SRVRSP_DEBUG requires WOLFSSL_S32K3_PRINTF"
    #endif
    #define WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF XPRINTF
#else
    #define WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF(...) do { } while (0)
#endif

#ifdef WOLFSSL_S32K3_DEBUG_CRYPTOCB
    #ifndef WOLFSSL_S32K3_PRINTF
        #error "WOLFSSL_S32K3_DEBUG_CRYPTOCB requires WOLFSSL_S32K3_PRINTF"
    #endif
    #define WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF XPRINTF
#else
    #define WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(...) do { } while (0)
#endif

/* RTC helpers (available when WOLFSSL_S32K3_RTC is enabled).
 * Raw 32-bit RTC counter is a free-running uptime counter (~37.3 h wrap at
 * 32 kHz; NOT calendar time). */
#ifdef WOLFSSL_S32K3_RTC
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <time.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    WOLFSSL_API uint32_t wc_s32k3_rtc_get_counter(void);
    /* Elapsed seconds since last reset=1 call (WOLFSSL_USER_CURRTIME). */
    WOLFSSL_API double wc_s32k3_current_time(int reset);
    /* Uptime seconds derived from raw 32-bit RTC ticks (not calendar time).
     * Writes *timer if non-NULL. */
    WOLFSSL_API time_t wc_s32k3_time(time_t* timer);
    #if !defined(WC_S32K3_NO_CURRENT_TIME) && !defined(current_time)
    WOLFSSL_API double current_time(int reset);
    #endif
#endif

/* HSE Core Context wrappers (heap=NULL; hidden unless WC_HSE_PUBLIC).
 * Return 0 on success, BAD_FUNC_ARG, or MEMORY_E. */
#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
WC_HSE_API int wc_hse_context_init(wc_HSE_Context_t** hseCtx,
                                uint32_t hseKeySlot,
                                uint32_t hseKeyGroup,
                                uint32_t hseKeyCatalog);
WC_HSE_API int wc_hse_context_free(wc_HSE_Context_t* hseCtx);
#endif

/* Legacy hash streaming context allocation marker kept for source
 * compatibility (SHA-256 tracks HSE ownership via devCtx != NULL). */
enum WcHashAllocHse {
    WC_HASH_HSE_NOT_ALLOC = 0, /* No HSE internal streaming buffer allocated */
    WC_HASH_HSE_ALLOC     = 1  /* HSE internal streaming buffer allocated */
};

/* Random Number Generator (RNG / SEED) - returns 0, BAD_FUNC_ARG, WC_HW_E,
 * BAD_MUTEX_E, WC_TIMEOUT_E, RNG_FAILURE_E, or CRYPTOCB_UNAVAILABLE. Non-NULL
 * heap hints must remain valid until timed-out HSE channels are reclaimed. */
#if defined(WOLFSSL_S32K3_TRNG)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Default-class RNG/SEED CryptoCB handler (WC_DEFAULT_RNG_CLASS). */
        WC_HSE_API int wc_S32K3_CryptoCb_Rng(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_RNG wc_S32K3_CryptoCb_Rng

        /* Per-tuple CryptoCB handler for WOLFSSL_S32K3_DEVID_RNG_* devIds. */
        WC_HSE_API int wc_S32K3_CryptoCb_RngPerTuple(int devId,
                                                     wc_CryptoInfo* info,
                                                     void* ctx);
        /* Register/unregister all per-tuple RNG child devIds (atomic rollback
         * on partial failure). */
        WC_HSE_API int wc_S32K3_RegisterRngDevices(void);
        WC_HSE_API void wc_S32K3_UnRegisterRngDevices(void);

        /* Multi-chunk (>512 B) TRNG entry points. wc_s32k3_trng() acquires a
         * channel on WC_DEFAULT_RNG_MU; _ex() takes caller-owned (mu, ch) and
         * an HSE rngClass (WC_HSE_RNG_CLASS_DRG3/DRG4/PTG3). */
        WC_HSE_API int wc_s32k3_trng(byte* output, word32 sz, void* heap);
        WC_HSE_API int wc_s32k3_trng_ex(byte* output, word32 sz,
                                        uint8_t rngClass, uint8_t mu,
                                        int8_t channel, void* heap);
    #endif
#else
    #undef WC_S32_CRYPTOCB_RNG
#endif

/* SHA-256 CryptoCB/streaming API (devId != INVALID_DEVID). Returns 0 or wolf
 * err; failed Update poisons ctx; non-NULL heap must outlive WC_TIMEOUT_E. */
#if defined(WOLFSSL_S32K3_SHA)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <wolfssl/wolfcrypt/sha256.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Default-MU SHA-256 CryptoCB handler (WC_DEFAULT_SHA_DEVID). */
        WC_HSE_API int wc_S32K3_CryptoCb_Sha(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_SHA wc_S32K3_CryptoCb_Sha

        /* Deep-copy (frees dst first) and release (frees devCtx only, returns
         * 0) helpers for HSE-backed wc_Sha256 streaming contexts. */
        WC_HSE_API int wc_s32k3_sha256_copy(wc_Sha256* src, wc_Sha256* dst);
        WC_HSE_API int wc_s32k3_sha256_free(wc_Sha256* sha256);

        /* Auto-init/acquire streaming update & final on WC_DEFAULT_SHA_MU. */
        WC_HSE_API int wc_s32k3_sha256_update(wc_Sha256* sha256,
                                              const unsigned char* data,
                                              unsigned int len);
        WC_HSE_API int wc_s32k3_sha256_final(wc_Sha256* sha256,
                                             unsigned char* hash);

        /* Streaming update & final on caller-owned (mu, channel, streamId):
         * acquire stream before channel, release channel before stream. */
        WC_HSE_API int wc_s32k3_sha256_update_ex(wc_Sha256* sha256,
                                                 const unsigned char* data,
                                                 unsigned int len, uint8_t mu,
                                                 int8_t channel,
                                                 int8_t streamId);
        WC_HSE_API int wc_s32k3_sha256_final_ex(wc_Sha256* sha256,
                                                unsigned char* hash,
                                                uint8_t mu, int8_t channel,
                                                int8_t streamId);

        /* Per-MU SHA-256 CryptoCB handler (SHA_MU0/_MU1; handles HASH, COPY,
         * FREE) and child-devId register/unregister (atomic rollback). */
        WC_HSE_API int wc_S32K3_CryptoCb_ShaPerMU(int devId,
                                                  wc_CryptoInfo* info,
                                                  void* ctx);
        WC_HSE_API int wc_S32K3_RegisterShaDevices(void);
        WC_HSE_API void wc_S32K3_UnRegisterShaDevices(void);
    #endif
#else
    #undef WC_S32_CRYPTOCB_SHA
#endif

/* CryptoCB COPY/FREE lifecycle handlers for stateful HSE contexts. */
#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
#if defined(WOLF_CRYPTO_CB_COPY)
    WC_HSE_API int wc_S32K3_CryptoCb_Copy(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_COPY wc_S32K3_CryptoCb_Copy
#endif

#if defined(WOLF_CRYPTO_CB_FREE)
    WC_HSE_API int wc_S32K3_CryptoCb_Free(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_FREE wc_S32K3_CryptoCb_Free
#endif

#if defined(WOLF_CRYPTO_CB_SETKEY) && \
    (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
    /* SetKey callback (AES, ECC, RSA): AES RAM IMPORT sets SW_KEY & returns
     * CRYPTOCB_UNAVAILABLE; ECC IMPORT loads RAM slot & populates pubkey
     * (+ priv/SW_KEY under KEEP_SW_PRIV); RSA IMPORT loads HSE slot and copies
     * n/e into obj; SKIP_IMPORT validates keyType and bitlen (plus curve for
     * ECC) and populates public components from HSE. Errors: BAD_FUNC_ARG,
     * MEMORY_E, ECC_BAD_ARG_E, WC_KEY_SIZE_E, MP_VAL, acq/HW/TIMEOUT. */
    WC_HSE_API int wc_S32K3_CryptoCb_SetKey(int devId, wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_SETKEY wc_S32K3_CryptoCb_SetKey
#endif

#if defined(WOLF_CRYPTO_CB_EXPORT_KEY)
    /* ExportKey callback: exports public key from HSE slot for HSE-bound ECC
     * (WC_PK_TYPE_ECDSA_SIGN) and RSA (WC_PK_TYPE_RSA; returns
     * CRYPTOCB_UNAVAILABLE if n/e are already populated in RAM so software
     * export works without EXPORTABLE; otherwise auto-binds devCtx if unset
     * and exports n/e only with type = RSA_PUBLIC; private components never
     * leave HSE, so wc_RsaExportKey sees 0-byte d/p/q). Returns 0,
     * CRYPTOCB_UNAVAILABLE, BAD_FUNC_ARG, MEMORY_E, acq/HW/TIMEOUT. */
    WC_HSE_API int wc_S32K3_CryptoCb_ExportKey(wc_CryptoInfo* info);
    #define WC_S32_CRYPTOCB_EXPORT_KEY wc_S32K3_CryptoCb_ExportKey
#endif
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */

/* AES (CBC / ECB / GCM) CryptoCB and SetKey entry points. */
#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <wolfssl/wolfcrypt/aes.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
#endif

#if defined(WOLFSSL_S32K3_AES)
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* AES cipher callback (CBC/ECB/GCM; requires bound devCtx; clears
         * keyInstalled on SKIP_IMPORT). Returns 0, CRYPTOCB_UNAVAILABLE,
         * BAD_FUNC_ARG, BAD_LENGTH_E, WC_HW_E (incl. OOM), TIMEOUT, AUTH_E. */
        WC_HSE_API int wc_S32K3_CryptoCb_Aes(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_AES wc_S32K3_CryptoCb_Aes

        /* Direct HSE SetKey (HSE-only: wipes SW state; non-offloaded modes fail
         * closed). Returns 0, CRYPTOCB_UNAVAILABLE (AES-192 IMPORT, unkeyed),
         * BAD_FUNC_ARG, MEMORY_E (devCtx), acq err, WC_HW_E, or TIMEOUT. */
        WC_HSE_API int wc_S32K3_AesSetKey_HSE(Aes* aes, const byte* key,
                                              word32 keylen, const byte* iv);
        /* Caller-owned channel variant (channel acquired on aes->id[MU], MU
         * in range). Same return codes & timeout/heap contract as wrapper. */
        WC_HSE_API int wc_S32K3_AesSetKey_HSE_ex(Aes* aes, const byte* key,
                                                 word32 keylen, const byte* iv,
                                                 int8_t channel);
    #endif
#else
    #undef WC_S32_CRYPTOCB_AES
#endif

#if (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
    /* Release aes->devCtx while preserving the HSE key slot (call
     * wc_HSE_EraseKey to scrub). Returns BAD_FUNC_ARG if aes is NULL. */
    WC_HSE_API int wc_s32k3_aes_free(Aes* aes);
#endif

/* CMAC (one-shot, Fast CMAC, and streaming) CryptoCB entry points. */
#if defined(WOLFSSL_S32K3_CMAC)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <wolfssl/wolfcrypt/cmac.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* CMAC CryptoCB (Init, Update, Final; keyed one-shot declines; call
         * wc_CmacFree before re-init or after Init timeout). Returns 0,
         * CRYPTOCB_UNAVAILABLE, BAD_FUNC_ARG/STATE_E, MEMORY_E, acq/HW/TO. */
        WC_HSE_API int wc_S32K3_CryptoCb_Cmac(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_CMAC wc_S32K3_CryptoCb_Cmac

        /* Wipe/free msg, buffer & devCtx while preserving HSE key slot (call
         * wc_HSE_EraseKey to scrub). Returns BAD_FUNC_ARG if NULL, else 0. */
        WC_HSE_API int wc_s32k3_cmac_free(Cmac* cmac);
        /* Streaming CMAC update (do not mix wc_CMAC_Grow on HSE Cmac; fails
         * closed WC_HW_E after err). Returns 0, CRYPTOCB_UNAVAILABLE,
         * BAD_FUNC_ARG, BAD_STATE_E, MEMORY_E, acq/BAD_MUTEX_E/HW/TIMEOUT. */
        WC_HSE_API int wc_s32k3_cmac_update(Cmac* cmac, const byte* in,
                                            word32 inSz);
        /* Caller-owned channel & stream on cmac->id[WC_HSE_ID_MU] (acquire
         * stream before channel; validates MU & streamId). Same errors. */
        WC_HSE_API int wc_s32k3_cmac_update_ex(Cmac* cmac, const byte* in,
                                               word32 inSz, int8_t channel,
                                               int8_t streamId);
        /* Streaming/OnePass final (*outSz in [WC_CMAC_TAG_MIN_SZ, 16]; resets
         * buffer on ok; keeps devCtx for Free). Returns 0, BAD_FUNC_ARG,
         * CRYPTOCB_UNAVAILABLE, acq/WC_HW_E (incl. OOM)/WC_TIMEOUT_E. */
        WC_HSE_API int wc_s32k3_cmac_stream_final(Cmac* cmac, byte* out,
                                                  word32* outSz);
        /* Caller-owned channel & stream on cmac->id[WC_HSE_ID_MU]; streamId
         * used only mid-stream (range-checked [0, STREAMS_PER_MU)). */
        WC_HSE_API int wc_s32k3_cmac_stream_final_ex(Cmac* cmac, byte* out,
                                                     word32* outSz,
                                                     int8_t channel,
                                                     int8_t streamId);
        #if defined(WOLFSSL_HASH_KEEP) && defined(HSE_SPT_FAST_CMAC)
        /* Fast CMAC final (*outSz in [WC_CMAC_TAG_MIN_SZ, 16]; fails closed).
         * Returns 0, BAD_FUNC_ARG, CRYPTOCB_UNAVAILABLE, BAD_STATE_E (if
         * streaming), acq/WC_HW_E/WC_TIMEOUT_E; keeps devCtx for Free. */
        WC_HSE_API int wc_s32k3_cmac_fast_final(Cmac* cmac, byte* out,
                                                word32* outSz);
        /* Caller-owned channel on cmac->id[WC_HSE_ID_MU] (no stream needed;
         * same return codes & fail-closed contract as fast_final). */
        WC_HSE_API int wc_s32k3_cmac_fast_final_ex(Cmac* cmac, byte* out,
                                                   word32* outSz,
                                                   int8_t channel);
        #endif
    #endif
#else
    #undef WC_S32_CRYPTOCB_CMAC
#endif

/* Public Key (ECC / RSA) CryptoCB dispatcher and ECC entry points. */
#if defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* PK CryptoCB (ECC keygen/sign/verify/ECDH/get-size/get-sig-size, RSA
         * keygen/raw modexp/get-size; declines WC_PK_TYPE_RSA_PKCS so
         * wolfCrypt performs PKCS#1 v1.5/OAEP/PSS padding; range-checks raw
         * RSA inputs against key->n when populated and > 1 on decrypt). Fails
         * closed on HSE-only ECC keys and on RSA private ops with empty SW d
         * when RSA sign offload is disabled (MISSING_KEY). Returns 0,
         * CRYPTOCB_UNAVAILABLE, BAD_FUNC_ARG, BUFFER_E, ECC_BAD_ARG_E,
         * ECC_CURVE_OID_E, WC_KEY_SIZE_E, RSA_OUT_OF_RANGE_E, MP_VAL,
         * NOT_COMPILED_IN, MISSING_KEY, MEMORY_E, acq/HW/TO, or SW keygen. */
        WC_HSE_API int wc_S32K3_CryptoCb_Pk(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_PK wc_S32K3_CryptoCb_Pk
    #endif
#else
    #undef WC_S32_CRYPTOCB_PK
#endif

#if defined(WOLFSSL_S32K3_ECC)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <wolfssl/wolfcrypt/ecc.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Free host devCtx (preserves HSE key slots; call wc_HSE_EraseKey()
         * explicitly if a RAM slot must be erased). Returns BAD_FUNC_ARG if
         * key is NULL, otherwise 0. */
        WC_HSE_API int wc_s32k3_ecc_free_ctx(ecc_key* key);
        #if defined(WC_RETURN_ECDH_HSE_KEY_HANDLE) && \
            defined(HAVE_ECC_DHE) && defined(WOLFSSL_S32K3_ECDH)
        /* Key-handle ECDH (*outlen == 4, target RAM handle in out[0..3]; peer
         * must share active S32K3 devId & 7B id; declines INVALID_DEVID or
         * foreign devId). Acquires channel on private_key->id[MU]. Returns 0,
         * BAD_FUNC_ARG, ECC_BAD_ARG_E (if both dp set & curves differ),
         * MEMORY_E, CRYPTOCB_UNAVAILABLE, MISSING_KEY, acq err, WC_HW_E,
         * WC_TIMEOUT_E. */
        WC_HSE_API int wc_s32k3_ecc_shared_secret(ecc_key* private_key,
                                                  ecc_key* public_key,
                                                  byte* out, word32* outlen);
        /* Caller-owned channel on private_key->id[MU]; same return codes. */
        WC_HSE_API int wc_s32k3_ecc_shared_secret_ex(ecc_key* private_key,
                                                     ecc_key* public_key,
                                                     byte* out, word32* outlen,
                                                     int8_t channel);
        #endif
    #endif
#endif /* WOLFSSL_S32K3_ECC */

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <wolfssl/wolfcrypt/rsa.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        /* Pre-hashed RSASSA-PKCS1-v1.5 verify wrappers (require VERIFY flag;
         * acquire channel on key->id[MU] for non-_ex; decline non-HSE devId so
         * foreign keys are untouched and wc_FreeRsaKey runs the CryptoCB FREE
         * hook to release devCtx). hashLen must be 20, 28, 32, 48, or 64 bytes
         * (verifies standard non-truncated SHA-1/SHA-2 DigestInfo encodings
         * only). Always set *result = 0 on entry (when non-NULL); return 0
         * with *result = 1 on match, or SIG_VERIFY_E with *result = 0 on
         * VERIFY_FAILED. Errors: BAD_FUNC_ARG (NULL/zero args or unsupported
         * hashLen), CRYPTOCB_UNAVAILABLE (non-HSE devId or idLen != 7),
         * MEMORY_E, acq/HW/TIMEOUT. */
        WC_HSE_API int wc_s32k3_rsa_verify_wrapper(const byte* sig,
                                                   word32 sigLen,
                                                   const byte* hash,
                                                   word32 hashLen, RsaKey* key,
                                                   int* result);
        WC_HSE_API int wc_s32k3_rsa_verify_wrapper_ex(const byte* sig,
                                                      word32 sigLen,
                                                      const byte* hash,
                                                      word32 hashLen,
                                                      RsaKey* key, int* result,
                                                      int8_t channel);
        /* Free host devCtx (preserves HSE key slots; call wc_HSE_EraseKey()
         * explicitly if a RAM or NVM slot must be erased). Returns
         * BAD_FUNC_ARG if key is NULL, otherwise 0. */
        WC_HSE_API int wc_s32k3_rsa_free_ctx(RsaKey* key);
    #endif
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */

/* SHE (Secure Hardware Extension) CryptoCB entry point.
 * Requires info->algo_type == WC_ALGO_TYPE_SHE and wc_SHE_Init_Id() with
 * idLen == WC_HSE_ID_MIN_LEN (7) bytes: id[CATALOG] (NVM groups 0-4, with
 * group 0 slot WC_S32K3_SHE_BOOT_MAC_SLOT for BOOT_MAC, or RAM group 0-4
 * slot 0 = RAM_KEY where id[GROUP] selects auth-key sheGroupIndex),
 * id[GROUP], id[SLOT], id[MU]; contexts without a 7-byte id return
 * CRYPTOCB_UNAVAILABLE (SW fallback for M1-M5; GET_UID has no SW fallback
 * unless WC_SHE_SW_DEFAULT is defined).
 * - GENERATE_M1M2M3: derives target key ID from id[]; non-zero targetKeyId
 *   and authKeyId are decoded from canonical WC_S32K3_SHE_*_ID and validated
 *   against NXP HSE SHE_LOAD_KEY rules (target must match id[]; for RAM_KEY,
 *   authKeyId's group must match id[GROUP]). flags is NXP's 6-bit FID
 *   (WC_HSE_SHE_FLAG_*, NOT core 4-bit WC_SHE_FLAG_*). M2P header and group
 *   KDF overrides are scoped to the call and restored.
 * - GENERATE_M4M5: validates id[] slot against imported M1 target key ID
 *   (and RAM_KEY non-zero group against KEY_1..50 authID; BAD_FUNC_ARG on
 *   mismatch) and requires wc_SHE_ImportM1M2M3() first (else BAD_STATE_E).
 *   Ignores uid/authKeyId/targetKeyId/newKey/counter, commits the imported
 *   M1-M3 into HSE via quarantined SHE_LOAD_KEY, and returns HSE's M4/M5
 *   proof (prefer wc_SHE_LoadKey_Verify_Id()).
 * - GET_UID: requires an id-bound context and ctx pointing to a 16-byte
 *   challenge (BAD_FUNC_ARG if NULL); returns unauthenticated 15-byte UID
 *   (SREG and MAC discarded).
 * Returns 0, BAD_FUNC_ARG, BAD_STATE_E, WC_HW_E, WC_TIMEOUT_E, BAD_MUTEX_E,
 * CRYPTOCB_UNAVAILABLE (GET_COUNTER, EXPORT_KEY, or non-7-byte id contexts),
 * or software wc_SHE_GenerateM1M2M3() errors (e.g. MEMORY_E, AES/CMAC). */
#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE) && defined(HSE_SPT_SHE)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif
    #include <wolfssl/wolfcrypt/wc_she.h>
    #ifdef __cplusplus
        extern "C" {
    #endif
    #if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
        WC_HSE_API int wc_S32K3_CryptoCb_SHE(wc_CryptoInfo* info);
        #define WC_S32_CRYPTOCB_SHE wc_S32K3_CryptoCb_SHE
    #endif
#else
    #undef WC_S32_CRYPTOCB_SHE
#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE && HSE_SPT_SHE */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32K3 */
#endif /* WOLFSSL_S32 */
#endif /* _WOLFSSL_S32K3_HSE_PORT_H_ */
