/* hse_util.c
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

/* S32K3 utility layer: UART printf, RTC benchmark timing, and HSE context /
 * key-ID management helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>

#ifdef WOLFSSL_S32K3_PRINTF
    #include <stdarg.h>
    #include <stdio.h>
    #if defined(WOLFSSL_S32K3_PRINTF_LPUART_IP)
        #include "Lpuart_Uart_Ip.h"
    #else
        #include "CDD_Uart.h"
    #endif
#endif

#ifdef WOLFSSL_S32K3_RTC
    #include "Rtc_Ip.h"
#endif

/* =============================================================================
 *  UART Printf Support
 * ===========================================================================*/
#if defined(WOLFSSL_S32K3_PRINTF)

#ifndef WC_PRINTF_UART_CHANNEL
    #ifdef PRINTF_UART_CHANNEL
        #define WC_PRINTF_UART_CHANNEL PRINTF_UART_CHANNEL
    #else
        #define WC_PRINTF_UART_CHANNEL 3
    #endif
#endif

static wolfSSL_Mutex s_wc_s32k3_print_mtx;
static int s_wc_s32k3_print_mtx_inited = 0;

void wc_s32k3_printf_init(void)
{
    if (!s_wc_s32k3_print_mtx_inited) {
        if (wc_InitMutex(&s_wc_s32k3_print_mtx) == 0) {
            s_wc_s32k3_print_mtx_inited = 1;
        }
    }
    return;
}

static int wc_s32k3_uart_send(const uint8_t* buf, uint32_t len)
{
#if defined(WOLFSSL_S32K3_PRINTF_LPUART_IP)
    Lpuart_Uart_Ip_StatusType status;

    status = Lpuart_Uart_Ip_SyncSend(WC_PRINTF_UART_CHANNEL, buf,
                                     (uint32)len, 0xFFFFFFFFUL);
    if (LPUART_UART_IP_STATUS_SUCCESS != status) {
        return -1;
    }
#else
    Std_ReturnType status;

    status = Uart_SyncSend(WC_PRINTF_UART_CHANNEL, buf, (uint32)len,
                           0xFFFFFFFFUL);
    if (E_OK != status) {
        return -1;
    }
#endif
    return 0;
}

int wc_s32k3_printf(const char *fmt, ...)
{
    char buffer[256];
    va_list args;
    int ret;
    int sendRet;

    if (fmt == NULL) {
        return -1;
    }

    va_start(args, fmt);
    ret = XVSNPRINTF(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (ret >= (int)sizeof(buffer)) {
        ret = (int)sizeof(buffer) - 1;
        buffer[sizeof(buffer) - 1] = '\0';
    }

    if (ret <= 0) {
        return ret;
    }

    /* Convert trailing \n to \r\n for serial terminals (unless \r\n). */
    if (buffer[ret - 1] == '\n' && (ret < 2 || buffer[ret - 2] != '\r')) {
        if (ret < (int)sizeof(buffer) - 1) {
            buffer[ret] = '\n';
            buffer[ret - 1] = '\r';
            ret++;
            buffer[ret] = '\0';
        }
    }
    else if (ret < (int)sizeof(buffer) - 1) {
        buffer[ret] = '\0';
    }

    {
        int locked = 0;

        if (s_wc_s32k3_print_mtx_inited &&
            wc_LockMutex(&s_wc_s32k3_print_mtx) == 0) {
            locked = 1;
        }

        sendRet = wc_s32k3_uart_send((const uint8_t*)buffer, (uint32_t)ret);

        if (locked) {
            wc_UnLockMutex(&s_wc_s32k3_print_mtx);
        }
    }

    if (sendRet != 0) {
        return -1;
    }

    return ret;
}
#endif /* WOLFSSL_S32K3_PRINTF */

/* =============================================================================
 *  RTC Timing Support (for wolfCrypt benchmarks)
 * ===========================================================================*/
#if defined(WOLFSSL_S32K3_RTC)

uint32_t wc_s32k3_rtc_get_counter(void)
{
    return Rtc_Ip_GetCounterRegister(RTC0_INST);
}

double wc_s32k3_current_time(int reset)
{
    static uint32_t baseline = 0;
    uint32_t current;
    uint32_t elapsed_ticks;

    current = wc_s32k3_rtc_get_counter();
    if (reset) {
        baseline = current;
        return 0.0;
    }

    elapsed_ticks = current - baseline;
    return (double)elapsed_ticks / (double)WC_S32K3_RTC_CLOCK_HZ;
}

time_t wc_s32k3_time(time_t* timer)
{
    uint32_t rtc_ticks;
    time_t seconds;

    rtc_ticks = wc_s32k3_rtc_get_counter();
    seconds = (time_t)(rtc_ticks / WC_S32K3_RTC_CLOCK_HZ);
    if (timer != NULL) {
        *timer = seconds;
    }

    return seconds;
}

#if !defined(WC_S32K3_NO_CURRENT_TIME) && !defined(current_time)
double current_time(int reset)
{
#ifdef BENCH_MICROSECOND
    return wc_s32k3_current_time(reset) * 1000000.0;
#else
    return wc_s32k3_current_time(reset);
#endif
}
#endif

#endif /* WOLFSSL_S32K3_RTC */

/* =============================================================================
 *  HSE Context & Key-ID Flag Management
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

    if (waitForStream) {
        hseCtx->hseStreamWait = 1;
    }
    else {
        hseCtx->hseStreamWait = 0;
    }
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

int wc_hse_context_init(wc_HSE_Context_t** hseCtx, uint32_t hseKeySlot,
                        uint32_t hseKeyGroup, uint32_t hseKeyCatalog)
{
    return wc_hse_context_init_ext(hseCtx, hseKeySlot, hseKeyGroup,
                                   hseKeyCatalog, NULL);
}

int wc_hse_context_free(wc_HSE_Context_t* hseCtx)
{
    return wc_hse_context_free_ext(hseCtx, NULL);
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
