/* MKA transport transaction helper. Copyright (c) 2026 Michal Sarnovsky.
 * SPDX-License-Identifier: MIT */
#ifndef WINDOWS_TAP_CONTROL_H
#define WINDOWS_TAP_CONTROL_H
#include <macsec.h>

typedef int (*demo_send_fn)(void *transport, const uint8_t *data, size_t length);
/* send returns 0 on success, negative on failure. Caller owns the stack/thread. */
int demo_control_service(macsec_ctx_t *ctx, uint32_t now_ms, demo_send_fn send,
                         void *transport, uint64_t *sent_count);
#endif
