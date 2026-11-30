/* MKA transport transaction helper. Copyright (c) 2026 Michal Sarnovsky.
 * SPDX-License-Identifier: MIT */
#include "control.h"
#include <stdio.h>

int demo_control_service(macsec_ctx_t *ctx, uint32_t now_ms, demo_send_fn send,
                         void *transport, uint64_t *sent_count)
{
    uint8_t frame[MACSEC_MKA_MAX_FRAME_LEN];
    size_t length = 0;
    int ret = macsec_tick(ctx, now_ms);
    if (ret != MACSEC_ERR_OK)
    {
        fprintf(stderr, "macsec_tick: %d\n", ret);
        return -1;
    }
    if (ctx->cfg.mode != MACSEC_MODE_MKA_PSK)
        return 0;
    ret = macsec_build_control_frame(ctx, frame, &length, sizeof(frame));
    if (ret == MACSEC_ERR_NOT_READY)
        return 0;
    if (ret != MACSEC_ERR_OK)
    {
        fprintf(stderr, "macsec_build_control_frame: %d\n", ret);
        return -1;
    }
    if (send(transport, frame, length) < 0)
    {
        /* Release the core's TX transaction even on send failure. */
        ret = macsec_notify_control_tx_failure(ctx);
        if (ret != MACSEC_ERR_OK)
            fprintf(stderr, "macsec_notify_control_tx_failure: %d\n", ret);
        return -1;
    }
    ret = macsec_notify_control_tx_success(ctx, now_ms);
    if (ret != MACSEC_ERR_OK)
    {
        fprintf(stderr, "macsec_notify_control_tx_success: %d\n", ret);
        return -1;
    }
    ++*sent_count;
    return 0;
}
