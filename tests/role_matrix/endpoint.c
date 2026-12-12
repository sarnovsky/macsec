/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Michal Sarnovsky
 * Host-test adapter. Each shared object contains its own compiled role profile.
 * This file is not part of the embedded build.
 */
#include "macsec.h"
#include "port/port.h"
#include <stdlib.h>

#define HOST_API __attribute__((visibility("default")))

HOST_API macsec_ctx_t *role_create(unsigned id, unsigned priority, unsigned cak_len)
{
    macsec_config_t cfg;
    macsec_ctx_t *ctx;
    static uint32_t instance = 0u;
    unsigned i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = MACSEC_MODE_MKA_PSK;
    cfg.local_mac.addr[0] = 2u;
    cfg.local_mac.addr[5] = (uint8_t) id;
    cfg.port_id = 1u;
    cfg.cak_len = cak_len;
    cfg.ckn_len = 24u;
    cfg.key_server_priority = (uint8_t) priority;
    cfg.mka_tx_interval_ms = 2000u;
    cfg.replay_protect = MACSEC_TRUE;
    cfg.replay_window = 32u;
    if ((cak_len != 16u) && (cak_len != 32u))
    {
        return NULL;
    }
    for (i = 0; i < cak_len; ++i) { cfg.cak[i] = (uint8_t) (i * 11u + 3u); }
    for (i = 0; i < cfg.ckn_len; ++i) { cfg.ckn[i] = (uint8_t) (i + 16u); }
    /* Reproducible test RNG only; each restart gets a different MI. */
    macsec_randomInit(0x731eac29u ^ (id * 0x12345u) ^ (++instance * 0x7654321u));
    ctx = (macsec_ctx_t *) calloc(1u, sizeof(*ctx));
    if (ctx && macsec_init(ctx, &cfg) != MACSEC_ERR_OK)
    {
        free(ctx);
        ctx = NULL;
    }
    return ctx;
}

HOST_API int role_static(macsec_ctx_t *ctx, unsigned id, const uint8_t *ids, unsigned count)
{
    macsec_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = MACSEC_MODE_STATIC_SAK;
    cfg.local_mac.addr[0] = 2u;
    cfg.local_mac.addr[5] = (uint8_t) id;
    cfg.static_sak_len = 16u;
    cfg.static_sak[0] = 0x35u;
    cfg.static_peer_count = (uint8_t) count;
    cfg.replay_protect = MACSEC_TRUE;
    cfg.replay_window = 32u;
    for (unsigned i = 0; i < count && i < MACSEC_MAX_PEERS; ++i)
    {
        cfg.static_peer_sci[i].bytes[0] = 2u;
        cfg.static_peer_sci[i].bytes[5] = ids[i];
        cfg.static_peer_sci[i].bytes[7] = 1u;
    }
    macsec_clear(ctx);
    return macsec_init(ctx, &cfg);
}

HOST_API void role_destroy(macsec_ctx_t *ctx)
{
    if (ctx) { macsec_clear(ctx); free(ctx); }
}

HOST_API int role_tick(macsec_ctx_t *ctx, uint32_t now)
{
    return macsec_tick(ctx, now);
}

HOST_API int role_begin(macsec_ctx_t *ctx, uint8_t *out, size_t capacity)
{
    size_t len = 0u;
    int ret = macsec_build_control_frame(ctx, out, &len, capacity);
    return ret == MACSEC_ERR_OK ? (int) len : ret;
}

HOST_API int role_complete(macsec_ctx_t *ctx, uint32_t now)
{
    return macsec_notify_control_tx_success(ctx, now);
}

HOST_API int role_control(macsec_ctx_t *ctx, uint8_t *out, size_t capacity, uint32_t now)
{
    size_t len = 0u;
    int ret = macsec_build_control_frame(ctx, out, &len, capacity);
    if (ret == MACSEC_ERR_OK) { ret = macsec_notify_control_tx_success(ctx, now); }
    return (ret == MACSEC_ERR_OK) ? (int) len : ret;
}

HOST_API int role_receive(macsec_ctx_t *ctx, const uint8_t *frame, size_t len,
                          uint8_t *out, size_t capacity)
{
    size_t out_len = 0u;
    macsec_bool_t pass = MACSEC_FALSE;
    int ret = macsec_input(ctx, frame, len, out, &out_len, capacity, &pass);
    if (ret != MACSEC_ERR_OK) { return ret; }
    if (!pass && out_len != 0u) { return MACSEC_ERR_STATE; }
    return (int) out_len;
}

HOST_API int role_output(macsec_ctx_t *ctx, const uint8_t *plain, size_t len,
                         uint8_t *out, size_t capacity)
{
    size_t out_len = 0u;
    int ret = macsec_output(ctx, plain, len, out, &out_len, capacity);
    return (ret == MACSEC_ERR_OK) ? (int) out_len : ret;
}

HOST_API uint32_t role_value(const macsec_ctx_t *ctx, unsigned field)
{
    switch (field)
    {
        case 0: return macsec_is_secured(ctx);
        case 1: return ctx->mka.local_key_server;
        case 2: return ctx->mka.latest_sak.key_number;
        case 3: return ctx->frame_crypto.tx_sak.an;
        case 4: return ctx->frame_crypto.tx_sak.next_pn;
        case 5: return ctx->mka.latest_sak.peer_rx_confirmed && ctx->mka.latest_sak.peer_tx_confirmed;
        case 6: return ctx->mka.old_sak.lifecycle_state;
        case 7: return ctx->state == MACSEC_STATE_ERROR;
        case 8: return macsec_mka_peer_count(&ctx->mka, MACSEC_TRUE);
        case 9: return macsec_mka_peer_count(&ctx->mka, MACSEC_FALSE);
        case 10: return ctx->mka.latest_sak.rx_installed;
        case 11: return ctx->mka.latest_sak.tx_installed;
        case 12: return ctx->mka.latest_sak.peer_lpn;
        case 13: return sizeof(*ctx);
        default: return UINT32_MAX;
    }
}

HOST_API void role_set_pn(macsec_ctx_t *ctx, uint32_t pn)
{
    /* Only jump forward, for a freshly installed test key. */
    if (pn > ctx->frame_crypto.tx_sak.next_pn) { ctx->frame_crypto.tx_sak.next_pn = pn; }
}

HOST_API int role_key(const macsec_ctx_t *ctx, uint8_t *out)
{
    memcpy(out, ctx->frame_crypto.tx_sak.key, ctx->frame_crypto.tx_sak.key_len);
    return ctx->frame_crypto.tx_sak.key_len;
}

HOST_API int role_rekey(macsec_ctx_t *ctx)
{
    return macsec_mka_request_rekey(&ctx->mka);
}

/* Fault injection and inspection are restricted to this host-test adapter. */
HOST_API int role_mi(const macsec_ctx_t *ctx, uint8_t *out, unsigned slot)
{
    const uint8_t *mi = slot == 0u ? ctx->mka.local_mi :
                       slot == 1u ? ctx->mka.latest_sak.key_server_mi :
                                    ctx->mka.old_sak.key_server_mi;
    memcpy(out, mi, MACSEC_MKA_MI_LEN);
    return MACSEC_MKA_MI_LEN;
}

HOST_API void role_next_an(macsec_ctx_t *ctx, unsigned an)
{
    ctx->mka.key_server_next_an = (uint8_t) an;
}

HOST_API void role_repeat(macsec_ctx_t *ctx)
{
    ctx->mka.latest_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->mka.tx_reasons |= MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK;
}

HOST_API int role_sign(macsec_ctx_t *ctx, uint8_t *frame, size_t len)
{
    if (len < 18u + MACSEC_MKA_ICV_LEN) { return MACSEC_ERR_PARAM; }
    return macsec_mka_crypto_calc_mic(&ctx->mka.crypto, frame,
                                      len - MACSEC_MKA_ICV_LEN,
                                      frame + len - MACSEC_MKA_ICV_LEN);
}

HOST_API int role_wrap(macsec_ctx_t *ctx, const uint8_t *key, size_t len, uint8_t *out)
{
    size_t written = 0u;
    int ret = macsec_mka_crypto_wrap_sak(&ctx->mka.crypto, key, len, out, &written, 40u);
    return ret == MACSEC_ERR_OK ? (int) written : ret;
}

HOST_API int role_sa_snapshot(const macsec_ctx_t *ctx, uint8_t *out)
{
    memcpy(out, &ctx->frame_crypto.tx_sak, sizeof(ctx->frame_crypto.tx_sak));
    memcpy(out + sizeof(ctx->frame_crypto.tx_sak), ctx->frame_crypto.rx_sak,
           sizeof(ctx->frame_crypto.rx_sak));
    size_t off = sizeof(ctx->frame_crypto.tx_sak) + sizeof(ctx->frame_crypto.rx_sak);
    for (unsigned i = 0u; i < MACSEC_MAX_PEERS; ++i)
    {
        const macsec_frame_rx_sc_t *sc = &ctx->frame_crypto.rx_sc[i];
        memcpy(out + off, sc->replay, sizeof(sc->replay));
        off += sizeof(sc->replay);
    }
    return (int) off;
}

HOST_API int role_stale_retirement(macsec_ctx_t *ctx, const uint8_t *old_key, size_t key_len)
{
    macsec_mka_sak_t *old = &ctx->mka.old_sak;
    if (key_len > sizeof(old->sak) || old->lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_PARAM;
    }
    memset(old, 0, sizeof(*old));
    memcpy(old->sak, old_key, key_len);
    old->sak_len = key_len;
    old->an = ctx->frame_crypto.tx_sak.an;
    old->key_number = 1u;
    old->origin = MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER;
    old->lifecycle_state = MACSEC_MKA_SAK_STATE_RETIRING;
    old->rx_installed = old->tx_installed = MACSEC_TRUE;
    ctx->mka.pending_events |= MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED;
    return macsec_tick(ctx, ctx->last_tick_ms);
}
