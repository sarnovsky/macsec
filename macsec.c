/*
 * macsec.c
 *
 * Lightweight MACsec stack
 * Top-level MACsec integration layer.
 * This file connects the individual MACsec modules together and provides
 * the main public entry points used by the application or network driver.
 *
 * Copyright (c) 2026 Michal Sarnovsky
 *
 * SPDX-License-Identifier: MIT
 *
 * This file is part of the lightweight MACsec stack.
 * See LICENSE file in the project root for full license text.
 */

#include "macsec.h"

static void macsec_build_sci(macsec_frame_sci_t *sci, const macsec_mac_addr_t *mac,
                             uint16_t port_id)
{
    macsec_assert(sci != NULL);
    macsec_assert(mac != NULL);

    memcpy(&sci->bytes[0], mac->addr, 6u);
    macsec_wr_be16(&sci->bytes[6], port_id);

    MACSEC_MEDIUM(("MACsec SCI build: port_id=%u\n", port_id));
    MACSEC_MEDIUM_HEX(("MACsec SCI", sci->bytes, 8));
}

static macsec_bool_t macsec_sak_equal(const macsec_frame_sak_t *sak, const uint8_t *key,
                                      size_t key_len)
{
    macsec_assert(sak != NULL);
    macsec_assert(key != NULL);

    return sak->valid && sak->key_len == key_len && macsec_compare(sak->key, key, key_len) == 0;
}

static macsec_bool_t macsec_rx_key_equal(const macsec_frame_rx_key_t *sak, const uint8_t *key,
                                         size_t key_len)
{
    return sak->valid && sak->key_len == key_len && !macsec_compare(sak->key, key, key_len);
}

static int macsec_install_rx_sak(macsec_ctx_t *ctx, const uint8_t *sak_key, size_t sak_len,
                                 uint8_t an, uint32_t lowest_pn)
{
    macsec_frame_sak_t sak;
    uint8_t real_an;
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(sak_key != NULL, MACSEC_ERR_PARAM);
    macsec_check((sak_len == 16u) || (sak_len == 32u), MACSEC_ERR_PARAM);
    macsec_check(an < MACSEC_FRAME_MAX_SA, MACSEC_ERR_PARAM);

    real_an = an;

    if (lowest_pn == 0u)
    {
        lowest_pn = 1u;
    }

    if (macsec_rx_key_equal(&ctx->frame_crypto.rx_sak[real_an], sak_key, sak_len))
    {
        return MACSEC_ERR_OK;
    }

    memset(&sak, 0, sizeof(sak));
    memcpy(sak.key, sak_key, sak_len);

    sak.key_len = (uint8_t) sak_len;
    sak.an = real_an;
    sak.lowest_acceptable_pn = lowest_pn;
    sak.next_pn = 1u;
    sak.valid = MACSEC_TRUE;

    MACSEC_MEDIUM(("MACsec install RX SAK: an=%u sak_len=%lu lowest_pn=%lu\n", real_an,
                   (unsigned long) sak_len, (unsigned long) lowest_pn));

    ret = macsec_frame_crypto_set_rx_sak(&ctx->frame_crypto, &sak);

    if (ret != MACSEC_ERR_OK)
    {
        return MACSEC_ERR_CRYPTO;
    }

    return MACSEC_ERR_OK;
}

/* Keep a conservative TX lower bound, even if several MKPDUs are sent
 * back-to-back. Sampling is independent of the configured hello interval
 * and of whether a particular control frame reaches the wire. */
static void macsec_sample_tx_lpn(macsec_ctx_t *ctx, macsec_mka_sak_t *sak, macsec_bool_t final)
{
    const macsec_frame_sak_t *tx = &ctx->frame_crypto.tx_sak;
    uint32_t pn;

    if (sak->tx_lpn_sample != 0u && (uint32_t) (ctx->last_tick_ms - sak->tx_lpn_sample_ms) >= 2000u)
    {
        sak->tx_lpn = sak->tx_lpn_sample;
        sak->tx_lpn_sample = 0u;
    }

    /* A retiring key can still own the TX SA until the new key is installed.
     * Once it stops transmitting, only its own pending sample can mature. */
    if (!sak->tx_installed || (sak->tx_lpn_sample != 0u && !final) || tx->an != sak->an ||
        !macsec_sak_equal(tx, sak->sak, sak->sak_len))
    {
        return;
    }

    /* next_pn is the first unused PN. Zero on a valid TX SA denotes
     * exhaustion after transmitting UINT32_MAX, not a fresh counter. */
    pn = (tx->next_pn == 0u) ? UINT32_MAX : tx->next_pn - 1u;
    if (pn > 1u && pn > sak->tx_lpn && pn > sak->tx_lpn_sample)
    {
        sak->tx_lpn_sample = pn;
        sak->tx_lpn_sample_ms = ctx->last_tick_ms;
    }
}

static int macsec_install_tx_sak(macsec_ctx_t *ctx, const uint8_t *sak_key, size_t sak_len,
                                 uint8_t an)
{
    macsec_frame_sak_t sak;
    uint8_t real_an;
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(sak_key != NULL, MACSEC_ERR_PARAM);
    macsec_check((sak_len == 16u) || (sak_len == 32u), MACSEC_ERR_PARAM);

    macsec_check(an < MACSEC_FRAME_MAX_SA, MACSEC_ERR_PARAM);

    real_an = an;

    if (macsec_sak_equal(&ctx->frame_crypto.tx_sak, sak_key, sak_len) &&
        ((ctx->frame_crypto.tx_sak.an & 0x03u) == real_an))
    {
        return MACSEC_ERR_OK;
    }

    memset(&sak, 0, sizeof(sak));
    memcpy(sak.key, sak_key, sak_len);

    sak.key_len = (uint8_t) sak_len;
    sak.an = real_an;
    sak.next_pn = ((ctx->cfg.mode == MACSEC_MODE_STATIC_SAK) && (ctx->cfg.static_tx_next_pn != 0u))
                      ? ctx->cfg.static_tx_next_pn
                      : 1u;
    sak.lowest_acceptable_pn = 1u;
    sak.valid = MACSEC_TRUE;

    MACSEC_MEDIUM(
        ("MACsec activate TX SAK: an=%u sak_len=%lu\n", real_an, (unsigned long) sak_len));

    ret = macsec_frame_crypto_set_tx_sak(&ctx->frame_crypto, &sak);
    if (ret != MACSEC_ERR_OK)
    {
        return MACSEC_ERR_CRYPTO;
    }

    return MACSEC_ERR_OK;
}

static int macsec_remove_mka_old_sak(macsec_ctx_t *ctx)
{
    macsec_mka_sak_t *sak;
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    sak = &ctx->mka.old_sak;

    if (sak->lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_OK;
    }

    if (sak->lifecycle_state != MACSEC_MKA_SAK_STATE_RETIRING)
    {
        MACSEC_ERROR(("MACsec old SAK retirement requested in invalid state=%u\n",
                      (unsigned) sak->lifecycle_state));

        return MACSEC_ERR_STATE;
    }

    MACSEC_MEDIUM(("MACsec remove old MKA SAK: key_number=%lu an=%u rx=%u tx=%u\n",
                   (unsigned long) sak->key_number, sak->an, sak->rx_installed ? 1u : 0u,
                   sak->tx_installed ? 1u : 0u));

    /*
     * old_sak normally remains installed only for RX. Remove each direction
     * still reported as installed by MKA before confirming retirement.
     */
    if (sak->an >= MACSEC_FRAME_MAX_SA)
    {
        return MACSEC_ERR_STATE;
    }

    /* AN can be reused. Never remove a replacement RX SA merely because
     * it has the same AN as the retired key. */
    if (sak->rx_installed &&
        macsec_rx_key_equal(&ctx->frame_crypto.rx_sak[sak->an], sak->sak, sak->sak_len))
    {
        ret = macsec_frame_crypto_remove_rx_sak(&ctx->frame_crypto, sak->an);
        if (ret != MACSEC_ERR_OK)
        {
            MACSEC_ERROR(("MACsec old RX SAK removal failed: ret=%d key_number=%lu an=%u\n", ret,
                          (unsigned long) sak->key_number, sak->an));

            return ret;
        }
    }

    if (sak->tx_installed)
    {
        /*
         * Protect the currently active TX SA from accidental removal. The TX
         * direction is removed only when frame_crypto still contains this
         * exact retiring key and AN.
         */
        if (macsec_sak_equal(&ctx->frame_crypto.tx_sak, sak->sak, sak->sak_len) &&
            ((ctx->frame_crypto.tx_sak.an & 0x03u) == (sak->an & 0x03u)))
        {
            ret = macsec_frame_crypto_remove_tx_sak(&ctx->frame_crypto);
            if (ret != MACSEC_ERR_OK)
            {
                MACSEC_ERROR(("MACsec old TX SAK removal failed: ret=%d key_number=%lu an=%u\n",
                              ret, (unsigned long) sak->key_number, sak->an));

                return ret;
            }
            /* Same-AN replacement can retire the active TX key before
             * installation. Keep the port closed until the new SA is ready. */
            ctx->state = MACSEC_STATE_WAIT_MKA;
        }
        else
        {
            MACSEC_MEDIUM(("MACsec old TX SAK already replaced: key_number=%lu an=%u\n",
                           (unsigned long) sak->key_number, sak->an));
        }
    }

    ret = macsec_mka_notify_sak_retired(&ctx->mka, sak->key_number, sak->an);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MACsec old SAK retirement confirmation failed: ret=%d "
                      "key_number=%lu an=%u\n",
                      ret, (unsigned long) sak->key_number, sak->an));

        return ret;
    }

    MACSEC_MEDIUM(("MACsec old MKA SAK retired\n"));

    return MACSEC_ERR_OK;
}

static int macsec_install_static_sak(macsec_ctx_t *ctx)
{
    int ret;
    uint8_t an;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(ctx->cfg.static_an < MACSEC_FRAME_MAX_SA, MACSEC_ERR_PARAM);

    macsec_check(ctx->cfg.static_peer_count <= MACSEC_MAX_PEERS, MACSEC_ERR_PEER_TABLE_FULL);
#if MACSEC_MAX_PEERS > 1
    macsec_check(ctx->cfg.static_peer_count != 0u, MACSEC_ERR_PARAM);
#endif
    ctx->frame_crypto.learn_one_sci = (ctx->cfg.static_peer_count == 0u);
    for (size_t i = 0; i < ctx->cfg.static_peer_count; ++i)
    {
        const macsec_frame_sci_t *sci = &ctx->cfg.static_peer_sci[i];
        macsec_frame_rx_sc_t *sc = &ctx->frame_crypto.rx_sc[i];

        macsec_check(macsec_compare(sci->bytes, ctx->frame_crypto.local_sci.bytes,
                                    MACSEC_FRAME_SCI_LEN) != 0,
                     MACSEC_ERR_PEER_CONFLICT);
        for (size_t j = 0; j < i; ++j)
        {
            macsec_check(macsec_compare(sci->bytes, ctx->cfg.static_peer_sci[j].bytes,
                                        MACSEC_FRAME_SCI_LEN) != 0,
                         MACSEC_ERR_PEER_CONFLICT);
        }
        sc->sci = *sci;
        sc->bound = sc->active = MACSEC_TRUE;
    }

    an = ctx->cfg.static_an;

    MACSEC_MEDIUM(("MACsec install static SAK an=%u\n", an));

    ret = macsec_install_rx_sak(ctx, ctx->cfg.static_sak, ctx->cfg.static_sak_len, an,
                                ctx->cfg.static_rx_lowest_pn);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }

    ret = macsec_install_tx_sak(ctx, ctx->cfg.static_sak, ctx->cfg.static_sak_len, an);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }

    ctx->state = MACSEC_STATE_SECURED;

    return MACSEC_ERR_OK;
}

static int macsec_process_mka_sak_install(macsec_ctx_t *ctx)
{
    macsec_mka_sak_t sak;
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    memset(&sak, 0, sizeof(sak));

    ret = macsec_mka_take_sak_for_install(&ctx->mka, &sak);

    if (ret == MACSEC_ERR_NOT_READY)
    {
        return MACSEC_ERR_OK;
    }

    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MACsec MKA SAK take failed ret=%d\n", ret));

        return ret;
    }

    if ((sak.lifecycle_state != MACSEC_MKA_SAK_STATE_INSTALL_PENDING) ||
        ((sak.sak_len != 16u) && (sak.sak_len != 32u)) || (sak.an >= MACSEC_FRAME_MAX_SA))
    {
        ret = MACSEC_ERR_STATE;
        goto cleanup;
    }

    /*
     * Install and confirm RX only if it has not already been confirmed.
     */
    if (!sak.rx_installed)
    {
        ret = macsec_install_rx_sak(ctx, sak.sak, sak.sak_len, sak.an, sak.lowest_pn);

        if (ret != MACSEC_ERR_OK)
        {
            MACSEC_ERROR(("MACsec MKA RX SAK install failed: ret=%d key_number=%lu an=%u\n", ret,
                          (unsigned long) sak.key_number, sak.an));

            goto cleanup;
        }

        ret = macsec_mka_notify_sak_installed(&ctx->mka, sak.key_number, sak.an,
                                              MACSEC_MKA_INSTALL_RX, sak.lowest_pn);

        if (ret != MACSEC_ERR_OK)
        {
            MACSEC_ERROR(("MACsec MKA RX SAK confirmation failed: ret=%d key_number=%lu an=%u\n",
                          ret, (unsigned long) sak.key_number, sak.an));

            goto cleanup;
        }
    }

    /*
     * Install and confirm TX only if it has not already been confirmed.
     */
#if MACSEC_MAX_PEERS > 1
    /* The Key Server waits for every live RX. Other stations wait for
     * the elected server's TX indication for this exact generation. */
    if (!macsec_mka_peer_count(&ctx->mka, MACSEC_TRUE) ||
        (ctx->mka.local_key_server
             ? (sak.origin != MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER || !sak.peer_rx_confirmed)
             : (ctx->mka.key_server_index >= MACSEC_MAX_PEERS ||
                !ctx->mka.peers[ctx->mka.key_server_index].tx_confirmed ||
                macsec_compare(ctx->mka.peers[ctx->mka.key_server_index].mi, sak.key_server_mi,
                               MACSEC_MKA_MI_LEN))))
    {
        ret = MACSEC_ERR_OK;
        goto cleanup;
    }
#endif
    if (!sak.tx_installed)
    {
        /* Capture the final old PN before replacing the sole TX SA. */
        macsec_sample_tx_lpn(ctx, &ctx->mka.old_sak, MACSEC_TRUE);
        ret = macsec_install_tx_sak(ctx, sak.sak, sak.sak_len, sak.an);

        if (ret != MACSEC_ERR_OK)
        {
            MACSEC_ERROR(("MACsec MKA TX SAK install failed: ret=%d key_number=%lu an=%u\n", ret,
                          (unsigned long) sak.key_number, sak.an));

            goto cleanup;
        }

        ret = macsec_mka_notify_sak_installed(&ctx->mka, sak.key_number, sak.an,
                                              MACSEC_MKA_INSTALL_TX, sak.lowest_pn);

        if (ret != MACSEC_ERR_OK)
        {
            MACSEC_ERROR(("MACsec MKA TX SAK confirmation failed: ret=%d key_number=%lu an=%u\n",
                          ret, (unsigned long) sak.key_number, sak.an));

            goto cleanup;
        }
#if MACSEC_MKA_SERVER_SUPPORT && (MACSEC_REKEY_TIMEOUT > 0)
        /* RX-only installation and later peer confirmations must not
         * start or refresh the lifetime of the transmitting key. */
        if (ctx->mka.local_key_server)
        {
            ctx->sak_active_since_ms = ctx->last_tick_ms;
        }
#endif
    }

    MACSEC_MEDIUM(("MACsec MKA SAK installed: key_number=%lu an=%u sak_len=%lu\n",
                   (unsigned long) sak.key_number, sak.an, (unsigned long) sak.sak_len));

    ret = MACSEC_ERR_OK;

cleanup:
    macsec_zeroize(&sak, sizeof(sak));

    return ret;
}

/* Check the installed SA rather than reinstalling it on peer recovery.
 * Reinstallation would reset TX PN and RX replay state for the same key. */
static macsec_bool_t macsec_mka_latest_installed(const macsec_ctx_t *ctx)
{
    const macsec_mka_sak_t *sak = &ctx->mka.latest_sak;
    const macsec_frame_sak_t *tx = &ctx->frame_crypto.tx_sak;
    const macsec_frame_rx_key_t *rx;

    if (!macsec_mka_peer_count(&ctx->mka, MACSEC_TRUE) || !sak->rx_installed ||
        !sak->tx_installed || (sak->an >= MACSEC_FRAME_MAX_SA) ||
        !macsec_frame_crypto_ready_tx(&ctx->frame_crypto) ||
        !macsec_frame_crypto_ready_rx(&ctx->frame_crypto, sak->an))
    {
        return MACSEC_FALSE;
    }

    rx = &ctx->frame_crypto.rx_sak[sak->an];
    return ((tx->an == sak->an) && (tx->key_len == sak->sak_len) && (rx->key_len == sak->sak_len) &&
            (macsec_compare(tx->key, sak->sak, sak->sak_len) == 0) &&
            (macsec_compare(rx->key, sak->sak, sak->sak_len) == 0))
               ? MACSEC_TRUE
               : MACSEC_FALSE;
}

static int macsec_process_mka_events(macsec_ctx_t *ctx)
{
    macsec_mka_event_flags_t events;
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    events = macsec_mka_take_events(&ctx->mka);

    if (events == MACSEC_MKA_EVENT_NONE)
    {
        return MACSEC_ERR_OK;
    }

    MACSEC_INFO(("MACsec process MKA events: 0x%08lX\n", (unsigned long) events));

    if ((events & MACSEC_MKA_EVENT_ERROR) != 0u)
    {
        ctx->state = MACSEC_STATE_ERROR;

        MACSEC_ERROR(("MACsec state: ERROR after MKA error event\n"));

        return MACSEC_ERR_STATE;
    }

    if ((events & MACSEC_MKA_EVENT_PEER_LOST) != 0u)
    {
        /*
         * Loss of the peer means that the connection is no longer
         * considered operational.
         */
        ctx->state = MACSEC_STATE_WAIT_MKA;

        MACSEC_MEDIUM(("MACsec state: WAIT_MKA after peer loss\n"));
    }

    if (((events & MACSEC_MKA_EVENT_SAK_ACTIVE) != 0u) && (ctx->state != MACSEC_STATE_ERROR) &&
        macsec_mka_latest_installed(ctx))
    {
        ctx->state = MACSEC_STATE_SECURED;

        MACSEC_MEDIUM(("MACsec state: SECURED after active MKA SAK\n"));
    }

    if (((events & MACSEC_MKA_EVENT_SAK_CONFIRMED) != 0u) &&
        (ctx->state == MACSEC_STATE_WAIT_MKA) &&
        (ctx->mka.latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED) &&
        ctx->mka.latest_sak.peer_rx_confirmed && ctx->mka.latest_sak.peer_tx_confirmed &&
        macsec_mka_latest_installed(ctx))
    {
        ctx->state = MACSEC_STATE_SECURED;
        MACSEC_MEDIUM(("MACsec state: SECURED after fresh peer SAK confirmation; PN retained\n"));
    }

    if ((events & MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED) != 0u)
    {
        ret = macsec_remove_mka_old_sak(ctx);
        if (ret != MACSEC_ERR_OK)
        {
            return ret;
        }
    }

    if ((events & MACSEC_MKA_EVENT_SAK_RETIRED) != 0u)
    {
        /*
         * Only old_sak was removed. latest_sak remains installed. Retirement
         * itself does not open a controlled port closed by peer loss.
         */
        MACSEC_MEDIUM(("MACsec old MKA SAK retired; active latest SAK retained\n"));
    }

    return MACSEC_ERR_OK;
}

/* Slot indices are shared with MKA. A timeout only disables the SC: a
 * returning SCI must retain the replay window of every retained key.
 * A replacement SCI cannot inherit an old key with an empty replay window. */
static void macsec_sync_rx_sc(macsec_ctx_t *ctx)
{
    for (size_t i = 0; i < MACSEC_MAX_PEERS; ++i)
    {
        const macsec_mka_peer_t *peer = &ctx->mka.peers[i];
        macsec_frame_rx_sc_t *sc = &ctx->frame_crypto.rx_sc[i];
        if (peer->valid &&
            (!sc->bound || macsec_compare(sc->sci.bytes, peer->sci, MACSEC_FRAME_SCI_LEN)))
        {
#if MACSEC_MAX_PEERS > 1
            for (unsigned an = 0; an < MACSEC_FRAME_MAX_SA; ++an)
            {
                if (sc->bound && sc->replay[an].highest_received_pn)
                {
                    ctx->frame_crypto.rx_sak[an].sealed = MACSEC_TRUE;
                }
            }
#endif
            memset(sc, 0, sizeof(*sc));
            memcpy(sc->sci.bytes, peer->sci, MACSEC_FRAME_SCI_LEN);
            sc->bound = MACSEC_TRUE;
        }
        sc->active = peer->valid && peer->live;
#if MACSEC_MAX_PEERS > 1
        /* A peer's hellos can arrive after the new SAK. Admit that SCI
         * only for the confirmed KI, never a displaced replay window. */
        const macsec_mka_sak_t *key = &ctx->mka.latest_sak;
        if (sc->active && peer->rx_confirmed && peer->tx_confirmed && key->rx_installed &&
            key->an < MACSEC_FRAME_MAX_SA && !ctx->frame_crypto.rx_sak[key->an].sealed)
        {
            sc->allowed_an |= (uint8_t) (1u << key->an);
        }
#endif
    }
}

static int macsec_service_mka(macsec_ctx_t *ctx)
{
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_sync_rx_sc(ctx);
#if MACSEC_MAX_PEERS > 1
    for (uint8_t an = 0u; ctx->mka.discard_rx_mask && an < MACSEC_FRAME_MAX_SA; ++an)
    {
        if (ctx->mka.discard_rx_mask & (1u << an))
        {
            ret = macsec_frame_crypto_remove_rx_sak(&ctx->frame_crypto, an);
            if (ret != MACSEC_ERR_OK)
            {
                return ret;
            }
            ctx->mka.discard_rx_mask &= (uint8_t) ~(1u << an);
        }
    }
#endif

    /*
     * Process protocol requests first, then install a newly available SAK.
     * Installation and retirement notifications may raise additional events,
     * therefore drain the event set once more before returning.
     */
    ret = macsec_process_mka_events(ctx);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }

    ret = macsec_process_mka_sak_install(ctx);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }

    ret = macsec_process_mka_events(ctx);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }

    return MACSEC_ERR_OK;
}

static int macsec_init_frame_crypto(macsec_ctx_t *ctx)
{
    macsec_frame_sci_t sci;
    int ret;

    macsec_assert(ctx != NULL);

    macsec_build_sci(&sci, &ctx->cfg.local_mac, ctx->cfg.port_id);

    ret = macsec_frame_crypto_init(&ctx->frame_crypto, &sci);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MACsec frame crypto init failed ret=%d\n", ret));
        return ret;
    }

    ctx->frame_crypto.replay_protect = ctx->cfg.replay_protect;
    ctx->frame_crypto.replay_window = ctx->cfg.replay_window;

    MACSEC_MEDIUM(("MACsec frame crypto init OK: replay=%u window=%lu\n",
                   ctx->frame_crypto.replay_protect ? 1u : 0u,
                   (unsigned long) ctx->frame_crypto.replay_window));

    return MACSEC_ERR_OK;
}

static int macsec_init_mka(macsec_ctx_t *ctx)
{
    uint8_t priority;
    int ret;

    macsec_assert(ctx != NULL);

    priority = ctx->cfg.key_server_priority;

    MACSEC_MEDIUM(("MACsec MKA init: priority=%u tx_interval=%lu\n", priority,
                   (unsigned long) ctx->cfg.mka_tx_interval_ms));

    ret = macsec_mka_init(&ctx->mka, ctx->cfg.cak, ctx->cfg.cak_len, ctx->cfg.ckn, ctx->cfg.ckn_len,
                          ctx->cfg.local_mac.addr, ctx->cfg.port_id, priority,
                          ctx->cfg.mka_tx_interval_ms);

    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MACsec MKA init failed ret=%d\n", ret));
    }
    else
    {
        MACSEC_MEDIUM(("MACsec MKA init OK\n"));
    }

    return ret;
}

int macsec_init(macsec_ctx_t *ctx, const macsec_config_t *cfg)
{
    int ret;

    macsec_assert(ctx != NULL);
    macsec_assert(cfg != NULL);

    memset(ctx, 0, sizeof(macsec_ctx_t));

    ctx->cfg = *cfg;
    ctx->state = MACSEC_STATE_INIT;

    if (ctx->cfg.port_id == 0u)
    {
        ctx->cfg.port_id = 1u;
    }

    MACSEC_MEDIUM(("MACsec init: mode=%u port_id=%u\n", ctx->cfg.mode, ctx->cfg.port_id));

    MACSEC_MEDIUM_HEX(("MACsec local MAC", ctx->cfg.local_mac.addr, 6));

    ret = macsec_init_frame_crypto(ctx);
    if (ret != MACSEC_ERR_OK)
    {
        ctx->state = MACSEC_STATE_ERROR;
        return ret;
    }

    if (ctx->cfg.mode == MACSEC_MODE_DISABLED)
    {
        ctx->state = MACSEC_STATE_SECURED;
        MACSEC_MEDIUM(("MACsec disabled mode: pass-through enabled\n"));
        return MACSEC_ERR_OK;
    }

    if (ctx->cfg.mode == MACSEC_MODE_STATIC_SAK)
    {
        ret = macsec_install_static_sak(ctx);
        if (ret != MACSEC_ERR_OK)
        {
            ctx->state = MACSEC_STATE_ERROR;
            return ret;
        }

        return MACSEC_ERR_OK;
    }

    if (ctx->cfg.mode == MACSEC_MODE_MKA_PSK)
    {
        ctx->frame_crypto.learn_one_sci = MACSEC_FALSE;
        ret = macsec_init_mka(ctx);
        if (ret != MACSEC_ERR_OK)
        {
            ctx->state = MACSEC_STATE_ERROR;
            return ret;
        }

        ctx->state = MACSEC_STATE_WAIT_MKA;

        MACSEC_MEDIUM(("MACsec state: WAIT_MKA\n"));

        return MACSEC_ERR_OK;
    }

    ctx->state = MACSEC_STATE_ERROR;

    MACSEC_ERROR(("MACsec unsupported mode=%u\n", ctx->cfg.mode));

    return MACSEC_ERR_UNSUPPORTED;
}

void macsec_clear(macsec_ctx_t *ctx)
{
    macsec_assert(ctx != NULL);

    MACSEC_MEDIUM(("MACsec clear\n"));

    macsec_frame_crypto_clear(&ctx->frame_crypto);
    macsec_mka_clear(&ctx->mka);

    macsec_zeroize(ctx, sizeof(*ctx));
}

macsec_state_t macsec_get_state(const macsec_ctx_t *ctx)
{
    macsec_assert(ctx != NULL);

    return ctx->state;
}

uint32_t macsec_get_tx_next_pn(const macsec_ctx_t *ctx)
{
    return (ctx != NULL && ctx->frame_crypto.tx_sak.valid) ? ctx->frame_crypto.tx_sak.next_pn : 0u;
}

macsec_bool_t macsec_is_secured(const macsec_ctx_t *ctx)
{
    macsec_assert(ctx != NULL);

    return ctx->state == MACSEC_STATE_SECURED;
}

static macsec_bool_t macsec_rx_enabled(const macsec_ctx_t *ctx, const uint8_t *frame, size_t len)
{
    if (ctx->state == MACSEC_STATE_SECURED)
    {
        return MACSEC_TRUE;
    }
#if MACSEC_MAX_PEERS > 1
    /* The first protected data can precede the Key Server's LTX hello.
     * Permit only the pending RX generation of the current live election.
     * Retained keys after a disconnect never meet these conditions. */
    const macsec_mka_sak_t *key = &ctx->mka.latest_sak;
    if (ctx->state == MACSEC_STATE_WAIT_MKA && ctx->cfg.mode == MACSEC_MODE_MKA_PSK &&
        key->lifecycle_state == MACSEC_MKA_SAK_STATE_INSTALL_PENDING && key->rx_installed &&
        len >= MACSEC_FRAME_AAD_LEN && (frame[MACSEC_FRAME_ETH_HDR_LEN] & 3u) == key->an &&
        ctx->mka.key_server_index < MACSEC_MAX_PEERS)
    {
        const macsec_mka_peer_t *ks = &ctx->mka.peers[ctx->mka.key_server_index];
        return ks->live && !macsec_compare(ks->mi, key->key_server_mi, MACSEC_MKA_MI_LEN);
    }
#else
    (void) frame;
    (void) len;
#endif
    return MACSEC_FALSE;
}

int macsec_input(macsec_ctx_t *ctx, const uint8_t *rx_frame, size_t rx_len, uint8_t *plain_frame,
                 size_t *plain_len, size_t plain_max_len, macsec_bool_t *pass_to_stack)
{
    int ret;

    macsec_assert(ctx != NULL);
    macsec_assert(rx_frame != NULL);
    macsec_assert(plain_frame != NULL);
    macsec_assert(plain_len != NULL);
    macsec_assert(pass_to_stack != NULL);

    *plain_len = 0u;
    *pass_to_stack = MACSEC_FALSE;

    MACSEC_INFO(("MACsec RX frame: len=%lu state=%u mode=%u ethertype=0x%04X\n",
                 (unsigned long) rx_len, ctx->state, ctx->cfg.mode,
                 (rx_len >= 14u) ? macsec_rd_be16(&rx_frame[12]) : 0u));

    if (ctx->cfg.mode == MACSEC_MODE_DISABLED)
    {
        macsec_check(rx_len <= plain_max_len, MACSEC_ERR_BUFFER);

        memcpy(plain_frame, rx_frame, rx_len);

        *plain_len = rx_len;
        *pass_to_stack = MACSEC_TRUE;

        MACSEC_INFO(("MACsec RX pass-through len=%lu\n", (unsigned long) *plain_len));

        return MACSEC_ERR_OK;
    }

    if (macsec_mka_is_eapol_mka(rx_frame, rx_len))
    {
        MACSEC_INFO(("MACsec RX EAPOL/MKA len=%lu\n", (unsigned long) rx_len));

        *pass_to_stack = MACSEC_FALSE;
        if (ctx->cfg.mode != MACSEC_MODE_MKA_PSK)
        {
            /* Static SAK has no MKA participant. Consume control traffic
             * without allowing it to change an established static SA. */
            return MACSEC_ERR_UNSUPPORTED;
        }

        ret = macsec_mka_input(&ctx->mka, rx_frame, rx_len, ctx->last_tick_ms);

        if (ret != MACSEC_ERR_OK)
        {
            /* A rejected network packet is not a fatal internal error.
             * mka_input validates/authenticates before changing peer state. */
#if !MACSEC_MKA_SERVER_SUPPORT || !MACSEC_MKA_CLIENT_SUPPORT
            /* A role conflict is authenticated and explicitly revokes the
             * peer. Close now, not at the next timer tick; never install a
             * SAK while handling this rejected control frame. */
            if (ret == MACSEC_ERR_UNSUPPORTED &&
                (ctx->mka.pending_events & MACSEC_MKA_EVENT_PEER_LOST) != 0u)
            {
                int event_ret = macsec_process_mka_events(ctx);
                if (event_ret != MACSEC_ERR_OK)
                {
                    return event_ret;
                }
            }
#endif
            MACSEC_ERROR(("MACsec MKA input rejected ret=%d\n", ret));
            return ret;
        }

        MACSEC_INFO(("MACsec MKA input OK: peer=%u live=%u local_ks=%u tx_reasons=0x%08lx\n",
                     macsec_mka_peer_count(&ctx->mka, MACSEC_FALSE),
                     macsec_mka_peer_count(&ctx->mka, MACSEC_TRUE),
                     ctx->mka.local_key_server ? 1u : 0u, ctx->mka.tx_reasons));

        ret = macsec_service_mka(ctx);
        if (ret != MACSEC_ERR_OK)
        {
            ctx->state = MACSEC_STATE_ERROR;

            MACSEC_ERROR(("MACsec MKA service after input failed ret=%d\n", ret));

            return ret;
        }

        return MACSEC_ERR_OK;
    }

    if (macsec_frame_is_macsec(rx_frame, rx_len))
    {
        MACSEC_INFO(("MACsec RX protected frame len=%lu\n", (unsigned long) rx_len));

        if (!macsec_rx_enabled(ctx, rx_frame, rx_len))
        {
            *pass_to_stack = MACSEC_FALSE;
            MACSEC_ERROR(("MACsec RX protected frame but state=%u not SECURED\n", ctx->state));
            return MACSEC_ERR_NOT_READY;
        }

        ret = macsec_frame_decrypt(&ctx->frame_crypto, rx_frame, rx_len, plain_frame, plain_len,
                                   plain_max_len);

        if (ret != MACSEC_ERR_OK)
        {
            *pass_to_stack = MACSEC_FALSE;
            MACSEC_ERROR(("MACsec decrypt failed ret=%d\n", ret));
            return ret;
        }

        *pass_to_stack = MACSEC_TRUE;

        MACSEC_INFO(("MACsec decrypt OK plain_len=%lu\n", (unsigned long) *plain_len));

        return MACSEC_ERR_OK;
    }

    *pass_to_stack = MACSEC_FALSE;

    MACSEC_INFO(
        ("MACsec RX plain frame dropped in protected mode len=%lu\n", (unsigned long) rx_len));

    if ((rx_len >= 14u) && macsec_rd_be16(&rx_frame[12]) == MACSEC_ETHERTYPE_EAPOL)
    {
        MACSEC_INFO(("MACsec RX non-MKA EAPOL frame dropped len=%lu\n", (unsigned long) rx_len));
        return MACSEC_ERR_UNSUPPORTED;
    }

    return MACSEC_ERR_AUTH;
}

int macsec_output(macsec_ctx_t *ctx, const uint8_t *plain_frame, size_t plain_len,
                  uint8_t *tx_frame, size_t *tx_len, size_t tx_max_len)
{
    int ret;

    macsec_assert(ctx != NULL);
    macsec_assert(plain_frame != NULL);
    macsec_assert(tx_frame != NULL);
    macsec_assert(tx_len != NULL);

    *tx_len = 0u;

    MACSEC_INFO(("MACsec TX frame: plain_len=%lu state=%u mode=%u\n", (unsigned long) plain_len,
                 ctx->state, ctx->cfg.mode));

    if (ctx->cfg.mode == MACSEC_MODE_DISABLED)
    {
        macsec_check(plain_len <= tx_max_len, MACSEC_ERR_BUFFER);

        memcpy(tx_frame, plain_frame, plain_len);

        *tx_len = plain_len;

        MACSEC_INFO(("MACsec TX pass-through len=%lu\n", (unsigned long) *tx_len));

        return MACSEC_ERR_OK;
    }

    if (ctx->state != MACSEC_STATE_SECURED)
    {
        MACSEC_INFO(("MACsec TX rejected, state=%u not SECURED\n", ctx->state));
        return MACSEC_ERR_NOT_READY;
    }

    if (!ctx->frame_crypto.tx_sak.valid)
    {
        MACSEC_INFO(("MACsec TX deferred: TX SAK is not active yet\n"));

        return MACSEC_ERR_NOT_READY;
    }

    ret = macsec_frame_encrypt(&ctx->frame_crypto, plain_frame, plain_len, tx_frame, tx_len,
                               tx_max_len);

    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MACsec encrypt failed ret=%d\n", ret));
        return ret;
    }

    if (ctx->frame_crypto.tx_sak.next_pn == 0u)
    {
        /* The last legal PN was sent. Keep MKA control processing alive,
         * but never claim the exhausted data path is still secured. */
        ctx->state =
            (ctx->cfg.mode == MACSEC_MODE_MKA_PSK) ? MACSEC_STATE_WAIT_MKA : MACSEC_STATE_ERROR;
    }

    MACSEC_INFO(("MACsec encrypt OK tx_len=%lu\n", (unsigned long) *tx_len));

    return MACSEC_ERR_OK;
}

#if MACSEC_MKA_SERVER_SUPPORT
static int macsec_check_mka_sak_lifetime(macsec_ctx_t *ctx)
{
    const macsec_mka_sak_t *latest = &ctx->mka.latest_sak;
    macsec_bool_t near_limit = MACSEC_FALSE;
    unsigned an = latest->an;
    int ret;

    if (!ctx->mka.local_key_server || ctx->pending_mka_tx_valid ||
        (latest->lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE &&
         latest->lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED))
    {
        return MACSEC_ERR_OK;
    }
    /* A peer's unicast data may never reach the Key Server. Its authenticated
     * SAK Use is sufficient; retain the local TX and RX checks as well. */
    if (latest->peer_lpn >= MACSEC_REKEY_PN_THRESHOLD)
    {
        near_limit = MACSEC_TRUE;
    }

    if (macsec_sak_equal(&ctx->frame_crypto.tx_sak, latest->sak, latest->sak_len) &&
        (ctx->frame_crypto.tx_sak.next_pn == 0u ||
         ctx->frame_crypto.tx_sak.next_pn >= MACSEC_REKEY_PN_THRESHOLD))
    {
        near_limit = MACSEC_TRUE;
    }
    if (an < MACSEC_FRAME_MAX_SA &&
        macsec_rx_key_equal(&ctx->frame_crypto.rx_sak[an], latest->sak, latest->sak_len))
    {
        for (size_t i = 0; i < MACSEC_MAX_PEERS; ++i)
        {
            const macsec_frame_rx_sc_t *sc = &ctx->frame_crypto.rx_sc[i];
            const macsec_frame_replay_t *rx = &sc->replay[an];
            if (sc->active && (sc->allowed_an & (1u << an)) &&
                (rx->replay_exhausted || rx->highest_received_pn >= MACSEC_REKEY_PN_THRESHOLD))
            {
                near_limit = MACSEC_TRUE;
            }
        }
    }

#if MACSEC_REKEY_TIMEOUT > 0
    /* Unsigned subtraction also works across a wrap of the millisecond clock.
     * A busy overlap or missing peer leaves the expired timer due for retry. */
    if ((uint32_t) (ctx->last_tick_ms - ctx->sak_active_since_ms) >=
        (uint32_t) (MACSEC_REKEY_TIMEOUT) * 1000u)
    {
        near_limit = MACSEC_TRUE;
    }
#endif
    if (!near_limit)
    {
        return MACSEC_ERR_OK;
    }
    ret = macsec_mka_request_rekey(&ctx->mka);
    return (ret == MACSEC_ERR_BUSY || ret == MACSEC_ERR_NOT_READY) ? MACSEC_ERR_OK : ret;
}
#endif /* MACSEC_MKA_SERVER_SUPPORT */

int macsec_tick(macsec_ctx_t *ctx, uint32_t now_ms)
{
    int ret;

    macsec_assert(ctx != NULL);

    ctx->last_tick_ms = now_ms;

    MACSEC_INFO(("MACsec tick: now=%lu state=%u mode=%u\n", (unsigned long) now_ms, ctx->state,
                 ctx->cfg.mode));

    if (ctx->cfg.mode == MACSEC_MODE_MKA_PSK)
    {
        ret = macsec_mka_tick(&ctx->mka, now_ms);
        if (ret != MACSEC_ERR_OK)
        {
            ctx->state = MACSEC_STATE_ERROR;
            MACSEC_ERROR(("MACsec MKA tick failed ret=%d\n", ret));
            return ret;
        }

#if MACSEC_MKA_SERVER_SUPPORT
        ret = macsec_check_mka_sak_lifetime(ctx);
#else
        ret = MACSEC_ERR_OK;
#endif
        if (ret == MACSEC_ERR_OK)
        {
            ret = macsec_service_mka(ctx);
        }
        if (ret != MACSEC_ERR_OK)
        {
            ctx->state = MACSEC_STATE_ERROR;

            MACSEC_ERROR(("MACsec MKA service after tick failed ret=%d\n", ret));

            return ret;
        }
    }

    return MACSEC_ERR_OK;
}

int macsec_build_control_frame(macsec_ctx_t *ctx, uint8_t *tx_frame, size_t *tx_len,
                               size_t tx_max_len)
{
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(tx_frame != NULL, MACSEC_ERR_PARAM);
    macsec_check(tx_len != NULL, MACSEC_ERR_PARAM);

    *tx_len = 0u;

    if (ctx->cfg.mode != MACSEC_MODE_MKA_PSK)
    {
        return MACSEC_ERR_STATE;
    }

    if (ctx->pending_mka_tx_valid)
    {
        return MACSEC_ERR_BUSY;
    }

    if (ctx->mka.tx_reasons != MACSEC_MKA_TX_REASON_NONE)
    {
        macsec_sample_tx_lpn(ctx, &ctx->mka.latest_sak, MACSEC_FALSE);
        macsec_sample_tx_lpn(ctx, &ctx->mka.old_sak, MACSEC_FALSE);
    }

    macsec_zeroize(&ctx->pending_mka_tx_meta, sizeof(ctx->pending_mka_tx_meta));

    ret = macsec_mka_build_tx_frame(&ctx->mka, tx_frame, tx_len, tx_max_len,
                                    &ctx->pending_mka_tx_meta);

    if (ret != MACSEC_ERR_OK)
    {
        if (ret != MACSEC_ERR_NOT_READY)
        {
            MACSEC_ERROR(("MACsec build control frame failed ret=%d\n", ret));
        }

        macsec_zeroize(&ctx->pending_mka_tx_meta, sizeof(ctx->pending_mka_tx_meta));

        return ret;
    }

    ctx->pending_mka_tx_valid = MACSEC_TRUE;

    MACSEC_INFO(("MACsec control frame built: len=%lu mn=%lu reasons=0x%08lX\n",
                 (unsigned long) *tx_len, (unsigned long) ctx->pending_mka_tx_meta.message_number,
                 (unsigned long) ctx->pending_mka_tx_meta.reasons));

    return MACSEC_ERR_OK;
}

int macsec_notify_control_tx_success(macsec_ctx_t *ctx, uint32_t now_ms)
{
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    if (ctx->cfg.mode != MACSEC_MODE_MKA_PSK)
    {
        return MACSEC_ERR_STATE;
    }

    if (!ctx->pending_mka_tx_valid)
    {
        return MACSEC_ERR_NOT_READY;
    }

    ret = macsec_mka_notify_tx_success(&ctx->mka, &ctx->pending_mka_tx_meta, now_ms);

    if (ret != MACSEC_ERR_OK)
    {
        ctx->state = MACSEC_STATE_ERROR;

        MACSEC_ERROR(
            ("MACsec control TX success notification failed: ret=%d mn=%lu reasons=0x%08lX\n", ret,
             (unsigned long) ctx->pending_mka_tx_meta.message_number,
             (unsigned long) ctx->pending_mka_tx_meta.reasons));

        return ret;
    }

    macsec_zeroize(&ctx->pending_mka_tx_meta, sizeof(ctx->pending_mka_tx_meta));

    ctx->pending_mka_tx_valid = MACSEC_FALSE;

#if MACSEC_MKA_SERVER_SUPPORT && (MACSEC_REKEY_TIMEOUT > 0)
    /* An asynchronous link can complete distribution well after the
     * preceding tick. Use the completion time when activating that SAK. */
    if (ctx->mka.local_key_server)
    {
        ctx->last_tick_ms = now_ms;
    }
#endif
    ret = macsec_service_mka(ctx);
    if (ret != MACSEC_ERR_OK)
    {
        ctx->state = MACSEC_STATE_ERROR;

        MACSEC_ERROR(("MACsec MKA service after control TX failed ret=%d\n", ret));

        return ret;
    }

    return MACSEC_ERR_OK;
}

int macsec_notify_control_tx_failure(macsec_ctx_t *ctx)
{
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    if (ctx->cfg.mode != MACSEC_MODE_MKA_PSK)
    {
        return MACSEC_ERR_STATE;
    }

    if (!ctx->pending_mka_tx_valid)
    {
        return MACSEC_ERR_NOT_READY;
    }

    macsec_mka_notify_tx_failure(&ctx->mka, &ctx->pending_mka_tx_meta);

    macsec_zeroize(&ctx->pending_mka_tx_meta, sizeof(ctx->pending_mka_tx_meta));

    ctx->pending_mka_tx_valid = MACSEC_FALSE;

    MACSEC_INFO(("MACsec control TX failure reported\n"));

    return MACSEC_ERR_OK;
}
