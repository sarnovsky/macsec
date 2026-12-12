/*
 * mka.c
 *
 * Lightweight MACsec stack
 * MACsec Key Agreement protocol layer.
 * This file contains the MKA protocol logic used to build, parse and process
 * MKA-related protocol data structures required for MACsec key management.
 *
 * Copyright (c) 2026 Michal Sarnovsky
 *
 * SPDX-License-Identifier: MIT
 *
 * This file is part of the lightweight MACsec stack.
 * See LICENSE file in the project root for full license text.
 */

#include "mka.h"

static const uint8_t macsec_mka_dst_mac[6] = {0x01u, 0x80u, 0xC2u, 0x00u, 0x00u, 0x03u};

#define MACSEC_MKA_VERSION_ID 1u
#define MACSEC_MKA_ALGORITHM_AGILITY 0x0080C201u
#define MACSEC_MKA_DEFAULT_TX_INTERVAL_MS 2000u
#define MACSEC_MKA_DEFAULT_CAPABILITY 2u
#define MACSEC_MKA_PEER_TIMEOUT_MULTIPLIER 3u

#define MACSEC_MKA_PARAM_LIVE_PEER_LIST 1u
#define MACSEC_MKA_PARAM_POTENTIAL_PEER_LIST 2u
#define MACSEC_MKA_PARAM_SAK_USE 3u
#define MACSEC_MKA_PARAM_DISTRIBUTED_SAK 4u

static void macsec_mka_raise_events(macsec_mka_ctx_t *ctx, macsec_mka_event_flags_t events);

static void macsec_mka_schedule_tx(macsec_mka_ctx_t *ctx, macsec_mka_tx_reason_flags_t reasons);

#if MACSEC_MKA_SERVER_SUPPORT
static int macsec_mka_key_server_select_an(const macsec_mka_ctx_t *ctx, uint8_t *an_out);

static int macsec_mka_key_server_ensure_sak(macsec_mka_ctx_t *ctx);

static int macsec_mka_start_rekey(macsec_mka_ctx_t *ctx, const char *reason);

#endif /* MACSEC_MKA_SERVER_SUPPORT */

#if (MACSEC_DEBUG_LEVEL >= MACSEC_DEBUG_LEVEL_ERROR)

static const char *macsec_mka_state_name(macsec_mka_state_t state)
{
    switch (state)
    {
    case MACSEC_MKA_STATE_INIT:
        return "INIT";

    case MACSEC_MKA_STATE_WAIT_PEER:
        return "WAIT_PEER";

    case MACSEC_MKA_STATE_PEER_DISCOVERED:
        return "PEER_DISCOVERED";

    case MACSEC_MKA_STATE_PEER_LIVE:
        return "PEER_LIVE";

    case MACSEC_MKA_STATE_OPERATIONAL:
        return "OPERATIONAL";

    case MACSEC_MKA_STATE_ERROR:
        return "ERROR";

    default:
        return "UNKNOWN";
    }
}

static const char *macsec_mka_sak_state_name(macsec_mka_sak_state_t state)
{
    switch (state)
    {
    case MACSEC_MKA_SAK_STATE_NONE:
        return "NONE";

    case MACSEC_MKA_SAK_STATE_CANDIDATE:
        return "CANDIDATE";

    case MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING:
        return "DISTRIBUTION_PENDING";

    case MACSEC_MKA_SAK_STATE_DISTRIBUTED:
        return "DISTRIBUTED";

    case MACSEC_MKA_SAK_STATE_INSTALL_PENDING:
        return "INSTALL_PENDING";

    case MACSEC_MKA_SAK_STATE_ACTIVE:
        return "ACTIVE";

    case MACSEC_MKA_SAK_STATE_CONFIRMED:
        return "CONFIRMED";

    case MACSEC_MKA_SAK_STATE_RETIRING:
        return "RETIRING";

    default:
        return "UNKNOWN";
    }
}

#endif

static macsec_bool_t macsec_mka_state_transition_allowed(macsec_mka_state_t old_state,
                                                         macsec_mka_state_t new_state)
{
    if (old_state == new_state)
    {
        return MACSEC_TRUE;
    }

    /*
     * An unrecoverable error may be entered from any state.
     */
    if (new_state == MACSEC_MKA_STATE_ERROR)
    {
        return MACSEC_TRUE;
    }

    switch (old_state)
    {
    case MACSEC_MKA_STATE_INIT:
        return (new_state == MACSEC_MKA_STATE_WAIT_PEER) ? MACSEC_TRUE : MACSEC_FALSE;

    case MACSEC_MKA_STATE_WAIT_PEER:
        return ((new_state == MACSEC_MKA_STATE_PEER_DISCOVERED) ||
                (new_state == MACSEC_MKA_STATE_PEER_LIVE))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_STATE_PEER_DISCOVERED:
        return ((new_state == MACSEC_MKA_STATE_WAIT_PEER) ||
                (new_state == MACSEC_MKA_STATE_PEER_LIVE))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_STATE_PEER_LIVE:
        return ((new_state == MACSEC_MKA_STATE_WAIT_PEER) ||
                (new_state == MACSEC_MKA_STATE_PEER_DISCOVERED) ||
                (new_state == MACSEC_MKA_STATE_OPERATIONAL))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_STATE_OPERATIONAL:
        return ((new_state == MACSEC_MKA_STATE_WAIT_PEER) ||
                (new_state == MACSEC_MKA_STATE_PEER_DISCOVERED) ||
                (new_state == MACSEC_MKA_STATE_PEER_LIVE))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_STATE_ERROR:
        /*
         * Recovery requires clear + init, not a direct transition.
         */
        return MACSEC_FALSE;

    default:
        return MACSEC_FALSE;
    }
}

static void macsec_mka_set_state(macsec_mka_ctx_t *ctx, macsec_mka_state_t new_state,
                                 const char *reason)
{
    macsec_mka_state_t old_state;

    (void) reason;

    macsec_assert(ctx != NULL);

    old_state = ctx->state;

    if (old_state == new_state)
    {
        return;
    }

    if (!macsec_mka_state_transition_allowed(old_state, new_state))
    {
        MACSEC_ERROR(("MKA invalid state transition %s(%u) -> %s(%u): %s\n",
                      macsec_mka_state_name(old_state), (unsigned) old_state,
                      macsec_mka_state_name(new_state), (unsigned) new_state,
                      (reason != NULL) ? reason : "no reason"));

        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_ERROR);
        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_ERROR, "MKA initialization failed");
        ctx->pending_events |= MACSEC_MKA_EVENT_ERROR;

        return;
    }

    MACSEC_MEDIUM(("MKA state %s(%u) -> %s(%u): %s\n", macsec_mka_state_name(old_state),
                   (unsigned) old_state, macsec_mka_state_name(new_state), (unsigned) new_state,
                   (reason != NULL) ? reason : "no reason"));

    ctx->state = new_state;
}

static macsec_bool_t macsec_mka_sak_transition_allowed(macsec_mka_sak_state_t old_state,
                                                       macsec_mka_sak_state_t new_state)
{
    if (old_state == new_state)
    {
        return MACSEC_TRUE;
    }

    switch (old_state)
    {
    case MACSEC_MKA_SAK_STATE_NONE:
        return (new_state == MACSEC_MKA_SAK_STATE_CANDIDATE) ? MACSEC_TRUE : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_CANDIDATE:
        return ((new_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING) ||
                (new_state == MACSEC_MKA_SAK_STATE_INSTALL_PENDING) ||
                (new_state == MACSEC_MKA_SAK_STATE_NONE))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING:
        return ((new_state == MACSEC_MKA_SAK_STATE_DISTRIBUTED) ||
                (new_state == MACSEC_MKA_SAK_STATE_NONE))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_DISTRIBUTED:
        return ((new_state == MACSEC_MKA_SAK_STATE_INSTALL_PENDING) ||
                (new_state == MACSEC_MKA_SAK_STATE_RETIRING))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_INSTALL_PENDING:
        return ((new_state == MACSEC_MKA_SAK_STATE_ACTIVE) ||
                (new_state == MACSEC_MKA_SAK_STATE_RETIRING))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_ACTIVE:
        return ((new_state == MACSEC_MKA_SAK_STATE_CONFIRMED) ||
                (new_state == MACSEC_MKA_SAK_STATE_RETIRING))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_CONFIRMED:
        return ((new_state == MACSEC_MKA_SAK_STATE_ACTIVE) ||
                (new_state == MACSEC_MKA_SAK_STATE_RETIRING))
                   ? MACSEC_TRUE
                   : MACSEC_FALSE;

    case MACSEC_MKA_SAK_STATE_RETIRING:
        return (new_state == MACSEC_MKA_SAK_STATE_NONE) ? MACSEC_TRUE : MACSEC_FALSE;

    default:
        return MACSEC_FALSE;
    }
}

static void macsec_mka_set_sak_state(macsec_mka_ctx_t *ctx, macsec_mka_sak_t *sak,
                                     macsec_mka_sak_state_t new_state, const char *reason)
{
    macsec_mka_sak_state_t old_state;

    (void) reason;

    macsec_assert(ctx != NULL);
    macsec_assert(sak != NULL);

    old_state = sak->lifecycle_state;

    if (old_state == new_state)
    {
        return;
    }

    if (!macsec_mka_sak_transition_allowed(old_state, new_state))
    {
        MACSEC_ERROR(("MKA invalid SAK transition %s(%u) -> %s(%u): key=%lu an=%u reason=%s\n",
                      macsec_mka_sak_state_name(old_state), (unsigned) old_state,
                      macsec_mka_sak_state_name(new_state), (unsigned) new_state,
                      (unsigned long) sak->key_number, sak->an,
                      (reason != NULL) ? reason : "no reason"));

        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_ERROR, "invalid SAK state transition");
        return;
    }

    MACSEC_MEDIUM(("MKA SAK state %s(%u) -> %s(%u): key=%lu an=%u reason=%s\n",
                   macsec_mka_sak_state_name(old_state), (unsigned) old_state,
                   macsec_mka_sak_state_name(new_state), (unsigned) new_state,
                   (unsigned long) sak->key_number, sak->an,
                   (reason != NULL) ? reason : "no reason"));

    sak->lifecycle_state = new_state;
}

static void macsec_mka_sak_clear(macsec_mka_sak_t *sak)
{
    macsec_assert(sak != NULL);

    macsec_zeroize(sak, sizeof(*sak));
    sak->origin = MACSEC_MKA_SAK_ORIGIN_NONE;
    sak->lifecycle_state = MACSEC_MKA_SAK_STATE_NONE;
}

/* A retained SA is not evidence that the current live peer still uses it.
 * Keep installed keys and packet numbers; require a fresh SAK Use instead. */
static void macsec_mka_forget_peer_confirmation(macsec_mka_ctx_t *ctx)
{
    ctx->latest_sak.peer_lpn = 0u;
    ctx->old_sak.peer_lpn = 0u;
    ctx->latest_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->latest_sak.peer_tx_confirmed = MACSEC_FALSE;
    ctx->old_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->old_sak.peer_tx_confirmed = MACSEC_FALSE;
    ctx->pending_events &= ~(MACSEC_MKA_EVENT_SAK_CONFIRMED |
                             MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);

    if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED)
    {
        macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_ACTIVE,
                                 "peer confirmation expired; installed SAK retained");
    }
}

static int macsec_mka_move_latest_to_old(macsec_mka_ctx_t *ctx, const char *reason)
{
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_NOT_READY;
    }

    if (ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        MACSEC_ERROR(("MKA cannot start overlapping rekey: old key=%lu an=%u state=%u\n",
                      (unsigned long) ctx->old_sak.key_number, ctx->old_sak.an,
                      (unsigned) ctx->old_sak.lifecycle_state));
        return MACSEC_ERR_BUSY;
    }

    /*
     * Only a SAK that reached the data-plane needs an old-key overlap.
     * A candidate that was never installed can be securely superseded
     * without occupying old_sak.
     */
    if (!ctx->latest_sak.rx_installed && !ctx->latest_sak.tx_installed)
    {
        MACSEC_MEDIUM(("MKA uninstalled latest SAK superseded: key_number=%lu an=%u\n",
                       (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an));

        macsec_mka_sak_clear(&ctx->latest_sak);
        return MACSEC_ERR_OK;
    }

    ctx->old_sak = ctx->latest_sak;
    ctx->old_sak.peer_lpn = 0u;
    ctx->old_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->old_sak.peer_tx_confirmed = MACSEC_FALSE;

    macsec_mka_set_sak_state(ctx, &ctx->old_sak, MACSEC_MKA_SAK_STATE_RETIRING, reason);
    if (ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_RETIRING)
    {
        return MACSEC_ERR_STATE;
    }

    MACSEC_MEDIUM(("MKA latest SAK moved to old slot: key_number=%lu an=%u rx=%u tx=%u\n",
                   (unsigned long) ctx->old_sak.key_number, ctx->old_sak.an,
                   ctx->old_sak.rx_installed ? 1u : 0u, ctx->old_sak.tx_installed ? 1u : 0u));

    macsec_mka_sak_clear(&ctx->latest_sak);
    return MACSEC_ERR_OK;
}

static void macsec_mka_raise_events(macsec_mka_ctx_t *ctx, macsec_mka_event_flags_t events)
{
    macsec_assert(ctx != NULL);

    if (events == MACSEC_MKA_EVENT_NONE)
    {
        return;
    }

    ctx->pending_events |= events;

    MACSEC_INFO(("MKA events raised: requested=0x%08lX pending=0x%08lX\n", (unsigned long) events,
                 (unsigned long) ctx->pending_events));
}

static void macsec_mka_schedule_tx(macsec_mka_ctx_t *ctx, macsec_mka_tx_reason_flags_t reasons)
{
    macsec_assert(ctx != NULL);

    if (reasons == MACSEC_MKA_TX_REASON_NONE)
    {
        return;
    }

    ctx->tx_reasons |= reasons;

    MACSEC_INFO(("MKA TX scheduled: requested=0x%08lX pending=0x%08lX\n", (unsigned long) reasons,
                 (unsigned long) ctx->tx_reasons));
}

/* Parameter body length excludes its zero padding to a four-octet boundary. */
static size_t macsec_mka_padded_body_len(size_t body_len) { return (body_len + 3u) & ~(size_t) 3u; }

static void macsec_mka_build_sci(uint8_t sci[MACSEC_MKA_SCI_LEN], const uint8_t mac[6],
                                 uint16_t port_id)
{
    memcpy(&sci[0], mac, 6u);
    macsec_wr_be16(&sci[6], port_id);
}

static macsec_bool_t macsec_mka_local_wins_key_server(const macsec_mka_ctx_t *ctx,
                                                      const macsec_mka_basic_t *peer)
{
    if (ctx->key_server_priority != peer->key_server_priority)
    {
        return ctx->key_server_priority < peer->key_server_priority;
    }
    return macsec_compare(ctx->local_sci, peer->sci, MACSEC_MKA_SCI_LEN) < 0;
}

macsec_bool_t macsec_mka_is_eapol_mka(const uint8_t *frame, size_t frame_len)
{
    if ((frame == NULL) || (frame_len < 18u))
    {
        return MACSEC_FALSE;
    }

    if (macsec_rd_be16(&frame[12]) != MACSEC_MKA_ETHERTYPE_EAPOL)
    {
        return MACSEC_FALSE;
    }

    if (frame[15] != MACSEC_MKA_EAPOL_TYPE_MKA)
    {
        return MACSEC_FALSE;
    }

    return MACSEC_TRUE;
}

int macsec_mka_parse_basic(const uint8_t *frame, size_t frame_len, macsec_mka_basic_t *out)
{
    const uint8_t *p;
    uint16_t eth_type;
    uint16_t eapol_len;
    uint16_t body_len;
    size_t expected_len;
    size_t cak_name_len;
    size_t basic_end_offset;
    size_t icv_offset;

    macsec_assert(frame != NULL);
    macsec_assert(out != NULL);
    macsec_check(frame_len >= (14u + 4u + 4u + 28u + 16u), MACSEC_ERR_BUFFER);

    memset(out, 0, sizeof(*out));

    memcpy(out->dst_mac, &frame[0], 6u);
    memcpy(out->src_mac, &frame[6], 6u);

    eth_type = macsec_rd_be16(&frame[12]);
    macsec_check(eth_type == MACSEC_MKA_ETHERTYPE_EAPOL, MACSEC_ERR_PARAM);

    p = &frame[14];

    out->eapol_version = p[0];
    out->eapol_type = p[1];
    out->eapol_len = macsec_rd_be16(&p[2]);

    macsec_check(out->eapol_type == MACSEC_MKA_EAPOL_TYPE_MKA, MACSEC_ERR_UNSUPPORTED);

    eapol_len = out->eapol_len;
    expected_len = 14u + 4u + eapol_len;

    macsec_check(frame_len >= expected_len, MACSEC_ERR_BUFFER);
    macsec_check(eapol_len >= (4u + 28u + MACSEC_MKA_ICV_LEN), MACSEC_ERR_BUFFER);

    /*
     * Basic Parameter Set starts immediately after EAPOL header.
     */
    p = &frame[18];

    out->mka_version = p[0];
    out->key_server_priority = p[1];

    out->key_server = (p[2] & 0x80u) ? 1 : 0;
    out->macsec_desired = (p[2] & 0x40u) ? 1 : 0;
    out->macsec_capability = (uint8_t) ((p[2] >> 4u) & 0x03u);

    body_len = (uint16_t) (((uint16_t) (p[2] & 0x0Fu) << 8u) | p[3]);
    out->body_len = body_len;

    macsec_check(body_len >= 28u, MACSEC_ERR_BUFFER);

    /*
     * Basic parameter set total = 4 B header + body_len.
     * ICV follows at the end of the MKPDU.
     */
    basic_end_offset = 18u + 4u + macsec_mka_padded_body_len(body_len);
    icv_offset = 14u + 4u + eapol_len - MACSEC_MKA_ICV_LEN;

    macsec_check(basic_end_offset <= icv_offset, MACSEC_ERR_BUFFER);
    macsec_check((icv_offset + MACSEC_MKA_ICV_LEN) <= frame_len, MACSEC_ERR_BUFFER);

    p += 4u;

    memcpy(out->sci, p, MACSEC_MKA_SCI_LEN);
    p += MACSEC_MKA_SCI_LEN;

    memcpy(out->actor_mi, p, MACSEC_MKA_MI_LEN);
    p += MACSEC_MKA_MI_LEN;

    out->actor_mn = macsec_rd_be32(p);
    p += 4u;

    out->algorithm_agility = macsec_rd_be32(p);
    p += 4u;

    cak_name_len = body_len - 28u;
    macsec_check(cak_name_len <= MACSEC_MKA_CA_NAME_MAX_LEN, MACSEC_ERR_BUFFER);

    memcpy(out->cak_name, p, cak_name_len);
    out->cak_name_len = cak_name_len;

    memcpy(out->icv, &frame[icv_offset], MACSEC_MKA_ICV_LEN);

    MACSEC_INFO(("MKA Basic parsed: eapol_len=%u body_len=%u mn=%lu priority=%u key_server=%u "
                 "desired=%u cap=%u cak_name_len=%lu\n",
                 out->eapol_len, out->body_len, (unsigned long) out->actor_mn,
                 out->key_server_priority, out->key_server ? 1u : 0u, out->macsec_desired ? 1u : 0u,
                 out->macsec_capability, (unsigned long) out->cak_name_len));

    MACSEC_INFO_HEX(("MKA Basic src MAC", out->src_mac, 6));
    MACSEC_INFO_HEX(("MKA Basic SCI", out->sci, MACSEC_MKA_SCI_LEN));
    MACSEC_INFO_HEX(("MKA Basic actor MI", out->actor_mi, MACSEC_MKA_MI_LEN));
    MACSEC_INFO_HEX(("MKA Basic ICV", out->icv, MACSEC_MKA_ICV_LEN));

    return MACSEC_ERR_OK;
}

int macsec_mka_init(macsec_mka_ctx_t *ctx, const uint8_t *cak, size_t cak_len, const uint8_t *ckn,
                    size_t ckn_len, const uint8_t local_mac[6], uint16_t port_id,
                    uint8_t key_server_priority, uint32_t tx_interval_ms)
{
    int ret;

    macsec_assert(ctx != NULL);
    macsec_assert(local_mac != NULL);

    memset(ctx, 0, sizeof(*ctx));

    /*
     * These values are also produced by memset(), but keeping them explicit
     * documents the initial states and protects the code if enum values are
     * changed later.
     */
    ctx->state = MACSEC_MKA_STATE_INIT;
    macsec_mka_sak_clear(&ctx->latest_sak);
    macsec_mka_sak_clear(&ctx->old_sak);

    memcpy(ctx->local_mac, local_mac, MACSEC_MKA_SRC_LEN);

    macsec_mka_build_sci(ctx->local_sci, local_mac, port_id);

    macsec_random(ctx->local_mi, MACSEC_MKA_MI_LEN);

    ctx->local_mn = 1u;

    ctx->key_server_priority = key_server_priority;

    /*
     * A client-only build never advertises itself as Key Server. Other
     * builds provisionally advertise Key Server until authenticated election.
     */
    ctx->local_key_server = MACSEC_MKA_SERVER_SUPPORT ? MACSEC_TRUE : MACSEC_FALSE;

    ctx->macsec_desired = MACSEC_TRUE;
    ctx->macsec_capability = MACSEC_MKA_DEFAULT_CAPABILITY;

#if MACSEC_MKA_SERVER_SUPPORT
    ctx->key_server_next_key_number = 1u;
    ctx->key_server_next_an = 0u;
#endif

    ctx->tx_interval_ms =
        (tx_interval_ms != 0u) ? tx_interval_ms : MACSEC_MKA_DEFAULT_TX_INTERVAL_MS;

    MACSEC_MEDIUM(("MKA init: priority=%u tx_interval=%lu ms port=%u\n", ctx->key_server_priority,
                   (unsigned long) ctx->tx_interval_ms, (unsigned) port_id));

    MACSEC_MEDIUM_HEX(("MKA local MAC", ctx->local_mac, MACSEC_MKA_SRC_LEN));

    MACSEC_MEDIUM_HEX(("MKA local SCI", ctx->local_sci, MACSEC_MKA_SCI_LEN));

    MACSEC_MEDIUM_HEX(("MKA local MI", ctx->local_mi, MACSEC_MKA_MI_LEN));

    ret = macsec_mka_crypto_init(&ctx->crypto);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA crypto init failed ret=%d\n", ret));

        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_ERROR);

        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_ERROR, "crypto initialization failed");

        return ret;
    }

    ret = macsec_mka_crypto_set_psk(&ctx->crypto, cak, cak_len, ckn, ckn_len);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA set PSK failed ret=%d cak_len=%lu ckn_len=%lu\n", ret,
                      (unsigned long) cak_len, (unsigned long) ckn_len));

        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_ERROR);

        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_ERROR, "PSK configuration failed");

        return ret;
    }

    ret = macsec_mka_crypto_derive_ick_kek(&ctx->crypto);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA derive ICK/KEK failed ret=%d\n", ret));

        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_ERROR);

        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_ERROR, "ICK/KEK derivation failed");

        return ret;
    }

    MACSEC_SECRET_HEX(("MKA derived ICK", ctx->crypto.keys.ick, 16));

    MACSEC_SECRET_HEX(("MKA derived KEK", ctx->crypto.keys.kek, 16));

    ctx->verify_icv = MACSEC_TRUE;
    ctx->last_icv_valid = MACSEC_FALSE;

    macsec_mka_set_state(ctx, MACSEC_MKA_STATE_WAIT_PEER, "MKA initialization complete");

    /*
     * Initial transmission is scheduled only after crypto initialization,
     * PSK setup and key derivation have all succeeded.
     */
    macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_INITIAL);

    macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_INITIAL);

    MACSEC_MEDIUM(("MKA init done: state=%u events=0x%08lX tx_reasons=0x%08lX\n",
                   (unsigned) ctx->state, (unsigned long) ctx->pending_events,
                   (unsigned long) ctx->tx_reasons));

    return MACSEC_ERR_OK;
}

void macsec_mka_clear(macsec_mka_ctx_t *ctx)
{
    macsec_assert(ctx != NULL);

    MACSEC_MEDIUM(("MKA clear\n"));

    macsec_mka_crypto_clear(&ctx->crypto);
    macsec_zeroize(ctx, sizeof(*ctx));
}

macsec_mka_state_t macsec_mka_get_state(const macsec_mka_ctx_t *ctx)
{
    macsec_assert(ctx != NULL);

    return ctx->state;
}

macsec_mka_event_flags_t macsec_mka_take_events(macsec_mka_ctx_t *ctx)
{
    macsec_mka_event_flags_t events;

    macsec_assert(ctx != NULL);

    events = ctx->pending_events;
    ctx->pending_events = MACSEC_MKA_EVENT_NONE;

    MACSEC_INFO(("MKA events taken: events=0x%08lX\n", (unsigned long) events));

    return events;
}

int macsec_mka_take_sak_for_install(macsec_mka_ctx_t *ctx, macsec_mka_sak_t *sak)
{
    macsec_bool_t available;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(sak != NULL, MACSEC_ERR_PARAM);

    /*
     * The output must never contain stale key material when no SAK can
     * currently be returned.
     */
    memset(sak, 0, sizeof(*sak));

    if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_NOT_READY;
    }

    /*
     * Validate the stored SAK before exposing it to macsec.c.
     *
     * Invalid internal SAK data indicates an MKA state-machine error rather
     * than a caller parameter error.
     */
    if ((ctx->latest_sak.sak_len != 16u) && (ctx->latest_sak.sak_len != 32u))
    {
        return MACSEC_ERR_STATE;
    }

    if (ctx->latest_sak.an >= MACSEC_FRAME_MAX_SA)
    {
        return MACSEC_ERR_STATE;
    }

    if (ctx->latest_sak.key_number == 0u)
    {
        return MACSEC_ERR_STATE;
    }

#if !MACSEC_MKA_CLIENT_SUPPORT
    if (ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER)
    {
        return MACSEC_ERR_UNSUPPORTED;
    }
#endif
#if !MACSEC_MKA_SERVER_SUPPORT
    if (ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER)
    {
        return MACSEC_ERR_UNSUPPORTED;
    }
#endif

    available = MACSEC_FALSE;

    /*
     * A SAK received from the remote Key Server can be installed as soon
     * as it has been successfully authenticated and unwrapped.
     */
#if MACSEC_MKA_CLIENT_SUPPORT
    if ((ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER) &&
        (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CANDIDATE))
    {
        available = MACSEC_TRUE;
    }

#endif /* MACSEC_MKA_CLIENT_SUPPORT */

    /*
     * A locally generated Key Server SAK must first be distributed in a
     * successfully transmitted MKPDU.
     */
#if MACSEC_MKA_SERVER_SUPPORT
    if ((ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER) &&
        (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTED))
    {
        available = MACSEC_TRUE;
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

    /*
     * INSTALL_PENDING is intentionally returned again.
     *
     * This supports retry when RX or TX installation failed, or when the
     * corresponding installation confirmation could not be completed.
     */
    if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_INSTALL_PENDING)
    {
        if ((ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER) ||
            (ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER))
        {
            available = MACSEC_TRUE;
        }
    }

    if (!available)
    {
        return MACSEC_ERR_NOT_READY;
    }

    /*
     * A fully installed SAK should already be ACTIVE. Do not repeatedly
     * return it even if the lifecycle state was left inconsistent.
     */
    if (ctx->latest_sak.rx_installed && ctx->latest_sak.tx_installed)
    {
        return MACSEC_ERR_NOT_READY;
    }

    if ((ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE) &&
        ((ctx->latest_sak.an & 0x03u) == (ctx->old_sak.an & 0x03u)))
    {
        /* A restarted remote Key Server can reuse AN 0. The data-plane
         * must retire the previous SA before this fresh key is installed;
         * two different keys cannot occupy one receive AN simultaneously. */
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
        return MACSEC_ERR_NOT_READY;
    }

    /*
     * Move the SAK into the installation lifecycle only on its first
     * handoff. Retry calls keep the existing direction flags unchanged.
     */
    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_INSTALL_PENDING)
    {
        macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_INSTALL_PENDING,
                                 "SAK handed to MACsec data-plane");
    }

    /*
     * Copy the current state after the lifecycle transition so that the
     * caller receives INSTALL_PENDING together with the current RX/TX
     * installation flags.
     */
    *sak = ctx->latest_sak;

    return MACSEC_ERR_OK;
}

int macsec_mka_notify_sak_installed(macsec_mka_ctx_t *ctx, uint32_t key_number, uint8_t an,
                                    macsec_mka_install_directions_t installed_directions,
                                    uint32_t lowest_pn)
{
    uint32_t normalized_lowest_pn;

    macsec_assert(ctx != NULL);

    if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_NOT_READY;
    }

    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_INSTALL_PENDING)
    {
        return MACSEC_ERR_STATE;
    }

    if (ctx->latest_sak.key_number != key_number)
    {
        return MACSEC_ERR_PARAM;
    }

    if ((ctx->latest_sak.an & 0x03u) != (an & 0x03u))
    {
        return MACSEC_ERR_PARAM;
    }

    if ((installed_directions == MACSEC_MKA_INSTALL_NONE) ||
        ((installed_directions & (uint8_t) ~(MACSEC_MKA_INSTALL_RX | MACSEC_MKA_INSTALL_TX)) != 0u))
    {
        return MACSEC_ERR_PARAM;
    }

    normalized_lowest_pn = (lowest_pn != 0u) ? lowest_pn : 1u;

    if ((installed_directions & MACSEC_MKA_INSTALL_RX) != 0u)
    {
        ctx->latest_sak.rx_installed = MACSEC_TRUE;
    }

    if ((installed_directions & MACSEC_MKA_INSTALL_TX) != 0u)
    {
        ctx->latest_sak.tx_installed = MACSEC_TRUE;

        /*
         * frame_crypto has a single active TX SA. Installing the latest TX
         * SAK therefore means that the old SAK is no longer used for TX,
         * although it may remain installed for RX during the overlap.
         */
        if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING)
        {
            ctx->old_sak.tx_installed = MACSEC_FALSE;
        }
    }

    ctx->latest_sak.lowest_pn = normalized_lowest_pn;

    MACSEC_MEDIUM(("MKA SAK installation notified: key_number=%lu an=%u directions=0x%02X rx=%u "
                   "tx=%u lowest_pn=%lu\n",
                   (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                   installed_directions, ctx->latest_sak.rx_installed ? 1u : 0u,
                   ctx->latest_sak.tx_installed ? 1u : 0u, (unsigned long) normalized_lowest_pn));

    if (!ctx->latest_sak.rx_installed || !ctx->latest_sak.tx_installed)
    {
        return MACSEC_ERR_OK;
    }

    macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_ACTIVE,
                             "SAK installed for RX and TX");

    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE)
    {
        return MACSEC_ERR_STATE;
    }

    macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_ACTIVE | MACSEC_MKA_EVENT_TX_SAK_USE);

    /*
     * Peer confirmation may have arrived before local installation
     * completed. In that case complete the lifecycle now.
     */
    if (ctx->latest_sak.peer_rx_confirmed && ctx->latest_sak.peer_tx_confirmed)
    {
        macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_CONFIRMED,
                                 "locally installed SAK was already confirmed by peer");

        if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED)
        {
            return MACSEC_ERR_STATE;
        }

        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_CONFIRMED);

        if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING)
        {
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
        }
    }

    macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_SAK_USE);

    if (ctx->peer.valid && ctx->peer.live)
    {
        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_OPERATIONAL,
                             "active SAK installed in data-plane");

        if (ctx->state != MACSEC_MKA_STATE_OPERATIONAL)
        {
            return MACSEC_ERR_STATE;
        }
    }

    return MACSEC_ERR_OK;
}

int macsec_mka_notify_sak_retired(macsec_mka_ctx_t *ctx, uint32_t key_number, uint8_t an)
{
    macsec_assert(ctx != NULL);

    if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_NOT_READY;
    }

    if (ctx->old_sak.key_number != key_number)
    {
        MACSEC_ERROR(("MKA old SAK retirement rejected: key_number=%lu expected=%lu\n",
                      (unsigned long) key_number, (unsigned long) ctx->old_sak.key_number));
        return MACSEC_ERR_PARAM;
    }

    if ((ctx->old_sak.an & 0x03u) != (an & 0x03u))
    {
        MACSEC_ERROR(("MKA old SAK retirement rejected: AN=%u expected=%u\n", an & 0x03u,
                      ctx->old_sak.an & 0x03u));
        return MACSEC_ERR_PARAM;
    }

    if (ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_RETIRING)
    {
        return MACSEC_ERR_STATE;
    }

    MACSEC_MEDIUM(("MKA old SAK retired: key_number=%lu an=%u\n",
                   (unsigned long) ctx->old_sak.key_number, ctx->old_sak.an));

    macsec_mka_set_sak_state(ctx, &ctx->old_sak, MACSEC_MKA_SAK_STATE_NONE,
                             "retiring old SAK removed from data-plane");

    if (ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        return MACSEC_ERR_STATE;
    }

    macsec_mka_sak_clear(&ctx->old_sak);
    macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRED);

    return MACSEC_ERR_OK;
}

static macsec_bool_t macsec_mka_frame_contains_peer_entry(const uint8_t *frame, size_t frame_len,
                                                          const uint8_t mi[MACSEC_MKA_MI_LEN],
                                                          uint32_t *mn_out, uint8_t *list_type_out)
{
    uint16_t eapol_len;
    size_t pos;
    size_t end;

    if ((frame == NULL) || (mi == NULL) || (frame_len < 18u))
    {
        MACSEC_INFO(("MKA peer-list scan skipped: frame_len=%lu\n", (unsigned long) frame_len));
        return MACSEC_FALSE;
    }

    if (list_type_out != NULL)
    {
        *list_type_out = 0u;
    }

    eapol_len = macsec_rd_be16(&frame[16]);
    if (eapol_len < MACSEC_MKA_ICV_LEN)
    {
        MACSEC_ERROR(("MKA peer-list scan invalid EAPOL length=%u\n", eapol_len));

        return MACSEC_FALSE;
    }
    end = 14u + 4u + eapol_len - MACSEC_MKA_ICV_LEN;

    if (end > frame_len)
    {
        MACSEC_ERROR(("MKA peer-list scan invalid end=%lu frame_len=%lu\n", (unsigned long) end,
                      (unsigned long) frame_len));
        return MACSEC_FALSE;
    }

    pos = 18u;

    while ((pos + 4u) <= end)
    {
        uint8_t type;
        uint16_t body_len;
        size_t body_pos;
        size_t body_end;

        if (pos == 18u)
        {
            body_len = (uint16_t) (((uint16_t) (frame[pos + 2u] & 0x0Fu) << 8u) |
                                   (uint16_t) frame[pos + 3u]);

            if ((pos + 4u + macsec_mka_padded_body_len(body_len)) > end)
            {
                MACSEC_ERROR(("MKA Basic parameter overflow: body_len=%u end=%lu\n", body_len,
                              (unsigned long) end));
                return MACSEC_FALSE;
            }

            pos += 4u + macsec_mka_padded_body_len(body_len);
            continue;
        }

        type = frame[pos];
        body_len = (uint16_t) (((uint16_t) (frame[pos + 2u] & 0x0Fu) << 8u) | frame[pos + 3u]);

        body_pos = pos + 4u;
        body_end = body_pos + body_len;

        MACSEC_INFO(("MKA parameter set: type=%u body_len=%u pos=%lu body_end=%lu\n", type,
                     body_len, (unsigned long) pos, (unsigned long) body_end));

        if ((body_end > end) || ((body_pos + macsec_mka_padded_body_len(body_len)) > end))
        {
            MACSEC_ERROR(("MKA parameter set overflow: type=%u body_end=%lu end=%lu\n", type,
                          (unsigned long) body_end, (unsigned long) end));
            return MACSEC_FALSE;
        }

        if ((type == MACSEC_MKA_PARAM_LIVE_PEER_LIST) ||
            (type == MACSEC_MKA_PARAM_POTENTIAL_PEER_LIST))
        {
            while ((body_pos + 16u) <= body_end)
            {
                MACSEC_INFO_HEX(("MKA peer-list entry MI", &frame[body_pos], MACSEC_MKA_MI_LEN));

                if (macsec_compare(&frame[body_pos], mi, MACSEC_MKA_MI_LEN) == 0)
                {
                    uint32_t listed_mn;

                    listed_mn = macsec_rd_be32(&frame[body_pos + MACSEC_MKA_MI_LEN]);

                    if (mn_out != NULL)
                    {
                        *mn_out = listed_mn;
                    }

                    if (list_type_out != NULL)
                    {
                        *list_type_out = type;
                    }

                    MACSEC_MEDIUM(("MKA local MI found in peer list: type=%u listed_mn=%lu\n", type,
                                   (unsigned long) listed_mn));

                    return MACSEC_TRUE;
                }

                body_pos += 16u;
            }
        }

        pos = body_pos + macsec_mka_padded_body_len(body_len);
    }

    MACSEC_INFO(("MKA local MI not found in peer lists\n"));

    return MACSEC_FALSE;
}

static int macsec_mka_parse_distributed_sak(macsec_mka_ctx_t *ctx, const uint8_t *frame,
                                            size_t frame_len,
                                            const macsec_mka_basic_t *basic)
{
    uint16_t eapol_len;
    size_t pos;
    size_t end;

    macsec_assert(ctx != NULL);
    macsec_assert(frame != NULL);
    macsec_assert(basic != NULL);
#if !MACSEC_MKA_CLIENT_SUPPORT
    (void) basic;
#endif

    if (frame_len < 18u)
    {
        return MACSEC_ERR_NOT_READY;
    }

    eapol_len = macsec_rd_be16(&frame[16]);

    if (eapol_len < MACSEC_MKA_ICV_LEN)
    {
        return MACSEC_ERR_BUFFER;
    }

    end = 14u + 4u + eapol_len - MACSEC_MKA_ICV_LEN;

    if (end > frame_len)
    {
        return MACSEC_ERR_BUFFER;
    }

    pos = 18u;

    while ((pos + 4u) <= end)
    {
        uint8_t type;
        uint16_t body_len;
        size_t body_pos;
        size_t body_end;

        if (pos == 18u)
        {
            /*
             * Skip Basic Parameter Set.
             */
            body_len = (uint16_t) (((uint16_t) (frame[pos + 2u] & 0x0Fu) << 8u) |
                                   (uint16_t) frame[pos + 3u]);

            if ((pos + 4u + macsec_mka_padded_body_len(body_len)) > end)
            {
                return MACSEC_ERR_BUFFER;
            }

            pos += 4u + macsec_mka_padded_body_len(body_len);
            continue;
        }

        type = frame[pos];

        body_len =
            (uint16_t) (((uint16_t) (frame[pos + 2u] & 0x0Fu) << 8u) | (uint16_t) frame[pos + 3u]);

        body_pos = pos + 4u;
        body_end = body_pos + body_len;

        if ((body_end > end) || ((body_pos + macsec_mka_padded_body_len(body_len)) > end))
        {
            return MACSEC_ERR_BUFFER;
        }

        if (type == MACSEC_MKA_PARAM_DISTRIBUTED_SAK)
        {
#if MACSEC_MKA_CLIENT_SUPPORT
            uint8_t unwrapped_sak[32];
            uint8_t an;
            const uint8_t *wrapped_sak;
            size_t wrapped_sak_len;
            size_t sak_len;
            uint32_t key_number;
            const macsec_mka_sak_t *known;
            unsigned slot;
            int ret;

            /* Authentication alone does not make the sender Key Server. */
            if (!basic->key_server || macsec_mka_local_wins_key_server(ctx, basic))
            {
                return MACSEC_ERR_PARAM;
            }

            /*
             * Supported Distributed SAK body:
             *
             *   bytes 0..3 : Key Number
             *   bytes 4..  : AES-KW wrapped SAK
             *
             * A wrapped 128-bit SAK occupies 24 bytes.
             * A wrapped 256-bit SAK occupies 40 bytes.
             */
            if (body_len < (4u + 24u))
            {
                return MACSEC_ERR_BUFFER;
            }

            key_number = macsec_rd_be32(&frame[body_pos]);

            if (key_number == 0u)
            {
                MACSEC_ERROR(("MKA Distributed SAK invalid key number 0\n"));
                return MACSEC_ERR_BUFFER;
            }

            /*
             * Bits 7..6 of the second Parameter Set header byte contain
             * the Distributed Association Number.
             */
            an = (uint8_t) ((frame[pos + 1u] >> 6u) & 0x03u);

            wrapped_sak = &frame[body_pos + 4u];
            wrapped_sak_len = body_len - 4u;

            if ((wrapped_sak_len != 24u) && (wrapped_sak_len != 40u))
            {
                MACSEC_ERROR(("MKA Distributed SAK invalid wrapped length=%lu\n",
                              (unsigned long) wrapped_sak_len));

                return MACSEC_ERR_BUFFER;
            }

            MACSEC_INFO(("MKA Distributed SAK: key_number=%lu an=%u wrapped_len=%lu\n",
                         (unsigned long) key_number, an, (unsigned long) wrapped_sak_len));

            memset(unwrapped_sak, 0, sizeof(unwrapped_sak));
            sak_len = 0u;

            ret = macsec_mka_crypto_unwrap_sak(&ctx->crypto, wrapped_sak, wrapped_sak_len,
                                               unwrapped_sak, &sak_len, sizeof(unwrapped_sak));
            if (ret != MACSEC_ERR_OK)
            {
                MACSEC_ERROR(
                    ("MKA Distributed SAK unwrap failed ret=%d body_len=%u wrapped_len=%lu\n", ret,
                     body_len, (unsigned long) wrapped_sak_len));

                MACSEC_ERROR_HEX(("MKA wrapped SAK", wrapped_sak, (int) wrapped_sak_len));

                macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));

                return ret;
            }

            if ((sak_len != 16u) && (sak_len != 32u))
            {
                MACSEC_ERROR(("MKA Distributed SAK invalid unwrapped length=%lu\n",
                              (unsigned long) sak_len));

                macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));

                return MACSEC_ERR_BUFFER;
            }

            /* KI is MI + KN, not AN. Repeated distribution must preserve
             * counters. Reject a changed key under the same KI, or reuse
             * of retained key bytes under a new KI/AN: reinstalling those
             * bytes could reuse a GCM nonce. Check both retained slots. */
            for (slot = 0u; slot < 2u; ++slot)
            {
                macsec_bool_t same_ki;
                macsec_bool_t same_bytes;
                known = (slot == 0u) ? &ctx->latest_sak : &ctx->old_sak;
                if (known->lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
                {
                    continue;
                }
                same_ki = (known->key_number == key_number) &&
                          (macsec_compare(known->key_server_mi, basic->actor_mi,
                                          MACSEC_MKA_MI_LEN) == 0);
                same_bytes = (known->sak_len == sak_len) &&
                             (macsec_compare(known->sak, unwrapped_sak, sak_len) == 0);
                if (same_ki || same_bytes)
                {
                    macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));
                    if (same_ki && same_bytes && known->an == an)
                    {
                        return MACSEC_ERR_NOT_READY;
                    }
                    return MACSEC_ERR_REPLAY;
                }
            }

            if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
            {
                ret = macsec_mka_move_latest_to_old(ctx, "new Distributed SAK received");
                if (ret != MACSEC_ERR_OK)
                {
                    if (ret == MACSEC_ERR_BUSY)
                    {
                        /* A server can restart during an unfinished rekey.
                         * Free the oldest slot through the data-plane and
                         * accept the new SAK on its next distribution. */
                        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
                    }
                    macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));
                    return ret;
                }
            }

            macsec_mka_sak_clear(&ctx->latest_sak);

            memcpy(ctx->latest_sak.sak, unwrapped_sak, sak_len);

            ctx->latest_sak.sak_len = sak_len;
            ctx->latest_sak.an = an;
            ctx->latest_sak.key_number = key_number;
            memcpy(ctx->latest_sak.key_server_mi, basic->actor_mi, MACSEC_MKA_MI_LEN);
            ctx->latest_sak.origin = MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER;
            ctx->latest_sak.lowest_pn = 1u;
            ctx->latest_sak.rx_installed = MACSEC_FALSE;
            ctx->latest_sak.tx_installed = MACSEC_FALSE;
            ctx->latest_sak.peer_rx_confirmed = MACSEC_FALSE;
            ctx->latest_sak.peer_tx_confirmed = MACSEC_FALSE;
            macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_CANDIDATE,
                                     "remote Distributed SAK unwrapped");

            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_AVAILABLE);

            if ((ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING) &&
                (ctx->old_sak.an == an))
            {
                /* Service retirement before handing this key to the
                 * data-plane. The install guard also supports standalone
                 * MKA callers that have not consumed the event yet. */
                macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
            }

            MACSEC_MEDIUM(("MKA Distributed SAK new candidate: key_number=%lu an=%u sak_len=%lu\n",
                           (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                           (unsigned long) ctx->latest_sak.sak_len));

            MACSEC_SECRET_HEX(
                ("MKA unwrapped SAK", ctx->latest_sak.sak, (int) ctx->latest_sak.sak_len));

            macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));

            return MACSEC_ERR_OK;
#else
            /* A server-only build recognizes this parameter but cannot
             * accept a remotely distributed key. Never modify its SAs. */
            return MACSEC_ERR_UNSUPPORTED;
#endif
        }

        pos = body_pos + macsec_mka_padded_body_len(body_len);
    }

    return MACSEC_ERR_NOT_READY;
}

static int macsec_mka_parse_sak_use(macsec_mka_ctx_t *ctx, const uint8_t *frame, size_t frame_len)
{
    uint16_t eapol_len;
    size_t pos;
    size_t end;

    macsec_assert(ctx != NULL);
    macsec_assert(frame != NULL);

    if (frame_len < 18u)
    {
        return MACSEC_ERR_NOT_READY;
    }

    eapol_len = macsec_rd_be16(&frame[16]);

    if (eapol_len < MACSEC_MKA_ICV_LEN)
    {
        return MACSEC_ERR_BUFFER;
    }

    end = 14u + 4u + eapol_len - MACSEC_MKA_ICV_LEN;

    if (end > frame_len)
    {
        return MACSEC_ERR_BUFFER;
    }

    pos = 18u;

    while ((pos + 4u) <= end)
    {
        uint8_t type;
        uint8_t flags;
        uint16_t body_len;
        size_t body_pos;
        size_t body_end;

        if (pos == 18u)
        {
            body_len = (uint16_t) (((uint16_t) (frame[pos + 2u] & 0x0Fu) << 8u) |
                                   (uint16_t) frame[pos + 3u]);

            if ((pos + 4u + macsec_mka_padded_body_len(body_len)) > end)
            {
                return MACSEC_ERR_BUFFER;
            }

            pos += 4u + macsec_mka_padded_body_len(body_len);
            continue;
        }

        type = frame[pos];
        flags = frame[pos + 1u];
        body_len =
            (uint16_t) (((uint16_t) (frame[pos + 2u] & 0x0Fu) << 8u) | (uint16_t) frame[pos + 3u]);
        body_pos = pos + 4u;
        body_end = body_pos + body_len;

        if ((body_end > end) || ((body_pos + macsec_mka_padded_body_len(body_len)) > end))
        {
            return MACSEC_ERR_BUFFER;
        }

        if (type == MACSEC_MKA_PARAM_SAK_USE)
        {
            const uint8_t *key_server_mi;
            const uint8_t *expected_key_server_mi;
            uint32_t key_number;
            uint8_t an;
            macsec_bool_t latest_tx;
            macsec_bool_t latest_rx;
            macsec_bool_t confirmation_changed;
            unsigned slot;

            /*
             * Supported SAK Use body:
             *
             *   bytes  0..11 : Latest Key Server MI
             *   bytes 12..15 : Latest Key Number
             *   bytes 16..19 : Latest Lowest Acceptable PN
             *   bytes 20..31 : Old Key Server MI
             *   bytes 32..35 : Old Key Number
             *   bytes 36..39 : Old Lowest Acceptable PN
             */
            if (body_len < 40u)
            {
                return MACSEC_ERR_BUFFER;
            }

            /*
             * The peer can confirm latest_sak regardless of which participant
             * is Key Server. The expected Key Server MI follows the SAK
             * origin. Its MI is stored with the key, independently of
             * subsequent peer identity changes and elections.
             */
            if (((ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_DISTRIBUTED) &&
                 (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_INSTALL_PENDING) &&
                 (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE) &&
                 (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED)) ||
                (ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_NONE))
            {
                return MACSEC_ERR_NOT_READY;
            }

            if (!ctx->peer.valid || !ctx->peer.live)
            {
                return MACSEC_ERR_NOT_READY;
            }

#if MACSEC_MKA_SERVER_SUPPORT && MACSEC_MKA_CLIENT_SUPPORT
            if (ctx->local_key_server)
            {
                if (ctx->latest_sak.origin != MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER)
                {
                    return MACSEC_ERR_NOT_READY;
                }
                expected_key_server_mi = ctx->latest_sak.key_server_mi;
            }
            else
            {
                if (ctx->latest_sak.origin != MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER)
                {
                    return MACSEC_ERR_NOT_READY;
                }
                expected_key_server_mi = ctx->latest_sak.key_server_mi;
            }

#elif MACSEC_MKA_SERVER_SUPPORT
            if (!ctx->local_key_server ||
                ctx->latest_sak.origin != MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER)
            {
                return MACSEC_ERR_NOT_READY;
            }
            expected_key_server_mi = ctx->latest_sak.key_server_mi;
#else
            if (ctx->local_key_server ||
                ctx->latest_sak.origin != MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER)
            {
                return MACSEC_ERR_NOT_READY;
            }
            expected_key_server_mi = ctx->latest_sak.key_server_mi;
#endif

            /* A new Key Server must distribute a key of its own. It cannot
             * reopen the controlled port by confirming a retained key from
             * a previous server instance, even with that key's original KI. */
            if (!ctx->local_key_server &&
                macsec_compare(expected_key_server_mi, ctx->peer.mi, MACSEC_MKA_MI_LEN) != 0)
            {
                return MACSEC_ERR_NOT_READY;
            }

            /* Latest/Old describe the sender's slots. wpa_supplicant moves
             * its active key to Old after CP RETIRE. Match the full key
             * identity and AN in either slot, with that slot's RX/TX bits. */
            for (slot = 0u; slot < 2u; ++slot)
            {
                key_server_mi = &frame[body_pos + slot * 20u];
                key_number = macsec_rd_be32(key_server_mi + MACSEC_MKA_MI_LEN);
                an = (uint8_t) ((flags >> ((slot == 0u) ? 6u : 2u)) & 0x03u);
                if ((key_number == ctx->latest_sak.key_number) &&
                    (an == (ctx->latest_sak.an & 0x03u)) &&
                    (macsec_compare(key_server_mi, expected_key_server_mi,
                                    MACSEC_MKA_MI_LEN) == 0))
                {
                    break;
                }
            }

            if (slot == 2u)
            {
                MACSEC_INFO(("MKA RX SAK Use does not reference latest SAK\n"));
                return MACSEC_ERR_NOT_READY;
            }

            latest_tx = ((flags & ((slot == 0u) ? 0x20u : 0x02u)) != 0u)
                            ? MACSEC_TRUE : MACSEC_FALSE;
            latest_rx = ((flags & ((slot == 0u) ? 0x10u : 0x01u)) != 0u)
                            ? MACSEC_TRUE : MACSEC_FALSE;

#if MACSEC_MKA_SERVER_SUPPORT
            /* A peer can move the current key to Old after CP RETIRE.
             * Select LLPN when LRX is set, otherwise OLPN. The KI, AN,
             * TX/RX flags and PN must all belong to the same in-use slot.
             * Never initiate a rekey from an unauthenticated report. */
            if (ctx->local_key_server && ctx->last_icv_valid && latest_tx && latest_rx &&
                (slot == 0u || (flags & 0x10u) == 0u))
            {
                uint32_t lpn = macsec_rd_be32(key_server_mi + MACSEC_MKA_MI_LEN + 4u);

                /* The normal lifetime check retries after any outstanding
                 * retirement. A lower report cannot cancel a pending rekey. */
                if (lpn > ctx->latest_sak.peer_lpn)
                {
                    ctx->latest_sak.peer_lpn = lpn;
                }
            }
#endif

            MACSEC_INFO(("MKA RX SAK Use: slot=%u key_number=%lu an=%u tx=%u rx=%u\n",
                         slot, (unsigned long) key_number, an,
                         latest_tx ? 1u : 0u, latest_rx ? 1u : 0u));

            confirmation_changed = (ctx->latest_sak.peer_tx_confirmed != latest_tx) ||
                                   (ctx->latest_sak.peer_rx_confirmed != latest_rx);

            ctx->latest_sak.peer_tx_confirmed = latest_tx;
            ctx->latest_sak.peer_rx_confirmed = latest_rx;

            if (ctx->latest_sak.peer_rx_confirmed && ctx->latest_sak.peer_tx_confirmed)
            {
                if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_ACTIVE)
                {
                    macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_CONFIRMED,
                                             "current peer confirmed active SAK through SAK Use");

                    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED)
                    {
                        return MACSEC_ERR_STATE;
                    }

                    macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_CONFIRMED);

                    if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING)
                    {
                        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
                    }
                }

                if ((ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED) &&
                    ctx->latest_sak.rx_installed && ctx->latest_sak.tx_installed)
                {
                    macsec_mka_set_state(ctx, MACSEC_MKA_STATE_OPERATIONAL,
                                         "live peer confirmed installed SAK");
                }
            }
            else if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED)
            {
                macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_ACTIVE,
                                         "current peer no longer confirms active SAK");
            }

            if (confirmation_changed)
            {
                MACSEC_MEDIUM(("MKA peer SAK confirmation updated: key_number=%lu an=%u "
                               "peer_tx=%u peer_rx=%u lifecycle=%u\n",
                               (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                               ctx->latest_sak.peer_tx_confirmed ? 1u : 0u,
                               ctx->latest_sak.peer_rx_confirmed ? 1u : 0u,
                               (unsigned) ctx->latest_sak.lifecycle_state));
            }

            return MACSEC_ERR_OK;
        }

        pos = body_pos + macsec_mka_padded_body_len(body_len);
    }

    return MACSEC_ERR_NOT_READY;
}

#if MACSEC_MKA_SERVER_SUPPORT
static int macsec_mka_start_rekey(macsec_mka_ctx_t *ctx, const char *reason)
{
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(ctx->local_key_server, MACSEC_ERR_STATE);

    if (ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        /*
         * The bounded two-slot implementation permits only one rekey
         * overlap at a time.
         */
        return MACSEC_ERR_BUSY;
    }

    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        ret = macsec_mka_move_latest_to_old(ctx, reason);
        if (ret != MACSEC_ERR_OK)
        {
            return ret;
        }
    }

    /*
     * Peer identity can change before mutual peer-list recognition is
     * complete. The old key is separated immediately, but generation and
     * distribution of the replacement waits until the new peer is live.
     */
    if (ctx->peer.valid && ctx->peer.live)
    {
        ret = macsec_mka_key_server_ensure_sak(ctx);
        if (ret != MACSEC_ERR_OK)
        {
            return ret;
        }
    }

    macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_REKEY_REQUIRED);
    macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_REKEY | MACSEC_MKA_TX_REASON_PEER_CHANGE);

    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_DISTRIBUTE_SAK);
        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK);
    }

    MACSEC_MEDIUM(
        ("MKA rekey started: reason=%s latest_state=%u new_key=%lu new_an=%u "
         "old_key=%lu old_an=%u peer_live=%u\n",
         (reason != NULL) ? reason : "unspecified", (unsigned) ctx->latest_sak.lifecycle_state,
         (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
         (unsigned long) ctx->old_sak.key_number, ctx->old_sak.an, ctx->peer.live ? 1u : 0u));

    return MACSEC_ERR_OK;
}
#endif /* MACSEC_MKA_SERVER_SUPPORT */

int macsec_mka_request_rekey(macsec_mka_ctx_t *ctx)
{
#if MACSEC_MKA_SERVER_SUPPORT
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    if (!ctx->local_key_server || !ctx->peer.valid || !ctx->peer.live ||
        (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE &&
         ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED))
    {
        return MACSEC_ERR_NOT_READY;
    }
    return macsec_mka_start_rekey(ctx, "packet-number lifetime");
#else
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    return MACSEC_ERR_UNSUPPORTED;
#endif
}

int macsec_mka_input(macsec_mka_ctx_t *ctx, const uint8_t *frame, size_t frame_len, uint32_t now_ms)
{
    macsec_mka_basic_t basic;

    macsec_bool_t peer_identity_changed;
    macsec_bool_t peer_became_live;
    macsec_bool_t peer_became_not_live;
    macsec_bool_t key_server_changed;

    macsec_bool_t previous_peer_live;
    macsec_bool_t previous_local_key_server;
    macsec_bool_t elected_local_key_server;

    macsec_bool_t local_seen_by_peer;

    uint32_t listed_mn;
    uint8_t peer_list_type;
    int ret, distributed_sak_ret, sak_use_ret;

    macsec_assert(ctx != NULL);
    macsec_assert(frame != NULL);

    MACSEC_INFO(
        ("MKA RX frame len=%lu now=%lu\n", (unsigned long) frame_len, (unsigned long) now_ms));

    if (!macsec_mka_is_eapol_mka(frame, frame_len))
    {
        MACSEC_ERROR(("MKA RX unsupported/non-MKA frame len=%lu\n", (unsigned long) frame_len));

        return MACSEC_ERR_PARAM;
    }

    ret = macsec_mka_parse_basic(frame, frame_len, &basic);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA RX parse Basic failed ret=%d\n", ret));

        /*
         * A malformed received packet is not an unrecoverable participant
         * error. Persistent MKA state must remain unchanged.
         */
        return ret;
    }

    /*
     * Ignore frames originating from this participant.
     */
    if ((macsec_compare(basic.src_mac, ctx->local_mac, MACSEC_MKA_SRC_LEN) == 0) ||
        (macsec_compare(basic.sci, ctx->local_sci, MACSEC_MKA_SCI_LEN) == 0) ||
        (macsec_compare(basic.actor_mi, ctx->local_mi, MACSEC_MKA_MI_LEN) == 0))
    {
        MACSEC_INFO(("MKA RX ignored own frame\n"));
        return MACSEC_ERR_OK;
    }

    /*
     * Do not update persistent peer state until ICV verification succeeds.
     */
    ctx->last_icv_valid = MACSEC_FALSE;

    if (ctx->verify_icv)
    {
        ret = macsec_mka_verify_icv(ctx, frame, frame_len, &basic);
        if (ret != MACSEC_ERR_OK)
        {
            MACSEC_ERROR(("MKA RX ICV failed ret=%d\n", ret));

            MACSEC_ERROR_HEX(("MKA RX received ICV", basic.icv, MACSEC_MKA_ICV_LEN));

            /*
             * An unauthenticated frame must not modify peer state,
             * Key Server election or SAK state.
             */
            return ret;
        }

        ctx->last_icv_valid = MACSEC_TRUE;

        MACSEC_INFO(("MKA RX ICV OK\n"));
    }

    /* A sender must not reuse/regress its message number within one MI.
     * Authenticate first, then reject stale frames before Distributed SAK,
     * liveness or election can be changed. A new MI starts a new sequence. */
    if (basic.actor_mn == 0u ||
        (ctx->peer.mn != 0u &&
         macsec_compare(ctx->peer.mi, basic.actor_mi, MACSEC_MKA_MI_LEN) == 0 &&
         basic.actor_mn <= ctx->peer.mn))
    {
        return MACSEC_ERR_REPLAY;
    }

    elected_local_key_server = macsec_mka_local_wins_key_server(ctx, &basic);
#if !MACSEC_MKA_SERVER_SUPPORT || !MACSEC_MKA_CLIENT_SUPPORT
    if ((elected_local_key_server && !MACSEC_MKA_SERVER_SUPPORT) ||
        (!elected_local_key_server && !MACSEC_MKA_CLIENT_SUPPORT))
    {
        /* Authenticated configuration conflict, not an internal fatal error.
         * Revoke liveness and confirmations; retain SA counters for recovery.
         * In particular, do not advertise a second Key Server after losing. */
        ctx->local_key_server = MACSEC_FALSE;
        ctx->peer.valid = MACSEC_FALSE;
        ctx->peer.live = MACSEC_FALSE;
        ctx->peer.seen_in_peer_list = MACSEC_FALSE;
        /* Consume this authenticated MN for the retained peer identity.
         * An older compatible MKPDU must not reopen the controlled port. */
        if (macsec_compare(ctx->peer.mi, basic.actor_mi, MACSEC_MKA_MI_LEN) == 0)
        {
            ctx->peer.mn = basic.actor_mn;
        }
        macsec_mka_forget_peer_confirmation(ctx);
        ctx->pending_events &= ~(MACSEC_MKA_EVENT_SAK_AVAILABLE |
                                 MACSEC_MKA_EVENT_SAK_DISTRIBUTED |
                                 MACSEC_MKA_EVENT_SAK_ACTIVE);
        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_WAIT_PEER,
                             "elected MKA role is not compiled in");
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
        ctx->tx_reasons &= ~(MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK |
                             MACSEC_MKA_TX_REASON_REKEY);
        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
        return MACSEC_ERR_UNSUPPORTED;
    }
#endif

    /*
     * From this point the received MKPDU is authenticated and may update
     * persistent state.
     */
    ctx->last_basic = basic;
    ctx->last_rx_ms = now_ms;

    previous_peer_live = ctx->peer.live;
    previous_local_key_server = ctx->local_key_server;

    /*
     * actor_mn normally increases in every MKPDU and is deliberately not
     * treated as a peer identity change. Timeout retains the last identity
     * and MN: returning with the same MI/SCI/MAC is not a participant restart.
     */
    peer_identity_changed =
        (ctx->peer.mn == 0u) ||
        (macsec_compare(ctx->peer.mi, basic.actor_mi, MACSEC_MKA_MI_LEN) != 0) ||
        (macsec_compare(ctx->peer.sci, basic.sci, MACSEC_MKA_SCI_LEN) != 0) ||
        (macsec_compare(ctx->peer.mac, basic.src_mac, MACSEC_MKA_SRC_LEN) != 0);

    /*
     * Distributed SAK parsing is permitted only after successful ICV
     * verification.
     *
     * MACSEC_ERR_OK:
     *   a genuinely new SAK was received;
     *
     * MACSEC_ERR_NOT_READY:
     *   no Distributed SAK was present, or the SAK was already known.
     */
    distributed_sak_ret = macsec_mka_parse_distributed_sak(ctx, frame, frame_len, &basic);

    if ((distributed_sak_ret != MACSEC_ERR_OK) && (distributed_sak_ret != MACSEC_ERR_NOT_READY))
    {
        MACSEC_ERROR(("MKA RX Distributed SAK parse failed ret=%d\n", distributed_sak_ret));

        /*
         * A malformed or non-decryptable received SAK does not represent
         * an unrecoverable internal participant error.
         */
        return distributed_sak_ret;
    }

    if (peer_identity_changed)
    {
        macsec_mka_forget_peer_confirmation(ctx);
        if (ctx->peer.mn != 0u && !elected_local_key_server)
        {
            /* A replacement server must supply its own SAK even if it
             * appeared before the old peer timed out. Keep the retained
             * counters, but close the controlled port in the meantime. */
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
        }
    }

    listed_mn = 0u;
    peer_list_type = 0u;

    local_seen_by_peer = macsec_mka_frame_contains_peer_entry(frame, frame_len, ctx->local_mi,
                                                              &listed_mn, &peer_list_type);

    MACSEC_MEDIUM(("MKA peer update: identity_changed=%u local_seen_by_peer=%u list_type=%u "
                   "peer_mn=%lu new_sak=%u\n",
                   peer_identity_changed ? 1u : 0u, local_seen_by_peer ? 1u : 0u, peer_list_type,
                   (unsigned long) basic.actor_mn,
                   (distributed_sak_ret == MACSEC_ERR_OK) ? 1u : 0u));

    /*
     * Update authenticated peer identity and advertised capabilities.
     */
    memcpy(ctx->peer.mac, basic.src_mac, MACSEC_MKA_SRC_LEN);

    memcpy(ctx->peer.sci, basic.sci, MACSEC_MKA_SCI_LEN);

    memcpy(ctx->peer.mi, basic.actor_mi, MACSEC_MKA_MI_LEN);

    ctx->peer.mn = basic.actor_mn;

    ctx->peer.key_server_priority = basic.key_server_priority;

    ctx->peer.key_server = basic.key_server;

    ctx->peer.macsec_desired = basic.macsec_desired;

    ctx->peer.macsec_capability = basic.macsec_capability;

    ctx->peer.last_seen_ms = now_ms;
    ctx->peer.valid = MACSEC_TRUE;

    /*
     * Listing our MI in either the Potential or Live Peer List establishes
     * the authenticated live peer relationship. Requiring only the Live Peer
     * List would deadlock two newly initialized participants.
     *
     * Absence of our MI from one authenticated MKPDU does not by itself mean
     * that an already-live peer was lost. Actual peer loss is detected only
     * by the authenticated peer timeout in macsec_mka_tick().
     */
    if (local_seen_by_peer)
    {
        ctx->peer.seen_in_peer_list = MACSEC_TRUE;
        ctx->peer.live = MACSEC_TRUE;

        if (peer_identity_changed || (ctx->state != MACSEC_MKA_STATE_OPERATIONAL))
        {
            macsec_mka_set_state(ctx, MACSEC_MKA_STATE_PEER_LIVE,
                                 "local MI listed by authenticated peer");
        }

        MACSEC_MEDIUM(("MKA peer is LIVE: list_type=%u peer_mn=%lu listed_mn=%lu\n", peer_list_type,
                       (unsigned long) ctx->peer.mn, (unsigned long) listed_mn));
    }
    else if (peer_identity_changed || !previous_peer_live)
    {
        /*
         * A newly discovered or replacement participant normally sends its
         * first authenticated MKPDU before it has learned our MI. It is not
         * live yet, but this is not a PEER_LOST condition.
         */
        ctx->peer.seen_in_peer_list = MACSEC_FALSE;
        ctx->peer.live = MACSEC_FALSE;

        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_PEER_DISCOVERED,
                             "new authenticated peer does not list local MI");

        MACSEC_MEDIUM(("MKA peer discovered but local MI is not listed: "
                       "peer_mn=%lu identity_changed=%u\n",
                       (unsigned long) ctx->peer.mn, peer_identity_changed ? 1u : 0u));
    }
    else
    {
        /*
         * The same authenticated live peer omitted our MI from this
         * individual MKPDU. Retain the established live relationship until
         * the authenticated peer timeout expires.
         */
        ctx->peer.live = MACSEC_TRUE;

        MACSEC_MEDIUM(("MKA live peer omitted local MI in one MKPDU; "
                       "liveness retained until timeout: peer_mn=%lu\n",
                       (unsigned long) ctx->peer.mn));
    }

    peer_became_live = (!previous_peer_live && ctx->peer.live) ? MACSEC_TRUE : MACSEC_FALSE;

    /*
     * The old relationship can also be revoked above when our Key Server
     * is replaced. Do not confuse discovery of a new peer with loss of
     * liveness caused by missing peer-list recognition.
     */
    peer_became_not_live = (!peer_identity_changed && previous_peer_live && !ctx->peer.live)
                               ? MACSEC_TRUE
                               : MACSEC_FALSE;

    /*
     * Run Key Server election using the authenticated current peer data.
     */
    ctx->local_key_server = elected_local_key_server;

    key_server_changed =
        (previous_local_key_server != ctx->local_key_server) ? MACSEC_TRUE : MACSEC_FALSE;

    MACSEC_MEDIUM(("MKA key server election: local_priority=%u peer_priority=%u "
                   "local_key_server=%u changed=%u\n",
                   ctx->key_server_priority, ctx->peer.key_server_priority,
                   ctx->local_key_server ? 1u : 0u, key_server_changed ? 1u : 0u));

    /*
     * A replacement participant has a new MI and must never be provisioned
     * with the previous current SAK as though it were a new key. If the
     * local participant remains Key Server, begin a real rekey: move the
     * current SAK to the old slot and generate a fresh latest SAK.
     */
#if MACSEC_MKA_SERVER_SUPPORT
    if (peer_identity_changed && ctx->local_key_server &&
        (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE))
    {
        ret = macsec_mka_start_rekey(ctx, "authenticated peer identity changed");
        if ((ret != MACSEC_ERR_OK) && (ret != MACSEC_ERR_BUSY))
        {
            return ret;
        }
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

    /*
     * Process peer confirmation only after peer identity update and Key
     * Server election. This prevents confirmation belonging to an old peer
     * from surviving a participant restart.
     */
    sak_use_ret = macsec_mka_parse_sak_use(ctx, frame, frame_len);

    if ((sak_use_ret != MACSEC_ERR_OK) && (sak_use_ret != MACSEC_ERR_NOT_READY))
    {
        MACSEC_ERROR(("MKA RX SAK Use parse failed ret=%d\n", sak_use_ret));
        return sak_use_ret;
    }

    /*
     * Schedule immediate control traffic only for meaningful state
     * transitions. A normal actor_mn increment causes no immediate reply.
     */
    if (peer_identity_changed)
    {
        macsec_mka_raise_events(ctx,
                                MACSEC_MKA_EVENT_PEER_DISCOVERED | MACSEC_MKA_EVENT_TX_PEER_CHANGE);

        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
    }

    if (peer_became_live)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LIVE | MACSEC_MKA_EVENT_TX_PEER_CHANGE);

        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
    }

    if (peer_became_not_live)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST | MACSEC_MKA_EVENT_TX_PEER_CHANGE);

        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
    }

    if (key_server_changed)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_KEY_SERVER_CHANGED |
                                         MACSEC_MKA_EVENT_TX_KEY_SERVER_CHANGE);

        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_KEY_SERVER_CHANGE);
    }

    MACSEC_INFO(("MKA RX done: state=%u peer_valid=%u peer_live=%u peer_list_type=%u "
                 "events=0x%08lX tx_reasons=0x%08lX new_sak=%u\n",
                 (unsigned) ctx->state, ctx->peer.valid ? 1u : 0u, ctx->peer.live ? 1u : 0u,
                 peer_list_type, (unsigned long) ctx->pending_events,
                 (unsigned long) ctx->tx_reasons,
                 (distributed_sak_ret == MACSEC_ERR_OK) ? 1u : 0u));

    return MACSEC_ERR_OK;
}

int macsec_mka_tick(macsec_mka_ctx_t *ctx, uint32_t now_ms)
{
    uint32_t peer_timeout_ms;
    uint32_t peer_idle_ms;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    ctx->last_tick_ms = now_ms;

    MACSEC_INFO(("MKA tick: now=%lu last_tx=%lu interval=%lu tx_reasons=0x%08lX\n",
                 (unsigned long) now_ms, (unsigned long) ctx->last_tx_ms,
                 (unsigned long) ctx->tx_interval_ms, (unsigned long) ctx->tx_reasons));

    /*
     * Peer liveness is revoked only when no authenticated MKPDU has been
     * received for the complete peer timeout.
     *
     * Unsigned subtraction intentionally handles uint32_t timer wraparound.
     */
    if (ctx->peer.valid)
    {
        peer_timeout_ms = ctx->tx_interval_ms * MACSEC_MKA_PEER_TIMEOUT_MULTIPLIER;

        peer_idle_ms = (uint32_t) (now_ms - ctx->peer.last_seen_ms);

        if (peer_idle_ms >= peer_timeout_ms)
        {
            MACSEC_MEDIUM(("MKA peer timeout: idle=%lu timeout=%lu "
                           "peer_mn=%lu peer_live=%u\n",
                           (unsigned long) peer_idle_ms, (unsigned long) peer_timeout_ms,
                           (unsigned long) ctx->peer.mn, ctx->peer.live ? 1u : 0u));

            ctx->peer.valid = MACSEC_FALSE;
            ctx->peer.live = MACSEC_FALSE;
            ctx->peer.seen_in_peer_list = MACSEC_FALSE;

            macsec_mka_forget_peer_confirmation(ctx);

            macsec_mka_set_state(ctx, MACSEC_MKA_STATE_WAIT_PEER, "authenticated peer timeout");

            macsec_mka_raise_events(ctx,
                                    MACSEC_MKA_EVENT_PEER_LOST | MACSEC_MKA_EVENT_TX_PEER_CHANGE);

            macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
        }
    }

    /*
     * Do not schedule another periodic reason while an immediate or
     * previously scheduled transmission is already pending.
     *
     * Peer timeout processing must remain before this early return.
     */
    if (ctx->tx_reasons != MACSEC_MKA_TX_REASON_NONE)
    {
        return MACSEC_ERR_OK;
    }

    if (ctx->last_tx_ms == 0u)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_INITIAL);

        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_INITIAL);

        MACSEC_INFO(("MKA tick: first TX scheduled\n"));

        return MACSEC_ERR_OK;
    }

    if ((uint32_t) (now_ms - ctx->last_tx_ms) >= ctx->tx_interval_ms)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_PERIODIC);

        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PERIODIC);

        MACSEC_INFO(("MKA tick: periodic TX scheduled\n"));
    }

    return MACSEC_ERR_OK;
}

static void macsec_mka_write_peer_list(uint8_t **p, uint8_t type, const macsec_mka_peer_t *peer)
{
    uint16_t body_len = 16u;

    MACSEC_INFO(("MKA TX peer list: type=%u peer_mn=%lu live=%u\n", type, (unsigned long) peer->mn,
                 peer->live ? 1u : 0u));

    MACSEC_INFO_HEX(("MKA TX peer MI", peer->mi, MACSEC_MKA_MI_LEN));

    (*p)[0] = type;
    (*p)[1] = 0u;
    (*p)[2] = (uint8_t) ((body_len >> 8u) & 0x0Fu);
    (*p)[3] = (uint8_t) (body_len & 0xFFu);
    *p += 4u;

    memcpy(*p, peer->mi, MACSEC_MKA_MI_LEN);
    *p += MACSEC_MKA_MI_LEN;

    macsec_wr_be32(*p, peer->mn);
    *p += 4u;
}

/* A SAK Use slot contains a 16-byte KI followed by its own TX lower bound.
 * The first legal PN is 1, including before the first sample is available. */
static void macsec_mka_write_sak_slot(uint8_t **p, const macsec_mka_sak_t *sak)
{
    uint32_t lpn = 1u;

    if (sak != NULL)
    {
        memcpy(*p, sak->key_server_mi, MACSEC_MKA_MI_LEN);
        macsec_wr_be32(*p + MACSEC_MKA_MI_LEN, sak->key_number);
        if (sak->tx_lpn != 0u)
        {
            lpn = sak->tx_lpn;
        }
    }
    else
    {
        memset(*p, 0, MACSEC_MKA_MI_LEN + 4u);
    }
    *p += MACSEC_MKA_MI_LEN + 4u;
    macsec_wr_be32(*p, lpn);
    *p += 4u;
}

static void macsec_mka_write_sak_use(uint8_t **p, const macsec_mka_ctx_t *ctx)
{
    uint16_t body_len = 40u;
    uint8_t flags = 0u;
    const macsec_mka_sak_t *latest = NULL;
    const macsec_mka_sak_t *old = NULL;

    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        latest = &ctx->latest_sak;
        flags |= (uint8_t) ((ctx->latest_sak.an & 0x03u) << 6u);

        if (ctx->latest_sak.tx_installed)
        {
            flags |= 0x20u;
        }

        if (ctx->latest_sak.rx_installed)
        {
            flags |= 0x10u;
        }
    }

    if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING)
    {
        old = &ctx->old_sak;
        flags |= (uint8_t) ((ctx->old_sak.an & 0x03u) << 2u);

        if (ctx->old_sak.tx_installed)
        {
            flags |= 0x02u;
        }

        if (ctx->old_sak.rx_installed)
        {
            flags |= 0x01u;
        }
    }

    (*p)[0] = MACSEC_MKA_PARAM_SAK_USE;
    (*p)[1] = flags;
    (*p)[2] = (uint8_t) ((body_len >> 8u) & 0x0Fu);
    (*p)[3] = (uint8_t) (body_len & 0xFFu);
    *p += 4u;

    macsec_mka_write_sak_slot(p, latest);
    macsec_mka_write_sak_slot(p, old);
}

#if MACSEC_MKA_SERVER_SUPPORT
static int macsec_mka_key_server_select_an(const macsec_mka_ctx_t *ctx, uint8_t *an_out)
{
    uint8_t candidate;
    uint8_t i;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(an_out != NULL, MACSEC_ERR_PARAM);

    /*
     * Start with the next AN maintained by the local Key Server, but do not
     * reuse an AN that is still occupied by the retiring old SAK.
     *
     * The local next-AN counter cannot be used blindly because the currently
     * active SAK may have been received from a remote Key Server.
     */
    candidate = (uint8_t) (ctx->key_server_next_an & 0x03u);

    for (i = 0u; i < MACSEC_FRAME_MAX_SA; i++)
    {
        if ((ctx->old_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE) &&
            (candidate == (ctx->old_sak.an & 0x03u)))
        {
            candidate = (uint8_t) ((candidate + 1u) & 0x03u);
            continue;
        }

        /*
         * latest_sak should normally be empty while a new local SAK is being
         * generated. Keep this check as protection against an inconsistent
         * internal state.
         */
        if ((ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE) &&
            (candidate == (ctx->latest_sak.an & 0x03u)))
        {
            candidate = (uint8_t) ((candidate + 1u) & 0x03u);
            continue;
        }

        *an_out = candidate;
        return MACSEC_ERR_OK;
    }

    /*
     * All four AN values appear occupied. This should not occur with the
     * bounded latest_sak/old_sak model.
     */
    return MACSEC_ERR_BUSY;
}
#endif /* MACSEC_MKA_SERVER_SUPPORT */

#if MACSEC_MKA_SERVER_SUPPORT
static int macsec_mka_key_server_ensure_sak(macsec_mka_ctx_t *ctx)
{
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);

    /*
     * Only the elected local Key Server may generate a SAK.
     */
    macsec_check(ctx->local_key_server, MACSEC_ERR_STATE);

    /*
     * SAK generation requires a live peer.
     */
    macsec_check(ctx->peer.valid && ctx->peer.live, MACSEC_ERR_NOT_READY);

    /*
     * An existing SAK must not be generated again.
     */
    if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
        macsec_check(ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER,
                     MACSEC_ERR_STATE);

        return MACSEC_ERR_OK;
    }

    macsec_mka_sak_clear(&ctx->latest_sak);

    /*
     * The current implementation generates a 128-bit SAK.
     */
    macsec_random(ctx->latest_sak.sak, 16u);
    ctx->latest_sak.sak_len = 16u;

    ret = macsec_mka_key_server_select_an(ctx, &ctx->latest_sak.an);
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA Key Server cannot select free AN: "
                      "next_an=%u old_state=%u old_an=%u\n",
                      ctx->key_server_next_an & 0x03u, (unsigned) ctx->old_sak.lifecycle_state,
                      ctx->old_sak.an & 0x03u));

        macsec_mka_sak_clear(&ctx->latest_sak);
        return ret;
    }

    ctx->latest_sak.key_number = ctx->key_server_next_key_number;
    memcpy(ctx->latest_sak.key_server_mi, ctx->local_mi, MACSEC_MKA_MI_LEN);

    ctx->latest_sak.origin = MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER;

    ctx->latest_sak.lowest_pn = 1u;

    ctx->latest_sak.rx_installed = MACSEC_FALSE;
    ctx->latest_sak.tx_installed = MACSEC_FALSE;
    ctx->latest_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->latest_sak.peer_tx_confirmed = MACSEC_FALSE;

    macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_CANDIDATE,
                             "local Key Server generated SAK");

    macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING,
                             "SAK ready for distribution");

    MACSEC_MEDIUM(("MKA Key Server generated SAK: "
                   "an=%u key_number=%lu lifecycle=%u\n",
                   ctx->latest_sak.an, (unsigned long) ctx->latest_sak.key_number,
                   (unsigned) ctx->latest_sak.lifecycle_state));

    MACSEC_SECRET_HEX(("MKA generated SAK", ctx->latest_sak.sak, (int) ctx->latest_sak.sak_len));

    return MACSEC_ERR_OK;
}
#endif /* MACSEC_MKA_SERVER_SUPPORT */

#if MACSEC_MKA_SERVER_SUPPORT
static int macsec_mka_write_distributed_sak(uint8_t **p, macsec_mka_ctx_t *ctx)
{
    uint8_t wrapped_sak[40];
    size_t wrapped_sak_len;
    uint16_t body_len;
    int ret;

    macsec_check(p != NULL, MACSEC_ERR_PARAM);
    macsec_check(*p != NULL, MACSEC_ERR_PARAM);
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check((ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING) ||
                     (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTED) ||
                     (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_INSTALL_PENDING) ||
                     (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_ACTIVE) ||
                     (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED),
                 MACSEC_ERR_STATE);

    macsec_check(ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER,
                 MACSEC_ERR_STATE);

    wrapped_sak_len = 0u;

    ret = macsec_mka_crypto_wrap_sak(&ctx->crypto, ctx->latest_sak.sak, ctx->latest_sak.sak_len,
                                     wrapped_sak, &wrapped_sak_len, sizeof(wrapped_sak));
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA wrap SAK failed ret=%d\n", ret));
        return ret;
    }

    body_len = (uint16_t) (4u + wrapped_sak_len);

    (*p)[0] = MACSEC_MKA_PARAM_DISTRIBUTED_SAK;
    /*
     * Bits 7..6: Distributed AN.
     * Bits 5..4: Confidentiality Offset, currently zero.
     * Bits 3..0: reserved.
     */
    (*p)[1] = (uint8_t) ((ctx->latest_sak.an & 0x03u) << 6u);
    (*p)[2] = (uint8_t) ((body_len >> 8u) & 0x0Fu);
    (*p)[3] = (uint8_t) (body_len & 0xFFu);
    *p += 4u;

    macsec_wr_be32(*p, ctx->latest_sak.key_number);
    *p += 4u;

    memcpy(*p, wrapped_sak, wrapped_sak_len);
    *p += wrapped_sak_len;

    MACSEC_MEDIUM(("MKA TX Distributed SAK: an=%u key_number=%lu wrapped_len=%lu\n",
                   ctx->latest_sak.an, (unsigned long) ctx->latest_sak.key_number,
                   (unsigned long) wrapped_sak_len));

    macsec_zeroize(wrapped_sak, sizeof(wrapped_sak));

    return MACSEC_ERR_OK;
}
#endif /* MACSEC_MKA_SERVER_SUPPORT */

int macsec_mka_build_tx_frame(macsec_mka_ctx_t *ctx, uint8_t *frame, size_t *frame_len,
                              size_t frame_max_len, macsec_mka_tx_meta_t *meta)
{
    uint8_t *p;
    uint16_t body_len;
    uint16_t peer_list_param_len;
    uint16_t sak_use_param_len;
    uint16_t distributed_sak_param_len;
    uint16_t eapol_len;
    size_t total_len;
    size_t mic_len;
    uint8_t flags_len_hi;
    macsec_bool_t include_peer_list;
    macsec_bool_t include_distributed_sak;
    macsec_bool_t include_sak_use;
    int ret;

    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(frame != NULL, MACSEC_ERR_PARAM);
    macsec_check(frame_len != NULL, MACSEC_ERR_PARAM);
    macsec_check(meta != NULL, MACSEC_ERR_PARAM);
    macsec_check(ctx->crypto.keys.valid, MACSEC_ERR_STATE);

    *frame_len = 0u;
    memset(meta, 0, sizeof(*meta));
#if !MACSEC_MKA_SERVER_SUPPORT
    macsec_check(!ctx->local_key_server, MACSEC_ERR_UNSUPPORTED);
#endif

    /*
     * TX is scheduled whenever at least one reason is pending.
     */
    if (ctx->tx_reasons == MACSEC_MKA_TX_REASON_NONE)
    {
        return MACSEC_ERR_NOT_READY;
    }

    macsec_check(ctx->crypto.psk.ckn_len <= MACSEC_MKA_CA_NAME_MAX_LEN, MACSEC_ERR_BUFFER);

    /*
     * If the local participant is the elected Key Server and has a live
     * peer, ensure that a SAK exists before deciding which parameter sets
     * the frame must contain.
     *
     * SAK generation is persistent protocol state, but it does not commit
     * successful frame transmission.
     */
#if MACSEC_MKA_SERVER_SUPPORT
    if (ctx->local_key_server && ctx->peer.valid && ctx->peer.live)
    {
        ret = macsec_mka_key_server_ensure_sak(ctx);
        if (ret != MACSEC_ERR_OK)
        {
            return ret;
        }
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

    /*
     * macsec_mka_key_server_ensure_sak() may have added the
     * DISTRIBUTE_SAK reason, so capture reasons only after that call.
     */
    meta->message_number = ctx->local_mn;
    meta->reasons = ctx->tx_reasons;

    body_len = (uint16_t) (28u + ctx->crypto.psk.ckn_len);

    include_peer_list = ctx->peer.valid ? MACSEC_TRUE : MACSEC_FALSE;

    peer_list_param_len = include_peer_list ? (4u + 16u) : 0u;

    include_distributed_sak = MACSEC_FALSE;
    distributed_sak_param_len = 0u;

    /*
     * Include only the latest locally generated SAK. The old SAK is never
     * redistributed; it is represented only in the Old Key fields of SAK Use.
     */
#if MACSEC_MKA_SERVER_SUPPORT
    if (ctx->local_key_server && ctx->peer.valid && ctx->peer.live &&
        ((ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING) ||
         (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTED) ||
         (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_INSTALL_PENDING) ||
         (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_ACTIVE) ||
         (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED)) &&
        (ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER) &&
        ((ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING) ||
         !ctx->latest_sak.peer_rx_confirmed))
    {
        include_distributed_sak = MACSEC_TRUE;

        if (ctx->latest_sak.sak_len == 16u)
        {
            /*
             * 4 B parameter header
             * 4 B key number
             * 24 B AES-KW wrapped 128-bit SAK
             */
            distributed_sak_param_len = 4u + 4u + 24u;
        }
        else if (ctx->latest_sak.sak_len == 32u)
        {
            /*
             * 4 B parameter header
             * 4 B key number
             * 40 B AES-KW wrapped 256-bit SAK
             */
            distributed_sak_param_len = 4u + 4u + 40u;
        }
        else
        {
            return MACSEC_ERR_STATE;
        }

        meta->distributed_key_number = ctx->latest_sak.key_number;

        meta->distributed_an = ctx->latest_sak.an;
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

    include_sak_use = (((ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE) ||
                        (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING)) &&
                       ctx->peer.valid && ctx->peer.live)
                          ? MACSEC_TRUE
                          : MACSEC_FALSE;

    sak_use_param_len = include_sak_use ? (4u + 40u) : 0u;

    eapol_len = (uint16_t) (4u + macsec_mka_padded_body_len(body_len) + peer_list_param_len +
                            distributed_sak_param_len + sak_use_param_len + MACSEC_MKA_ICV_LEN);

    total_len = 14u + 4u + eapol_len;

    macsec_check(total_len <= frame_max_len, MACSEC_ERR_BUFFER);

    macsec_check(total_len <= MACSEC_MKA_MAX_FRAME_LEN, MACSEC_ERR_BUFFER);

    memset(frame, 0, total_len);

    /*
     * Ethernet header.
     */
    memcpy(&frame[0], macsec_mka_dst_mac, MACSEC_MKA_DST_LEN);

    memcpy(&frame[6], ctx->local_mac, MACSEC_MKA_SRC_LEN);

    macsec_wr_be16(&frame[12], MACSEC_MKA_ETHERTYPE_EAPOL);

    /*
     * EAPOL header.
     */
    p = &frame[14];

    p[0] = MACSEC_MKA_EAPOL_VERSION_2010;
    p[1] = MACSEC_MKA_EAPOL_TYPE_MKA;

    macsec_wr_be16(&p[2], eapol_len);

    /*
     * Basic Parameter Set.
     */
    p = &frame[18];

    p[0] = MACSEC_MKA_VERSION_ID;
    p[1] = ctx->key_server_priority;

    flags_len_hi = (uint8_t) ((body_len >> 8u) & 0x0Fu);

#if MACSEC_MKA_SERVER_SUPPORT
    if (ctx->local_key_server)
    {
        flags_len_hi |= 0x80u;
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

    if (ctx->macsec_desired)
    {
        flags_len_hi |= 0x40u;
    }

    flags_len_hi |= (uint8_t) ((ctx->macsec_capability & 0x03u) << 4u);

    p[2] = flags_len_hi;
    p[3] = (uint8_t) (body_len & 0xFFu);
    p += 4u;

    memcpy(p, ctx->local_sci, MACSEC_MKA_SCI_LEN);
    p += MACSEC_MKA_SCI_LEN;

    memcpy(p, ctx->local_mi, MACSEC_MKA_MI_LEN);
    p += MACSEC_MKA_MI_LEN;

    /*
     * The current MN is written into the frame but is not incremented
     * until transmission success is reported.
     */
    macsec_wr_be32(p, meta->message_number);
    p += 4u;

    macsec_wr_be32(p, MACSEC_MKA_ALGORITHM_AGILITY);
    p += 4u;

    memcpy(p, ctx->crypto.psk.ckn, ctx->crypto.psk.ckn_len);
    p += ctx->crypto.psk.ckn_len;
    /* The frame was zeroed above; skip Basic body alignment padding. */
    p += macsec_mka_padded_body_len(body_len) - body_len;

    if (include_peer_list)
    {
        macsec_mka_write_peer_list(&p,
                                   ctx->peer.live ? MACSEC_MKA_PARAM_LIVE_PEER_LIST
                                                  : MACSEC_MKA_PARAM_POTENTIAL_PEER_LIST,
                                   &ctx->peer);
    }

#if MACSEC_MKA_SERVER_SUPPORT
    if (include_distributed_sak)
    {
        ret = macsec_mka_write_distributed_sak(&p, ctx);

        if (ret != MACSEC_ERR_OK)
        {
            return ret;
        }
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

    if (include_sak_use)
    {
        macsec_mka_write_sak_use(&p, ctx);
    }

    mic_len = total_len - MACSEC_MKA_ICV_LEN;

    ret = macsec_mka_crypto_calc_mic(&ctx->crypto, frame, mic_len, &frame[mic_len]);

    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA TX ICV calculation failed ret=%d\n", ret));

        return ret;
    }

    meta->contains_peer_list = include_peer_list;

    meta->contains_distributed_sak = include_distributed_sak;

    meta->contains_sak_use = include_sak_use;

    *frame_len = total_len;

    MACSEC_MEDIUM(("MKA TX frame built: mn=%lu frame_len=%lu reasons=0x%08lX key_server=%u "
                   "peer_list=%u dist_sak=%u sak_use=%u\n",
                   (unsigned long) meta->message_number, (unsigned long) *frame_len,
                   (unsigned long) meta->reasons, ctx->local_key_server ? 1u : 0u,
                   meta->contains_peer_list ? 1u : 0u, meta->contains_distributed_sak ? 1u : 0u,
                   meta->contains_sak_use ? 1u : 0u));

    /*
     * Deliberately unchanged here:
     *
     *   ctx->local_mn
     *   ctx->last_tx_ms
     *   ctx->tx_reasons
     *   ctx->latest_sak.lifecycle_state
     */

    return MACSEC_ERR_OK;
}

int macsec_mka_notify_tx_success(macsec_mka_ctx_t *ctx, const macsec_mka_tx_meta_t *meta,
                                 uint32_t now_ms)
{
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    macsec_check(meta != NULL, MACSEC_ERR_PARAM);

    /*
     * The notification must refer to the current uncommitted MN.
     */
    if (meta->message_number != ctx->local_mn)
    {
        MACSEC_ERROR(("MKA TX success rejected: meta_mn=%lu current_mn=%lu\n",
                      (unsigned long) meta->message_number, (unsigned long) ctx->local_mn));

        return MACSEC_ERR_STATE;
    }

    if (meta->reasons == MACSEC_MKA_TX_REASON_NONE)
    {
        return MACSEC_ERR_PARAM;
    }

    /*
     * The successfully transmitted frame may acknowledge only reasons
     * that were actually pending when the frame was built.
     *
     * It is acceptable that some of these reasons are already absent if
     * the caller serializes TX operations through macsec.c. However, the
     * metadata must not contain unknown flag bits.
     */
    if ((meta->reasons &
         (uint32_t) ~(MACSEC_MKA_TX_REASON_INITIAL | MACSEC_MKA_TX_REASON_PERIODIC |
                      MACSEC_MKA_TX_REASON_PEER_CHANGE | MACSEC_MKA_TX_REASON_KEY_SERVER_CHANGE |
                      MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK | MACSEC_MKA_TX_REASON_SAK_USE |
                      MACSEC_MKA_TX_REASON_REKEY)) != 0u)
    {
        return MACSEC_ERR_PARAM;
    }

    /*
     * Commit transmission of a Distributed SAK.
     *
     * Successful local transmission does not confirm that the peer received
     * or installed the SAK. Peer confirmation is accepted only from an
     * authenticated SAK Use Parameter Set.
     */
#if MACSEC_MKA_SERVER_SUPPORT
    if (meta->contains_distributed_sak)
    {
        if (((ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING) &&
             (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_DISTRIBUTED) &&
             (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_INSTALL_PENDING) &&
             (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE) &&
             (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED)) ||
            (ctx->latest_sak.origin != MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER) ||
            (ctx->latest_sak.key_number != meta->distributed_key_number) ||
            (ctx->latest_sak.an != meta->distributed_an))
        {
            MACSEC_ERROR(("MKA TX success Distributed SAK mismatch: meta_key=%lu meta_an=%u "
                          "current_key=%lu current_an=%u state=%u\n",
                          (unsigned long) meta->distributed_key_number, meta->distributed_an,
                          (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                          (unsigned) ctx->latest_sak.lifecycle_state));

            return MACSEC_ERR_STATE;
        }

        /*
         * Only the first successful transmission advances the lifecycle and
         * reserves the next Key Number and AN. Later transmissions merely
         * repeat the same SAK until the current peer confirms it.
         */
        if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING)
        {
            macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_DISTRIBUTED,
                                     "Distributed SAK MKPDU transmitted successfully");

            if (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_DISTRIBUTED)
            {
                return MACSEC_ERR_STATE;
            }

            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_DISTRIBUTED |
                                             MACSEC_MKA_EVENT_SAK_AVAILABLE);

            ctx->key_server_next_key_number++;

            if (ctx->key_server_next_key_number == 0u)
            {
                ctx->key_server_next_key_number = 1u;
            }

            ctx->key_server_next_an = (uint8_t) ((ctx->latest_sak.an + 1u) & 0x03u);
        }
        else
        {
            MACSEC_MEDIUM(("MKA Distributed SAK retransmitted: key_number=%lu an=%u "
                           "lifecycle=%u peer_rx=%u peer_tx=%u\n",
                           (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                           (unsigned) ctx->latest_sak.lifecycle_state,
                           ctx->latest_sak.peer_rx_confirmed ? 1u : 0u,
                           ctx->latest_sak.peer_tx_confirmed ? 1u : 0u));
        }
    }

#endif /* MACSEC_MKA_SERVER_SUPPORT */

#if !MACSEC_MKA_SERVER_SUPPORT
    if (meta->contains_distributed_sak)
    {
        return MACSEC_ERR_UNSUPPORTED;
    }
#endif

    /*
     * Commit the transmitted message number only after successful TX.
     */
    ctx->local_mn++;

    if (ctx->local_mn == 0u)
    {
        /*
         * Actor MN zero is avoided by this implementation.
         */
        ctx->local_mn = 1u;
    }

    ctx->last_tx_ms = (now_ms != 0u) ? now_ms : 1u;

    /*
     * Clear only reasons represented by this frame. Reasons scheduled after
     * frame construction remain pending.
     */
    ctx->tx_reasons &= ~meta->reasons;

    MACSEC_MEDIUM(("MKA TX success: mn=%lu next_mn=%lu now=%lu sent_reasons=0x%08lX "
                   "remaining_reasons=0x%08lX dist_sak=%u\n",
                   (unsigned long) meta->message_number, (unsigned long) ctx->local_mn,
                   (unsigned long) ctx->last_tx_ms, (unsigned long) meta->reasons,
                   (unsigned long) ctx->tx_reasons, meta->contains_distributed_sak ? 1u : 0u));

    return MACSEC_ERR_OK;
}

void macsec_mka_notify_tx_failure(macsec_mka_ctx_t *ctx, const macsec_mka_tx_meta_t *meta)
{
    macsec_assert(ctx != NULL);
    macsec_assert(meta != NULL);

    /*
     * A failed transmission must not commit:
     *
     *   local_mn
     *   last_tx_ms
     *   SAK distribution
     *
     * Re-add the snapshot reasons in case additional code modified the
     * scheduler while the frame was awaiting transmission.
     */
    ctx->tx_reasons |= meta->reasons;

    MACSEC_MEDIUM(("MKA TX failure: mn=%lu reasons=0x%08lX pending_reasons=0x%08lX\n",
                   (unsigned long) meta->message_number, (unsigned long) meta->reasons,
                   (unsigned long) ctx->tx_reasons));
}

int macsec_mka_verify_icv(macsec_mka_ctx_t *ctx, const uint8_t *frame, size_t frame_len,
                          const macsec_mka_basic_t *basic)
{
    size_t mic_len;
    int ret;

    macsec_assert(ctx != NULL);
    macsec_assert(frame != NULL);
    macsec_assert(basic != NULL);
    macsec_check(ctx->crypto.keys.valid, MACSEC_ERR_STATE);

    /*
     * MKA ICV is calculated over:
     *
     *   DA || SA || EtherType || EAPOL header || MKPDU without ICV
     *
     * In other words, the input starts at the beginning of the Ethernet
     * frame and ends right before the 16-byte ICV field.
     *
     * The ICV field is not included and is not replaced by zero bytes.
     */
    mic_len = 14u + 4u + basic->eapol_len - MACSEC_MKA_ICV_LEN;

    MACSEC_INFO(("MKA verify ICV: frame_len=%lu mic_len=%lu eapol_len=%u\n",
                 (unsigned long) frame_len, (unsigned long) mic_len, basic->eapol_len));

    /*
     * The received frame must contain:
     *
     *   MIC input bytes + 16-byte ICV
     */
    macsec_check(frame_len >= (mic_len + MACSEC_MKA_ICV_LEN), MACSEC_ERR_BUFFER);

    macsec_check(mic_len <= sizeof(ctx->mic_work), MACSEC_ERR_BUFFER);

    memcpy(ctx->mic_work, frame, mic_len);

    MACSEC_INFO_HEX(("MKA MIC input", ctx->mic_work, (int) mic_len));
    MACSEC_INFO_HEX(("MKA RX ICV", basic->icv, MACSEC_MKA_ICV_LEN));

    /*
     * basic->icv was already extracted by macsec_mka_parse_basic().
     * macsec_mka_crypto_verify_mic() calculates AES-CMAC with ICK
     * and compares the result with the received ICV.
     */
    ret = macsec_mka_crypto_verify_mic(&ctx->crypto, ctx->mic_work, mic_len, basic->icv);

    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA verify ICV failed ret=%d\n", ret));
    }

    return ret;
}

void macsec_mka_print_basic(const macsec_mka_basic_t *basic)
{
    macsec_assert(basic != NULL);

    MACSEC_PRINT(("MKA Basic:\n"));
    MACSEC_PRINT(("  EAPOL version=%u type=%u len=%u\n", basic->eapol_version, basic->eapol_type,
                  basic->eapol_len));

    MACSEC_PRINT(("  MKA version=%u priority=%u key_server=%u desired=%u cap=%u body_len=%u\n",
                  basic->mka_version, basic->key_server_priority, basic->key_server,
                  basic->macsec_desired, basic->macsec_capability, basic->body_len));

    MACSEC_PRINT(("  MN=%u algorithm_agility=0x%08X CAKNameLen=%u\n", basic->actor_mn,
                  basic->algorithm_agility, (unsigned) basic->cak_name_len));

    MACSEC_PRINT_HEX(("Src MAC", basic->src_mac, 6));
    MACSEC_PRINT_HEX(("SCI", basic->sci, MACSEC_MKA_SCI_LEN));
    MACSEC_PRINT_HEX(("Actor MI", basic->actor_mi, MACSEC_MKA_MI_LEN));
    MACSEC_PRINT_HEX(("CAK Name", basic->cak_name, (int) basic->cak_name_len));
    MACSEC_PRINT_HEX(("ICV", basic->icv, MACSEC_MKA_ICV_LEN));
}
