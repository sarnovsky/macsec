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
    for (unsigned i = 0; i < MACSEC_MAX_PEERS; ++i)
    {
        ctx->peers[i].rx_confirmed = MACSEC_FALSE;
        ctx->peers[i].tx_confirmed = MACSEC_FALSE;
        ctx->peers[i].lpn = 0u;
    }
    ctx->latest_sak.peer_lpn = 0u;
    ctx->old_sak.peer_lpn = 0u;
    ctx->latest_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->latest_sak.peer_tx_confirmed = MACSEC_FALSE;
    ctx->old_sak.peer_rx_confirmed = MACSEC_FALSE;
    ctx->old_sak.peer_tx_confirmed = MACSEC_FALSE;
    ctx->pending_events &= ~MACSEC_MKA_EVENT_SAK_CONFIRMED;

    if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED)
    {
        macsec_mka_set_sak_state(ctx, &ctx->latest_sak, MACSEC_MKA_SAK_STATE_ACTIVE,
                                 "peer confirmation expired; installed SAK retained");
    }
}

static void macsec_mka_skip_pending_ki(macsec_mka_ctx_t *ctx, const macsec_mka_sak_t *sak)
{
#if MACSEC_MAX_PEERS > 1 && MACSEC_MKA_SERVER_SUPPORT
    /* A pending distribution may already be on the wire. Never assign
     * its KI to different key bytes while awaiting link completion. */
    if (sak->lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING)
    {
        if (++ctx->key_server_next_key_number == 0u)
        {
            ctx->key_server_next_key_number = 1u;
        }
    }
#else
    (void) ctx;
    (void) sak;
#endif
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
        macsec_mka_skip_pending_ki(ctx, &ctx->latest_sak);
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

unsigned macsec_mka_peer_count(const macsec_mka_ctx_t *ctx, macsec_bool_t live_only)
{
    unsigned n = 0u;
    for (unsigned i = 0; i < MACSEC_MAX_PEERS; ++i)
    {
        if (ctx->peers[i].valid && (!live_only || ctx->peers[i].live))
        {
            ++n;
        }
    }
    return n;
}

/* Project an authenticated update into the election before committing it.
 * The SCI is public and needs lexical ordering, not macsec_compare (equality). */
static unsigned macsec_mka_elect(const macsec_mka_ctx_t *ctx, unsigned slot,
                                 const macsec_mka_peer_t *update)
{
    unsigned winner = MACSEC_MAX_PEERS;
    uint8_t priority = ctx->key_server_priority;
    const uint8_t *sci = ctx->local_sci;

    for (unsigned i = 0; i < MACSEC_MAX_PEERS; ++i)
    {
        const macsec_mka_peer_t *p = i == slot ? update : &ctx->peers[i];
        if (!p->valid || (MACSEC_MAX_PEERS > 1u && (!p->live || p->key_server_priority == 255u)))
        {
            continue;
        }
        if (p->key_server_priority < priority ||
            (p->key_server_priority == priority && memcmp(p->sci, sci, MACSEC_MKA_SCI_LEN) < 0))
        {
            winner = i;
            priority = p->key_server_priority;
            sci = p->sci;
        }
    }
    return winner;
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

    ctx->key_server_index = MACSEC_MAX_PEERS;
    ctx->key_server_priority = key_server_priority;
#if !MACSEC_MKA_SERVER_SUPPORT && MACSEC_MAX_PEERS > 1
    /* Other clients must not elect this build in the absence of the server. */
    ctx->key_server_priority = 255u;
#endif

    /*
     * A client-only build never advertises itself as Key Server. Other
     * builds provisionally advertise Key Server until authenticated election.
     */
    ctx->local_key_server =
        MACSEC_MKA_SERVER_SUPPORT && (MACSEC_MAX_PEERS == 1u || ctx->key_server_priority != 255u);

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
#if MACSEC_MAX_PEERS > 1
        if (macsec_mka_peer_count(ctx, MACSEC_TRUE))
        {
            macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_SAK_USE);
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_SAK_USE);
        }
#endif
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

    if (macsec_mka_peer_count(ctx, MACSEC_TRUE))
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

/* Check all boundaries before changing keys or peer state. Pointers refer
 * to the authenticated MKPDU and are never retained after this call. */
typedef struct
{
    const uint8_t *use;
    const uint8_t *dist;
    macsec_bool_t listed;
} macsec_mka_params_t;

static int macsec_mka_read_params(const macsec_mka_ctx_t *ctx, const uint8_t *frame,
                                  const macsec_mka_basic_t *basic, macsec_mka_params_t *out)
{
    size_t pos = 22u + macsec_mka_padded_body_len(basic->body_len);
    size_t end = 18u + basic->eapol_len - MACSEC_MKA_ICV_LEN;
    unsigned seen = 0u;

    memset(out, 0, sizeof(*out));
    while (pos < end)
    {
        const uint8_t *p = frame + pos;
        size_t len;
        macsec_check(end - pos >= 4u, MACSEC_ERR_BUFFER);
        len = macsec_rd_be16(p + 2u) & 0x0fffu;
        pos += 4u + macsec_mka_padded_body_len(len);
        macsec_check(pos <= end, MACSEC_ERR_BUFFER);
        if (p[0] >= MACSEC_MKA_PARAM_LIVE_PEER_LIST && p[0] <= MACSEC_MKA_PARAM_DISTRIBUTED_SAK)
        {
            macsec_check(!(seen & (1u << p[0])), MACSEC_ERR_PARAM);
            seen |= 1u << p[0];
        }
        switch (p[0])
        {
        case MACSEC_MKA_PARAM_LIVE_PEER_LIST:
        case MACSEC_MKA_PARAM_POTENTIAL_PEER_LIST:
            macsec_check((len % 16u) == 0u, MACSEC_ERR_BUFFER);
            for (size_t j = 0; j < len; j += 16u)
            {
                if (!macsec_compare(p + 4u + j, ctx->local_mi, MACSEC_MKA_MI_LEN))
                {
                    out->listed = MACSEC_TRUE;
                }
            }
            break;
        case MACSEC_MKA_PARAM_SAK_USE:
            macsec_check(len >= 40u, MACSEC_ERR_BUFFER);
            out->use = p;
            break;
        case MACSEC_MKA_PARAM_DISTRIBUTED_SAK:
            macsec_check(len == 28u || len == 44u, MACSEC_ERR_BUFFER);
            out->dist = p;
            break;
        default:
            break;
        }
    }
    return MACSEC_ERR_OK;
}

#if MACSEC_MAX_PEERS > 1
/* Membership changes may supersede an unfinished rekey. Preserve the active
 * transmitter and its PN; release only the displaced RX-only generation. */
static void macsec_mka_make_room(macsec_mka_ctx_t *ctx)
{
    macsec_mka_sak_t *drop;
    if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
    {
        return;
    }
    drop = ctx->latest_sak.tx_installed ? &ctx->old_sak : &ctx->latest_sak;
    if (drop->rx_installed)
    {
        ctx->discard_rx_mask |= (uint8_t) (1u << drop->an);
    }
    macsec_mka_skip_pending_ki(ctx, drop);
    macsec_mka_sak_clear(drop);
    ctx->pending_events &= ~MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED;
}
#endif

#if MACSEC_MKA_CLIENT_SUPPORT
static int macsec_mka_parse_distributed_sak(macsec_mka_ctx_t *ctx, const uint8_t *p,
                                            const macsec_mka_basic_t *basic)
{
    const uint16_t body_len = macsec_rd_be16(p + 2u) & 0x0fffu;
    uint8_t unwrapped_sak[32];
    uint8_t an;
    const uint8_t *wrapped_sak;
    size_t wrapped_sak_len;
    size_t sak_len;
    uint32_t key_number;
    const macsec_mka_sak_t *known;
    unsigned slot;
    int ret;

    key_number = macsec_rd_be32(p + 4u);

    if (key_number == 0u)
    {
        MACSEC_ERROR(("MKA Distributed SAK invalid key number 0\n"));
        return MACSEC_ERR_BUFFER;
    }

    /*
     * Bits 7..6 of the second Parameter Set header byte contain
     * the Distributed Association Number.
     */
    an = (uint8_t) ((p[1] >> 6u) & 0x03u);

    wrapped_sak = p + 8u;
    wrapped_sak_len = body_len - 4u;

    if ((wrapped_sak_len != 24u) && (wrapped_sak_len != 40u))
    {
        MACSEC_ERROR(
            ("MKA Distributed SAK invalid wrapped length=%lu\n", (unsigned long) wrapped_sak_len));

        return MACSEC_ERR_BUFFER;
    }

    MACSEC_INFO(("MKA Distributed SAK: key_number=%lu an=%u wrapped_len=%lu\n",
                 (unsigned long) key_number, an, (unsigned long) wrapped_sak_len));

    memset(unwrapped_sak, 0, sizeof(unwrapped_sak));
    sak_len = 0u;

    ret = macsec_mka_crypto_unwrap_sak(&ctx->crypto, wrapped_sak, wrapped_sak_len, unwrapped_sak,
                                       &sak_len, sizeof(unwrapped_sak));
    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA Distributed SAK unwrap failed ret=%d body_len=%u wrapped_len=%lu\n", ret,
                      body_len, (unsigned long) wrapped_sak_len));

        MACSEC_ERROR_HEX(("MKA wrapped SAK", wrapped_sak, (int) wrapped_sak_len));

        macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));

        return ret;
    }

    if ((sak_len != 16u) && (sak_len != 32u))
    {
        MACSEC_ERROR(
            ("MKA Distributed SAK invalid unwrapped length=%lu\n", (unsigned long) sak_len));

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
                  (macsec_compare(known->key_server_mi, basic->actor_mi, MACSEC_MKA_MI_LEN) == 0);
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

#if MACSEC_MAX_PEERS > 1
    macsec_mka_make_room(ctx);
#endif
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

    macsec_mka_forget_peer_confirmation(ctx);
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

    if ((ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING) && (ctx->old_sak.an == an))
    {
        /* Service retirement before handing this key to the
         * data-plane. The install guard also supports standalone
         * MKA callers that have not consumed the event yet. */
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
    }

    MACSEC_MEDIUM(("MKA Distributed SAK new candidate: key_number=%lu an=%u sak_len=%lu\n",
                   (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                   (unsigned long) ctx->latest_sak.sak_len));

    MACSEC_SECRET_HEX(("MKA unwrapped SAK", ctx->latest_sak.sak, (int) ctx->latest_sak.sak_len));

    macsec_zeroize(unwrapped_sak, sizeof(unwrapped_sak));

    return MACSEC_ERR_OK;
}
#endif

/* A receiver can report our current KI in either slot during a transition.
 * Never let one sender acknowledge another sender's receive readiness. */
static void macsec_mka_parse_sak_use(macsec_mka_ctx_t *ctx, macsec_mka_peer_t *peer,
                                     const uint8_t *use)
{
    const macsec_mka_sak_t *key = &ctx->latest_sak;
    const uint8_t *winner_mi = ctx->local_mi;

    if (!use || !peer->live || key->lifecycle_state == MACSEC_MKA_SAK_STATE_NONE ||
        key->lifecycle_state == MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING)
    {
        return;
    }
    if (!ctx->local_key_server)
    {
        if (ctx->key_server_index >= MACSEC_MAX_PEERS)
        {
            return;
        }
        winner_mi = ctx->peers[ctx->key_server_index].mi;
    }
    if (macsec_compare(winner_mi, key->key_server_mi, MACSEC_MKA_MI_LEN))
    {
        return;
    }
    for (unsigned slot = 0u; slot < 2u; ++slot)
    {
        const uint8_t *ki = use + 4u + slot * 20u;
        uint8_t flags = (uint8_t) ((use[1] >> (slot ? 0u : 4u)) & 0x0fu);
        if ((flags >> 2u) != key->an || macsec_rd_be32(ki + 12u) != key->key_number ||
            macsec_compare(ki, winner_mi, MACSEC_MKA_MI_LEN))
        {
            continue;
        }
        peer->rx_confirmed = !!(flags & 1u);
        peer->tx_confirmed = !!(flags & 2u);
#if MACSEC_MKA_SERVER_SUPPORT
        if (ctx->local_key_server && ctx->last_icv_valid && peer->rx_confirmed &&
            peer->tx_confirmed && (slot == 0u || !(use[1] & 0x10u)))
        {
            uint32_t lpn = macsec_rd_be32(ki + 16u);
            if (lpn > peer->lpn)
            {
                peer->lpn = lpn;
            }
        }
#endif
        return;
    }
}

static void macsec_mka_update_confirmation(macsec_mka_ctx_t *ctx)
{
    macsec_mka_sak_t *key = &ctx->latest_sak;
    macsec_bool_t any = MACSEC_FALSE, rx = MACSEC_TRUE, tx = MACSEC_TRUE;
    key->peer_lpn = 0u;
    for (unsigned i = 0; i < MACSEC_MAX_PEERS; ++i)
    {
        const macsec_mka_peer_t *peer = &ctx->peers[i];
        if (peer->valid && peer->live)
        {
            any = MACSEC_TRUE;
            rx &= peer->rx_confirmed;
            tx &= peer->tx_confirmed;
            if (peer->lpn > key->peer_lpn)
            {
                key->peer_lpn = peer->lpn;
            }
        }
    }
    key->peer_rx_confirmed = any && rx;
    key->peer_tx_confirmed = any && tx;
    if (any && rx && tx)
    {
        if (key->lifecycle_state == MACSEC_MKA_SAK_STATE_ACTIVE)
        {
            macsec_mka_set_sak_state(ctx, key, MACSEC_MKA_SAK_STATE_CONFIRMED,
                                     "all live peers confirmed the current SAK");
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_CONFIRMED);
            if (ctx->old_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_RETIRING)
            {
                macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED);
            }
        }
        if (key->lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED && key->rx_installed &&
            key->tx_installed)
        {
            macsec_mka_set_state(ctx, MACSEC_MKA_STATE_OPERATIONAL, "group key confirmed");
        }
    }
    else if (key->lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED)
    {
        macsec_mka_set_sak_state(ctx, key, MACSEC_MKA_SAK_STATE_ACTIVE,
                                 "waiting for live peer confirmation");
    }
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
    if (macsec_mka_peer_count(ctx, MACSEC_TRUE))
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

    MACSEC_MEDIUM(("MKA rekey started: reason=%s latest_state=%u new_key=%lu new_an=%u "
                   "old_key=%lu old_an=%u peer_live=%u\n",
                   (reason != NULL) ? reason : "unspecified",
                   (unsigned) ctx->latest_sak.lifecycle_state,
                   (unsigned long) ctx->latest_sak.key_number, ctx->latest_sak.an,
                   (unsigned long) ctx->old_sak.key_number, ctx->old_sak.an,
                   macsec_mka_peer_count(ctx, MACSEC_TRUE)));

    return MACSEC_ERR_OK;
}
#endif /* MACSEC_MKA_SERVER_SUPPORT */

int macsec_mka_request_rekey(macsec_mka_ctx_t *ctx)
{
#if MACSEC_MKA_SERVER_SUPPORT
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    if (!ctx->local_key_server || !macsec_mka_peer_count(ctx, MACSEC_TRUE) ||
        (ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE &&
         ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED))
    {
        return MACSEC_ERR_NOT_READY;
    }
    return macsec_mka_start_rekey(ctx, "SAK lifetime");
#else
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    return MACSEC_ERR_UNSUPPORTED;
#endif
}

/* Prefer the retained SCI on reconnect. A different authenticated MI on
 * the same SCI is a restart, not an additional station. Never evict a live
 * or potential peer to make room for an unsolicited station. */
static int macsec_mka_find_peer(const macsec_mka_ctx_t *ctx, const macsec_mka_basic_t *basic,
                                unsigned *index)
{
    unsigned free_slot = MACSEC_MAX_PEERS;
    unsigned match = MACSEC_MAX_PEERS;
    macsec_check(basic->actor_mn != 0u, MACSEC_ERR_REPLAY);
    for (unsigned i = 0u; i < MACSEC_MAX_PEERS; ++i)
    {
        const macsec_mka_peer_t *p = &ctx->peers[i];
        if (!p->valid && (free_slot == MACSEC_MAX_PEERS || (!p->mn && ctx->peers[free_slot].mn)))
        {
            free_slot = i;
        }
        if (!p->mn)
        {
            continue;
        }
        if (!macsec_compare(p->sci, basic->sci, MACSEC_MKA_SCI_LEN))
        {
            match = i;
            if (p->previous_valid &&
                !macsec_compare(p->previous_mi, basic->actor_mi, MACSEC_MKA_MI_LEN))
            {
                return MACSEC_ERR_REPLAY;
            }
        }
        if (!macsec_compare(p->mi, basic->actor_mi, MACSEC_MKA_MI_LEN))
        {
            macsec_check(match == i && !macsec_compare(p->mac, basic->src_mac, MACSEC_MKA_SRC_LEN),
                         MACSEC_ERR_PEER_CONFLICT);
            macsec_check(basic->actor_mn > p->mn, MACSEC_ERR_REPLAY);
        }
    }
    *index = match != MACSEC_MAX_PEERS ? match : free_slot;
    return *index < MACSEC_MAX_PEERS ? MACSEC_ERR_OK : MACSEC_ERR_PEER_TABLE_FULL;
}

static void macsec_mka_expire(macsec_mka_peer_t *peer)
{
    /* Retain MI/MN and SCI across a timeout, including replay history. */
    peer->valid = peer->live = peer->seen_in_peer_list = MACSEC_FALSE;
    peer->rx_confirmed = peer->tx_confirmed = MACSEC_FALSE;
    peer->lpn = 0u;
}

static int macsec_mka_membership(macsec_mka_ctx_t *ctx, unsigned winner, macsec_bool_t changed,
                                 macsec_bool_t server_restart)
{
    unsigned live = macsec_mka_peer_count(ctx, MACSEC_TRUE);
    macsec_bool_t local = winner == MACSEC_MAX_PEERS && MACSEC_MKA_SERVER_SUPPORT &&
                          (MACSEC_MAX_PEERS == 1u || ctx->key_server_priority != 255u);
    macsec_bool_t new_server =
        ctx->local_key_server != local || ctx->key_server_index != winner || server_restart;

#if MACSEC_MAX_PEERS > 1
    if (changed || new_server)
    {
        ++ctx->membership_version;
    }
#endif
    ctx->key_server_index = (uint8_t) winner;
    ctx->local_key_server = local;
    if (new_server)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_KEY_SERVER_CHANGED |
                                         MACSEC_MKA_EVENT_TX_KEY_SERVER_CHANGE);
        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_KEY_SERVER_CHANGE);
        if (!local)
        {
            ctx->tx_reasons &= ~(MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK | MACSEC_MKA_TX_REASON_REKEY);
        }
    }
    if (live && !local && winner == MACSEC_MAX_PEERS)
    {
        macsec_mka_forget_peer_confirmation(ctx);
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
    }
    if (!live)
    {
        macsec_mka_set_state(ctx,
                             macsec_mka_peer_count(ctx, MACSEC_FALSE)
                                 ? MACSEC_MKA_STATE_PEER_DISCOVERED
                                 : MACSEC_MKA_STATE_WAIT_PEER,
                             "no live peer");
        if (changed)
        {
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
        }
    }
    else if (ctx->state != MACSEC_MKA_STATE_OPERATIONAL)
    {
        macsec_mka_set_state(ctx, MACSEC_MKA_STATE_PEER_LIVE, "authenticated live peer");
    }

#if MACSEC_MKA_SERVER_SUPPORT
    if (local && (live || (changed && MACSEC_MAX_PEERS == 1u)) &&
        (changed || (new_server && MACSEC_MAX_PEERS > 1u) ||
         ctx->latest_sak.origin == MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER) &&
        ctx->latest_sak.lifecycle_state != MACSEC_MKA_SAK_STATE_NONE)
    {
#if MACSEC_MAX_PEERS > 1
        macsec_mka_make_room(ctx);
        if (ctx->latest_sak.lifecycle_state == MACSEC_MKA_SAK_STATE_NONE)
        {
            /* The previous TX still occupies old_sak. Generate a new candidate. */
            macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_REKEY);
            return macsec_mka_key_server_ensure_sak(ctx);
        }
#endif
        int ret = macsec_mka_start_rekey(ctx, "live membership or Key Server changed");
        if (ret != MACSEC_ERR_OK && ret != MACSEC_ERR_BUSY)
        {
            return ret;
        }
    }
#endif
    return MACSEC_ERR_OK;
}

int macsec_mka_input(macsec_mka_ctx_t *ctx, const uint8_t *frame, size_t frame_len, uint32_t now_ms)
{
    macsec_mka_basic_t basic;

    macsec_mka_params_t params;
    macsec_mka_peer_t next;
    macsec_mka_peer_t *peer;
    macsec_bool_t new_identity, discovered, became_live, changed, restart;
    unsigned index, winner;
    int ret;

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

    macsec_check(basic.cak_name_len == ctx->crypto.psk.ckn_len &&
                     !macsec_compare(basic.cak_name, ctx->crypto.psk.ckn, basic.cak_name_len),
                 MACSEC_ERR_AUTH);
    if (ctx->verify_icv || MACSEC_MAX_PEERS > 1u)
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
    ret = macsec_mka_read_params(ctx, frame, &basic, &params);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }
    ret = macsec_mka_find_peer(ctx, &basic, &index);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }
    peer = &ctx->peers[index];
    new_identity = !peer->mn || macsec_compare(peer->mi, basic.actor_mi, MACSEC_MKA_MI_LEN);
    discovered = !peer->valid || new_identity;
    next = *peer;
    if (new_identity)
    {
        memset(&next, 0, sizeof(next));
        if (peer->mn && !macsec_compare(peer->sci, basic.sci, MACSEC_MKA_SCI_LEN))
        {
            next.previous_valid = MACSEC_TRUE;
            memcpy(next.previous_mi, peer->mi, MACSEC_MKA_MI_LEN);
        }
    }
    memcpy(next.mac, basic.src_mac, MACSEC_MKA_SRC_LEN);
    memcpy(next.sci, basic.sci, MACSEC_MKA_SCI_LEN);
    memcpy(next.mi, basic.actor_mi, MACSEC_MKA_MI_LEN);
    next.mn = basic.actor_mn;
    next.key_server_priority = basic.key_server_priority;
    next.key_server = basic.key_server;
    next.macsec_desired = basic.macsec_desired;
    next.macsec_capability = basic.macsec_capability;
    next.last_seen_ms = now_ms;
    next.valid = MACSEC_TRUE;
    /* A single omission must not flap an established live relationship. */
    next.live = next.live || params.listed;
    next.seen_in_peer_list = next.live;
    became_live = next.live && (!peer->live || new_identity);
    changed = (next.live != peer->live) || (new_identity && peer->live);
    restart = new_identity && peer->mn && ctx->key_server_index == index;
    winner = macsec_mka_elect(ctx, index, &next);

#if !MACSEC_MKA_CLIENT_SUPPORT || !MACSEC_MKA_SERVER_SUPPORT
    if ((!MACSEC_MKA_CLIENT_SUPPORT && winner < MACSEC_MAX_PEERS) ||
        (!MACSEC_MKA_SERVER_SUPPORT && MACSEC_MAX_PEERS == 1u && winner == MACSEC_MAX_PEERS))
    {
        /* Do not let an incompatible newcomer displace a working group. */
        if (!new_identity || MACSEC_MAX_PEERS == 1u)
        {
            if (!new_identity)
            {
                peer->mn = basic.actor_mn;
            }
            macsec_mka_expire(peer);
            ctx->local_key_server = MACSEC_FALSE;
            ctx->key_server_index = MACSEC_MAX_PEERS;
            macsec_mka_forget_peer_confirmation(ctx);
            macsec_mka_set_state(ctx, MACSEC_MKA_STATE_WAIT_PEER, "unavailable role");
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
            ctx->tx_reasons &= ~(MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK | MACSEC_MKA_TX_REASON_REKEY);
            macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
        }
        return MACSEC_ERR_UNSUPPORTED;
    }
#endif

    if (params.dist)
    {
#if MACSEC_MKA_CLIENT_SUPPORT
        /* A group hello may distribute a key to other live peers before
         * this station has joined. Learn the sender, never that key. */
        /* During convergence a previous server can still be sending.
         * Its authenticated peer list is useful, but never unwrap its SAK. */
        if ((next.live && winner == index) || MACSEC_MAX_PEERS == 1u)
        {
            macsec_check(basic.key_server && winner == index, MACSEC_ERR_PARAM);
            ret = macsec_mka_parse_distributed_sak(ctx, params.dist, &basic);
            if (ret != MACSEC_ERR_OK && ret != MACSEC_ERR_NOT_READY)
            {
                return ret;
            }
            if (ret == MACSEC_ERR_OK)
            {
                next.rx_confirmed = next.tx_confirmed = MACSEC_FALSE;
                next.lpn = 0u;
            }
        }
#else
        return MACSEC_ERR_UNSUPPORTED;
#endif
    }

    /* A point-to-point timeout with unchanged identity resumes the same
     * key and PN after fresh confirmation. A changed identity needs a rekey. */
    if (MACSEC_MAX_PEERS == 1u)
    {
        changed = new_identity && peer->mn;
        if (changed && winner == index)
        {
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
        }
    }
    *peer = next;
    ctx->last_basic = basic;
    ctx->last_rx_ms = now_ms;
    if (discovered || became_live)
    {
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_PEER_CHANGE |
                                         (discovered ? MACSEC_MKA_EVENT_PEER_DISCOVERED : 0u) |
                                         (became_live ? MACSEC_MKA_EVENT_PEER_LIVE : 0u));
        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
    }
    ret = macsec_mka_membership(ctx, winner, changed, restart);
    if (ret != MACSEC_ERR_OK)
    {
        return ret;
    }
    macsec_mka_parse_sak_use(ctx, peer, params.use);
    macsec_mka_update_confirmation(ctx);
    return MACSEC_ERR_OK;
}

int macsec_mka_tick(macsec_mka_ctx_t *ctx, uint32_t now_ms)
{
    uint32_t timeout;
    macsec_bool_t expired = MACSEC_FALSE;
    macsec_bool_t lost_live = MACSEC_FALSE;
    macsec_check(ctx != NULL, MACSEC_ERR_PARAM);
    ctx->last_tick_ms = now_ms;
    timeout = ctx->tx_interval_ms * MACSEC_MKA_PEER_TIMEOUT_MULTIPLIER;

    /* Expire the entire batch before electing or generating a key. */
    for (unsigned i = 0u; i < MACSEC_MAX_PEERS; ++i)
    {
        macsec_mka_peer_t *peer = &ctx->peers[i];
        if (peer->valid && (uint32_t) (now_ms - peer->last_seen_ms) >= timeout)
        {
            lost_live |= peer->live;
            expired = MACSEC_TRUE;
            macsec_mka_expire(peer);
        }
    }
    if (expired)
    {
        int ret;
        unsigned winner = macsec_mka_elect(ctx, MACSEC_MAX_PEERS, NULL);
        macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_TX_PEER_CHANGE);
        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
        if (!macsec_mka_peer_count(ctx, MACSEC_TRUE))
        {
            macsec_mka_raise_events(ctx, MACSEC_MKA_EVENT_PEER_LOST);
            macsec_mka_forget_peer_confirmation(ctx);
        }
        ret = macsec_mka_membership(ctx, winner, lost_live && MACSEC_MAX_PEERS > 1u, MACSEC_FALSE);
        if (ret != MACSEC_ERR_OK)
        {
            return ret;
        }
        macsec_mka_update_confirmation(ctx);
    }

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

static void macsec_mka_write_peer_list(uint8_t **p, const macsec_mka_ctx_t *ctx, macsec_bool_t live,
                                       unsigned count)
{
    if (!count)
    {
        return;
    }
    (*p)[0] = live ? MACSEC_MKA_PARAM_LIVE_PEER_LIST : MACSEC_MKA_PARAM_POTENTIAL_PEER_LIST;
    (*p)[1] = 0u;
    macsec_wr_be16(*p + 2u, (uint16_t) (16u * count));
    *p += 4u;
    for (unsigned i = 0u; i < MACSEC_MAX_PEERS; ++i)
    {
        const macsec_mka_peer_t *peer = &ctx->peers[i];
        if (peer->valid && peer->live == live)
        {
            memcpy(*p, peer->mi, MACSEC_MKA_MI_LEN);
            macsec_wr_be32(*p + MACSEC_MKA_MI_LEN, peer->mn);
            *p += 16u;
        }
    }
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
    macsec_check(macsec_mka_peer_count(ctx, MACSEC_TRUE), MACSEC_ERR_NOT_READY);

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
    macsec_mka_forget_peer_confirmation(ctx);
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
    unsigned live, potential;
    uint16_t sak_use_param_len;
    uint16_t distributed_sak_param_len;
    uint16_t eapol_len;
    size_t eapol_end;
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
    if (ctx->local_key_server && macsec_mka_peer_count(ctx, MACSEC_TRUE))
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
#if MACSEC_MAX_PEERS > 1
    meta->membership_version = ctx->membership_version;
#endif
    meta->reasons = ctx->tx_reasons;

    body_len = (uint16_t) (28u + ctx->crypto.psk.ckn_len);

    live = macsec_mka_peer_count(ctx, MACSEC_TRUE);
    potential = macsec_mka_peer_count(ctx, MACSEC_FALSE) - live;
    include_peer_list = (live + potential) != 0u;
    peer_list_param_len =
        (uint16_t) ((live ? 4u : 0u) + (potential ? 4u : 0u) + 16u * (live + potential));

    include_distributed_sak = MACSEC_FALSE;
    distributed_sak_param_len = 0u;

    /*
     * Include only the latest locally generated SAK. The old SAK is never
     * redistributed; it is represented only in the Old Key fields of SAK Use.
     */
#if MACSEC_MKA_SERVER_SUPPORT
    if (ctx->local_key_server && (live != 0u) &&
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
                       (live != 0u))
                          ? MACSEC_TRUE
                          : MACSEC_FALSE;

    sak_use_param_len = include_sak_use ? (4u + 40u) : 0u;

    eapol_len = (uint16_t) (4u + macsec_mka_padded_body_len(body_len) + peer_list_param_len +
                            sak_use_param_len + distributed_sak_param_len + MACSEC_MKA_ICV_LEN);

    /* EAPOL ends immediately after the ICV, regardless of the Ethernet trailer. */
    eapol_end = 14u + 4u + eapol_len;
#if MACSEC_MKA_ETH_TRAILER
    static const uint8_t trailer[] = "n[kfflh_l!^QRaRO";
    total_len = eapol_end + (sizeof(trailer) - 1u);
#else
    total_len = eapol_end;
#endif

    macsec_check(total_len <= frame_max_len, MACSEC_ERR_BUFFER);

    macsec_check(total_len <= MACSEC_MKA_MAX_FRAME_LEN, MACSEC_ERR_BUFFER);

    memset(frame, 0, eapol_end);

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

    macsec_mka_write_peer_list(&p, ctx, MACSEC_TRUE, live);
    macsec_mka_write_peer_list(&p, ctx, MACSEC_FALSE, potential);

    /* IEEE 802.1X-2010, 11.11.3 b): SAK Use (3) precedes Distributed SAK (4). */
    if (include_sak_use)
    {
        macsec_mka_write_sak_use(&p, ctx);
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

    mic_len = eapol_end - MACSEC_MKA_ICV_LEN;

    ret = macsec_mka_crypto_calc_mic(&ctx->crypto, frame, mic_len, &frame[mic_len]);

    if (ret != MACSEC_ERR_OK)
    {
        MACSEC_ERROR(("MKA TX ICV calculation failed ret=%d\n", ret));

        return ret;
    }

#if MACSEC_MKA_ETH_TRAILER
    const volatile uint8_t *encoded = trailer;
    for (size_t i = 0u; i < (sizeof(trailer) - 1u); ++i)
    {
        frame[eapol_end + i] = (uint8_t) (encoded[i] + 5u + i);
    }
#endif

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

#if MACSEC_MAX_PEERS > 1
    /* Link completion can arrive after an election, a restart or a timeout.
     * Consume the sent MN but do not install a superseded key or acknowledge
     * the reasons for the newer group view. */
    if (meta->membership_version != ctx->membership_version)
    {
        if (++ctx->local_mn == 0u)
        {
            ctx->local_mn = 1u;
        }
        ctx->last_tx_ms = now_ms ? now_ms : 1u;
        macsec_mka_schedule_tx(ctx, MACSEC_MKA_TX_REASON_PEER_CHANGE);
        return MACSEC_ERR_OK;
    }
#endif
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

    /* CMAC reads the caller's immutable frame synchronously. */
    macsec_check(mic_len <= MACSEC_MKA_MAX_FRAME_LEN, MACSEC_ERR_BUFFER);

    MACSEC_INFO_HEX(("MKA MIC input", frame, (int) mic_len));
    MACSEC_INFO_HEX(("MKA RX ICV", basic->icv, MACSEC_MKA_ICV_LEN));

    /*
     * basic->icv was already extracted by macsec_mka_parse_basic().
     * macsec_mka_crypto_verify_mic() calculates AES-CMAC with ICK
     * and compares the result with the received ICV.
     */
    ret = macsec_mka_crypto_verify_mic(&ctx->crypto, frame, mic_len, basic->icv);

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
