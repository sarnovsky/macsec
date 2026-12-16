/*
 * mka.h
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

#ifndef MACSEC_MKA_H
#define MACSEC_MKA_H

#include "macsec_common.h"
#include "mka_crypto.h"

/*
 * Platform-provided random number generator.
 */
#include "port/port.h"

#ifndef MACSEC_MKA_ETH_TRAILER
#define MACSEC_MKA_ETH_TRAILER 1
#endif

#if (MACSEC_MKA_ETH_TRAILER != 0) && (MACSEC_MKA_ETH_TRAILER != 1)
#error "MACSEC_MKA_ETH_TRAILER must be 0 or 1"
#endif

#ifdef __cplusplus
extern "C"
{
#endif

/******************************************************************************
 * MKA protocol constants
 *****************************************************************************/

#define MACSEC_MKA_ETHERTYPE_EAPOL 0x888Eu
#define MACSEC_MKA_EAPOL_TYPE_MKA 5u
#define MACSEC_MKA_EAPOL_VERSION_2010 3u

#define MACSEC_MKA_DST_LEN 6u
#define MACSEC_MKA_SRC_LEN 6u
#define MACSEC_MKA_SCI_LEN 8u
#define MACSEC_MKA_MI_LEN 12u
#define MACSEC_MKA_ICV_LEN 16u
#define MACSEC_MKA_CA_NAME_MAX_LEN 32u

#define MACSEC_MKA_MAX_FRAME_LEN 512u

#define MACSEC_FRAME_MAX_SA 4u

/******************************************************************************
 * MKA participant state
 *
 * This state describes the MKA relationship with the peer. It does not by
 * itself guarantee that the SAK has already been installed in frame_crypto.
 *****************************************************************************/

typedef enum
{
    /*
     * Context has not yet completed initialization.
     */
    MACSEC_MKA_STATE_INIT = 0,

    /*
     * Local participant is transmitting MKPDUs, but no valid authenticated
     * peer has yet been discovered.
     */
    MACSEC_MKA_STATE_WAIT_PEER,

    /*
     * A valid authenticated peer is known, but mutual peer-list recognition
     * is not yet complete.
     */
    MACSEC_MKA_STATE_PEER_DISCOVERED,

    /*
     * Mutual participant recognition is complete and Key Server election
     * has a stable result.
     */
    MACSEC_MKA_STATE_PEER_LIVE,

    /*
     * The MKA session has an active SAK confirmed between MKA and the
     * MACsec data-plane.
     */
    MACSEC_MKA_STATE_OPERATIONAL,

    /*
     * Unrecoverable protocol, cryptographic or internal state error.
     */
    MACSEC_MKA_STATE_ERROR
} macsec_mka_state_t;

/******************************************************************************
 * SAK origin and lifecycle
 *****************************************************************************/

typedef enum
{
    /*
     * No SAK origin has been assigned.
     */
    MACSEC_MKA_SAK_ORIGIN_NONE = 0,

    /*
     * SAK was generated locally because this participant is Key Server.
     */
    MACSEC_MKA_SAK_ORIGIN_LOCAL_KEY_SERVER,

    /*
     * SAK was received from the remote Key Server in a Distributed SAK
     * Parameter Set.
     */
    MACSEC_MKA_SAK_ORIGIN_REMOTE_KEY_SERVER
} macsec_mka_sak_origin_t;

typedef enum
{
    /*
     * No valid SAK is currently known.
     */
    MACSEC_MKA_SAK_STATE_NONE = 0,

    /*
     * SAK was generated locally or received and successfully unwrapped,
     * but has not yet been handed to the MACsec data-plane.
     */
    MACSEC_MKA_SAK_STATE_CANDIDATE,

    /*
     * Local Key Server has a SAK waiting to be included in a Distributed
     * SAK Parameter Set.
     */
    MACSEC_MKA_SAK_STATE_DISTRIBUTION_PENDING,

    /*
     * Local Key Server has successfully transmitted at least one MKPDU
     * containing this Distributed SAK.
     */
    MACSEC_MKA_SAK_STATE_DISTRIBUTED,

    /*
     * SAK has been handed to macsec.c and is waiting for confirmation that
     * it was installed in frame_crypto.
     */
    MACSEC_MKA_SAK_STATE_INSTALL_PENDING,

    /*
     * SAK is installed for all required local RX and TX directions.
     */
    MACSEC_MKA_SAK_STATE_ACTIVE,

    /*
     * Active SAK has also been confirmed by all live peers through
     * SAK Use.
     *
     * A peer identity change invalidates confirmation by that participant.
     * When the local participant is Key Server, a replacement SAK is generated
     * and the confirmed SAK becomes the old SAK during rekey.
     */
    MACSEC_MKA_SAK_STATE_CONFIRMED,

    /*
     * SAK is retained for receive compatibility during rekey, but is no
     * longer the current transmit key. It is removed after the current peer
     * confirms use of the replacement latest SAK.
     */
    MACSEC_MKA_SAK_STATE_RETIRING
} macsec_mka_sak_state_t;

/******************************************************************************
 * MKA event flags
 *
 * Event flags report one-time protocol changes to macsec.c. Persistent state
 * remains stored in macsec_mka_ctx_t and macsec_mka_sak_t.
 *****************************************************************************/

typedef uint32_t macsec_mka_event_flags_t;

#define MACSEC_MKA_EVENT_NONE 0x00000000u

/*
 * Peer lifecycle events.
 */
#define MACSEC_MKA_EVENT_PEER_DISCOVERED 0x00000001u
#define MACSEC_MKA_EVENT_PEER_LIVE 0x00000002u
#define MACSEC_MKA_EVENT_PEER_LOST 0x00000004u

/*
 * Key Server election event.
 */
#define MACSEC_MKA_EVENT_KEY_SERVER_CHANGED 0x00000008u

/*
 * SAK lifecycle events.
 */
#define MACSEC_MKA_EVENT_SAK_AVAILABLE 0x00000010u
#define MACSEC_MKA_EVENT_SAK_DISTRIBUTED 0x00000020u
#define MACSEC_MKA_EVENT_SAK_ACTIVE 0x00000040u
#define MACSEC_MKA_EVENT_SAK_CONFIRMED 0x00000080u
#define MACSEC_MKA_EVENT_SAK_RETIRED 0x00000100u

/*
 * MKA requests removal of old_sak from the MACsec data-plane. This also
 * applies before installation when a fresh remote SAK reuses its AN.
 *
 * macsec.c must remove the corresponding RX/TX Secure Association and then
 * confirm completion through macsec_mka_notify_sak_retired().
 */
#define MACSEC_MKA_EVENT_SAK_RETIRE_REQUIRED 0x00000200u

/*
 * Control-frame scheduling events.
 */
#define MACSEC_MKA_EVENT_TX_INITIAL 0x00001000u
#define MACSEC_MKA_EVENT_TX_PERIODIC 0x00002000u
#define MACSEC_MKA_EVENT_TX_PEER_CHANGE 0x00004000u
#define MACSEC_MKA_EVENT_TX_KEY_SERVER_CHANGE 0x00008000u
#define MACSEC_MKA_EVENT_TX_DISTRIBUTE_SAK 0x00010000u
#define MACSEC_MKA_EVENT_TX_SAK_USE 0x00020000u

/*
 * Rekey and error events.
 */
#define MACSEC_MKA_EVENT_REKEY_REQUIRED 0x00100000u
#define MACSEC_MKA_EVENT_ERROR 0x80000000u

/******************************************************************************
 * MKA transmit reasons
 *
 * These flags describe why an MKPDU must be transmitted.
 * Individual reasons can be retained or cleared separately.
 *****************************************************************************/

typedef uint32_t macsec_mka_tx_reason_flags_t;

#define MACSEC_MKA_TX_REASON_NONE 0x00000000u
#define MACSEC_MKA_TX_REASON_INITIAL 0x00000001u
#define MACSEC_MKA_TX_REASON_PERIODIC 0x00000002u
#define MACSEC_MKA_TX_REASON_PEER_CHANGE 0x00000004u
#define MACSEC_MKA_TX_REASON_KEY_SERVER_CHANGE 0x00000008u
#define MACSEC_MKA_TX_REASON_DISTRIBUTE_SAK 0x00000010u
#define MACSEC_MKA_TX_REASON_SAK_USE 0x00000020u
#define MACSEC_MKA_TX_REASON_REKEY 0x00000040u

/******************************************************************************
 * SAK installation directions
 *****************************************************************************/

typedef uint8_t macsec_mka_install_directions_t;

#define MACSEC_MKA_INSTALL_NONE 0x00u
#define MACSEC_MKA_INSTALL_RX 0x01u
#define MACSEC_MKA_INSTALL_TX 0x02u

/******************************************************************************
 * Parsed MKA Basic Parameter Set
 *****************************************************************************/

typedef struct
{
    uint8_t dst_mac[MACSEC_MKA_DST_LEN];
    uint8_t src_mac[MACSEC_MKA_SRC_LEN];

    uint8_t eapol_version;
    uint8_t eapol_type;
    uint16_t eapol_len;

    uint8_t mka_version;
    uint8_t key_server_priority;

    macsec_bool_t key_server;
    macsec_bool_t macsec_desired;
    uint8_t macsec_capability;

    uint16_t body_len;

    uint8_t sci[MACSEC_MKA_SCI_LEN];
    uint8_t actor_mi[MACSEC_MKA_MI_LEN];
    uint32_t actor_mn;
    uint32_t algorithm_agility;

    uint8_t cak_name[MACSEC_MKA_CA_NAME_MAX_LEN];
    size_t cak_name_len;

    uint8_t icv[MACSEC_MKA_ICV_LEN];
} macsec_mka_basic_t;

/******************************************************************************
 * MKA peer
 *****************************************************************************/

typedef struct
{
    macsec_bool_t valid;

    uint8_t mac[MACSEC_MKA_SRC_LEN];
    uint8_t sci[MACSEC_MKA_SCI_LEN];
    uint8_t mi[MACSEC_MKA_MI_LEN];
    uint32_t mn;

    uint8_t key_server_priority;
    macsec_bool_t key_server;
    macsec_bool_t macsec_desired;
    uint8_t macsec_capability;

    uint32_t last_seen_ms;

    macsec_bool_t seen_in_peer_list;
    macsec_bool_t live;

    /* Reject delayed pre-restart hellos for the same SCI. */
    macsec_bool_t previous_valid;
    uint8_t previous_mi[MACSEC_MKA_MI_LEN];
    /* Confirmation is scoped to this MI and the current key generation. */
    macsec_bool_t rx_confirmed;
    macsec_bool_t tx_confirmed;
    uint32_t lpn;
} macsec_mka_peer_t;

/******************************************************************************
 * MKA SAK
 *
 * SAK validity is represented exclusively by lifecycle_state. A SAK in
 * MACSEC_MKA_SAK_STATE_NONE contains no usable key material.
 *****************************************************************************/

typedef struct
{
    /*
     * Secure Association Key.
     *
     * 16 bytes = AES-128 SAK
     * 32 bytes = AES-256 SAK
     */
    uint8_t sak[MACSEC_MKA_SAK_MAX_LEN];
    size_t sak_len;

    /*
     * Association Number, valid range 0..3.
     */
    uint8_t an;

    /*
     * MKA Key Number.
     */
    uint32_t key_number;

    /*
     * Immutable Key Server MI belonging to this SAK. Together with
     * key_number it forms the Key Identifier (KI). A peer restart or
     * election must not relabel an already installed key.
     */
    uint8_t key_server_mi[MACSEC_MKA_MI_LEN];

    /*
     * SAK origin and lifecycle state.
     */
    macsec_mka_sak_origin_t origin;
    macsec_mka_sak_state_t lifecycle_state;

    /*
     * Installation state reported by macsec.c.
     */
    macsec_bool_t rx_installed;
    macsec_bool_t tx_installed;

    /*
     * Aggregate SAK Use confirmation from all live peers.
     *
     * For latest_sak, these flags describe confirmation of the current key.
     * They are cleared when peer identity changes because a replacement
     * participant must independently confirm possession and use of the new
     * latest SAK.
     *
     * They are not used as validity flags and do not replace lifecycle_state.
     */
    macsec_bool_t peer_rx_confirmed;
    macsec_bool_t peer_tx_confirmed;

    /* Local RX installation floor. Never advertise this as our TX PN. */
    uint32_t lowest_pn;

    /* SAK Use, local TX direction. The pending sample is not advertised
     * until it is at least two seconds old. Zero means no sample yet.
     * These fields follow the SAK from Latest to Old during a rekey. */
    uint32_t tx_lpn;
    uint32_t tx_lpn_sample;
    uint32_t tx_lpn_sample_ms;

    /* Highest authenticated LPN reported by any live peer for this key.
     * Used for rekey only, never to move the data-plane replay window. */
    uint32_t peer_lpn;
} macsec_mka_sak_t;

/******************************************************************************
 * Metadata describing a built MKPDU
 *
 * The metadata is later passed to macsec_mka_notify_tx_success() or
 * macsec_mka_notify_tx_failure().
 *****************************************************************************/

typedef struct
{
    uint32_t message_number;
#if MACSEC_MAX_PEERS > 1
    uint32_t membership_version;
#endif

    macsec_mka_tx_reason_flags_t reasons;

    macsec_bool_t contains_peer_list;
    macsec_bool_t contains_distributed_sak;
    macsec_bool_t contains_sak_use;

    uint32_t distributed_key_number;
    uint8_t distributed_an;
} macsec_mka_tx_meta_t;

/******************************************************************************
 * MKA context
 *****************************************************************************/

typedef struct
{
    /*
     * MKA participant state.
     */
    macsec_mka_state_t state;

    macsec_mka_crypto_ctx_t crypto;

    macsec_mka_peer_t peers[MACSEC_MAX_PEERS];
    /* Index of the remote winner, MACSEC_MAX_PEERS when local or unknown. */
    uint8_t key_server_index;
#if MACSEC_MAX_PEERS > 1
    /* RX-only generations displaced by a membership change during rekey. */
    uint8_t discard_rx_mask;
    uint32_t membership_version;
#endif
    macsec_mka_basic_t last_basic;

    /*
     * Current SAK being generated, distributed, installed or actively used.
     *
     * New control-plane distribution and new protected transmission always
     * use latest_sak.
     */
    macsec_mka_sak_t latest_sak;

    /*
     * Previous SAK retained temporarily during rekey.
     *
     * old_sak may remain installed for RX while latest_sak is distributed,
     * installed and confirmed. It must not be distributed as a new SAK and
     * must not be selected for new TX after latest_sak becomes active.
     */
    macsec_mka_sak_t old_sak;

    macsec_bool_t verify_icv;
    macsec_bool_t last_icv_valid;

    uint32_t last_rx_ms;

    uint8_t local_mac[MACSEC_MKA_SRC_LEN];
    uint8_t local_sci[MACSEC_MKA_SCI_LEN];
    uint8_t local_mi[MACSEC_MKA_MI_LEN];
    uint32_t local_mn;

    uint8_t key_server_priority;
    macsec_bool_t local_key_server;
    macsec_bool_t macsec_desired;
    uint8_t macsec_capability;

    uint32_t key_server_next_key_number;
    uint8_t key_server_next_an;

    uint32_t tx_interval_ms;
    uint32_t last_tx_ms;
    uint32_t last_tick_ms;

    macsec_mka_event_flags_t pending_events;
    macsec_mka_tx_reason_flags_t tx_reasons;
} macsec_mka_ctx_t;

/******************************************************************************
 * MKA protocol API
 *****************************************************************************/

int macsec_mka_init(macsec_mka_ctx_t *ctx, const uint8_t *cak, size_t cak_len, const uint8_t *ckn,
                    size_t ckn_len, const uint8_t local_mac[MACSEC_MKA_SRC_LEN], uint16_t port_id,
                    uint8_t key_server_priority, uint32_t tx_interval_ms);

void macsec_mka_clear(macsec_mka_ctx_t *ctx);

macsec_mka_state_t macsec_mka_get_state(const macsec_mka_ctx_t *ctx);

/* Count live peers, or all authenticated entries including potential peers. */
unsigned macsec_mka_peer_count(const macsec_mka_ctx_t *ctx, macsec_bool_t live_only);

int macsec_mka_tick(macsec_mka_ctx_t *ctx, uint32_t now_ms);

/** Request fresh SAK as local Key Server. Busy while another overlap is active.
 * NOT_READY if the participant is not currently an established Key Server. */
/* Client-only builds return MACSEC_ERR_UNSUPPORTED. */
int macsec_mka_request_rekey(macsec_mka_ctx_t *ctx);

macsec_bool_t macsec_mka_is_eapol_mka(const uint8_t *frame, size_t frame_len);

int macsec_mka_parse_basic(const uint8_t *frame, size_t frame_len, macsec_mka_basic_t *out);

int macsec_mka_input(macsec_mka_ctx_t *ctx, const uint8_t *frame, size_t frame_len,
                     uint32_t now_ms);

int macsec_mka_verify_icv(macsec_mka_ctx_t *ctx, const uint8_t *frame, size_t frame_len,
                          const macsec_mka_basic_t *basic);

void macsec_mka_print_basic(const macsec_mka_basic_t *basic);

/*
 * Return and atomically clear all currently pending MKA events.
 */
macsec_mka_event_flags_t macsec_mka_take_events(macsec_mka_ctx_t *ctx);

/*
 * Build an MKPDU without yet committing the transmission as successful.
 * The returned frame length includes the optional Ethernet trailer, but no FCS.
 */
int macsec_mka_build_tx_frame(macsec_mka_ctx_t *ctx, uint8_t *frame, size_t *frame_len,
                              size_t frame_max_len, macsec_mka_tx_meta_t *meta);

/*
 * Notify MKA that the previously built MKPDU was successfully transmitted.
 */
int macsec_mka_notify_tx_success(macsec_mka_ctx_t *ctx, const macsec_mka_tx_meta_t *meta,
                                 uint32_t now_ms);

/*
 * Notify MKA that transmission of the previously built MKPDU failed.
 *
 * Required TX reasons remain scheduled for a later retry.
 */
void macsec_mka_notify_tx_failure(macsec_mka_ctx_t *ctx, const macsec_mka_tx_meta_t *meta);

/*
 * Return a SAK that is ready for installation in the MACsec data-plane.
 *
 * On the first successful handoff, the lifecycle moves to INSTALL_PENDING.
 * A SAK in INSTALL_PENDING may be returned again until all required RX and
 * TX installation directions have been confirmed.
 * If old_sak occupies the requested AN, this returns MACSEC_ERR_NOT_READY
 * and requests SAK_RETIRE_REQUIRED. Retire that SA before retrying.
 */
int macsec_mka_take_sak_for_install(macsec_mka_ctx_t *ctx, macsec_mka_sak_t *sak);

/*
 * Notify MKA which SAK directions were successfully installed in the
 * MACsec data-plane.
 */
int macsec_mka_notify_sak_installed(macsec_mka_ctx_t *ctx, uint32_t key_number, uint8_t an,
                                    macsec_mka_install_directions_t installed_directions,
                                    uint32_t lowest_pn);

/*
 * Notify MKA that old_sak has been removed from the MACsec data-plane.
 *
 * key_number and AN must identify the current old_sak. On success, old_sak is
 * securely cleared and MACSEC_MKA_EVENT_SAK_RETIRED is raised.
 */
int macsec_mka_notify_sak_retired(macsec_mka_ctx_t *ctx, uint32_t key_number, uint8_t an);

#ifdef __cplusplus
}
#endif

#endif /* MACSEC_MKA_H */
