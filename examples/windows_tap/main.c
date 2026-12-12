/* TAP-Windows6 <-> userspace MACsec/MKA <-> Npcap Ethernet endpoint.
 * Copyright (c) 2026 Michal Sarnovsky. SPDX-License-Identifier: MIT */
#include "win_io.h"
#include "tap.h"
#include "npcap.h"
#include "config.h"
#include "control.h"
#include "port/port.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static HANDLE stop_event;

typedef struct
{
    uint64_t plain_rx, secure_tx, secure_rx, mka_rx, mka_tx;
    uint64_t not_ready, oversize, bad_source, auth_errors, replay_errors, input_errors;
    unsigned int active_keys, rekeys;
    macsec_state_t state;
    uint8_t key_mi[MACSEC_MKA_MI_LEN], an;
    uint32_t key_number;
    int have_key, confirmed;
} demo_status_t;

static BOOL WINAPI console_handler(DWORD event)
{
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT)
    {
        SetEvent(stop_event);
        return TRUE;
    }
    return FALSE;
}

static void usage(void)
{
    puts("Windows TAP + Npcap MACsec/MKA endpoint\n"
         "Usage:\n"
         "  macsec_windows_tap.exe --list\n"
         "  macsec_windows_tap.exe <Ethernet-name-or-GUID> [TAP-name-or-GUID] [config]\n"
         "  macsec_windows_tap.exe <Ethernet-name-or-GUID> [TAP-name-or-GUID] STATIC_SAK=<hex>[,<SCI>...]\n"
         "\nDefaults: TAP=MACsec-TAP, config=windows_tap.conf\n"
         "Example: macsec_windows_tap.exe \"Ethernet\" \"MACsec-TAP\" windows_tap.conf\n"
         "\nUse a dedicated TAP-Windows6 adapter. Configure its IP/MTU in PowerShell.\n"
         "See README.md. Run elevated. Ctrl+C stops and disconnects TAP.");
}

static const char *state_name(macsec_state_t state)
{
    switch (state)
    {
    case MACSEC_STATE_INIT: return "INIT";
    case MACSEC_STATE_WAIT_MKA: return "WAIT_MKA";
    case MACSEC_STATE_SECURED: return "SECURED";
    case MACSEC_STATE_ERROR: return "ERROR";
    default: return "UNKNOWN";
    }
}

static void report_state(const macsec_ctx_t *ctx, demo_status_t *status)
{
    const macsec_mka_sak_t *sak = &ctx->mka.latest_sak;
    const uint8_t *mi;
    macsec_state_t state = macsec_get_state(ctx);
    if (state != status->state)
    {
        printf("STATE: %s -> %s\n", state_name(status->state), state_name(state));
        status->state = state;
    }
    if (ctx->cfg.mode != MACSEC_MODE_MKA_PSK || !sak->tx_installed ||
        (sak->lifecycle_state != MACSEC_MKA_SAK_STATE_ACTIVE &&
         sak->lifecycle_state != MACSEC_MKA_SAK_STATE_CONFIRMED))
        return;
    mi = ctx->mka.latest_sak.key_server_mi;
    if (!status->have_key || status->key_number != sak->key_number ||
        status->an != sak->an || memcmp(status->key_mi, mi, sizeof(status->key_mi)) != 0)
    {
        int rekey = status->have_key && memcmp(status->key_mi, mi, sizeof(status->key_mi)) == 0;
        const char *label = !status->have_key ? "SAK ACTIVE" :
                           (rekey ? "REKEY" : "SAK REPLACED (new key server/session)");
        printf("%s: KN=%lu AN=%u, Windows=%s, TX PN=%lu\n", label,
               (unsigned long) sak->key_number, (unsigned) sak->an,
               ctx->mka.local_key_server ? "Key Server" : "client",
               (unsigned long) macsec_get_tx_next_pn(ctx));
        if (rekey) ++status->rekeys;
        ++status->active_keys;
        status->have_key = 1;
        status->confirmed = 0;
        status->key_number = sak->key_number;
        status->an = sak->an;
        memcpy(status->key_mi, mi, sizeof(status->key_mi));
    }
    if (!status->confirmed && sak->lifecycle_state == MACSEC_MKA_SAK_STATE_CONFIRMED)
    {
        printf("SAK CONFIRMED by all live peers: KN=%lu AN=%u\n",
               (unsigned long) sak->key_number, (unsigned) sak->an);
        status->confirmed = 1;
    }
}

static void report_counters(const macsec_ctx_t *ctx, const demo_status_t *s, const win_tap_t *tap)
{
    printf("STATS: state=%s PN=%lu, data TX/RX=%llu/%llu, MKA TX/RX=%llu/%llu, "
           "TAP delivered/dropped=%llu/%llu, rekeys=%u\n", state_name(macsec_get_state(ctx)),
           (unsigned long) macsec_get_tx_next_pn(ctx),
           (unsigned long long) s->secure_tx, (unsigned long long) s->secure_rx,
           (unsigned long long) s->mka_tx, (unsigned long long) s->mka_rx,
           (unsigned long long) tap->written, (unsigned long long) tap->dropped, s->rekeys);
    printf("  TX before secured=%llu, oversized=%llu, foreign source MAC=%llu, "
           "auth/replay/other errors=%llu/%llu/%llu\n",
           (unsigned long long) s->not_ready, (unsigned long long) s->oversize,
           (unsigned long long) s->bad_source, (unsigned long long) s->auth_errors,
           (unsigned long long) s->replay_errors, (unsigned long long) s->input_errors);
}

static int send_control(void *transport, const uint8_t *frame, size_t length)
{
    return win_npcap_send((win_npcap_t *) transport, frame, length);
}

static int service_control(macsec_ctx_t *ctx, win_npcap_t *raw, demo_status_t *status)
{
    return demo_control_service(ctx, (uint32_t) GetTickCount64(), send_control, raw, &status->mka_tx);
}

static int transmit_plain(macsec_ctx_t *ctx, win_npcap_t *raw, demo_status_t *status,
                          const uint8_t *plain, size_t length)
{
    uint8_t secure[WIN_FRAME_MAX];
    size_t secure_length = 0;
    int ret;
    ++status->plain_rx;
    if (length > WIN_TAP_MTU + 14u)
    {
        if (status->oversize++ == 0)
            fprintf(stderr, "TAP frame too large; set IPv4 AND IPv6 MTU to 1468.\n");
        return 0;
    }
    if (memcmp(plain + 6, ctx->cfg.local_mac.addr, 6) != 0)
    {
        if (status->bad_source++ == 0)
            fprintf(stderr, "Foreign TAP source MAC rejected; bridging/ICS is not supported.\n");
        return 0;
    }
    if (!macsec_is_secured(ctx))
    {
        ++status->not_ready; /* Drop, never send plaintext on the wire. */
        return 0;
    }
    ret = macsec_output(ctx, plain, length, secure, &secure_length, sizeof(secure));
    if (ret != MACSEC_ERR_OK)
    {
        fprintf(stderr, "macsec_output: %d\n", ret);
        return -1;
    }
    if (secure_length > 1514u || win_npcap_send(raw, secure, secure_length) < 0)
        return -1;
    ++status->secure_tx;
    return 0;
}

static int receive_secure(macsec_ctx_t *ctx, win_tap_t *tap, demo_status_t *status,
                          const uint8_t *frame, size_t length)
{
    uint8_t plain[WIN_FRAME_MAX];
    size_t plain_length = 0;
    macsec_bool_t pass = MACSEC_FALSE;
    unsigned int type = ((unsigned int) frame[12] << 8) | frame[13];
    int ret;
    /* Defense in depth in case a driver delivers locally injected traffic. */
    if (memcmp(frame + 6, ctx->cfg.local_mac.addr, 6) == 0)
        return 0;
    if (type == 0x888e) ++status->mka_rx;
    else if (type == 0x88e5) ++status->secure_rx;
    else return 0;
    ret = macsec_input(ctx, frame, length, plain, &plain_length, sizeof(plain), &pass);
    if (ret != MACSEC_ERR_OK)
    {
        if (ret == MACSEC_ERR_AUTH) ++status->auth_errors;
        else if (ret == MACSEC_ERR_REPLAY) ++status->replay_errors;
        else ++status->input_errors;
        /* Isolated corrupt, unsupported or stale frames do not stop the endpoint. */
        return 0;
    }
    if (pass && win_tap_enqueue(tap, plain, plain_length) < 0)
        return -1;
    return 0;
}

static int event_loop(macsec_ctx_t *ctx, win_tap_t *tap, win_npcap_t *raw, demo_status_t *status)
{
    uint32_t last_report = (uint32_t) GetTickCount64();
    while (WaitForSingleObject(stop_event, 0) != WAIT_OBJECT_0)
    {
        unsigned int budget;
        int busy = 0;
        HANDLE events[4];
        DWORD count = 0, wait_result;
        uint32_t now;
        /* One owner for the entire stack; timers progress even on an idle link. */
        if (service_control(ctx, raw, status) < 0)
            return -1;
        for (budget = 0; budget < WIN_IO_BATCH; ++budget)
        {
            const uint8_t *frame;
            size_t length;
            int ret = win_npcap_read(raw, &frame, &length);
            if (ret < 0) return -1;
            if (ret == 0) break;
            if (ret == 1 && receive_secure(ctx, tap, status, frame, length) < 0)
                return -1;
        }
        if (budget == WIN_IO_BATCH) busy = 1; /* Npcap may still have userspace-buffered frames. */
        if (win_tap_flush(tap) < 0 || service_control(ctx, raw, status) < 0)
            return -1;
        for (budget = 0; budget < WIN_IO_BATCH; ++budget)
        {
            const uint8_t *frame;
            size_t length;
            int ret = win_tap_read(tap, &frame, &length);
            if (ret < 0) return -1;
            if (ret == 0) break;
            if (transmit_plain(ctx, raw, status, frame, length) < 0)
                return -1;
        }
        if (budget == WIN_IO_BATCH || (tap->count && !tap->write_pending)) busy = 1;
        report_state(ctx, status);
        if (macsec_get_state(ctx) == MACSEC_STATE_ERROR)
        {
            fputs("MACsec entered ERROR; stopping.\n", stderr);
            return -1;
        }
        now = (uint32_t) GetTickCount64();
        if ((uint32_t) (now - last_report) >= 10000u)
        {
            report_counters(ctx, status, tap);
            last_report = now;
        }
        events[count++] = stop_event;
        events[count++] = raw->event;
        if (tap->read_pending) events[count++] = tap->read_io.hEvent;
        if (tap->write_pending) events[count++] = tap->write_io.hEvent;
        wait_result = WaitForMultipleObjects(count, events, FALSE, busy ? 0 : 50);
        if (wait_result == WAIT_FAILED)
        {
            win_error("WaitForMultipleObjects", GetLastError());
            return -1;
        }
    }
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    win_npcap_t raw = {0};
    win_adapter_t physical, virtual_adapter;
    win_tap_t *tap = NULL;
    macsec_ctx_t *ctx = NULL;
    macsec_config_t config;
    demo_status_t status = {0};
    const wchar_t *tap_name = argc > 2 ? argv[2] : L"MACsec-TAP";
    const wchar_t *config_name = argc > 3 ? argv[3] : L"windows_tap.conf";
    int exit_code = EXIT_FAILURE, initialized = 0, handler_installed = 0;
    int sockets_ready = 0;
    WSADATA sockets;
    UINT old_codepage = GetConsoleOutputCP();
    memset(&config, 0, sizeof(config));
    SetConsoleOutputCP(CP_UTF8);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 2 && (wcscmp(argv[1], L"--help") == 0 || wcscmp(argv[1], L"-h") == 0))
    {
        usage();
        exit_code = EXIT_SUCCESS;
        goto cleanup;
    }
    if (argc < 2 || argc > 4)
    {
        usage();
        goto cleanup;
    }
    if (WSAStartup(MAKEWORD(2, 2), &sockets) != 0)
    {
        fputs("WSAStartup failed.\n", stderr);
        goto cleanup;
    }
    sockets_ready = 1;
    if (argc == 2 && wcscmp(argv[1], L"--list") == 0)
    {
        if (win_adapter_list() == 0 && win_npcap_load(&raw) == 0 && win_npcap_list(&raw) == 0)
            exit_code = EXIT_SUCCESS;
        goto cleanup;
    }
    if (wcsncmp(config_name, L"STATIC_SAK=", 11) == 0)
    {
        char argument[80u + MACSEC_MAX_PEERS * 17u];
        if (!WideCharToMultiByte(CP_UTF8, 0, config_name, -1, argument, sizeof(argument), NULL, NULL))
        {
            fputs("STATIC_SAK argument is too long.\n", stderr);
            goto cleanup;
        }
        if (demo_config_static(argument, &config) < 0)
        {
            SecureZeroMemory(argument, sizeof(argument));
            goto cleanup;
        }
        SecureZeroMemory(argument, sizeof(argument));
    }
    else
    {
        FILE *file = _wfopen(config_name, L"rb");
        int ret;
        if (!file)
        {
            fputs("Cannot open configuration. Run from examples/windows_tap or supply its full path.\n", stderr);
            goto cleanup;
        }
        ret = demo_config_read(file, &config);
        fclose(file);
        if (ret < 0) goto cleanup;
    }
    if (win_adapter_find(argv[1], &physical) < 0 || win_adapter_find(tap_name, &virtual_adapter) < 0)
        goto cleanup;
    if (_stricmp(physical.guid, virtual_adapter.guid) == 0 || physical.type != 6 ||
        physical.mac_len != 6 || physical.mtu < 1500)
    {
        fputs("Select separate physical Ethernet and TAP adapters; physical MTU must be >=1500.\n", stderr);
        goto cleanup;
    }
    tap = calloc(1, sizeof(*tap));
    ctx = calloc(1, sizeof(*ctx));
    if (!tap || !ctx)
    {
        fputs("Out of memory.\n", stderr);
        goto cleanup;
    }
    tap->device = INVALID_HANDLE_VALUE;
    stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!stop_event || !SetConsoleCtrlHandler(console_handler, TRUE))
    {
        win_error("Set up Ctrl+C handler", GetLastError());
        goto cleanup;
    }
    handler_installed = 1;
    if (win_tap_open(tap, virtual_adapter.guid) < 0)
        goto cleanup;
    memcpy(config.local_mac.addr, tap->mac, 6);
    config.port_id = 1;
    macsec_randomInit(0);
    {
        int ret = macsec_init(ctx, &config);
        if (ret != MACSEC_ERR_OK)
        {
            fprintf(stderr, "macsec_init: %d\n", ret);
            goto cleanup;
        }
    }
    initialized = 1;
    if (win_npcap_load(&raw) < 0 || win_npcap_open(&raw, physical.guid, tap->mac) < 0)
        goto cleanup;
    printf("\nPhysical: %s\nTAP: %s\n", physical.name, virtual_adapter.name);
    printf("Local MAC / SCI: %02X:%02X:%02X:%02X:%02X:%02X @ 1\n",
           tap->mac[0], tap->mac[1], tap->mac[2], tap->mac[3], tap->mac[4], tap->mac[5]);
    printf("Mode: %s; replay=%s; supported MKA roles: server=%u client=%u\n",
           config.mode == MACSEC_MODE_MKA_PSK ? "MKA PSK" : "static SAK",
           config.replay_protect ? "strict" : "off",
           (unsigned) MACSEC_MKA_SERVER_SUPPORT, (unsigned) MACSEC_MKA_CLIENT_SUPPORT);
    if (config.mode == MACSEC_MODE_MKA_PSK)
        printf("CAK=%zu bytes, CKN=%zu bytes, priority=%u\n", config.cak_len, config.ckn_len,
               (unsigned) config.key_server_priority);
    else
        puts("Static demo starts PN at 1. Use a fresh SAK for each restarted session.");
    puts("\nConfigure the TAP IP address and prefix separately for your network.\n"
         "Recommended IPv4/IPv6 MTU: 1468.\n"
         "Ctrl+C stops. Statistics every 10 seconds.\n");
    SecureZeroMemory(&config, sizeof(config));
    exit_code = event_loop(ctx, tap, &raw, &status) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
cleanup:
    if (initialized)
    {
        report_counters(ctx, &status, tap);
        win_npcap_stats(&raw);
        macsec_clear(ctx);
    }
    win_npcap_close(&raw);
    if (tap)
    {
        win_tap_close(tap);
        free(tap);
    }
    if (ctx)
    {
        SecureZeroMemory(ctx, sizeof(*ctx));
        free(ctx);
    }
    SecureZeroMemory(&config, sizeof(config));
    if (handler_installed) SetConsoleCtrlHandler(console_handler, FALSE);
    if (stop_event) CloseHandle(stop_event);
    if (sockets_ready) WSACleanup();
    if (old_codepage) SetConsoleOutputCP(old_codepage);
    return exit_code;
}
