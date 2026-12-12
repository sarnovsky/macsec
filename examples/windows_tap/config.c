/* A single wpa_supplicant-style PSK profile, or the Linux demo's STATIC_SAK=hex.
 * Copyright (c) 2026 Michal Sarnovsky. SPDX-License-Identifier: MIT */
#include "config.h"
#include "../static_peers.h"
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static char *trim(char *s)
{
    char *end;
    while (isspace((unsigned char) *s))
        ++s;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char) end[-1]))
        --end;
    *end = '\0';
    return s;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *text, uint8_t *out, size_t capacity, size_t *length)
{
    size_t i, n = strlen(text);
    if (n == 0 || n % 2 || n / 2 > capacity)
        return -1;
    for (i = 0; i < n / 2; ++i)
    {
        int h = hex_value(text[2 * i]), l = hex_value(text[2 * i + 1]);
        if (h < 0 || l < 0)
            return -1;
        out[i] = (uint8_t) ((h << 4) | l);
    }
    *length = n / 2;
    return 0;
}

static void defaults(macsec_config_t *config)
{
    memset(config, 0, sizeof(*config));
    config->mode = MACSEC_MODE_MKA_PSK;
    config->port_id = 1;
    config->replay_protect = MACSEC_TRUE;
    config->mka_tx_interval_ms = 2000;
}

int demo_config_static(const char *argument, macsec_config_t *config)
{
    defaults(config);
    config->mode = MACSEC_MODE_STATIC_SAK;
    if (strncmp(argument, "STATIC_SAK=", 11) != 0 ||
        demo_parse_static(argument + 11, config->static_sak, &config->static_sak_len,
                          config->static_peer_sci, &config->static_peer_count, parse_hex) < 0)
    {
        fputs("Expected STATIC_SAK=<32/64 hex digits>[,<16 hex SCI>...]; "
              "remote SCI required for multi-peer builds.\n", stderr);
        return -1;
    }
    config->static_an = 0;
    config->static_tx_next_pn = 1;
    config->static_rx_lowest_pn = 1;
    return 0;
}

int demo_config_read(FILE *file, macsec_config_t *config)
{
    char line[512];
    unsigned int line_number = 0, seen = 0, networks = 0;
    defaults(config);
    while (fgets(line, sizeof(line), file))
    {
        char *text, *eq, *key, *value, *comment;
        unsigned int bit = 0;
        ++line_number;
        if (!strchr(line, '\n') && !feof(file))
            goto invalid;
        text = line;
        /* Accept a UTF-8 BOM and Windows CRLF files. */
        if (line_number == 1 && strncmp(text, "\xef\xbb\xbf", 3) == 0)
            text += 3;
        comment = strchr(text, '#');
        if (comment) *comment = '\0';
        text = trim(text);
        if (!*text || strcmp(text, "}") == 0)
            continue;
        eq = strchr(text, '=');
        if (!eq)
            goto invalid;
        *eq = '\0';
        key = trim(text);
        value = trim(eq + 1);
        if (strcmp(key, "network") == 0)
        {
            if (strcmp(value, "{") != 0 || ++networks > 1)
                goto invalid;
            continue;
        }
        if (strcmp(key, "mka_cak") == 0)
        {
            bit = 1;
            if (parse_hex(value, config->cak, sizeof(config->cak), &config->cak_len) < 0 ||
                (config->cak_len != 16 && config->cak_len != 32))
                goto invalid;
        }
        else if (strcmp(key, "mka_ckn") == 0)
        {
            bit = 2;
            if (parse_hex(value, config->ckn, sizeof(config->ckn), &config->ckn_len) < 0)
                goto invalid;
        }
        else if (strcmp(key, "mka_priority") == 0)
        {
            unsigned long number;
            char *end;
            bit = 4;
            errno = 0;
            number = strtoul(value, &end, 10);
            if (*value == '-' || end == value || *end || errno || number > 255)
                goto invalid;
            config->key_server_priority = (uint8_t) number;
        }
        else if (strcmp(key, "replay_protect") == 0)
        {
            bit = 8;
            if (strcmp(value, "0") != 0 && strcmp(value, "1") != 0)
                goto invalid;
            config->replay_protect = *value == '1' ? MACSEC_TRUE : MACSEC_FALSE;
        }
        else if (strcmp(key, "macsec_policy") == 0)
        {
            if (strcmp(value, "1") != 0) goto invalid;
        }
        else if (strcmp(key, "key_mgmt") == 0)
        {
            if (strcmp(value, "NONE") != 0) goto invalid;
        }
        else if (strcmp(key, "eapol_flags") == 0)
        {
            if (strcmp(value, "0") != 0) goto invalid;
        }
        else if (strcmp(key, "ctrl_interface") == 0 || strcmp(key, "ap_scan") == 0 ||
                 strcmp(key, "fast_reauth") == 0 || strcmp(key, "update_config") == 0)
        {
            /* Common Linux-only settings; not used by this executable. */
        }
        else
        {
            fprintf(stderr, "Unsupported configuration option on line %u.\n", line_number);
            return -1;
        }
        if (seen & bit)
            goto invalid;
        seen |= bit;
    }
    if (ferror(file))
    {
        fputs("Configuration read error.\n", stderr);
        return -1;
    }
    if ((seen & 7) != 7)
    {
        fputs("Configuration requires mka_cak, mka_ckn and mka_priority.\n", stderr);
        return -1;
    }
    return 0;
invalid:
    fprintf(stderr, "Invalid, duplicate or overlong configuration on line %u.\n", line_number);
    return -1;
}
