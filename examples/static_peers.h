/* SPDX-License-Identifier: MIT
 * Shared demo syntax: STATIC_SAK=key[,sci1[,sci2...]]. */
#ifndef MACSEC_EXAMPLES_STATIC_PEERS_H
#define MACSEC_EXAMPLES_STATIC_PEERS_H

#include <macsec.h>
#include <string.h>

static int demo_parse_static(const char *text, uint8_t *key, size_t *key_len,
                             macsec_frame_sci_t *peers, uint8_t *count,
                             int (*decode)(const char *, uint8_t *, size_t, size_t *))
{
    char field[2u * MACSEC_FRAME_MAX_KEY_LEN + 1u];
    size_t n = strcspn(text, ",");
    if (n != 32u && n != 64u)
    {
        return -1;
    }
    memcpy(field, text, n);
    field[n] = '\0';
    if (decode(field, key, MACSEC_FRAME_MAX_KEY_LEN, key_len) < 0)
    {
        return -1;
    }
    *count = 0u;
    text += n;
    while (*text)
    {
        size_t len;
        ++text;
        n = strcspn(text, ",");
        if (n != 2u * MACSEC_FRAME_SCI_LEN || *count >= MACSEC_MAX_PEERS)
        {
            return -1;
        }
        memcpy(field, text, n);
        field[n] = '\0';
        if (decode(field, peers[*count].bytes, MACSEC_FRAME_SCI_LEN, &len) < 0)
        {
            return -1;
        }
        ++*count;
        text += n;
    }
    return (*count || MACSEC_MAX_PEERS == 1u) ? 0 : -1;
}
#endif
