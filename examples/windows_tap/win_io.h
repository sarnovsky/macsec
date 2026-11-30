/* Windows host helpers. Copyright (c) 2026 Michal Sarnovsky. SPDX-License-Identifier: MIT */
#ifndef WINDOWS_TAP_WIN_IO_H
#define WINDOWS_TAP_WIN_IO_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#define WIN_FRAME_MAX 2048u
#define WIN_TAP_MTU 1468u
#define WIN_MACSEC_OVERHEAD 32u
#define WIN_IO_BATCH 64u

typedef struct
{
    char guid[64];
    char name[512];              /* UTF-8, for display only */
    char description[512];
    uint8_t mac[6];
    ULONG mac_len;
    ULONG mtu;
    ULONG type;
} win_adapter_t;

void win_error(const char *operation, DWORD error);
int win_adapter_list(void);
int win_adapter_find(const wchar_t *selector, win_adapter_t *adapter);

#endif
