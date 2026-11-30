/* Adapter discovery using IP Helper. Copyright (c) 2026 Michal Sarnovsky.
 * SPDX-License-Identifier: MIT */
#include "win_io.h"
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static void utf8(const wchar_t *text, char *out, size_t capacity)
{
    if (text == NULL || !WideCharToMultiByte(CP_UTF8, 0, text, -1, out,
                                            (int) capacity, NULL, NULL))
        out[0] = '\0';
}

void win_error(const char *operation, DWORD error)
{
    wchar_t message[512];
    char text[1536];
    if (FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, error, 0, message, 512, NULL))
    {
        utf8(message, text, sizeof(text));
        fprintf(stderr, "%s: Windows error %lu: %s", operation, (unsigned long) error, text);
    }
    else
        fprintf(stderr, "%s: Windows error %lu\n", operation, (unsigned long) error);
}

static IP_ADAPTER_ADDRESSES *get_adapters(void)
{
    ULONG size = 16384;
    unsigned int attempt;
    for (attempt = 0; attempt < 4; ++attempt)
    {
        IP_ADAPTER_ADDRESSES *list = malloc(size);
        ULONG result;
        if (list == NULL)
            return NULL;
        result = GetAdaptersAddresses(AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER |
            GAA_FLAG_INCLUDE_ALL_INTERFACES, NULL, list, &size);
        if (result == NO_ERROR)
            return list;
        free(list);
        if (result != ERROR_BUFFER_OVERFLOW)
        {
            win_error("GetAdaptersAddresses", result);
            return NULL;
        }
    }
    fprintf(stderr, "Adapter list keeps changing; try again.\n");
    return NULL;
}

static int copy_adapter(win_adapter_t *out, const IP_ADAPTER_ADDRESSES *in)
{
    if (strlen(in->AdapterName) >= sizeof(out->guid))
        return -1;
    memset(out, 0, sizeof(*out));
    strcpy(out->guid, in->AdapterName);
    utf8(in->FriendlyName, out->name, sizeof(out->name));
    utf8(in->Description, out->description, sizeof(out->description));
    out->mac_len = in->PhysicalAddressLength;
    if (out->mac_len == 6)
        memcpy(out->mac, in->PhysicalAddress, 6);
    out->mtu = in->Mtu;
    out->type = in->IfType;
    return 0;
}

int win_adapter_list(void)
{
    IP_ADAPTER_ADDRESSES *list = get_adapters(), *item;
    if (list == NULL)
        return -1;
    puts("Windows adapters (use the exact name or {GUID}):");
    for (item = list; item; item = item->Next)
    {
        win_adapter_t a;
        if (copy_adapter(&a, item) != 0)
            continue;
        printf("\n  %s\n    %s\n    GUID: %s\n    type=%lu, MTU=%lu, %s\n",
               a.name, a.description, a.guid, (unsigned long) a.type,
               (unsigned long) a.mtu, item->OperStatus == IfOperStatusUp ? "up" : "down");
        if (a.mac_len == 6)
            printf("    MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
                   a.mac[0], a.mac[1], a.mac[2], a.mac[3], a.mac[4], a.mac[5]);
    }
    free(list);
    return 0;
}

int win_adapter_find(const wchar_t *selector, win_adapter_t *out)
{
    IP_ADAPTER_ADDRESSES *list = get_adapters(), *item;
    unsigned int matches = 0;
    if (list == NULL)
        return -1;
    for (item = list; item; item = item->Next)
    {
        wchar_t guid[64];
        if (!MultiByteToWideChar(CP_ACP, 0, item->AdapterName, -1, guid, 64))
            continue;
        if (_wcsicmp(selector, guid) == 0 ||
            (item->FriendlyName && _wcsicmp(selector, item->FriendlyName) == 0))
        {
            if (copy_adapter(out, item) == 0)
                ++matches;
        }
    }
    free(list);
    if (matches != 1)
    {
        fprintf(stderr, "Adapter selector matched %u interfaces. Run --list and use a {GUID}.\n",
                matches);
        return -1;
    }
    return 0;
}
