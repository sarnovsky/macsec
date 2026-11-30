/* Npcap raw Ethernet transport. Copyright (c) 2026 Michal Sarnovsky.
 * SPDX-License-Identifier: MIT */
#include "npcap.h"
#include <stdio.h>
#include <string.h>
#include <wchar.h>

int win_npcap_load(win_npcap_t *raw)
{
    wchar_t path[MAX_PATH];
    UINT length;
    memset(raw, 0, sizeof(*raw));
    length = GetSystemDirectoryW(path, MAX_PATH);
    if (!length || length >= MAX_PATH - 18)
    {
        fprintf(stderr, "Cannot locate the Windows system directory.\n");
        return -1;
    }
    wcscat(path, L"\\Npcap\\wpcap.dll");
    /* Explicit Npcap location, including Packet.dll dependencies. No cwd/PATH DLL lookup. */
    raw->dll = LoadLibraryExW(path, NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!raw->dll)
    {
        win_error("Load Npcap (check installation and executable/driver architecture)", GetLastError());
        return -1;
    }
#define LOAD(name) do { \
    FARPROC address = GetProcAddress(raw->dll, "pcap_" #name); \
    if (!address) { fprintf(stderr, "Npcap lacks pcap_%s\n", #name); goto failed; } \
    typedef char pointer_size_check[(sizeof(raw->name) == sizeof(address)) ? 1 : -1]; \
    (void) sizeof(pointer_size_check); \
    memcpy(&raw->name, &address, sizeof(address)); \
} while (0)
    LOAD(findalldevs); LOAD(freealldevs); LOAD(open); LOAD(close); LOAD(datalink);
    LOAD(compile); LOAD(setfilter); LOAD(freecode); LOAD(setnonblock);
    LOAD(setmintocopy); LOAD(setbuff); LOAD(getevent); LOAD(next_ex);
    LOAD(sendpacket); LOAD(geterr); LOAD(stats); LOAD(lib_version);
#undef LOAD
    printf("%s\n", raw->lib_version());
    return 0;
failed:
    win_npcap_close(raw);
    return -1;
}

int win_npcap_list(win_npcap_t *raw)
{
    pcap_if_t *list, *item;
    char error[PCAP_ERRBUF_SIZE] = {0};
    if (raw->findalldevs(&list, error) != 0)
    {
        fprintf(stderr, "pcap_findalldevs: %s\n", error);
        return -1;
    }
    puts("\nNpcap capture interfaces (GUIDs map to the Windows list above):");
    for (item = list; item; item = item->next)
        printf("  %s\n    %s\n", item->name, item->description ? item->description : "");
    raw->freealldevs(list);
    return 0;
}

int win_npcap_open(win_npcap_t *raw, const char *guid, const uint8_t mac[6])
{
    char device[128], filter[320], error[PCAP_ERRBUF_SIZE] = {0};
    pcap_if_t *list, *item;
    struct bpf_program bpf;
    int found = 0, ret;
    if (snprintf(device, sizeof(device), "\\Device\\NPF_%s", guid) >= (int) sizeof(device))
        return -1;
    if (raw->findalldevs(&list, error) != 0)
    {
        fprintf(stderr, "pcap_findalldevs: %s\n", error);
        return -1;
    }
    for (item = list; item; item = item->next)
        if (_stricmp(device, item->name) == 0)
            found = 1;
    raw->freealldevs(list);
    if (!found)
    {
        fprintf(stderr, "Ethernet adapter is not available in Npcap: %s\n", device);
        return -1;
    }
    raw->capture = raw->open(device, WIN_FRAME_MAX,
        PCAP_OPENFLAG_PROMISCUOUS | PCAP_OPENFLAG_NOCAPTURE_LOCAL |
        PCAP_OPENFLAG_MAX_RESPONSIVENESS, 1, NULL, error);
    if (!raw->capture)
    {
        fprintf(stderr, "pcap_open: %s\n", error);
        return -1;
    }
    if (raw->datalink(raw->capture) != DLT_EN10MB)
    {
        fprintf(stderr, "Npcap interface does not provide Ethernet frames.\n");
        return -1;
    }
    /* Native host endpoint, not a bridge. Accept MKA at PAE group and MACsec
     * addressed to TAP or a multicast/broadcast group. Drop own TX twice:
     * driver NOCAPTURE_LOCAL plus source-MAC exclusion. */
    snprintf(filter, sizeof(filter),
        "not ether src %02x:%02x:%02x:%02x:%02x:%02x and "
        "((ether proto 0x888e and ether dst 01:80:c2:00:00:03) or "
        "(ether proto 0x88e5 and (ether dst %02x:%02x:%02x:%02x:%02x:%02x or ether multicast)))",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    if (raw->compile(raw->capture, &bpf, filter, 1, PCAP_NETMASK_UNKNOWN) < 0)
        goto capture_error;
    ret = raw->setfilter(raw->capture, &bpf);
    raw->freecode(&bpf);
    if (ret < 0)
        goto capture_error;
    if (raw->setbuff(raw->capture, 1024 * 1024) < 0 ||
        raw->setmintocopy(raw->capture, 1) < 0)
        goto capture_error;
    if (raw->setnonblock(raw->capture, 1, error) < 0)
    {
        fprintf(stderr, "pcap_setnonblock: %s\n", error);
        return -1;
    }
    raw->event = raw->getevent(raw->capture);
    if (!raw->event || raw->event == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "Npcap did not provide a capture event.\n");
        return -1;
    }
    printf("Npcap: %s, promiscuous Ethernet, local TX excluded\n", device);
    return 0;
capture_error:
    fprintf(stderr, "Npcap setup: %s\n", raw->geterr(raw->capture));
    return -1;
}

int win_npcap_read(win_npcap_t *raw, const uint8_t **data, size_t *len)
{
    struct pcap_pkthdr *header;
    const u_char *packet;
    int ret = raw->next_ex(raw->capture, &header, &packet);
    if (ret == 0)
        return 0;
    if (ret != 1)
    {
        fprintf(stderr, "Npcap read: %s\n", raw->geterr(raw->capture));
        return -1;
    }
    if (header->caplen != header->len || header->caplen > WIN_FRAME_MAX || header->caplen < 14)
    {
        ++raw->truncated;
        return 2;
    }
    *data = packet;
    *len = header->caplen;
    return 1;
}

int win_npcap_send(win_npcap_t *raw, const uint8_t *data, size_t len)
{
    if (len < 14 || len > WIN_FRAME_MAX)
        return -1;
    if (raw->sendpacket(raw->capture, data, (int) len) != 0)
    {
        fprintf(stderr, "Npcap send: %s\n", raw->geterr(raw->capture));
        return -1;
    }
    return 0;
}

void win_npcap_stats(win_npcap_t *raw)
{
    struct pcap_stat stats;
    if (raw->capture && raw->stats(raw->capture, &stats) == 0)
        printf("  Npcap buffer drops: %u; truncated/invalid frames: %llu\n",
               stats.ps_drop, (unsigned long long) raw->truncated);
}

void win_npcap_close(win_npcap_t *raw)
{
    if (raw->capture)
        raw->close(raw->capture);
    if (raw->dll)
        FreeLibrary(raw->dll);
    memset(raw, 0, sizeof(*raw));
}
