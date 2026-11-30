/* Npcap transport. Copyright (c) 2026 Michal Sarnovsky. SPDX-License-Identifier: MIT */
#ifndef WINDOWS_TAP_NPCAP_H
#define WINDOWS_TAP_NPCAP_H
#include "win_io.h"
#include <pcap.h>

typedef struct
{
    HMODULE dll;
    pcap_t *capture;
    HANDLE event;               /* Owned by Npcap; never CloseHandle it. */
    int (*findalldevs)(pcap_if_t **, char *);
    void (*freealldevs)(pcap_if_t *);
    pcap_t *(*open)(const char *, int, int, int, struct pcap_rmtauth *, char *);
    void (*close)(pcap_t *);
    int (*datalink)(pcap_t *);
    int (*compile)(pcap_t *, struct bpf_program *, const char *, int, bpf_u_int32);
    int (*setfilter)(pcap_t *, struct bpf_program *);
    void (*freecode)(struct bpf_program *);
    int (*setnonblock)(pcap_t *, int, char *);
    int (*setmintocopy)(pcap_t *, int);
    int (*setbuff)(pcap_t *, int);
    HANDLE (*getevent)(pcap_t *);
    int (*next_ex)(pcap_t *, struct pcap_pkthdr **, const u_char **);
    int (*sendpacket)(pcap_t *, const u_char *, int);
    char *(*geterr)(pcap_t *);
    int (*stats)(pcap_t *, struct pcap_stat *);
    const char *(*lib_version)(void);
    uint64_t truncated;
} win_npcap_t;

int win_npcap_load(win_npcap_t *raw);
int win_npcap_list(win_npcap_t *raw);
int win_npcap_open(win_npcap_t *raw, const char *guid, const uint8_t local_mac[6]);
/* 1 = frame, 0 = nothing, 2 = truncated/discarded frame, -1 = error. */
int win_npcap_read(win_npcap_t *raw, const uint8_t **data, size_t *len);
int win_npcap_send(win_npcap_t *raw, const uint8_t *data, size_t len);
void win_npcap_stats(win_npcap_t *raw);
void win_npcap_close(win_npcap_t *raw);
#endif
