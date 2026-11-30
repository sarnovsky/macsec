/* TAP-Windows6 I/O. Copyright (c) 2026 Michal Sarnovsky. SPDX-License-Identifier: MIT */
#ifndef WINDOWS_TAP_TAP_H
#define WINDOWS_TAP_TAP_H
#include "win_io.h"

#define WIN_TAP_QUEUE 64u
typedef struct
{
    DWORD len;
    uint8_t data[WIN_FRAME_MAX];
} win_tap_frame_t;

typedef struct
{
    HANDLE device;
    OVERLAPPED read_io, write_io;
    int read_pending, write_pending;
    uint8_t read_buffer[WIN_FRAME_MAX];
    win_tap_frame_t queue[WIN_TAP_QUEUE];
    unsigned int head, count;
    uint8_t mac[6];
    ULONG driver_mtu;
    uint64_t written, dropped;
} win_tap_t;

int win_tap_open(win_tap_t *tap, const char *guid);
/* 1 = complete frame, 0 = pending, -1 = error. Data survives until next read call. */
int win_tap_read(win_tap_t *tap, const uint8_t **data, size_t *len);
/* Copies into the bounded write queue. 1 = queued, 0 = full, -1 = invalid frame. */
int win_tap_enqueue(win_tap_t *tap, const uint8_t *data, size_t len);
/* Complete writes and submit queued frames, with a bounded per-call budget. */
int win_tap_flush(win_tap_t *tap);
void win_tap_close(win_tap_t *tap);
#endif
