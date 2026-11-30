/* TAP-Windows6 overlapped Ethernet I/O. Copyright (c) 2026 Michal Sarnovsky.
 * SPDX-License-Identifier: MIT */
#include "tap.h"
#include <winioctl.h>
#include <stdio.h>
#include <string.h>

/* Public TAP-Windows6 device ABI; no OpenVPN headers/library required.
 * https://github.com/OpenVPN/tap-windows6/blob/master/src/tap-windows.h */
#define TAP_IOCTL(n) CTL_CODE(FILE_DEVICE_UNKNOWN, (n), METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TAP_GET_MAC TAP_IOCTL(1)
#define TAP_GET_VERSION TAP_IOCTL(2)
#define TAP_GET_MTU TAP_IOCTL(3)
#define TAP_SET_MEDIA_STATUS TAP_IOCTL(6)

static int tap_ioctl(win_tap_t *tap, DWORD code, void *data, DWORD size)
{
    OVERLAPPED io;
    DWORD returned = 0, error = ERROR_SUCCESS;
    BOOL ok;
    memset(&io, 0, sizeof(io));
    io.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!io.hEvent)
    {
        win_error("CreateEvent(TAP IOCTL)", GetLastError());
        return -1;
    }
    ok = DeviceIoControl(tap->device, code, data, size, data, size, &returned, &io);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(tap->device, &io, &returned, TRUE);
    if (!ok)
        error = GetLastError();
    CloseHandle(io.hEvent);
    if (!ok)
    {
        win_error("TAP DeviceIoControl", error);
        return -1;
    }
    /* SET_MEDIA_STATUS returns Information=1, although its input is ULONG. */
    if (returned != (code == TAP_SET_MEDIA_STATUS ? 1u : size))
    {
        fprintf(stderr, "Unexpected TAP IOCTL response size: %lu (expected %lu)\n",
                (unsigned long) returned, (unsigned long) size);
        return -1;
    }
    return 0;
}

int win_tap_open(win_tap_t *tap, const char *guid)
{
    char path[128];
    ULONG version[3] = {0}, connected = 1;
    memset(tap, 0, sizeof(*tap));
    tap->device = INVALID_HANDLE_VALUE;
    if (snprintf(path, sizeof(path), "\\\\.\\%s.tap", guid) >= (int) sizeof(path))
        return -1;
    tap->device = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED, NULL);
    if (tap->device == INVALID_HANDLE_VALUE)
    {
        win_error("Open TAP (requires a dedicated, unused TAP-Windows6 adapter)", GetLastError());
        return -1;
    }
    tap->read_io.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    tap->write_io.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!tap->read_io.hEvent || !tap->write_io.hEvent)
    {
        win_error("CreateEvent(TAP)", GetLastError());
        goto failed;
    }
    if (tap_ioctl(tap, TAP_GET_VERSION, version, sizeof(version)) < 0 ||
        tap_ioctl(tap, TAP_GET_MAC, tap->mac, sizeof(tap->mac)) < 0 ||
        tap_ioctl(tap, TAP_GET_MTU, &tap->driver_mtu, sizeof(tap->driver_mtu)) < 0)
        goto failed;
    if (tap->mac[0] & 1u || memcmp(tap->mac, "\0\0\0\0\0\0", 6) == 0)
    {
        fprintf(stderr, "TAP has an invalid source MAC address.\n");
        goto failed;
    }
    if (tap_ioctl(tap, TAP_SET_MEDIA_STATUS, &connected, sizeof(connected)) < 0)
        goto failed;
    printf("TAP driver: %lu.%lu, driver MTU=%lu\n", (unsigned long) version[0],
           (unsigned long) version[1], (unsigned long) tap->driver_mtu);
    return 0;
failed:
    win_tap_close(tap);
    return -1;
}

int win_tap_read(win_tap_t *tap, const uint8_t **data, size_t *len)
{
    DWORD received = 0;
    BOOL ok;
    if (tap->read_pending)
    {
        ok = GetOverlappedResult(tap->device, &tap->read_io, &received, FALSE);
        if (!ok && GetLastError() == ERROR_IO_INCOMPLETE)
            return 0;
        tap->read_pending = 0;
    }
    else
    {
        ResetEvent(tap->read_io.hEvent);
        ok = ReadFile(tap->device, tap->read_buffer, sizeof(tap->read_buffer),
                      &received, &tap->read_io);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
        {
            tap->read_pending = 1;
            return 0;
        }
    }
    if (!ok)
    {
        win_error("ReadFile(TAP)", GetLastError());
        return -1;
    }
    if (received < 14 || received > sizeof(tap->read_buffer))
    {
        fprintf(stderr, "Invalid TAP Ethernet frame length: %lu\n", (unsigned long) received);
        return -1;
    }
    *data = tap->read_buffer;
    *len = received;
    return 1;
}

int win_tap_enqueue(win_tap_t *tap, const uint8_t *data, size_t len)
{
    win_tap_frame_t *frame;
    if (len < 14 || len > WIN_FRAME_MAX)
        return -1;
    if (tap->count == WIN_TAP_QUEUE)
    {
        ++tap->dropped;
        return 0;
    }
    frame = &tap->queue[(tap->head + tap->count) % WIN_TAP_QUEUE];
    memcpy(frame->data, data, len);
    frame->len = (DWORD) len;
    ++tap->count;
    return 1;
}

int win_tap_flush(win_tap_t *tap)
{
    unsigned int budget;
    for (budget = 0; budget < WIN_IO_BATCH && tap->count; ++budget)
    {
        win_tap_frame_t *frame = &tap->queue[tap->head];
        DWORD written = 0;
        BOOL ok;
        if (tap->write_pending)
        {
            ok = GetOverlappedResult(tap->device, &tap->write_io, &written, FALSE);
            if (!ok && GetLastError() == ERROR_IO_INCOMPLETE)
                return 0;
            tap->write_pending = 0;
        }
        else
        {
            ResetEvent(tap->write_io.hEvent);
            ok = WriteFile(tap->device, frame->data, frame->len, &written, &tap->write_io);
            if (!ok && GetLastError() == ERROR_IO_PENDING)
            {
                tap->write_pending = 1;
                return 0;
            }
        }
        if (!ok)
        {
            win_error("WriteFile(TAP)", GetLastError());
            return -1;
        }
        if (written != frame->len)
        {
            fprintf(stderr, "Short TAP write: %lu / %lu bytes\n",
                    (unsigned long) written, (unsigned long) frame->len);
            return -1;
        }
        ++tap->written;
        --tap->count;
        tap->head = (tap->head + 1) % WIN_TAP_QUEUE;
    }
    return 0;
}

void win_tap_close(win_tap_t *tap)
{
    if (tap->device != INVALID_HANDLE_VALUE && tap->device != NULL)
    {
        DWORD ignored;
        /* Cancel first, then drain completion before releasing OVERLAPPEDs or buffers. */
        CancelIoEx(tap->device, NULL);
        if (tap->read_pending)
            GetOverlappedResult(tap->device, &tap->read_io, &ignored, TRUE);
        if (tap->write_pending)
            GetOverlappedResult(tap->device, &tap->write_io, &ignored, TRUE);
        /* Closing the exclusive TAP handle also disconnects its media. */
        CloseHandle(tap->device);
    }
    if (tap->read_io.hEvent)
        CloseHandle(tap->read_io.hEvent);
    if (tap->write_io.hEvent)
        CloseHandle(tap->write_io.hEvent);
    SecureZeroMemory(tap, sizeof(*tap));
    tap->device = INVALID_HANDLE_VALUE;
}
