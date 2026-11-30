/* Windows platform port. Copyright (c) 2026 Michal Sarnovsky.
 * SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "port/port.h"

void macsec_sysPanic(void)
{
    fputs("MACsec panic\n", stderr);
    fflush(stderr);
    abort();
}

#if (MACSEC_DEBUG_LEVEL > 0)
void macsec_printf(const char *format, ...)
{
    va_list args;
    if (format == NULL)
        return;
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
    fflush(stdout);
}
#endif

void macsec_randomInit(uint32_t seed)
{
    /* Windows manages the CNG system RNG. An application-provided seed is unnecessary. */
    (void) seed;
}

void macsec_random(uint8_t *bytes, size_t count)
{
    macsec_assert(bytes != NULL);
    while (count)
    {
        ULONG chunk = count > ULONG_MAX ? ULONG_MAX : (ULONG) count;
        NTSTATUS status = BCryptGenRandom(NULL, bytes, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0)
        {
            fprintf(stderr, "BCryptGenRandom failed: 0x%08lx\n", (unsigned long) status);
            macsec_sysPanic();
        }
        bytes += chunk;
        count -= chunk;
    }
}
