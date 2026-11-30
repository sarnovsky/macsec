/* Demo configuration. Copyright (c) 2026 Michal Sarnovsky. SPDX-License-Identifier: MIT */
#ifndef WINDOWS_TAP_CONFIG_H
#define WINDOWS_TAP_CONFIG_H
#include <stdio.h>
#include <macsec.h>

/* Fills core configuration except local_mac/port_id. Never prints key material. */
int demo_config_read(FILE *file, macsec_config_t *config);
int demo_config_static(const char *argument, macsec_config_t *config);
#endif
