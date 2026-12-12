# Windows TAP + Npcap example. Copyright (c) 2026 Michal Sarnovsky.
# SPDX-License-Identifier: MIT
# PowerShell/CMD: mingw32-make windows_tap -j
# Cross-build: make CC=x86_64-w64-mingw32-gcc NPCAP_SDK=/path/to/sdk

CC := gcc
NPCAP_SDK ?= C:/deps/npcap-sdk
PROJECT_ROOT := ../..
BUILD_DIR ?= build
OBJ_DIR := $(BUILD_DIR)/obj
TARGET := $(BUILD_DIR)/macsec_windows_tap.exe

MACSEC_DEBUG_LEVEL ?= 1
MACSEC_MKA_SERVER_SUPPORT ?= 1
MACSEC_MKA_CLIENT_SUPPORT ?= 1
MATH_AES_ROM_TABLES ?= 1
MATH_AES_FEWER_TABLES ?= 0

CPPFLAGS += -D_WIN32_WINNT=0x0602 -D__USE_MINGW_ANSI_STDIO=1 \
    -DMACSEC_SELF_TEST=0 -DMACSEC_DEBUG_LEVEL=$(MACSEC_DEBUG_LEVEL) \
    -DMACSEC_MKA_SERVER_SUPPORT=$(MACSEC_MKA_SERVER_SUPPORT) \
    -DMACSEC_MKA_CLIENT_SUPPORT=$(MACSEC_MKA_CLIENT_SUPPORT)

ifdef MACSEC_MAX_PEERS
CPPFLAGS += -DMACSEC_MAX_PEERS=$(MACSEC_MAX_PEERS)
endif

ifdef MACSEC_REKEY_TIMEOUT
CPPFLAGS += -DMACSEC_REKEY_TIMEOUT=$(MACSEC_REKEY_TIMEOUT)
endif

# The AES options are presence macros: do not define them to 0.
ifeq ($(MATH_AES_ROM_TABLES),1)
CPPFLAGS += -DMATH_AES_ROM_TABLES
else ifneq ($(MATH_AES_ROM_TABLES),0)
$(error MATH_AES_ROM_TABLES must be 0 or 1)
endif
ifeq ($(MATH_AES_FEWER_TABLES),1)
CPPFLAGS += -DMATH_AES_FEWER_TABLES
else ifneq ($(MATH_AES_FEWER_TABLES),0)
$(error MATH_AES_FEWER_TABLES must be 0 or 1)
endif
ifdef MACSEC_REKEY_PN_THRESHOLD
CPPFLAGS += -DMACSEC_REKEY_PN_THRESHOLD=$(MACSEC_REKEY_PN_THRESHOLD)
endif

CFLAGS ?= -std=c99 -O2 -Wall -Wextra
INCLUDES := -I. -I$(PROJECT_ROOT) -I$(PROJECT_ROOT)/math -I$(PROJECT_ROOT)/port \
    -isystem "$(NPCAP_SDK)/Include"
LDFLAGS += -municode -static-libgcc
LDLIBS += -lbcrypt -liphlpapi -lws2_32

LIB_SRCS := macsec_common.c frame_crypto.c macsec.c mka.c mka_crypto.c aes.c cmac.c gcm.c
LOCAL_SRCS := main.c adapters.c config.c control.c tap.c npcap.c
SRCS := $(LIB_SRCS) $(LOCAL_SRCS) port.c
OBJS := $(addprefix $(OBJ_DIR)/,$(SRCS:.c=.o))
DEPS := $(OBJS:.o=.d)
vpath %.c . $(PROJECT_ROOT) $(PROJECT_ROOT)/math $(PROJECT_ROOT)/port/windows

ifeq ($(OS),Windows_NT)
SHELL := cmd.exe
.SHELLFLAGS := /D /S /C
MKDIR = if not exist "$(subst /,\,$@)" mkdir "$(subst /,\,$@)"
REMOVE_BUILD = if exist "$(subst /,\,$(BUILD_DIR))" rmdir /S /Q "$(subst /,\,$(BUILD_DIR))"
else
MKDIR = mkdir -p "$@"
REMOVE_BUILD = rm -rf "$(BUILD_DIR)"
endif

.PHONY: all windows_tap clean config-test control-test
all: windows_tap
windows_tap: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(OBJS) $(LDFLAGS) -o "$@" $(LDLIBS)

$(OBJ_DIR):
	$(MKDIR)

$(OBJ_DIR)/%.o: %.c | $(OBJ_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(INCLUDES) -MMD -MP -c "$<" -o "$@"

# Also works with native Linux gcc for parser-only regression testing.
$(BUILD_DIR)/config_test.exe: config.c config.h tests/config_test.c | $(OBJ_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(INCLUDES) config.c tests/config_test.c -static-libgcc -o "$@"

config-test: $(BUILD_DIR)/config_test.exe
ifeq ($(OS),Windows_NT)
	$(subst /,\,$<)
else
	./$<
endif

ifeq ($(OS),Windows_NT)
TEST_PORT := $(PROJECT_ROOT)/port/windows/port.c
TEST_LIBS := -lbcrypt
else
TEST_PORT := $(PROJECT_ROOT)/port/linux/port.c
TEST_LIBS :=
endif
CORE_TEST_SRCS := $(addprefix $(PROJECT_ROOT)/,macsec_common.c frame_crypto.c macsec.c mka.c mka_crypto.c math/aes.c math/cmac.c math/gcm.c)
$(BUILD_DIR)/control_test.exe: control.c control.h config.c config.h tests/control_test.c $(CORE_TEST_SRCS) $(TEST_PORT) | $(OBJ_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(INCLUDES) control.c config.c tests/control_test.c $(CORE_TEST_SRCS) $(TEST_PORT) -static-libgcc -o "$@" $(TEST_LIBS)

control-test: $(BUILD_DIR)/control_test.exe
ifeq ($(OS),Windows_NT)
	$(subst /,\,$<)
else
	./$<
endif

clean:
	$(REMOVE_BUILD)

-include $(DEPS)
