ROOT_DIR := ..
include ../common.mk
BUILD_DIR ?= $(ROOT_DIR)/build/$(ROOT_IMPL)
ROOT_IMPL ?= ksu
OBJ_ROOT = $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd
OBJ_DIR = $(OBJ_ROOT)/$(ARCH)
ZKSU_VERSION ?= $(VER_NAME)

ifeq ($(ROOT_IMPL),ksu)
	ROOT_IMPL_SRCS = src/root_impl/kernelsu.c
	ROOT_IMPL_CFLAGS = -DROOT_IMPL_KSU
else ifeq ($(ROOT_IMPL),apatch)
	ROOT_IMPL_SRCS = src/root_impl/apatch.c src/root_impl/magisk.c
	ROOT_IMPL_CFLAGS = -DROOT_IMPL_APATCH
else
	$(error Unsupported ROOT_IMPL '$(ROOT_IMPL)'; choose ksu or apatch)
endif

ifeq ($(BUILD_TYPE),release)
	TYPE_CFLAGS = -Os -fno-ident -flto -DNDEBUG -fvisibility=hidden \
		-fmerge-all-constants -fno-semantic-interposition \
		-fdata-sections -ffunction-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
	TYPE_LDFLAGS = -Wl,--build-id=none -Wl,--strip-all -Wl,--gc-sections \
		-Wl,--as-needed -Wl,--icf=all -Wl,--exclude-libs,ALL -flto
	POST_STRIP = $(STRIP) --remove-section=.comment --remove-section=.ARM.attributes --remove-section=.riscv.attributes
else
	TYPE_CFLAGS = -g -O0 -DDEBUG
	TYPE_LDFLAGS =
	POST_STRIP = true
endif

# Full BTI/PAC for ARM64 daemon (no vendored PLT/CSO archives linked here),
# and inline LL/SC atomics to drop compiler-rt's outline-atomic init constructor.
# Debug builds keep unwind tables for tombstones; release strips them via -fno-unwind-tables.
ifeq ($(ARCH),arm64-v8a)
	ARCH_CFLAGS = -mbranch-protection=standard -mno-outline-atomics
else
	ARCH_CFLAGS =
endif

ZYGISKD_CFLAGS = -D_GNU_SOURCE -std=c99 -Wpedantic -Wall -Wextra -Werror \
			 $(ARCH_CFLAGS) \
			 -Wformat -Wuninitialized -Wshadow -Wno-zero-length-array \
			 -Wno-fixed-enum-extension -Wno-unknown-warning-option \
			 -Wno-c23-extensions -Wconversion \
			 -DMIN_APATCH_VERSION=$(MIN_APATCH_VERSION) \
			 -DMIN_KSU_VERSION=$(MIN_KSU_VERSION) \
			 -DMIN_MAGISK_VERSION=$(MIN_MAGISK_VERSION) \
			 $(ROOT_IMPL_CFLAGS) '-DZKSU_VERSION="$(ZKSU_VERSION)"'

SRCS = $(ROOT_IMPL_SRCS) src/root_impl/common.c src/companion.c src/main.c src/utils.c src/command_exec.c src/zygiskd.c
OBJS = $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SRCS))
BIN = $(OBJ_DIR)/zygiskd
INCLUDES = -Isrc -Isrc/root_impl

.PHONY: all arch clean
all:
	@for arch in $(ARCHS); do \
		$(MAKE) BUILD_TYPE=$(BUILD_TYPE) BUILD_DIR=$(BUILD_DIR) ROOT_IMPL=$(ROOT_IMPL) ARCH=$$arch ZKSU_VERSION=$(ZKSU_VERSION) arch; \
	done
	@mkdir -p $(OBJ_ROOT)
	@touch $(OBJ_ROOT)/.done
arch: $(BIN)
clean:
	rm -rf $(BUILD_DIR)/obj/$(BUILD_TYPE)/zygiskd
$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(ZYGISKD_CFLAGS) $(TYPE_CFLAGS) $(INCLUDES) -c $< -o $@
$(BIN): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC_ARCH) $(TYPE_LDFLAGS) $(OBJS) -llog -o $@
	$(POST_STRIP) $@
