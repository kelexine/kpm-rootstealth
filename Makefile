# kpm-rootstealth — Makefile
# Version: 1.0.3
# Author: kelexine <https://github.com/kelexine>
#
# ── Quick start ───────────────────────────────────────────────────────────────
#
# On Android / Termux (you're already on aarch64 — no cross-compiler needed):
#   pkg install clang binutils
#   make LLVM=1
#
# GNU cross-compiler (Debian / Ubuntu host):
#   sudo apt install gcc-aarch64-linux-gnu
#   make TARGET_COMPILE=aarch64-linux-gnu-
#
# ARM bare-metal toolchain:
#   https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads
#   make TARGET_COMPILE=aarch64-none-elf-    (this is the default)
#
# Explicit KernelPatch root (if the module is NOT inside KP/kpms/):
#   make LLVM=1 KP_ROOT=/path/to/KernelPatch
#
# Other targets:
#   make clean            — remove build artefacts
#   make disasm           — disassemble the built KPM (requires $(TARGET))

# ── Toolchain ─────────────────────────────────────────────────────────────────
#
# LLVM=1  →  clang + llvm-objdump   (recommended on aarch64 Android / Termux)
# LLVM=0  →  $(TARGET_COMPILE)gcc + $(TARGET_COMPILE)objdump  (default)

LLVM           ?= 0
TARGET_COMPILE ?= aarch64-none-elf-

ifeq ($(LLVM),1)
  CC      := clang
  OBJDUMP := llvm-objdump
else
  CC      := $(TARGET_COMPILE)gcc
  OBJDUMP := $(TARGET_COMPILE)objdump
endif

# ── KernelPatch source tree ───────────────────────────────────────────────────
#
# KP_ROOT must point to the root of the cloned bmax121/KernelPatch repository.
# Default assumes the module lives at  KP_ROOT/kpms/<module-name>/
# which places KP_ROOT two directories up.

KP_ROOT ?= ../..

# All six include directories required by every official KernelPatch demo.
# Matches INCLUDE_DIRS used in demo-hello / demo-syscallhook verbatim.
INCLUDE_FLAGS :=                                                         \
    -I$(KP_ROOT)/kernel                                                  \
    -I$(KP_ROOT)/kernel/include                                          \
    -I$(KP_ROOT)/kernel/patch/include                                    \
    -I$(KP_ROOT)/kernel/linux/include                                    \
    -I$(KP_ROOT)/kernel/linux/arch/arm64/include                         \
    -I$(KP_ROOT)/kernel/linux/tools/arch/arm64/include

# Module-local linker script (ships alongside the source).
# There is no shared kpm.lds in the KernelPatch repo; each KPM provides its own.
KPM_LDS := kpm-rootstealth.lds

# ── Compiler flags ────────────────────────────────────────────────────────────

CFLAGS :=                    \
    -std=gnu11               \
    -Wall                    \
    -Wextra                  \
    -O2                      \
    -fpic                    \
    -mgeneral-regs-only      \
    -fno-stack-protector     \
    -fno-common              \
    -fno-PIE                 \
    -fno-unwind-tables       \
    -fno-asynchronous-unwind-tables \
    -fno-ident               \
    -nostdinc                \
    -nodefaultlibs           \
    -nostdlib                \
    $(INCLUDE_FLAGS)

# clang-specific suppressions — clang is stricter than GCC on some GNU
# extensions and emits warnings GCC silently accepts.
ifeq ($(LLVM),1)
CFLAGS +=                                     \
    --target=aarch64-linux-elf                \
    -fuse-ld=lld                              \
    -Wno-unknown-warning-option               \
    -Wno-gnu-variable-sized-type-not-at-end
endif

# ── Linker flags ──────────────────────────────────────────────────────────────
#
# -r          : relocatable output — KernelPatch loads and re-relocates at
#               runtime (similar to an LKM), so this must NOT be a final
#               executable.
# -T $(LDS)   : suppress .plt / FP-register-save trampolines that GNU ld / lld
#               may emit for -fpic objects; those stubs reference GLIBC symbols
#               that don't exist in kernel space.
# -nostdlib   : never pull in C runtime startup objects or default libraries.

ifeq ($(LLVM),1)
LDFLAGS := -r -T $(KPM_LDS) -fuse-ld=lld -nostdlib
# lld picks emulation from host arch by default; force aarch64.
CC_LD_TARGET := --target=aarch64-linux-elf
else
LDFLAGS := -r -T $(KPM_LDS) -nostdlib
CC_LD_TARGET :=
endif

# ── Targets ───────────────────────────────────────────────────────────────────

TARGET := kpm-rootstealth.kpm
SRCS   := kpm-rootstealth.c
OBJS   := $(SRCS:.c=.o)

.PHONY: all clean disasm check-tools info

all: check-tools info $(TARGET)

info:
	@echo ""
	@echo "  Toolchain : $(CC)"
	@echo "  KP_ROOT   : $(KP_ROOT)"
	@echo "  Target    : $(TARGET)"
	@echo ""

# Link step: use CC as the linker driver (consistent with official KP demos).
# gcc / clang both honour -r and -T when invoked without -c.
$(TARGET): $(OBJS)
	$(CC) $(CC_LD_TARGET) $(LDFLAGS) $^ -o $@
ifeq ($(LLVM),1)
	# Remove sections KP's loader can't handle (no .symtab strip — KP needs it).
	llvm-strip --no-strip-all \
	           --remove-section=.eh_frame --remove-section=.eh_frame_hdr \
	           --remove-section=.note.gnu.build-id --remove-section=.gnu.hash \
	           --remove-section=.rela.eh_frame --remove-section=.rela.dyn $@
endif
	@echo ""
	@printf "  \033[32m✓\033[0m  Built: %s  (%s bytes)\n" "$@" "$$(wc -c < $@)"
	@echo "  →  Copy to /data/adb/kpmodules/ and reload via APatch Manager"
	@echo ""

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@
	@echo "  CC  $<"

disasm: $(TARGET)
	$(OBJDUMP) -d -S $(TARGET)

clean:
	rm -f $(OBJS) $(TARGET)
	find . -name "*.o" -delete
	@echo "  clean"

# ── Sanity check ──────────────────────────────────────────────────────────────

check-tools:
	@command -v $(CC) >/dev/null 2>&1 || {                                \
	    echo "";                                                           \
	    echo "  ERROR: $(CC) not found.";                                  \
	    echo "";                                                           \
	    echo "  ── On aarch64 Android / Termux (native, no cross-compiler needed) ──"; \
	    echo "    pkg install clang binutils";                             \
	    echo "    make LLVM=1";                                            \
	    echo "";                                                           \
	    echo "  ── GNU cross-compiler (Debian / Ubuntu) ─────────────────────────"; \
	    echo "    sudo apt install gcc-aarch64-linux-gnu";                 \
	    echo "    make TARGET_COMPILE=aarch64-linux-gnu-";                 \
	    echo "";                                                           \
	    echo "  ── ARM bare-metal toolchain ─────────────────────────────────────"; \
	    echo "    https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads"; \
	    echo "    make TARGET_COMPILE=aarch64-none-elf-";                  \
	    echo "";                                                           \
	    exit 1;                                                            \
	}
	@test -f $(KPM_LDS) || {                                              \
	    echo "";                                                           \
	    echo "  ERROR: $(KPM_LDS) not found.";                            \
	    echo "  This file must ship alongside the source.";               \
	    echo "  If you unzipped the module archive, re-check the contents."; \
	    echo "";                                                           \
	    exit 1;                                                            \
	}
	@test -d $(KP_ROOT)/kernel/include || {                               \
	    echo "";                                                           \
	    echo "  ERROR: KP_ROOT=$(KP_ROOT) does not look like a KernelPatch tree."; \
	    echo "  Clone it first:";                                          \
	    echo "    git clone https://github.com/bmax121/KernelPatch";      \
	    echo "  Then place this module under KernelPatch/kpms/kpm-rootstealth/"; \
	    echo "  OR pass KP_ROOT explicitly:";                              \
	    echo "    make LLVM=1 KP_ROOT=/path/to/KernelPatch";              \
	    echo "";                                                           \
	    exit 1;                                                            \
	}
