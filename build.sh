#!/usr/bin/env bash
# build.sh — kpm-rootstealth smart build helper
# Author: kelexine <https://github.com/kelexine>
#
# Detects the best available toolchain and invokes make with the right flags.
# All extra arguments are forwarded to make (e.g. KP_ROOT=... clean disasm).
#
# Usage:
#   bash build.sh               — auto-detect, build
#   bash build.sh clean         — auto-detect, clean
#   bash build.sh KP_ROOT=/x   — explicit KernelPatch root
#   bash build.sh LLVM=1        — force clang even if gcc cross-compiler exists

set -euo pipefail

# ── Helpers ────────────────────────────────────────────────────────────────

info()  { printf "  \033[32m✓\033[0m  %s\n" "$*"; }
warn()  { printf "  \033[33m!\033[0m  %s\n" "$*"; }
error() { printf "  \033[31m✗\033[0m  %s\n" "$*" >&2; }
die()   { error "$*"; exit 1; }

# ── Detect host arch ───────────────────────────────────────────────────────

ARCH=$(uname -m)
KP_ROOT_DEFAULT="../.."

# Allow callers to pre-set LLVM / KP_ROOT via environment
LLVM="${LLVM:-}"
KP_ROOT="${KP_ROOT:-${KP_ROOT_DEFAULT}}"

echo ""
echo "  ┌─ kpm-rootstealth build helper ─────────────────────────────┐"
printf "  │  Host arch  : %-44s│\n" "${ARCH}"
printf "  │  KP_ROOT    : %-44s│\n" "${KP_ROOT}"
echo "  └─────────────────────────────────────────────────────────────┘"
echo ""

# ── Validate KernelPatch tree ──────────────────────────────────────────────

if [ ! -d "${KP_ROOT}/kernel/include" ]; then
    warn "KP_ROOT=${KP_ROOT} does not look like a KernelPatch tree."
    echo ""
    echo "  Clone it first:"
    echo "    git clone https://github.com/bmax121/KernelPatch"
    echo ""
    echo "  Then either:"
    echo "    a) Place this module under KernelPatch/kpms/kpm-rootstealth/"
    echo "       and run:  bash build.sh"
    echo "    b) Pass KP_ROOT explicitly:"
    echo "       bash build.sh KP_ROOT=/path/to/KernelPatch"
    echo ""
    die "KernelPatch tree not found at KP_ROOT=${KP_ROOT}"
fi

# ── Toolchain detection ────────────────────────────────────────────────────
#
# Priority:
#   1. LLVM=1 set explicitly → use clang
#   2. On aarch64 host with clang available → clang (native, no cross-compiler)
#   3. aarch64-linux-gnu-gcc available → GNU cross-compiler
#   4. aarch64-none-elf-gcc available → ARM bare-metal toolchain
#   5. Nothing found → print install instructions and exit 1

MAKE_FLAGS="KP_ROOT=${KP_ROOT}"

if [ "${LLVM:-}" = "1" ]; then
    # Explicit override
    command -v clang >/dev/null 2>&1 || \
        die "LLVM=1 requested but clang not found. Install: pkg install clang binutils"
    info "Toolchain: clang (LLVM=1 explicit)"
    MAKE_FLAGS="${MAKE_FLAGS} LLVM=1"

elif [ "${LLVM:-}" = "0" ]; then
    # Force GCC cross-compiler path
    if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        info "Toolchain: aarch64-linux-gnu-gcc (LLVM=0 explicit)"
        MAKE_FLAGS="${MAKE_FLAGS} TARGET_COMPILE=aarch64-linux-gnu-"
    elif command -v aarch64-none-elf-gcc >/dev/null 2>&1; then
        info "Toolchain: aarch64-none-elf-gcc (LLVM=0 explicit)"
        MAKE_FLAGS="${MAKE_FLAGS} TARGET_COMPILE=aarch64-none-elf-"
    else
        die "LLVM=0 requested but no aarch64 GCC cross-compiler found"
    fi

elif [ "${ARCH}" = "aarch64" ] && command -v clang >/dev/null 2>&1; then
    # Native aarch64 host + clang available (Termux on Android)
    info "Toolchain: native clang (aarch64 host detected)"
    MAKE_FLAGS="${MAKE_FLAGS} LLVM=1"

elif command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
    info "Toolchain: aarch64-linux-gnu-gcc"
    MAKE_FLAGS="${MAKE_FLAGS} TARGET_COMPILE=aarch64-linux-gnu-"

elif command -v aarch64-none-elf-gcc >/dev/null 2>&1; then
    info "Toolchain: aarch64-none-elf-gcc"
    MAKE_FLAGS="${MAKE_FLAGS} TARGET_COMPILE=aarch64-none-elf-"

else
    echo ""
    error "No suitable toolchain found."
    echo ""
    echo "  ── On aarch64 Android / Termux (no cross-compiler needed) ──────"
    echo "    pkg install clang binutils"
    echo "    bash build.sh"
    echo ""
    echo "  ── Debian / Ubuntu (cross-compile from x86_64) ─────────────────"
    echo "    sudo apt install gcc-aarch64-linux-gnu"
    echo "    bash build.sh"
    echo ""
    echo "  ── ARM GNU bare-metal toolchain ────────────────────────────────"
    echo "    https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads"
    echo "    (add to PATH, then run bash build.sh)"
    echo ""
    exit 1
fi

# ── Forward any extra CLI arguments to make ───────────────────────────────

echo ""
echo "  Running: make ${MAKE_FLAGS} $*"
echo ""

# shellcheck disable=SC2086
make ${MAKE_FLAGS} "$@"

# ── Post-build hint ───────────────────────────────────────────────────────

KPM="kpm-rootstealth.kpm"
if [ -f "${KPM}" ]; then
    echo ""
    info "Output: ${KPM}  ($(wc -c < "${KPM}") bytes)"
    echo ""
    echo "  Deploy to APatch:"
    echo "    cp ${KPM} /data/adb/kpmodules/"
    echo "    — then reload in APatch Manager → KPM"
    echo ""
fi
