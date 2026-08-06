# kpm-rootstealth

**Author:** kelexine — <https://github.com/kelexine>
**Version:** 1.0.4
**License:** GPL v2
**Target:** KernelPatch (APatch) · AArch64

A KernelPatch Module (KPM) that hides root-related filesystem artefacts from
detection tools. Hooks six syscalls at the kernel level and gates enforcement
to untrusted UIDs so a privileged probe cannot fingerprint the hook by stat
divergence.

| Syscall | Hook | Action |
|---|---|---|
| `openat(2)` | before | return `-ENOENT` for blocked paths and `/proc/<pid>/maps`-family |
| `faccessat(2)` | before | return `-ENOENT` for blocked paths |
| `newfstatat(2)` | before | return `-ENOENT` for blocked paths |
| `statx(2)` | before | return `-ENOENT` for blocked paths |
| `readlinkat(2)` | before | return `-ENOENT` for blocked paths (e.g. `/proc/self/exe`) |
| `inotify_add_watch(2)` | before | return `-ENOENT` for blocked paths |

Nothing is deleted on disk. Detection tools see a clean filesystem; the
actual files remain intact.

---

## Default blocked paths

```
/data/adb             /data/adb/magisk     /data/adb/ksu
/data/adb/ap          /data/adb/modules    /data/adb/kpmodules
/data/adb/post-fs-data.d  /data/adb/service.d
/sbin/.magisk         /sbin/magisk         /sbin/su
/system/xbin/su       /system/bin/su       /system/bin/.ext/.su
/system/su            /system/app/Superuser.apk
/dev/magisk           /cache/magisk.log    /cache/magisk_install.log
```

`/proc/<pid>/{maps,smaps,smaps_rollup,map_files/*}` is additionally blocked
for untrusted UIDs — procfs content cannot be filtered through a syscall
hook, so the open is denied instead.

---

## Build

### On Android / Termux (recommended — native aarch64)

```bash
pkg install clang binutils
bash build.sh
# — or —
make LLVM=1
```

### GNU cross-compiler (from an x86_64 Linux host)

```bash
sudo apt install gcc-aarch64-linux-gnu
make TARGET_COMPILE=aarch64-linux-gnu-
```

### ARM bare-metal toolchain

```bash
make TARGET_COMPILE=aarch64-none-elf-
```

### Explicit KernelPatch root (module outside the KP tree)

```bash
make LLVM=1 KP_ROOT=/path/to/KernelPatch
```

`build.sh` auto-detects clang or falls back to the `TARGET_COMPILE` prefix
and prints the resulting toolchain before compiling.

---

## Deploy

```bash
cp kpm-rootstealth.kpm /data/adb/kpmodules/
```

Open **APatch Manager → KPM** and reload. Reload failure modes (very rare):
`APatch Manager → Logs` will show the exact KP loader error.

---

## Control interface

Open **APatch Manager → KPM → kpm-rootstealth → Control** and send:

| Command | Effect |
|---|---|
| `status` | Print module state and blocklist stats |
| `list` | Enumerate active blocklist entries |
| `add /some/path` | Add a path to the blocklist |
| `del /some/path` | Remove a path from the blocklist |
| `clear` | Wipe the entire blocklist |
| `reset` | Reload factory defaults |

---

## Fix notes

### v1.0.3 → v1.0.4

| # | Change | Reason |
|---|---|---|
| 1 | `readlinkat(2)` hook | Closes `/proc/self/exe → /system/bin/su` leak |
| 2 | `inotify_add_watch(2)` hook | Denies file-system watchers on hidden paths |
| 3 | `/proc/<pid>/{maps,smaps,map_files}` deny-by-open | procfs content cannot be filtered through a syscall hook |

### v1.0.2 → v1.0.3

| # | Change | Reason |
|---|---|---|
| 1 | UID gate (uid 0..2000 bypass) | Privilege-context stat no longer reveals the hook |
| 2 | `faccessat(2)` hook | Closes `Files.exists()` / `access()` leak in untrusted apps |
| 3 | `statx(2)` hook | Closes Android 11+ libc path |
| 4 | Path normalization (`//`, `/./`, trailing `/`) | Blocks the trivial bypasses |
| 5 | Fail-closed on path overflow | Path ≥ 256 chars is now treated as blocked, not allowed |

### v1.0.1 → v1.0.2

| # | Issue | Fix |
|---|---|---|
| 1 | `kf_snprintf` not exported to KPM | Inline `buf_cat` / `buf_int` helpers, no printf dep |
| 2 | `tlsf_*` allocator not exported | `getdents64` hook removed; blocklist now string-only |
| 3 | `kallsyms` include pulled in unused symbols | Removed; only KP runtime symbols referenced |
| 4 | `pr_debug` undefined in KP printk stub | Stubbed out locally |

### v1.0.0 → v1.0.1

| # | Issue | Fix |
|---|---|---|
| 1 | `hook_fargs_t` does not exist in KP headers | Changed to `hook_fargs4_t` throughout |
| 2 | `copy_from_user` is commented-out in KP's `uaccess.h` | Deferred — `getdents64` filtering relies on this and KP no longer exports it |
| 3 | Makefile missing `linux/include`, `linux/arch/arm64/include` paths | Added all 6 include dirs matching official KP demos |
| 4 | `kpm.lds` does not exist in the repo | Added `kpm-rootstealth.lds` (matches `demo-hello/hello.lds`) |
| 5 | No native-clang build path | Added `LLVM=1` mode + `build.sh` auto-detector |

---

## Files

```
kpm-rootstealth/
├── kpm-rootstealth.c      — module source
├── kpm-rootstealth.lds    — linker script (suppresses .plt trampolines)
├── Makefile               — build rules (supports LLVM=1 and TARGET_COMPILE=)
├── build.sh               — smart build helper (auto-detects toolchain)
└── README.md              — this file
```

## getdents64 — deferred

`readdir()` on a blocked directory returns the surviving child names because
openat already returned `-ENOENT` for the dir itself (no FD → no readdir).
A directory walk would require opening a non-blocked parent like `/` and
walking into a blocked subdir — which the openat block denies. The
syscall-level filter is therefore deferred until KernelPatch exports a
user-copy helper usable from KPM context.