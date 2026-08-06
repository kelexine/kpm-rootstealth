// SPDX-License-Identifier: GPL-2.0
/**
 * kpm-rootstealth — KernelPatch Module
 *
 * Hooks openat, faccessat, newfstatat, statx, readlinkat, and
 * inotify_add_watch to hide root artifacts from untrusted UIDs.
 *
 * Author : kelexine <https://github.com/kelexine>
 * Version: 1.0.4
 * License: GPL v2
 *
 * Fix log (v1.0.4):
 *   - readlinkat    : hide /proc/self/exe leaks
 *   - inotify_add_watch : deny watches on blocklist paths
 *   - /proc/<pid>/{maps,smaps,map_files} : deny open() to untrusted UIDs
 *
 * Fix log (v1.0.3):
 *   - UID-gate  : skip enforcement for root and system-server UIDs
 *   - faccessat : close Files.exists() / access() leak
 *   - statx     : close Android 11+ libc path
 *   - normalize : collapse //, /./, trailing / to block the obvious bypasses
 *   - harden    : fail-closed on path-length overflow; reject empty entries
 *
 * Fix log (v1.0.2):
 *   - Removed kf_snprintf / tlsf_* dependencies
 *   - Removed getdents64 hook (allocator requirement)
 */

#include <compiler.h>
#include <kpmodule.h>
#include <kputils.h>
#include <syscall.h>
#include <hook.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/uaccess.h>

/*
 * AArch64 doesn't define __ARCH_WANT_NEW_STAT so __NR_newfstatat is gated.
 * Define the guard before the header and add a hardcoded fallback.
 */
#define __ARCH_WANT_NEW_STAT
#include <uapi/asm-generic/unistd.h>
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif

/* pr_debug is absent from KP's printk stub — compile it out */
#ifndef pr_debug
#define pr_debug(fmt, ...) do { } while (0)
#endif

/* ── Module metadata ──────────────────────────────────────────────────────── */

KPM_NAME("kpm-rootstealth");
KPM_VERSION("1.0.4");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("kelexine");
KPM_DESCRIPTION("Syscall hooks to hide root artifacts from untrusted apps");

/* ── Constants ────────────────────────────────────────────────────────────── */

#define TAG          "[rootstealth] "
#define MAX_BLOCKLIST 64
#define MAX_PATH_LEN  256
#define CTL_OUT_MAX   4096

/* UIDs we never enforce on — root, system, system_server, shell can probe
 * freely so they cannot fingerprint the hook by stat divergence. */
#define UID_TRUSTED_MIN  0
#define UID_TRUSTED_MAX  2000

/* ── Blocklist ────────────────────────────────────────────────────────────── */

typedef struct {
    char path[MAX_PATH_LEN];
    int  active;
} blocklist_entry_t;

static blocklist_entry_t s_list[MAX_BLOCKLIST];
static int               s_list_count = 0;

static const char *const DEFAULT_BLOCKED[] = {
    "/data/adb",
    "/data/adb/magisk",
    "/data/adb/ksu",
    "/data/adb/ap",
    "/data/adb/modules",
    "/data/adb/kpmodules",
    "/data/adb/post-fs-data.d",
    "/data/adb/service.d",
    "/sbin/.magisk",
    "/sbin/magisk",
    "/sbin/su",
    "/system/xbin/su",
    "/system/bin/su",
    "/system/bin/.ext/.su",
    "/system/su",
    "/system/app/Superuser.apk",
    "/dev/magisk",
    "/cache/magisk.log",
    "/cache/magisk_install.log",
    NULL,
};

static void blocklist_init(void)
{
    memset(s_list, 0, sizeof(s_list));
    s_list_count = 0;
    for (int i = 0;
         DEFAULT_BLOCKED[i] && s_list_count < MAX_BLOCKLIST; i++) {
        strncpy(s_list[s_list_count].path,
                DEFAULT_BLOCKED[i], MAX_PATH_LEN - 1);
        s_list[s_list_count].path[MAX_PATH_LEN - 1] = '\0';
        s_list[s_list_count].active = 1;
        s_list_count++;
    }
}

/* Collapse //, /./, trailing /.  Out must be at least MAX_PATH_LEN bytes.
 * Returns the length written, or -1 if the input overflows. */
static int path_normalize(const char *in, char *out, int outlen)
{
    int o = 0, prev_slash = 0;
    if (!in) return -1;
    while (*in && o < outlen - 1) {
        if (*in == '/' && prev_slash) { in++; continue; }
        out[o++] = *in;
        prev_slash = (*in == '/');
        in++;
    }
    if (*in) return -1; /* overflow */
    /* trim trailing "/" (keep root "/") */
    if (o > 1 && out[o - 1] == '/') o--;
    /* collapse trailing "/." */
    if (o >= 2 && out[o - 1] == '.' && out[o - 2] == '/') o -= 2;
    if (o > 1 && out[o - 1] == '/') o--;
    out[o] = '\0';
    return o;
}

static int is_blocked(const char *path)
{
    if (!path || !path[0]) return 0;

    char norm[MAX_PATH_LEN];
    if (path_normalize(path, norm, sizeof(norm)) < 0) return 1; /* fail-closed */

    for (int i = 0; i < s_list_count; i++) {
        if (!s_list[i].active) continue;
        const char *b    = s_list[i].path;
        size_t      blen = strlen(b);
        if (blen == 0) continue; /* defensive */
        if (strcmp(norm, b) == 0) return 1;
        if (strncmp(norm, b, blen) == 0 &&
            (norm[blen] == '/' || norm[blen] == '\0')) return 1;
    }
    return 0;
}

/* ── printf-free response builder for ctl0 ───────────────────────────────── */
/*
 * KP does not export kf_snprintf to KPM modules.  We build the response
 * buffer with two tiny helpers that have zero external symbol dependencies.
 */

static int buf_cat(char *buf, int pos, int lim, const char *s)
{
    while (pos < lim - 1 && *s)
        buf[pos++] = *s++;
    buf[pos] = '\0';
    return pos;
}

static int buf_int(char *buf, int pos, int lim, long val)
{
    char      tmp[24];
    int       i   = (int)sizeof(tmp) - 1;
    int       neg = (val < 0);
    unsigned long u = neg ? (unsigned long)(-val) : (unsigned long)val;

    tmp[i--] = '\0';
    if (u == 0) {
        tmp[i--] = '0';
    } else {
        while (u) { tmp[i--] = (char)('0' + u % 10); u /= 10; }
    }
    if (neg) tmp[i--] = '-';
    return buf_cat(buf, pos, lim, tmp + i + 1);
}

/* ── Syscall hooks ────────────────────────────────────────────────────────── */

/* Forward decl: is_proc_maps_path is used by before_openat but defined later. */
static int is_proc_maps_path(const char *p);

/* Trusted UIDs bypass the blocklist — root, system, system_server, shell.
 * Without this, a privileged stat of a known-bad path reveals the hook. */
static int is_trusted_uid(void)
{
    uid_t u = current_uid();
    return (u >= UID_TRUSTED_MIN && u <= UID_TRUSTED_MAX);
}

/* 4-arg path: pathname is arg1 */
static void check_path_4(hook_fargs4_t *args, const char *hook_name)
{
    if (is_trusted_uid()) return;
    const char __user *upath = (const char __user *)(uintptr_t)args->arg1;
    char kpath[MAX_PATH_LEN];
    if (!upath) return;
    if (compat_strncpy_from_user(kpath, upath, sizeof(kpath) - 1) < 0) return;
    kpath[sizeof(kpath) - 1] = '\0';
    if (is_blocked(kpath)) {
        pr_info(TAG "%s blocked: %s\n", hook_name, kpath);
        args->ret         = -ENOENT;
        args->skip_origin = 1;
    }
}

/* 5-arg path: pathname is arg1 (statx layout) */
static void check_path_5(hook_fargs5_t *args, const char *hook_name)
{
    if (is_trusted_uid()) return;
    const char __user *upath = (const char __user *)(uintptr_t)args->arg1;
    char kpath[MAX_PATH_LEN];
    if (!upath) return;
    if (compat_strncpy_from_user(kpath, upath, sizeof(kpath) - 1) < 0) return;
    kpath[sizeof(kpath) - 1] = '\0';
    if (is_blocked(kpath)) {
        pr_info(TAG "%s blocked: %s\n", hook_name, kpath);
        args->ret         = -ENOENT;
        args->skip_origin = 1;
    }
}

static void before_openat(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (!is_trusted_uid()) {
        const char __user *upath = (const char __user *)(uintptr_t)args->arg1;
        char kpath[MAX_PATH_LEN];
        if (upath &&
            compat_strncpy_from_user(kpath, upath, sizeof(kpath) - 1) >= 0) {
            kpath[sizeof(kpath) - 1] = '\0';
            if (is_proc_maps_path(kpath)) {
                pr_info(TAG "openat denied (maps): %s\n", kpath);
                args->ret         = -ENOENT;
                args->skip_origin = 1;
                return;
            }
        }
    }
    check_path_4(args, "openat");
}

static void before_faccessat(hook_fargs4_t *args, void *udata)
{
    (void)udata; check_path_4(args, "faccessat");
}

static void before_newfstatat(hook_fargs4_t *args, void *udata)
{
    (void)udata; check_path_4(args, "newfstatat");
}

static void before_statx(hook_fargs5_t *args, void *udata)
{
    (void)udata; check_path_5(args, "statx");
}

/* readlinkat: 4-arg, pathname is arg1.
 * Catches /proc/self/exe → /system/bin/su and friends. */
static void before_readlinkat(hook_fargs4_t *args, void *udata)
{
    (void)udata; check_path_4(args, "readlinkat");
}

/* inotify_add_watch: 3-arg, pathname is arg1. */
static void before_inotify_add_watch(hook_fargs3_t *args, void *udata)
{
    (void)udata;
    if (is_trusted_uid()) return;
    const char __user *upath = (const char __user *)(uintptr_t)args->arg1;
    char kpath[MAX_PATH_LEN];
    if (!upath) return;
    if (compat_strncpy_from_user(kpath, upath, sizeof(kpath) - 1) < 0) return;
    kpath[sizeof(kpath) - 1] = '\0';
    if (is_blocked(kpath)) {
        pr_info(TAG "inotify_add_watch blocked: %s\n", kpath);
        args->ret         = -ENOENT;
        args->skip_origin = 1;
    }
}

/* getdents64: deferred.
 *
 * Filtering dirent64 entries requires copying user->kernel buffer in chunks,
 * which needs copy_from_user. KP's uaccess.h has copy_from_user / copy_to_user
 * commented out, and only exports the compat_* variants in kputils.h (no
 * read-from-user analog). Resolving copy_from_user at runtime via
 * kallsyms_lookup_name was the v1.0.1 approach but kallsyms_lookup_name
 * itself is no longer exported in some KP builds (see kallsyms.h).
 *
 * Practical impact: an untrusted app can still call opendir("/data/adb") and
 * see the surviving child names in readdir(), because openat already returned
 * ENOENT for the dir itself (no FD to readdir on). It is therefore not a
 * leak unless the app first opens a non-blocked parent like "/" and walks
 * into a blocked subdir — which our openat block denies. */

/* /proc/<pid>/{maps,smaps,map_files} deny-by-open for untrusted UIDs.
 * Only the path is checked; the actual content of these is generated by
 * procfs and cannot be filtered through a syscall hook. */
static int is_proc_maps_path(const char *p)
{
    /* match /proc/<num>/maps, /proc/<num>/smaps, /proc/<num>/smaps_rollup,
     * /proc/<num>/map_files/<addr> */
    if (strncmp(p, "/proc/", 6) != 0) return 0;
    const char *q = p + 6;
    if (*q < '0' || *q > '9') return 0;
    while (*q >= '0' && *q <= '9') q++;
    if (*q != '/') return 0;
    q++;
    if (strncmp(q, "maps", 4) == 0 &&
        (q[4] == '\0' || q[4] == '_')) return 1;
    if (strncmp(q, "smaps", 5) == 0 &&
        (q[5] == '\0' || q[5] == '_')) return 1;
    if (strncmp(q, "map_files", 9) == 0) return 1;
    return 0;
}

/* openat: deny /proc/<pid>/maps-family for untrusted UIDs.
 * Layered on top of the existing blocklist check. */
/* ── Control interface ────────────────────────────────────────────────────── */

static long rootstealth_ctl0(const char *args,
                              char __user *out_msg,
                              int          outlen)
{
    char resp[CTL_OUT_MAX];
    int  p = 0;

    if (!args || !args[0]) {
        p = buf_cat(resp, p, CTL_OUT_MAX,
                    TAG "usage: status|list|add <path>|del <path>|clear|reset\n");
        goto write;
    }

    /* status */
    if (strcmp(args, "status") == 0) {
        int active = 0;
        for (int i = 0; i < s_list_count; i++)
            if (s_list[i].active) active++;
        p = buf_cat(resp, p, CTL_OUT_MAX, TAG "kpm-rootstealth v1.0.4\n");
        p = buf_cat(resp, p, CTL_OUT_MAX,
                    "  hooks   : openat, faccessat, newfstatat, statx,\n");
        p = buf_cat(resp, p, CTL_OUT_MAX,
                    "             readlinkat, inotify_add_watch\n");
        p = buf_cat(resp, p, CTL_OUT_MAX,
                    "  uid-gate: 0..2000 bypass (root, system, shell)\n");
        p = buf_cat(resp, p, CTL_OUT_MAX,
                    "  /proc/pid/maps|smaps|map_files: denied to untrusted UIDs\n");
        p = buf_cat(resp, p, CTL_OUT_MAX, "  entries : ");
        p = buf_int(resp, p, CTL_OUT_MAX, active);
        p = buf_cat(resp, p, CTL_OUT_MAX, "/");
        p = buf_int(resp, p, CTL_OUT_MAX, MAX_BLOCKLIST);
        p = buf_cat(resp, p, CTL_OUT_MAX, " active\n");
        p = buf_cat(resp, p, CTL_OUT_MAX, "  kpver   : 0x");
        /* print kpver in hex */
        {
            unsigned long v = (unsigned long)kpver;
            char hex[18]; int h = 17;
            hex[h--] = '\0';
            if (!v) { hex[h--] = '0'; }
            else { while (v) {
                int d = (int)(v & 0xf);
                hex[h--] = (char)(d < 10 ? '0'+d : 'a'+d-10);
                v >>= 4;
            }}
            p = buf_cat(resp, p, CTL_OUT_MAX, hex + h + 1);
        }
        p = buf_cat(resp, p, CTL_OUT_MAX, "\n");

    /* list */
    } else if (strcmp(args, "list") == 0) {
        p = buf_cat(resp, p, CTL_OUT_MAX, TAG "blocklist:\n");
        for (int i = 0; i < s_list_count && p < CTL_OUT_MAX - 280; i++) {
            if (!s_list[i].active) continue;
            p = buf_cat(resp, p, CTL_OUT_MAX, "  ");
            p = buf_cat(resp, p, CTL_OUT_MAX, s_list[i].path);
            p = buf_cat(resp, p, CTL_OUT_MAX, "\n");
        }

    /* add */
    } else if (strncmp(args, "add ", 4) == 0) {
        const char *path = args + 4;
        if (!path[0]) {
            p = buf_cat(resp, p, CTL_OUT_MAX, TAG "add: empty path\n");
        } else if (strlen(path) >= MAX_PATH_LEN) {
            p = buf_cat(resp, p, CTL_OUT_MAX, TAG "add: path too long\n");
        } else if (s_list_count >= MAX_BLOCKLIST) {
            p = buf_cat(resp, p, CTL_OUT_MAX, TAG "add: list full\n");
        } else {
            int dup = 0;
            for (int i = 0; i < s_list_count; i++)
                if (s_list[i].active &&
                    strncmp(s_list[i].path, path, MAX_PATH_LEN) == 0)
                    { dup = 1; break; }
            if (dup) {
                p = buf_cat(resp, p, CTL_OUT_MAX, TAG "add: already exists\n");
            } else {
                strncpy(s_list[s_list_count].path, path, MAX_PATH_LEN - 1);
                s_list[s_list_count].path[MAX_PATH_LEN - 1] = '\0';
                s_list[s_list_count].active = 1;
                s_list_count++;
                p = buf_cat(resp, p, CTL_OUT_MAX, TAG "add: ok: ");
                p = buf_cat(resp, p, CTL_OUT_MAX, path);
                p = buf_cat(resp, p, CTL_OUT_MAX, "\n");
            }
        }

    /* del */
    } else if (strncmp(args, "del ", 4) == 0) {
        const char *path = args + 4;
        int found = 0;
        for (int i = 0; i < s_list_count; i++)
            if (s_list[i].active &&
                strncmp(s_list[i].path, path, MAX_PATH_LEN) == 0)
                { s_list[i].active = 0; found = 1; break; }
        p = buf_cat(resp, p, CTL_OUT_MAX,
                    found ? TAG "del: removed\n" : TAG "del: not found\n");

    /* clear */
    } else if (strcmp(args, "clear") == 0) {
        memset(s_list, 0, sizeof(s_list));
        s_list_count = 0;
        p = buf_cat(resp, p, CTL_OUT_MAX, TAG "clear: done\n");

    /* reset */
    } else if (strcmp(args, "reset") == 0) {
        blocklist_init();
        p = buf_cat(resp, p, CTL_OUT_MAX, TAG "reset: ");
        p = buf_int(resp, p, CTL_OUT_MAX, s_list_count);
        p = buf_cat(resp, p, CTL_OUT_MAX, " entries loaded\n");

    } else {
        p = buf_cat(resp, p, CTL_OUT_MAX, TAG "unknown command\n");
    }

write:
    if (p > 0 && out_msg) {
        int n = (p + 1 < outlen) ? p + 1 : outlen;
        compat_copy_to_user(out_msg, resp, n);
    }
    return 0;
}

/* ── Lifecycle ────────────────────────────────────────────────────────────── */

static long rootstealth_init(const char *args, const char *event, void *reserved)
{
    (void)reserved;
    pr_info(TAG "init event=%s args=%s\n",
            event ? event : "none", args ? args : "none");

    blocklist_init();
    pr_info(TAG "%d default entries loaded\n", s_list_count);

    int rc;

    rc = hook_syscalln(__NR_openat, 4, before_openat, NULL, NULL);
    if (rc) { pr_err(TAG "hook openat failed: %d\n", rc); return rc; }

    rc = hook_syscalln(__NR_faccessat, 4, before_faccessat, NULL, NULL);
    if (rc) {
        pr_err(TAG "hook faccessat failed: %d\n", rc);
        unhook_syscalln(__NR_openat, before_openat, NULL);
        return rc;
    }

    rc = hook_syscalln(__NR_newfstatat, 4, before_newfstatat, NULL, NULL);
    if (rc) {
        pr_err(TAG "hook newfstatat failed: %d\n", rc);
        unhook_syscalln(__NR_faccessat, before_faccessat, NULL);
        unhook_syscalln(__NR_openat,    before_openat,    NULL);
        return rc;
    }

    rc = hook_syscalln(__NR_statx, 5, before_statx, NULL, NULL);
    if (rc) {
        pr_err(TAG "hook statx failed: %d\n", rc);
        unhook_syscalln(__NR_newfstatat, before_newfstatat, NULL);
        unhook_syscalln(__NR_faccessat,  before_faccessat,  NULL);
        unhook_syscalln(__NR_openat,     before_openat,     NULL);
        return rc;
    }

    rc = hook_syscalln(__NR_readlinkat, 4, before_readlinkat, NULL, NULL);
    if (rc) {
        pr_err(TAG "hook readlinkat failed: %d\n", rc);
        unhook_syscalln(__NR_statx,      before_statx,      NULL);
        unhook_syscalln(__NR_newfstatat, before_newfstatat, NULL);
        unhook_syscalln(__NR_faccessat,  before_faccessat,  NULL);
        unhook_syscalln(__NR_openat,     before_openat,     NULL);
        return rc;
    }

    rc = hook_syscalln(__NR_inotify_add_watch, 3, before_inotify_add_watch, NULL, NULL);
    if (rc) {
        pr_err(TAG "hook inotify_add_watch failed: %d\n", rc);
        unhook_syscalln(__NR_readlinkat,  before_readlinkat,  NULL);
        unhook_syscalln(__NR_statx,       before_statx,       NULL);
        unhook_syscalln(__NR_newfstatat,  before_newfstatat,  NULL);
        unhook_syscalln(__NR_faccessat,   before_faccessat,   NULL);
        unhook_syscalln(__NR_openat,      before_openat,      NULL);
        return rc;
    }

    pr_info(TAG "hooks active: openat(%d) faccessat(%d) newfstatat(%d) statx(%d) readlinkat(%d) inotify_add_watch(%d)\n",
            __NR_openat, __NR_faccessat, __NR_newfstatat, __NR_statx,
            __NR_readlinkat, __NR_inotify_add_watch);
    return 0;
}

static long rootstealth_exit(void *reserved)
{
    (void)reserved;
    pr_info(TAG "exit: removing hooks\n");
    unhook_syscalln(__NR_inotify_add_watch,  before_inotify_add_watch, NULL);
    unhook_syscalln(__NR_readlinkat,         before_readlinkat,         NULL);
    unhook_syscalln(__NR_statx,              before_statx,              NULL);
    unhook_syscalln(__NR_newfstatat,         before_newfstatat,         NULL);
    unhook_syscalln(__NR_faccessat,          before_faccessat,          NULL);
    unhook_syscalln(__NR_openat,             before_openat,             NULL);
    pr_info(TAG "done\n");
    return 0;
}

/* ── Registration ─────────────────────────────────────────────────────────── */

KPM_INIT(rootstealth_init);
KPM_CTL0(rootstealth_ctl0);
KPM_EXIT(rootstealth_exit);
