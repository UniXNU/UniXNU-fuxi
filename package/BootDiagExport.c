// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi 13 (fuxi) diagnostic and UBWC scanout sysctl exports (aligned with UniXNU-sheng).
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kauth.h>
#include <sys/sysctl.h>
#include <pexpert/pexpert.h>

#define BDE_DC __attribute__((section("__DATA_CONST,__const")))

SYSCTL_DECL(_hw);

extern volatile int32_t native_dpu9_ubwc_mode __attribute__((weak_import));
extern bool native_dpu_ubwc_ready(void) __attribute__((weak_import));

static int unixnu_require_root(const struct sysctl_req *req) {
    if (!req->newptr) return 0;
    return kauth_cred_getuid(kauth_cred_get()) == 0 ? 0 : EPERM;
}

static int unixnu_dpu_ubwc_scanout SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    const bool ready = &native_dpu_ubwc_ready && native_dpu_ubwc_ready();
    int value = (ready && &native_dpu9_ubwc_mode)
        ? (int)__atomic_load_n(&native_dpu9_ubwc_mode, __ATOMIC_ACQUIRE)
        : 0;
    const int error = sysctl_handle_int(oidp, &value, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    if (value < 0 || value > 2) return EINVAL;
    if (value && !ready) return ENOTSUP;
    if (!&native_dpu9_ubwc_mode) return ENOTSUP;
    __atomic_store_n(&native_dpu9_ubwc_mode, (int32_t)value, __ATOMIC_RELEASE);
    return 0;
}

static const char d_dpu_ubwc_scanout[] BDE_DC =
    "Enable DPU UBWC 4.0 direct scanout (0=off, 1=apps, 2=all)";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_dpu_ubwc_scanout,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
            unixnu_dpu_ubwc_scanout, "I", d_dpu_ubwc_scanout);

static int unixnu_console_log SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!req->newptr) return 0;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    char buf[768];
    size_t len = req->newlen;
    if (len == 0) return 0;
    if (len >= sizeof(buf)) len = sizeof(buf) - 1;
    const int error = SYSCTL_IN(req, buf, len);
    if (error) return error;
    buf[len] = '\0';
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    if (len > 0) printf("%s\n", buf);
    return 0;
}

static const char d_console_log[] BDE_DC =
    "Append root diagnostic line to kernel msgbuf";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_console_log,
            CTLTYPE_STRING | CTLFLAG_WR | CTLFLAG_LOCKED, NULL, 0,
            unixnu_console_log, "A", d_console_log);
