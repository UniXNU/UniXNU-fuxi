// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi 13 (fuxi) diagnostic and UBWC scanout sysctl exports (aligned with UniXNU-sheng).
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kauth.h>
#include <sys/sysctl.h>
#include <kern/clock.h>
#include <mach/mach_time.h>
#include <pexpert/pexpert.h>
#include <IOKit/IOLib.h>
#include "FuxiIcc.h"

#define BDE_DC __attribute__((section("__DATA_CONST,__const")))

SYSCTL_DECL(_hw);
SYSCTL_DECL(_kern);

extern volatile int32_t native_dpu9_ubwc_mode __attribute__((weak_import));
extern bool native_dpu_ubwc_ready(void) __attribute__((weak_import));
extern bool fuxi_board_clock_monotonic_active(void) __attribute__((weak_import));
extern int fuxi_board_clock_monotonic_usecs(uint64_t sample[2]) __attribute__((weak_import));
extern int boot_reset_bootloader(char *text, unsigned cap) __attribute__((weak_import));
extern int boot_reset_mark_bootloader(char *text, unsigned cap) __attribute__((weak_import));
extern volatile uint32_t fuxi_panic_fastboot_armed __attribute__((weak_import));
extern int boot_reset_wdt_active(void) __attribute__((weak_import));
extern int32_t qcom_dsi_backlight_set_lhbm(uint32_t mode) __attribute__((weak_import));
extern uint32_t qcom_dsi_backlight_get_lhbm(void) __attribute__((weak_import));
extern int fuxi_fp_run_probe(void) __attribute__((weak_import));
extern size_t fuxi_fp_format_status(char *buf, size_t cap) __attribute__((weak_import));
extern int fuxi_fp_publish_mesa_dt(void) __attribute__((weak_import));
extern int fuxi_sleep_auto_control(int set, int value) __attribute__((weak_import));
extern int fuxi_sleep_after_control(int set, int value) __attribute__((weak_import));
extern int fuxi_sleep_test_control(int set, int value) __attribute__((weak_import));
extern int fuxi_sleep_modem_wake_control(int set, int value) __attribute__((weak_import));
extern int fuxi_sleep_ack(void) __attribute__((weak_import));
extern int fuxi_sleep_text(char *text, unsigned capacity) __attribute__((weak_import));
extern int fuxi_soc_sleep_text(char *text, unsigned capacity) __attribute__((weak_import));
extern volatile uint32_t sheng_wifi_sleep_off_enabled __attribute__((weak_import));
/* TMP_CAMDBG */
extern int qcom_camera_dbg_cmd(const char *cmd, char *out, uint32_t cap) __attribute__((weak_import));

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

// Monotonic clock sysctls expected by XNU clock_initialize_calendar, PerfPowerServices, locationd, and timed.
// Matches stock AppleDialogSPMIPMURTC OIDs (0x4914140..0x4914238): CTLFLAG_KERN on all 4 OIDs,
// 4-byte IU kern.monotonicclock, 8B/16B kern.monotonicclock_usecs, and RW+ANYBODY kern.monotoniclock_offset_usecs.
// Uses PMK8550 hardware RTC when board-clock!=0 is active, otherwise the architected counter in 1-us units. The counter runs through
// system sleep (kalama.dtsi arch_timer has no arm,no-tick-in-suspend), which clock_wakeup_calendar relies on: it takes the time slept
// from this clock's advance over mach_absolute_time, so a clock derived from mach_continuous_time would measure no sleep at all.
static int fuxi_read_monotonic_clock(uint64_t sample[2]) {
    if (&fuxi_board_clock_monotonic_active && fuxi_board_clock_monotonic_active() &&
        &fuxi_board_clock_monotonic_usecs) {
        return fuxi_board_clock_monotonic_usecs(sample);
    }
    uint64_t counter = 0, hz = 0;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    const uint64_t abs_ticks = mach_absolute_time();
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(counter));
    if (hz == 0) return EIO;
    sample[0] = counter / hz * 1000000ULL + counter % hz * 1000000ULL / hz;
    sample[1] = abs_ticks;
    return 0;
}

static int fuxi_sysctl_monotonicclock SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    uint32_t secs = 0;
    if (req->oldptr != USER_ADDR_NULL) {
        uint64_t sample[2] = {0, 0};
        const int error = fuxi_read_monotonic_clock(sample);
        if (error) return error;
        secs = (uint32_t)(sample[0] / 1000000ULL);
    }
    return SYSCTL_OUT(req, &secs, sizeof(secs));
}

static int fuxi_sysctl_monotonicclock_usecs SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    uint64_t sample[2] = {0, 0};
    const size_t size = req->oldlen > sizeof(sample[0]) ? sizeof(sample) : sizeof(sample[0]);
    if (req->oldptr != USER_ADDR_NULL) {
        const int error = fuxi_read_monotonic_clock(sample);
        if (error) return error;
    }
    return SYSCTL_OUT(req, sample, size);
}

static int fuxi_sysctl_monotonicclock_rate_usecs SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    const uint64_t rate = (&fuxi_board_clock_monotonic_active && fuxi_board_clock_monotonic_active())
        ? 1000000ULL
        : 1ULL;
    return SYSCTL_OUT(req, &rate, sizeof(rate));
}

static int64_t fuxi_monotoniclock_offset_us;
static uint32_t fuxi_monotoniclock_offset_set;

static int fuxi_sysctl_monotoniclock_offset_usecs SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    int64_t offset = 0;
    if (req->oldptr != USER_ADDR_NULL) {
        if (__atomic_load_n(&fuxi_monotoniclock_offset_set, __ATOMIC_ACQUIRE)) {
            offset = __atomic_load_n(&fuxi_monotoniclock_offset_us, __ATOMIC_ACQUIRE);
        } else {
            uint64_t sample[2] = {0, 0};
            const int error = fuxi_read_monotonic_clock(sample);
            if (error) return error;
            clock_sec_t secs = 0;
            clock_usec_t usecs = 0;
            clock_get_calendar_microtime(&secs, &usecs);
            const int64_t cal_us = (int64_t)secs * 1000000LL + (int64_t)usecs;
            offset = cal_us - (int64_t)sample[0];
        }
    }
    int error = SYSCTL_OUT(req, &offset, sizeof(offset));
    if (error || req->newptr == USER_ADDR_NULL) return error;
    if (req->newlen != sizeof(offset)) return EINVAL;
    int64_t next_offset = 0;
    error = SYSCTL_IN(req, &next_offset, sizeof(next_offset));
    if (error) return error;
    __atomic_store_n(&fuxi_monotoniclock_offset_us, next_offset, __ATOMIC_RELEASE);
    __atomic_store_n(&fuxi_monotoniclock_offset_set, 1u, __ATOMIC_RELEASE);
    return 0;
}

static const char d_monotonicclock[] BDE_DC =
    "Monotonic clock seconds";
static const char d_monotonicclock_usecs[] BDE_DC =
    "Monotonic clock microseconds with optional Mach absolute time sample";
static const char d_monotonicclock_rate_usecs[] BDE_DC =
    "Monotonic clock resolution in microseconds";
static const char d_monotoniclock_offset_usecs[] BDE_DC =
    "Calendar minus monotonic clock offset in microseconds";

SYSCTL_PROC(_kern, OID_AUTO, monotonicclock,
            CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_KERN | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_monotonicclock, "IU", d_monotonicclock);
SYSCTL_PROC(_kern, OID_AUTO, monotonicclock_usecs,
            CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_KERN | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_monotonicclock_usecs, "Q", d_monotonicclock_usecs);
SYSCTL_PROC(_kern, OID_AUTO, monotonicclock_rate_usecs,
            CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_KERN | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_monotonicclock_rate_usecs, "Q", d_monotonicclock_rate_usecs);
SYSCTL_PROC(_kern, OID_AUTO, monotoniclock_offset_usecs,
            CTLTYPE_QUAD | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_KERN | CTLFLAG_LOCKED,
            NULL, 0, fuxi_sysctl_monotoniclock_offset_usecs, "Q",
            d_monotoniclock_offset_usecs);

static int unixnu_icc SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    enum {kTextBytes = 8192};
    if (!&fuxi_icc_text) return ENOTSUP;
    if (!req->oldptr) {
        req->oldidx = kTextBytes;
        return 0;
    }
    char *text = (char *)IOMallocData(kTextBytes);
    if (!text) return ENOMEM;
    const size_t bytes = fuxi_icc_text(text, kTextBytes);
    const int error = bytes ? SYSCTL_OUT(req, text, bytes) : ENXIO;
    IOFreeData(text, kTextBytes);
    return error;
}

extern int fuxi_icc_enable_client(const char *client, int enable) __attribute__((weak_import));
static int unixnu_icc_client SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    char text[24] = "";
    const int error = sysctl_handle_string(oidp, text, sizeof text, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    unsigned at = 0;
    while (at < sizeof text - 2 && text[at] && text[at] != '=') at++;
    if (text[at] != '=' || !&fuxi_icc_enable_client) return EINVAL;
    text[at] = 0;
    return fuxi_icc_enable_client(text, text[at + 1] == '1') ? EIO : 0;
}
static const char d_icc_client[] BDE_DC = "Drop (name=0) or restore (name=1) one client's bandwidth votes for a measurement";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_icc_client, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_icc_client, "A", d_icc_client);
static const char d_icc[] BDE_DC = "Bus bandwidth clients and the votes of the bus clock managers";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_icc, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_icc, "A", d_icc);

extern size_t fuxi_mm_rail_text(char *out, size_t capacity) __attribute__((weak_import));
static int unixnu_mm SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    char text[320];
    if (!&fuxi_mm_rail_text) return ENOTSUP;
    if (!req->oldptr) {
        req->oldidx = sizeof(text);
        return 0;
    }
    const size_t bytes = fuxi_mm_rail_text(text, sizeof(text));
    return bytes ? SYSCTL_OUT(req, text, bytes + 1) : ENXIO;
}

extern int fuxi_mm_idle_control(int set, int value) __attribute__((weak_import));
static int unixnu_sleep_int(struct sysctl_oid *oidp, struct sysctl_req *req, int (*control)(int, int));
static int unixnu_mm_idle SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_mm_idle_control ? unixnu_sleep_int(oidp, req, fuxi_mm_idle_control) : ENOTSUP;
}
static const char d_mm_idle[] BDE_DC = "Multimedia rails follow the display clock while no camera or video client holds them";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_mm_idle, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_mm_idle, "I", d_mm_idle);
extern void qcom_dpu9_fuxi_set_autorefresh(bool on) __attribute__((weak_import));
extern volatile uint32_t native_dpu9_tx[5] __attribute__((weak_import));
static int unixnu_dpu_autorefresh_control(int set, int value) {
    if (set && (value < 0 || value > 1)) return -2;
    if (set) qcom_dpu9_fuxi_set_autorefresh(value != 0);
    return set ? 0 : !native_dpu9_tx[4];
}
static int unixnu_dpu_autorefresh SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &qcom_dpu9_fuxi_set_autorefresh && &native_dpu9_tx ? unixnu_sleep_int(oidp, req, unixnu_dpu_autorefresh_control) : ENOTSUP;
}
static int unixnu_dpu_tx SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    char text[128];
    if (!&native_dpu9_tx) return ENOTSUP;
    const int n = snprintf(text, sizeof(text), "started=%u sent=%u queued=%u timeouts=%u", native_dpu9_tx[0], native_dpu9_tx[1],
                           native_dpu9_tx[2], native_dpu9_tx[3]);
    return SYSCTL_OUT(req, text, (size_t)n + 1);
}
static const char d_dpu_autorefresh[] BDE_DC = "1 sends the last frame to the panel at every tearing-effect pulse, 0 sends each frame once";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_dpu_autorefresh, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_dpu_autorefresh, "I", d_dpu_autorefresh);
static const char d_dpu_tx[] BDE_DC = "Frames sent to the panel";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_dpu_tx, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_dpu_tx, "A", d_dpu_tx);
extern int armcpu_psci_idle_control(int set, int value) __attribute__((weak_import));
extern size_t armcpu_psci_idle_text(char *out, size_t size) __attribute__((weak_import));
static int unixnu_cpu_idle SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &armcpu_psci_idle_control ? unixnu_sleep_int(oidp, req, armcpu_psci_idle_control) : ENOTSUP;
}
static int unixnu_cpu_idle_stat SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    char text[768];
    if (!&armcpu_psci_idle_text) return ENOTSUP;
    const size_t n = armcpu_psci_idle_text(text, sizeof(text));
    return n ? SYSCTL_OUT(req, text, n + 1) : ENXIO;
}
static const char d_cpu_idle[] BDE_DC = "How idle cores power down (ArmCpuPsciIdle.h armcpu-psci-idle)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_cpu_idle, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_cpu_idle, "I", d_cpu_idle);
static const char d_cpu_idle_stat[] BDE_DC = "Power-downs of each core";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_cpu_idle_stat, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_cpu_idle_stat, "A", d_cpu_idle_stat);
static const char d_mm[] BDE_DC = "Multimedia rails, display core clock and display auto refresh";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_mm, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_mm, "A", d_mm);

// Root-only bootloader reset control backed by BootReset.c (SM8550 PMK8550 SDAM48=0x02 + PSCI SYSTEM_RESET).
// Write 1 to mark SDAM48 and immediately reset into fastboot; write 2 to mark SDAM48 only.
static int unixnu_reboot_bootloader SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    int value = 0;
    const int error = sysctl_handle_int(oidp, &value, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    char msg[128];
    msg[0] = '\0';
    if (value == 2) {
        if (!&boot_reset_mark_bootloader) return ENOTSUP;
        const int rc = boot_reset_mark_bootloader(msg, sizeof(msg));
        printf("[fuxi-reset] sysctl mark: %s (rc=%d)\n", msg, rc);
        return rc ? EIO : 0;
    }
    if (value != 1) return EINVAL;
    if (!&boot_reset_bootloader) return ENOTSUP;
    const int rc = boot_reset_bootloader(msg, sizeof(msg));
    printf("[fuxi-reset] sysctl bootloader: %s (rc=%d)\n", msg, rc);
    return rc ? EIO : 0;
}

static const char d_reboot_bootloader[] BDE_DC =
    "Reboot into fastboot via PMK8550 SDAM48 (1=mark+reset, 2=mark only)";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_reboot_bootloader,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
            unixnu_reboot_bootloader, "I", d_reboot_bootloader);

static int unixnu_panic_fastboot SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    int val = 0;
    if (&fuxi_panic_fastboot_armed &&
        __atomic_load_n(&fuxi_panic_fastboot_armed, __ATOMIC_ACQUIRE) != 0u) {
        val |= 1;
    }
    if (&boot_reset_wdt_active && boot_reset_wdt_active()) {
        val |= 2;
    }
    return SYSCTL_OUT(req, &val, sizeof(val));
}

static const char d_panic_fastboot[] BDE_DC =
    "Auto-fastboot on panic/hang status bitmask (bit0=SDAM+panic-hook armed, bit1=Gunyah 30s WDT active)";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_panic_fastboot,
            CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_panic_fastboot, "I", d_panic_fastboot);

static int unixnu_fod_lhbm SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    int val = (&qcom_dsi_backlight_get_lhbm) ? (int)qcom_dsi_backlight_get_lhbm() : 0;
    const int error = sysctl_handle_int(oidp, &val, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    if (val < 0 || val > 3) return EINVAL;
    if (!&qcom_dsi_backlight_set_lhbm) return ENOTSUP;
    const int32_t rc = qcom_dsi_backlight_set_lhbm((uint32_t)val);
    return rc == 0 ? 0 : EIO;
}

static const char d_fod_lhbm[] BDE_DC =
    "Samsung E6 optical FOD LHBM spotlight (0=off, 1=white-1000nit, 2=green-500nit, 3=hbm-fod)";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_fod_lhbm,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fod_lhbm, "I", d_fod_lhbm);

static int unixnu_fp_probe SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    int val = 0;
    const int error = sysctl_handle_int(oidp, &val, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    if (val == 1) {
        if (!&fuxi_fp_run_probe) return ENOTSUP;
        return fuxi_fp_run_probe();
    }
    if (val == 2) {
        if (!&fuxi_fp_publish_mesa_dt) return ENOTSUP;
        return fuxi_fp_publish_mesa_dt();
    }
    return EINVAL;
}

static const char d_fp_probe[] BDE_DC =
    "Optical fingerprint bring-up probe (write 1=run QTEE+gffuxi+km64 probe, 2=publish /arm-io/mesa)";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_fp_probe,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fp_probe, "I", d_fp_probe);

static int unixnu_fp_status SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    char out[384];
    out[0] = '\0';
    if (&fuxi_fp_format_status) {
        (void)fuxi_fp_format_status(out, sizeof(out));
    } else {
        strlcpy(out, "unavailable", sizeof(out));
    }
    const size_t olen = strlen(out) + 1;
    if (!req->oldptr) {
        req->oldidx = olen;
        return 0;
    }
    const size_t copy = olen < req->oldlen ? olen : req->oldlen;
    return SYSCTL_OUT(req, out, copy);
}

static const char d_fp_status[] BDE_DC =
    "Xiaomi 13 Goodix optical fingerprint + SM8550 QTEE status";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_fp_status,
            CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fp_status, "A", d_fp_status);
// hw.fuxi_video: VideoToolbox's paravirtualized codecs since the boot (QcomIris kernel/VtHost.cpp) and the VPU (VideoProbe.cpp), read
// only. Two readings a known time apart give the frames a second decoded and encoded.
extern volatile uint32_t vt_host_sessions __attribute__((weak_import)), vt_host_frames_in __attribute__((weak_import)),
    vt_host_frames_out __attribute__((weak_import)), vt_host_frames_dropped __attribute__((weak_import)),
    vt_host_errors __attribute__((weak_import)), vt_host_error_stage __attribute__((weak_import));
extern volatile int32_t vt_host_error_value __attribute__((weak_import));
extern volatile uint32_t vt_host_writer_waits[12] __attribute__((weak_import)), vt_host_copies[3] __attribute__((weak_import));
extern char vt_host_trace[8][112] __attribute__((weak_import));   // 8 with QCOM_IRIS_HEAP_TABLES
extern volatile uint32_t vt_host_trace_count __attribute__((weak_import));
extern char native_video_fw_error[6][200] __attribute__((weak_import));
extern volatile uint32_t native_video_fw_errors __attribute__((weak_import));

static int unixnu_fuxi_video SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&vt_host_sessions || !&vt_host_trace_count || !&native_video_fw_errors) return ENOTSUP;
    char out[1792];
    int at = snprintf(out, sizeof(out), "sessions=%u in=%u out=%u dropped=%u errors=%u last=%u/%d fwerrors=%u\n", vt_host_sessions,
                      vt_host_frames_in, vt_host_frames_out, vt_host_frames_dropped, vt_host_errors, vt_host_error_stage,
                      vt_host_error_value, native_video_fw_errors);
    // The frames of recordings: how many waited for the GPU to finish them, for how long, and the copies into the encoder's buffers.
    if (&vt_host_writer_waits && &vt_host_copies) {
        const volatile uint32_t *n = vt_host_writer_waits, *c = vt_host_copies;
        at += snprintf(out + at, sizeof(out) - (size_t)at,
                       "encoder frames=%u waited=%u us=%u max=%u gave up=%u | <1ms %u <2 %u <4 %u <8 %u <16 %u more %u | unnamed=%u | "
                       "copies=%u us=%u max=%u\n", n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8], n[9], n[10], n[11], c[0], c[1], c[2]);
    }
    const uint32_t lines = vt_host_trace_count;
    for (uint32_t i = lines > 8 ? lines - 8 : 0; i < lines && at < (int)sizeof(out) - 114; ++i)
        at += snprintf(out + at, sizeof(out) - (size_t)at, "%.111s%s", vt_host_trace[i % 8],
                       strnstr(vt_host_trace[i % 8], "\n", sizeof(vt_host_trace[0])) ? "" : "\n");
    if (native_video_fw_errors && at < (int)sizeof(out) - 210)
        at += snprintf(out + at, sizeof(out) - (size_t)at, "fw: %.199s\n", native_video_fw_error[0]);
    return SYSCTL_OUT(req, out, (size_t)at + 1);
}
static const char d_fuxi_video[] BDE_DC = "Video codec sessions, frames, errors and the host's last lines";
SYSCTL_PROC(_hw, OID_AUTO, fuxi_video,
            CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fuxi_video, "A", d_fuxi_video);

extern uint32_t qcom_qsh_gyro_status_text(char *out, uint32_t capacity) __attribute__((weak_import));   // QcomQshSensors
extern volatile int32_t native_qrtr_stats[16] __attribute__((weak_import));                              // ShengQrtr.c

static int unixnu_fuxi_gyro SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&qcom_qsh_gyro_status_text) return ENOTSUP;
    char out[768];
    uint32_t at = qcom_qsh_gyro_status_text(out, sizeof(out) - 128);
    if (!at) return ENOTSUP;
    if (&native_qrtr_stats)
        at += (uint32_t)snprintf(out + at, sizeof(out) - at, " qrtr_in=%d out=%d refused=%d resume=%d late=%d owed=%d", native_qrtr_stats[2],
                                 native_qrtr_stats[4], native_qrtr_stats[5], native_qrtr_stats[14], native_qrtr_stats[15] & 0xffff,
                                 (int)((uint32_t)native_qrtr_stats[15] >> 16));
    return SYSCTL_OUT(req, out, (size_t)at + 1);
}
static const char d_fuxi_gyro[] BDE_DC = "Gyro stream, requests, camera window reads and IPC router flow control";
SYSCTL_PROC(_hw, OID_AUTO, fuxi_gyro,
            CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fuxi_gyro, "A", d_fuxi_gyro);
extern uint32_t qcom_qsh_sensors_status_text(char *out, uint32_t capacity) __attribute__((weak_import));   // QcomQshSensors
static int unixnu_fuxi_sensors SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&qcom_qsh_sensors_status_text) return ENOTSUP;
    char out[640];
    const uint32_t n = qcom_qsh_sensors_status_text(out, sizeof(out));
    return n ? SYSCTL_OUT(req, out, (size_t)n + 1) : ENOTSUP;
}
static const char d_fuxi_sensors[] BDE_DC = "Sensor hub: demand in us / stream / Hz / events of each sensor";
SYSCTL_PROC(_hw, OID_AUTO, fuxi_sensors,
            CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fuxi_sensors, "A", d_fuxi_sensors);
extern volatile uint32_t native_xigua_wan[32] __attribute__((weak_import));       // QcomSdx70Baseband
extern volatile uint32_t native_xigua_wan_irq[4] __attribute__((weak_import));
static int unixnu_fuxi_wan SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&native_xigua_wan || !&native_xigua_wan_irq) return ENOTSUP;
    char out[192];
    const int n = snprintf(out, sizeof(out), "stage=%u error=%u rx_packets=%u rx_buffers=%u tx=%u irq=%u irq_empty=%u attach=%d", native_xigua_wan[1],
                           native_xigua_wan[2], native_xigua_wan[29], native_xigua_wan[14], native_xigua_wan[16], native_xigua_wan_irq[0],
                           native_xigua_wan_irq[1], (int)native_xigua_wan_irq[2]);
    return SYSCTL_OUT(req, out, (size_t)n + 1);
}
static const char d_fuxi_wan[] BDE_DC = "Mobile data rings: stage, error, packets and the data engine's interrupts";
SYSCTL_PROC(_hw, OID_AUTO, fuxi_wan,
            CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fuxi_wan, "A", d_fuxi_wan);
// Battery, charger DSP and adapter session as ShengBattery.cpp last read them; the read itself touches no hardware.
extern volatile int32_t native_battery_stats[16] __attribute__((weak_import));
extern volatile int32_t native_charger_stats[16] __attribute__((weak_import));
extern volatile int32_t native_charger_auth_stats[32] __attribute__((weak_import));
extern volatile int32_t native_charge_thermal_stats[18] __attribute__((weak_import));
static int unixnu_charger_diag SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&native_battery_stats || !&native_charger_stats || !&native_charger_auth_stats || !&native_charge_thermal_stats)
        return ENOTSUP;
    const volatile int32_t *b = native_battery_stats, *c = native_charger_stats,
                           *a = native_charger_auth_stats, *t = native_charge_thermal_stats;
    char text[1280];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
    static const char kFormat[] BDE_DC =
        "battery: pct=%d mv=%d ma=%d temp=%d flags=%x full=%d design=%d cycles=%d\n"
        "charger: online=%d type=%d adapter=%d real=%d icl=%d max=%d mv=%d ma=%d status=%d chgtype=%d level=%d fcc=%d watts=%d auth=%x\n"
        "session: state=%d attach=%d result=%d last=%d gauge=%d adapter=%d pending=%x reads=%d writes=%d errors=%d timeouts=%d retries=%d host=%d valid=%x\n"
        "adapter: svid=%x pdo2=%08x id=%08x apdo=%d watts=%d fast=%d pps_ptf=%d version=%x mv=%d temp=%d pd_state=%d uvdm=%d verify=%d\n"
        "pump: ok=%d ibus=%d vbus=%d vbat=%d fg_fast=%d\n"
        "thermal: flags=%x shell=%d quiet=%d cpu=%d pa0=%d chg0=%d usb=%d level=%d/%d wireless=%d/%d sets=%d res=%d/%d faults=%d ticks=%d\n";
    const int n = snprintf(text, sizeof text, kFormat,
        b[1], b[2], b[3], b[4], b[5], b[11], b[12], b[13],
        c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12], c[13],
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13],
        a[14], a[15], a[16], a[17], a[18], a[19], a[20], a[26], a[27], a[28], a[29], a[30], a[31],
        a[21], a[22], a[23], a[24], a[25],
        t[0], t[1], t[2], t[16], t[17], t[5], t[6], t[7], t[8], t[9], t[10], t[11], t[12], t[13], t[14], t[15]);
#pragma clang diagnostic pop
    if (n < 0) return EINVAL;
    return SYSCTL_OUT(req, text, strlen(text) + 1);
}
static const char d_charger_diag[] BDE_DC = "Read-only battery, charger and adapter session state";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_charger_diag, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0,
            unixnu_charger_diag, "A", d_charger_diag);
// Platform sleep (FuxiSleep.cpp; its header lists the test stages) and the SoC's own sleep counters (FuxiSleepStats.cpp).
static int unixnu_sleep_int(struct sysctl_oid *oidp, struct sysctl_req *req, int (*control)(int, int)) {
    int value = control(0, 0);
    const int error = sysctl_handle_int(oidp, &value, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    switch (control(1, value)) {
    case 0: return 0;
    case -1: return ENOTSUP;
    case -2: return EINVAL;
    case -3: return EBUSY;
    case -4: return EAGAIN;    // the test stage before this one has not passed
    default: return EIO;
    }
}
static int unixnu_sleep_ack_control(int set, int value) {
    if (!set) return 0;
    return value == 1 ? fuxi_sleep_ack() : -2;
}
static int unixnu_sleep_auto SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_sleep_auto_control ? unixnu_sleep_int(oidp, req, fuxi_sleep_auto_control) : ENOTSUP;
}
static int unixnu_sleep_after SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_sleep_after_control ? unixnu_sleep_int(oidp, req, fuxi_sleep_after_control) : ENOTSUP;
}
static int unixnu_sleep_test SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_sleep_test_control ? unixnu_sleep_int(oidp, req, fuxi_sleep_test_control) : ENOTSUP;
}
static int unixnu_sleep_modem_wake SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_sleep_modem_wake_control ? unixnu_sleep_int(oidp, req, fuxi_sleep_modem_wake_control) : ENOTSUP;
}
static int unixnu_sleep_ack SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_sleep_ack ? unixnu_sleep_int(oidp, req, unixnu_sleep_ack_control) : ENOTSUP;
}
static int unixnu_sleep_string(struct sysctl_req *req, int (*text)(char *, unsigned)) {
    char out[1280];
    out[0] = '\0';
    if (!req->oldptr) {
        req->oldidx = sizeof(out);
        return 0;
    }
    const int error = text(out, (unsigned)sizeof(out));
    return error ? error : SYSCTL_OUT(req, out, strlen(out) + 1);
}
static int unixnu_sleep_stat SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    return &fuxi_sleep_text ? unixnu_sleep_string(req, fuxi_sleep_text) : ENOTSUP;
}
static int unixnu_soc_sleep SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    return &fuxi_soc_sleep_text ? unixnu_sleep_string(req, fuxi_soc_sleep_text) : ENOTSUP;
}
static int unixnu_wifi_sleep_control(int set, int value) {
    if (!set) return (int)__atomic_load_n(&sheng_wifi_sleep_off_enabled, __ATOMIC_ACQUIRE);
    if (value < 0 || value > 2) return -2;
    __atomic_store_n(&sheng_wifi_sleep_off_enabled, (uint32_t)value, __ATOMIC_RELEASE);
    return 0;
}
static int unixnu_wifi_sleep_off SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_wifi_sleep_off_enabled ? unixnu_sleep_int(oidp, req, unixnu_wifi_sleep_control) : ENOTSUP;
}
static const char d_wifi_sleep_off[] BDE_DC = "Wi-Fi across system sleep (0 stay associated, 1 radio off, 2 also MHI M3)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_wifi_sleep_off, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_wifi_sleep_off, "I", d_wifi_sleep_off);
static const char d_sleep_auto[] BDE_DC = "Automatic system sleep (0 held awake, 1 iOS sleeps by itself)";
static const char d_sleep_after[] BDE_DC = "Seconds a sleep test lasts (5 to 20)";
static const char d_sleep_test[] BDE_DC = "Write a sleep test stage 1 to 6; read the last result";
static const char d_sleep_modem_wake[] BDE_DC = "The modem's doorbells end a system sleep (0 no, 1 yes)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_sleep_modem_wake, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_sleep_modem_wake, "I", d_sleep_modem_wake);
static const char d_sleep_ack[] BDE_DC = "Write 1 within 180 s of a sleep test or the phone is reset";
static const char d_sleep_stat[] BDE_DC = "Platform sleep state";
static const char d_soc_sleep[] BDE_DC = "AOSS, CX, DDR and subsystem sleep counters";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_sleep_auto, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_sleep_auto, "I", d_sleep_auto);
SYSCTL_PROC(_kern, OID_AUTO, unixnu_sleep_after, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_sleep_after, "I", d_sleep_after);
SYSCTL_PROC(_kern, OID_AUTO, unixnu_sleep_test, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_sleep_test, "I", d_sleep_test);
SYSCTL_PROC(_kern, OID_AUTO, unixnu_sleep_ack, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_sleep_ack, "I", d_sleep_ack);
SYSCTL_PROC(_kern, OID_AUTO, unixnu_sleep_stat, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_sleep_stat, "A", d_sleep_stat);
SYSCTL_PROC(_kern, OID_AUTO, unixnu_soc_sleep, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_soc_sleep, "A", d_soc_sleep);

extern volatile uint64_t sheng_frame_gaps[12] __attribute__((weak_import));
extern volatile uint32_t native_legacy_frame_lag[8] __attribute__((weak_import));      // refreshes shown after the requested time: -2 to 4, unknown
extern volatile uint32_t native_legacy_timed_present __attribute__((weak_import));
static int unixnu_frames SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&sheng_frame_gaps) return ENOTSUP;
    uint64_t v[12];
    char out[384];
    int at = 0;
    for (unsigned i = 0; i < 12; i++) v[i] = req->oldptr ? __atomic_exchange_n(&sheng_frame_gaps[i], 0, __ATOMIC_RELAXED) : sheng_frame_gaps[i];
    at = snprintf(out, sizeof out, "frames=%llu gaps=", v[0]);
    for (unsigned i = 1; i < 10; i++) at += snprintf(out + at, sizeof out - (size_t)at, "%s%llu", i > 1 ? "," : "", v[i]);
    at += snprintf(out + at, sizeof out - (size_t)at, " longest_us=%llu total_us=%llu", v[10], v[11]);
    if (&native_legacy_frame_lag) for (unsigned i = 0; i < 8; i++)
        at += snprintf(out + at, sizeof out - (size_t)at, "%s%u", i ? "," : " lag=",
                       req->oldptr ? __atomic_exchange_n(&native_legacy_frame_lag[i], 0, __ATOMIC_RELAXED) : native_legacy_frame_lag[i]);
    return SYSCTL_OUT(req, out, strlen(out) + 1);
}
static const char d_frames[] BDE_DC = "Refreshes between shown frames since the last read: 1 to 7, 8 to 30, longer";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_frames, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_frames, "A", d_frames);
extern int sheng_edge_gpu_render_boost;
static int unixnu_prime_rule_control(int set, int value) {
    if (!set) return sheng_edge_gpu_render_boost;
    if (value < 0 || value > 2) return -2;
    __atomic_store_n(&sheng_edge_gpu_render_boost, value, __ATOMIC_RELEASE);
    return 0;
}
static int unixnu_prime_rule SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return unixnu_sleep_int(oidp, req, unixnu_prime_rule_control);
}
static const char d_prime_rule[] BDE_DC = "Threads that get the prime core: 0 foreground, 1 GPU clients, 2 by demand (boot argument edge-gpu-render-boost)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_prime_rule, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_prime_rule, "I", d_prime_rule);
static int unixnu_timed_present_control(int set, int value) {
    if (!set) return (int)native_legacy_timed_present;
    if (value < 0 || value > 1) return -2;
    native_legacy_timed_present = (uint32_t)value;
    return 0;
}
static int unixnu_timed_present SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &native_legacy_timed_present ? unixnu_sleep_int(oidp, req, unixnu_timed_present_control) : ENOTSUP;
}
static const char d_timed_present[] BDE_DC = "Swaps wait for the display time the compositor asked for (boot argument gop-timed-present)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_timed_present, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_timed_present, "I", d_timed_present);
extern int sheng_cpufreq_floor_control(int set, int value) __attribute__((weak_import));
extern int sheng_cpufreq_clocks_text(char *out, size_t capacity, int clear) __attribute__((weak_import));
static int unixnu_cpu_floor SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_cpufreq_floor_control ? unixnu_sleep_int(oidp, req, sheng_cpufreq_floor_control) : ENOTSUP;
}
static const char d_cpu_floor[] BDE_DC = "Lowest CPU frequency in MHz held for a measurement (0 governor)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_cpu_floor, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_cpu_floor, "I", d_cpu_floor);
static int unixnu_cpu_clocks SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&sheng_cpufreq_clocks_text) return ENOTSUP;
    char out[256];
    const int n = sheng_cpufreq_clocks_text(out, sizeof out, req->oldptr != 0);
    return SYSCTL_OUT(req, out, (size_t)n + 1);
}
static const char d_cpu_clocks[] BDE_DC = "Per frequency domain since the last read: mean MHz, busy per mille, mean MHz while busy";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_cpu_clocks, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_cpu_clocks, "A", d_cpu_clocks);
extern uint32_t sheng_gpu_held_level __attribute__((weak_import));
static int unixnu_gpu_level_control(int set, int value) {
    if (!set) return (int)__atomic_load_n(&sheng_gpu_held_level, __ATOMIC_ACQUIRE);
    if (value < 0 || value > 8) return -2;
    __atomic_store_n(&sheng_gpu_held_level, (uint32_t)value, __ATOMIC_RELEASE);
    return 0;
}
static int unixnu_gpu_level SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_gpu_held_level ? unixnu_sleep_int(oidp, req, unixnu_gpu_level_control) : ENOTSUP;
}
extern uint64_t sheng_gpu_clock_sum[4] __attribute__((weak_import));
extern uint32_t sheng_gpu_deadline_boosts __attribute__((weak_import));
static int unixnu_gpu_clocks SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&sheng_gpu_clock_sum) return ENOTSUP;
    uint64_t v[4];
    char out[192];
    for (unsigned i = 0; i < 4; i++)
        v[i] = req->oldptr ? __atomic_exchange_n(&sheng_gpu_clock_sum[i], 0, __ATOMIC_RELAXED) : __atomic_load_n(&sheng_gpu_clock_sum[i], __ATOMIC_RELAXED);
    const int n = snprintf(out, sizeof out, "mhz=%llu busy_pm=%llu busy_mhz=%llu busy_us=%llu late_boosts=%u", v[0] ? v[1] / v[0] : 0,
                           v[0] ? v[2] * 1000 / v[0] : 0, v[2] ? v[3] / v[2] : 0, v[2], sheng_gpu_deadline_boosts);
    return SYSCTL_OUT(req, out, (size_t)n + 1);
}
static const char d_gpu_clocks[] BDE_DC = "GPU since the last read: mean MHz, busy per mille, mean MHz while busy, busy us; boosts for late frames since boot";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_gpu_clocks, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_gpu_clocks, "A", d_gpu_clocks);
static const char d_gpu_level[] BDE_DC = "GPU level held for a measurement (0 governor, 1 to 8 for 220 to 680 MHz)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_gpu_level, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_gpu_level, "I", d_gpu_level);

/* TMP_CAMDBG: temporary live camera MMIO/bisect debug sysctl (removed after bring-up) */
static int unixnu_fuxi_cam_dbg SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    if (!&qcom_camera_dbg_cmd) return ENOTSUP;
    char in[512];
    in[0] = '\0';
    if (req->newptr && req->newlen > 0) {
        size_t n = req->newlen;
        if (n >= sizeof(in)) n = sizeof(in) - 1;
        const int err = SYSCTL_IN(req, in, n);
        if (err) return err;
        in[n] = '\0';
    }
    char out[1536];
    out[0] = '\0';
    (void)qcom_camera_dbg_cmd(in, out, (uint32_t)sizeof(out));
    const size_t olen = strlen(out) + 1;
    if (!req->oldptr) {
        req->oldidx = olen;
        return 0;
    }
    const size_t copy = olen < req->oldlen ? olen : req->oldlen;
    return SYSCTL_OUT(req, out, copy);
}

static const char d_fuxi_cam_dbg[] BDE_DC =
    "TMP_CAMDBG live camera MMIO/PERF/bisect debug command";
SYSCTL_PROC(_hw, OID_AUTO, fuxi_cam_dbg,
            CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
            unixnu_fuxi_cam_dbg, "A", d_fuxi_cam_dbg);

/* Tap to Wake & Raise to Wake runtime toggles accessible from sandboxed Settings/SpringBoard. */
extern volatile uint32_t fuxi_ttw_enabled __attribute__((weak_import));
volatile uint32_t fuxi_rtw_enabled = 1u;

static int
fuxi_sysctl_ttw SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
    int val = (&fuxi_ttw_enabled) ? (int)__atomic_load_n(&fuxi_ttw_enabled, __ATOMIC_ACQUIRE) : 0;
    const int err = sysctl_handle_int(oidp, &val, 0, req);
    if (err || !req->newptr) return err;
    if (&fuxi_ttw_enabled) {
        const uint32_t next = val ? 1u : 0u;
        __atomic_store_n(&fuxi_ttw_enabled, next, __ATOMIC_RELEASE);
        printf("[fuxi-wake] sysctl kern.fuxi_ttw=%u\n", next);
    }
    return 0;
}

static int
fuxi_sysctl_rtw SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
    int val = (int)__atomic_load_n(&fuxi_rtw_enabled, __ATOMIC_ACQUIRE);
    const int err = sysctl_handle_int(oidp, &val, 0, req);
    if (err || !req->newptr) return err;
    const uint32_t next = val ? 1u : 0u;
    __atomic_store_n(&fuxi_rtw_enabled, next, __ATOMIC_RELEASE);
    printf("[fuxi-wake] sysctl kern.fuxi_rtw=%u\n", next);
    return 0;
}

static const char d_fuxi_ttw[] BDE_DC = "Enable Xiaomi 13 Tap to Wake (0=off, 1=on)";
static const char d_fuxi_rtw[] BDE_DC = "Enable Xiaomi 13 Raise to Wake (0=off, 1=on)";
SYSCTL_PROC(_kern, OID_AUTO, fuxi_ttw,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_ttw, "I", d_fuxi_ttw);
SYSCTL_PROC(_kern, OID_AUTO, fuxi_rtw,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_rtw, "I", d_fuxi_rtw);

/* 3-mode thermal & CPU/GPU performance profile selector: 0=均衡(Balanced), 1=省电(PowerSave), 2=性能(Performance). */
extern volatile uint32_t sheng_power_mode __attribute__((weak_import));
extern void sheng_power_policy_set_mode(uint32_t mode, int from_userspace) __attribute__((weak_import));

static int
fuxi_sysctl_power_mode SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
    int val = (&sheng_power_mode) ? (int)__atomic_load_n(&sheng_power_mode, __ATOMIC_ACQUIRE) : 0;
    const int err = sysctl_handle_int(oidp, &val, 0, req);
    if (err || !req->newptr) return err;
    if (val < 0 || val > 2) return EINVAL;
    if (&sheng_power_policy_set_mode) {
        sheng_power_policy_set_mode((uint32_t)val, 1);
    } else if (&sheng_power_mode) {
        __atomic_store_n(&sheng_power_mode, (uint32_t)val, __ATOMIC_RELEASE);
    }
    printf("[fuxi-pm] sysctl kern.fuxi_power_mode=%d (0=Balanced,1=PowerSave,2=Performance)\n", val);
    return 0;
}

static const char d_fuxi_power_mode[] BDE_DC =
    "Xiaomi 13 thermal & CPU/GPU mode (0=Balanced, 1=PowerSave, 2=Performance)";
SYSCTL_PROC(_kern, OID_AUTO, fuxi_power_mode,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_power_mode, "I", d_fuxi_power_mode);

/* Extreme thermal bypass (0=normal, 1=remove all software thermal caps) & extreme perf lock (0=normal, 1=lock CPU/L3/Mem/GPU to max). */
volatile uint32_t fuxi_extreme_thermal = 0u;
volatile uint32_t fuxi_extreme_perf = 0u;

static int
fuxi_sysctl_extreme_thermal SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
    int val = (int)__atomic_load_n(&fuxi_extreme_thermal, __ATOMIC_ACQUIRE);
    const int err = sysctl_handle_int(oidp, &val, 0, req);
    if (err || !req->newptr) return err;
    const uint32_t next = val ? 1u : 0u;
    __atomic_store_n(&fuxi_extreme_thermal, next, __ATOMIC_RELEASE);
    printf("[fuxi-pm] sysctl kern.fuxi_extreme_thermal=%u\n", next);
    return 0;
}

static int
fuxi_sysctl_extreme_perf SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
    int val = (int)__atomic_load_n(&fuxi_extreme_perf, __ATOMIC_ACQUIRE);
    const int err = sysctl_handle_int(oidp, &val, 0, req);
    if (err || !req->newptr) return err;
    const uint32_t next = val ? 1u : 0u;
    __atomic_store_n(&fuxi_extreme_perf, next, __ATOMIC_RELEASE);
    printf("[fuxi-pm] sysctl kern.fuxi_extreme_perf=%u\n", next);
    return 0;
}

static const char d_fuxi_extreme_thermal[] BDE_DC =
    "Xiaomi 13 extreme thermal bypass (0=off, 1=disable software thermal throttling)";
SYSCTL_PROC(_kern, OID_AUTO, fuxi_extreme_thermal,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_extreme_thermal, "I", d_fuxi_extreme_thermal);

static const char d_fuxi_extreme_perf[] BDE_DC =
    "Xiaomi 13 extreme performance mode (0=off, 1=lock CPU/L3/DDR/GPU to maximum)";
SYSCTL_PROC(_kern, OID_AUTO, fuxi_extreme_perf,
            CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_extreme_perf, "I", d_fuxi_extreme_perf);

/* Virtual touch/swipe injection for remote automation (coordinates in 1080x2400 panel pixels). */
extern void fuxi_touch_inject(int px, int py, int down) __attribute__((weak_import));
extern void fuxi_touch_tap(int px, int py, int ms) __attribute__((weak_import));
extern void fuxi_touch_swipe(int x1, int y1, int x2, int y2, int ms) __attribute__((weak_import));

static const char *skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t') p++;
    return p;
}
static int parse_int_arg(const char **pp, int *out) {
    const char *p = skip_ws(*pp);
    if (!*p) return 0;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    int v = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
    *out = neg ? -v : v;
    *pp = p;
    return 1;
}

static int
fuxi_sysctl_touch SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
    char buf[96];
    snprintf(buf, sizeof(buf), "usage: tap x y [ms] | swipe x1 y1 x2 y2 [ms] | down x y | up");
    int err = sysctl_handle_string(oidp, buf, sizeof(buf), req);
    if (err || !req->newptr) return err;
    if (!(&fuxi_touch_inject)) return ENODEV;
    const char *p = skip_ws(buf);
    int a = 0, b = 0, c = 0, d = 0, e = 0;
    if (strncmp(p, "tap", 3) == 0 && (p[3] == ' ' || p[3] == '\t')) {
        p += 3;
        if (!parse_int_arg(&p, &a) || !parse_int_arg(&p, &b)) return EINVAL;
        if (!parse_int_arg(&p, &c)) c = 60;
        if (&fuxi_touch_tap) fuxi_touch_tap(a, b, c);
        return 0;
    }
    if (strncmp(p, "swipe", 5) == 0 && (p[5] == ' ' || p[5] == '\t')) {
        p += 5;
        if (!parse_int_arg(&p, &a) || !parse_int_arg(&p, &b) ||
            !parse_int_arg(&p, &c) || !parse_int_arg(&p, &d)) return EINVAL;
        if (!parse_int_arg(&p, &e)) e = 300;
        if (&fuxi_touch_swipe) fuxi_touch_swipe(a, b, c, d, e);
        return 0;
    }
    if (strncmp(p, "down", 4) == 0 && (p[4] == ' ' || p[4] == '\t')) {
        p += 4;
        if (!parse_int_arg(&p, &a) || !parse_int_arg(&p, &b)) return EINVAL;
        fuxi_touch_inject(a, b, 1);
        return 0;
    }
    if (strncmp(p, "up", 2) == 0 && (p[2] == '\0' || p[2] == ' ' || p[2] == '\t')) {
        fuxi_touch_inject(0, 0, 0);
        return 0;
    }
    return EINVAL;
}

static const char d_fuxi_touch[] BDE_DC =
    "Inject virtual touch/swipe (1080x2400): tap x y [ms] | swipe x1 y1 x2 y2 [ms] | down x y | up";
SYSCTL_PROC(_hw, OID_AUTO, unixnu_touch,
            CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0,
            fuxi_sysctl_touch, "A", d_fuxi_touch);
