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

/* The performance counters of one thread (XNU sched_prim.c sheng_pmu_switch). "<thread id> <event 1> ... <event 6>" starts a count, "0"
 * ends it; reading gives one line per kind of core that the thread ran on: time in ns, cycles, the six events. */
extern volatile uint64_t sheng_pmu_thread __attribute__((weak_import)), sheng_pmu_sum[3][8];
extern volatile uint32_t sheng_pmu_event[6];
static int unixnu_pmu SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    char text[640] = "";
    if (!&sheng_pmu_thread) return ENOTSUP;
    size_t n = 0;
    static const char *const kCore[] = {"silver", "gold", "prime"};
    for (unsigned c = 0; c < 3; ++c) {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(sheng_pmu_sum[c][0], &ns);
        if (ns && n < sizeof text) n += (size_t)scnprintf(text + n, sizeof text - n, "%s %llu %llu %llu %llu %llu %llu %llu %llu\n", kCore[c], ns, sheng_pmu_sum[c][1],
            sheng_pmu_sum[c][2], sheng_pmu_sum[c][3], sheng_pmu_sum[c][4], sheng_pmu_sum[c][5], sheng_pmu_sum[c][6], sheng_pmu_sum[c][7]);
    }
    int error = sysctl_handle_string(oidp, text, sizeof text, req);
    if (error || !req->newptr) return error;
    error = unixnu_require_root(req);
    if (error) return error;
    uint64_t v[7] = {0};
    const char *p = text;
    for (unsigned i = 0; i < 7 && *p; ++i) {
        char *end = NULL;
        v[i] = strtouq(p, &end, 0);
        if (end == p) break;
        for (p = end; *p == ' '; ++p) {}
    }
    sheng_pmu_thread = 0;
    IOSleep(20);
    if (!v[0]) return 0;
    for (unsigned c = 0; c < 3; ++c) for (unsigned i = 0; i < 8; ++i) sheng_pmu_sum[c][i] = 0;
    for (unsigned i = 0; i < 6; ++i) sheng_pmu_event[i] = (uint32_t)v[i + 1];
    sheng_pmu_thread = v[0];
    return 0;
}
extern uint32_t sheng_walt_frame_prime __attribute__((weak_import));
static int unixnu_frame_prime SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    if (!&sheng_walt_frame_prime) return ENOTSUP;
    int value = (int)sheng_walt_frame_prime;
    const int error = sysctl_handle_int(oidp, &value, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    sheng_walt_frame_prime = value != 0;
    return 0;
}
static const char d_frame_prime[] BDE_DC = "Threads that build an app's frames run on the prime core";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_frame_prime, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_frame_prime, "I", d_frame_prime);
static const char d_pmu[] BDE_DC = "Performance counters of one thread: write its id and six events, read the sums";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_pmu, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_pmu, "A", d_pmu);

extern volatile uint64_t fuxi_usb_pause_until __attribute__((weak_import));
static int unixnu_usb_pause SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    if (!&fuxi_usb_pause_until) return ENOTSUP;
    const uint64_t now = mach_continuous_time(), until = fuxi_usb_pause_until;
    uint64_t ns = 0;
    if (until > now) absolutetime_to_nanoseconds(until - now, &ns);
    int seconds = (int)(ns / 1000000000ull);
    const int error = sysctl_handle_int(oidp, &seconds, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    if (seconds < 0 || seconds > 7200) return EINVAL;
    uint64_t span = 0;
    nanoseconds_to_absolutetime((uint64_t)seconds * 1000000000ull, &span);
    fuxi_usb_pause_until = seconds ? now + span : 1;
    return 0;
}
static const char d_usb_pause[] BDE_DC = "Seconds for which the phone runs on its battery with the cable in, at most 7200; ends at 15 %";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_usb_pause, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_usb_pause, "I", d_usb_pause);

extern size_t fuxi_llcc_text(char *out, size_t capacity) __attribute__((weak_import));
extern int fuxi_llcc_slice(unsigned slice, int on) __attribute__((weak_import));
extern int fuxi_llcc_steps(unsigned steps) __attribute__((weak_import));
static int unixnu_llcc SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    enum { kBytes = 8192 };
    if (!&fuxi_llcc_text) return ENOTSUP;
    if (req->newptr) {
        char text[8] = "";
        const int auth = unixnu_require_root(req);
        if (auth) return auth;
        const int error = sysctl_handle_string(oidp, text, sizeof text, req);
        if (error) return error;
        char *end = NULL;
        if (!strncmp(text, "do=", 3)) return fuxi_llcc_steps((unsigned)strtouq(text + 3, NULL, 0)) ? EIO : 0;
        const unsigned slice = (unsigned)strtouq(text, &end, 10);
        if (end == text || *end != '=') return EINVAL;
        return fuxi_llcc_slice(slice, end[1] == '1') ? EIO : 0;
    }
    if (!req->oldptr) {
        req->oldidx = kBytes;
        return 0;
    }
    char *text = IOMallocData(kBytes);
    if (!text) return ENOMEM;
    const size_t bytes = fuxi_llcc_text(text, kBytes);
    const int error = bytes ? SYSCTL_OUT(req, text, bytes) : ENXIO;
    IOFreeData(text, kBytes);
    return error;
}
static const char d_llcc[] BDE_DC = "Slices of the system level cache; <slice>=0 or 1 switches one of the always active ones";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_llcc, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_llcc, "A", d_llcc);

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

extern volatile uint32_t vt_host_drain_end __attribute__((weak_import));   // QcomIris kernel/IrisMedia.cpp
static int unixnu_vt_drain SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&vt_host_drain_end) return ENOTSUP;
    int value = (int)vt_host_drain_end;
    const int error = sysctl_handle_int(oidp, &value, 0, req);
    if (error || !req->newptr) return error;
    const int auth = unixnu_require_root(req);
    if (auth) return auth;
    vt_host_drain_end = (uint32_t)value;
    return 0;
}
static const char d_vt_drain[] BDE_DC = "When a drained encoder is resumed: 0 at once, 1 after the drain's answer, 2 that and with the next frame";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_vt_drain, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_vt_drain, "I", d_vt_drain);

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
    if (value < 0 || value > 3) return -2;
    __atomic_store_n(&sheng_wifi_sleep_off_enabled, (uint32_t)value, __ATOMIC_RELEASE);
    return 0;
}
static int unixnu_wifi_sleep_off SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_wifi_sleep_off_enabled ? unixnu_sleep_int(oidp, req, unixnu_wifi_sleep_control) : ENOTSUP;
}
static const char d_wifi_sleep_off[] BDE_DC = "Wi-Fi across system sleep (0 stay associated, 1 radio off, 2 also MHI M3, 3 associated with wake on wireless LAN)";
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
extern volatile uint64_t native_legacy_frame_log[1024][3] __attribute__((weak_import));
extern volatile uint32_t native_legacy_frame_log_count __attribute__((weak_import));
static int unixnu_frame_log SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&native_legacy_frame_log) return ENOTSUP;
    return SYSCTL_OUT(req, (const void *)(uintptr_t)native_legacy_frame_log, sizeof(native_legacy_frame_log));
}
static const char d_frame_log[] BDE_DC = "The last 1024 frames: accepted, requested and shown time in 24 MHz ticks";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_frame_log, CTLTYPE_OPAQUE | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_frame_log, "S", d_frame_log);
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
    if (value < 0 || value > 2) return -2;
    native_legacy_timed_present = (uint32_t)value;
    return 0;
}
static int unixnu_timed_present SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &native_legacy_timed_present ? unixnu_sleep_int(oidp, req, unixnu_timed_present_control) : ENOTSUP;
}
static const char d_timed_present[] BDE_DC = "Swaps wait for the display time the compositor asked for: 0 off, 1 except targets just under a refresh late, 2 all (boot argument gop-timed-present)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_timed_present, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_timed_present, "I", d_timed_present);
extern int sheng_cpufreq_floor_control(int set, int value) __attribute__((weak_import));
extern int sheng_cpufreq_clocks_text(char *out, size_t capacity, int clear) __attribute__((weak_import));
static int unixnu_cpu_floor SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_cpufreq_floor_control ? unixnu_sleep_int(oidp, req, sheng_cpufreq_floor_control) : ENOTSUP;
}
extern int sheng_cpufreq_mem_floor_control(int set, int value) __attribute__((weak_import));
static int unixnu_mem_floor SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_cpufreq_mem_floor_control ? unixnu_sleep_int(oidp, req, sheng_cpufreq_mem_floor_control) : ENOTSUP;
}
static const char d_mem_floor[] BDE_DC = "Held at their highest for a measurement: 1 the L3, 2 LLCC and DDR, 3 all";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_mem_floor, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_mem_floor, "I", d_mem_floor);
extern int native_adreno_peek_oldest(uint64_t iova, uint32_t *out, uint32_t count) __attribute__((weak_import));
static int unixnu_gpu_peek SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&native_adreno_peek_oldest) return ENOTSUP;
    uint64_t at = 0;
    uint32_t words[128];
    int error = req->newptr ? SYSCTL_IN(req, &at, sizeof at) : 0;
    for (size_t left = req->oldptr ? req->oldlen / 4 : 0; !error && left;) {
        const uint32_t n = left < 128 ? (uint32_t)left : 128;
        if (native_adreno_peek_oldest(at, words, n)) return EFAULT;
        error = SYSCTL_OUT(req, words, n * 4ul);
        if (!at) break;
        at += n * 4ul;
        left -= n;
    }
    return error;
}
static const char d_gpu_peek[] BDE_DC = "GPU memory of the oldest unfinished job: write the address, read the words (address 0: process, fence, ring words)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_gpu_peek, CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_gpu_peek, "S", d_gpu_peek);
extern int sheng_cpufreq_scroll_control(int set, int value) __attribute__((weak_import));
static int unixnu_scroll_hint SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_cpufreq_scroll_control ? unixnu_sleep_int(oidp, req, sheng_cpufreq_scroll_control) : ENOTSUP;
}
static const char d_scroll_hint[] BDE_DC = "A touch starts the stock scroll hint: minimum clocks and a low bar for the prime core until frames stop";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_scroll_hint, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_scroll_hint, "I", d_scroll_hint);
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
extern uint32_t sheng_gpu_governor __attribute__((weak_import));
extern volatile uint32_t native_gpu_tz[6] __attribute__((weak_import));
static int unixnu_gpu_governor_control(int set, int value) {
    if (!set) return (int)__atomic_load_n(&sheng_gpu_governor, __ATOMIC_ACQUIRE);
    if (value < 0 || value > 1) return -2;
    __atomic_store_n(&sheng_gpu_governor, (uint32_t)value, __ATOMIC_RELEASE);
    return 0;
}
static int unixnu_gpu_governor SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &sheng_gpu_governor ? unixnu_sleep_int(oidp, req, unixnu_gpu_governor_control) : ENOTSUP;
}
static const char d_gpu_governor[] BDE_DC = "GPU frequency governor: 0 the Linux msm driver's, 1 the secure world's (msm-adreno-tz)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_gpu_governor, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_gpu_governor, "I", d_gpu_governor);
static int unixnu_gpu_tz SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    if (!&native_gpu_tz) return ENOTSUP;
    char out[128];
    const int n = snprintf(out, sizeof out, "ready=%#x version=%u answers=%u last=%d failures=%u max_us=%u", native_gpu_tz[0], native_gpu_tz[1],
                           native_gpu_tz[2], (int)native_gpu_tz[3], native_gpu_tz[4], native_gpu_tz[5]);
    return SYSCTL_OUT(req, out, (size_t)n + 1);
}
static const char d_gpu_tz[] BDE_DC = "The secure world's GPU governor: state, version, answers and the last one, failures, longest call";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_gpu_tz, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_gpu_tz, "A", d_gpu_tz);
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
extern int coachz_baseband_services_text(char *out, size_t capacity) __attribute__((weak_import));
static int unixnu_modem_services SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    char out[512] = {0};
    if (!&coachz_baseband_services_text) return ENOTSUP;
    (void)coachz_baseband_services_text(out, sizeof out);
    return SYSCTL_OUT(req, out, strlen(out) + 1);
}
static const char d_modem_services[] BDE_DC = "QMI services the modem announced (service:instance, hex)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_modem_services, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_modem_services, "A", d_modem_services);
static const char d_gpu_level[] BDE_DC = "GPU level held for a measurement (0 governor, 1 to 8 for 220 to 680 MHz)";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_gpu_level, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_gpu_level, "I", d_gpu_level);

extern int fuxi_haptics_text(char *out, size_t capacity) __attribute__((weak_import));
extern int fuxi_haptics_play(uint32_t id, uint32_t magnitude) __attribute__((weak_import));
extern int fuxi_haptics_vibrate(uint32_t magnitude, uint32_t duration_ms) __attribute__((weak_import));
static int unixnu_haptics SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
    char out[768];
    if (!&fuxi_haptics_text) return ENOTSUP;
    (void)fuxi_haptics_text(out, sizeof out);
    return SYSCTL_OUT(req, out, strlen(out) + 1);
}
static const char d_haptics[] BDE_DC = "Haptics module, resonance period, waveform sessions with FIFO fill levels, SPMI time";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_haptics, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, unixnu_haptics, "A", d_haptics);
static int unixnu_haptics_play_control(int set, int value) {
    if (!set) return 0;
    const int rc = value >= 10 && value <= 2000 ? fuxi_haptics_vibrate(0x7fff, (uint32_t)value) : fuxi_haptics_play((uint32_t)value, 0x7fff);
    return !rc ? 0 : rc == -ENODEV ? -1 : -2;
}
static int unixnu_haptics_play SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_haptics_play && &fuxi_haptics_vibrate ? unixnu_sleep_int(oidp, req, unixnu_haptics_play_control) : ENOTSUP;
}
static const char d_haptics_play[] BDE_DC = "Plays at full strength: 0..5 effect_0..5, 32768..32776 primitive_0..8, 10..2000 the constant vibration for so many ms";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_haptics_play, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_haptics_play, "I", d_haptics_play);
extern int fuxi_haptics_gain_control(int set, int value) __attribute__((weak_import));
static int unixnu_haptics_gain SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    return &fuxi_haptics_gain_control ? unixnu_sleep_int(oidp, req, fuxi_haptics_gain_control) : ENOTSUP;
}
static const char d_haptics_gain[] BDE_DC = "Strength of iOS's haptic waveforms, 0..32767 for 0..7200 mV, from the next waveform on";
SYSCTL_PROC(_kern, OID_AUTO, unixnu_haptics_gain, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, unixnu_haptics_gain, "I", d_haptics_gain);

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
