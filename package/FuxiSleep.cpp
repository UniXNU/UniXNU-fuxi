// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi 13 (fuxi, SM8550) platform sleep: the board side of ArmCpu's sleep hook (drivers/ArmCpu/ArmCpuSleep.h), boot-arg
// platform-sleep=1. The secondary cores go off with PSCI CPU_OFF and the boot core waits, interrupts masked, for a wake source:
// - the SPMI interrupt line (PDC pin 1 -> SPI 481, INTID 513): the power key and the PMK8550 RTC alarm (FuxiButtonProbe.cpp);
// - the touch controller's line (TLMM GPIO 25 -> SPI 208, INTID 240);
// - the modem's doorbells (IPCC, SPI 229, INTID 261) for calls, messages and registration, and the IPA's interrupt (SPI 432) for received
//   mobile data, unless kern.unixnu_sleep_modem_wake=0;
// - PCIe0's line (SPI 141) for a frame to this station over wireless LAN (WifiNet.cpp wow_sleep);
// - ArmCpu's wake-after timer (CNTV).
// The RTC alarm is armed in every sleep that has a time to end at: an alarm the system scheduled (powerd's WakeByCalendarDate and
// its kin, as Linux's alarmtimer arms the RTC for suspend) or a test's limit. It runs in the PMIC, so it also ends a sleep whose
// power state stops the core's own timer (local-timer-stop, kalama.dtsi idle-states).
//
// iOS sleeps by itself: backboardd gives the system a second after the screen went dark and nothing holds a power assertion. powerd does not
// allow it while a USB host is on the cable (its boot-arg enable-acsleep lifts that). platform-sleep-auto=0, or kern.unixnu_sleep_auto=0 at run
// time, holds the system awake (arm64_platform_sleep_allowed, patches/xnu/fuxi-platform-sleep.patch) and leaves only the tests below.
//
// Tests, kern.unixnu_sleep_test=<stage>, each allowed only after the one before it passed in this boot; kern.unixnu_sleep_after sets
// the seconds (default 15, 5 to 20):
//   1 RTC alarm while awake: armed, and its interrupt must arrive on time
//   2 the drivers' sleep and wake hooks, without a system sleep
//   3 system sleep, boot core in WFI, the watchdog fed every 10 s
//   4 system sleep, boot core in PSCI 0x40000004 (rail power-down)
//   5 system sleep, PSCI 0x41000044 (L3 off)
//   6 system sleep, PSCI 0x4100c344 (LLCC off)
// From stage 2 on the Gunyah watchdog (30 s) is armed first and stays armed through the sleep: a sleep that does not end resets the
// phone. After stages 2 to 6 kern.unixnu_sleep_ack=1 must be written within 180 s, or the phone is reset: a wake that lost the
// network would otherwise leave nobody able to reach it. kern.unixnu_sleep_stat shows everything.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOMessage.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPrivate.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>
#include <sys/errno.h>

extern "C" {
#include "ArmCpuSleep.h"
#include "FuxiTouchBoard.h"
#include "QcomRpmh.h"
}
#include "FuxiRtcAlarm.h"
#include "ShengPowerPolicy.h"

static_assert(sizeof(armcpu_sleep_board) == 56, "armcpu_sleep_board differs from ArmCpuSleep.h");
static_assert(sizeof(armcpu_sleep_stats) == 48, "armcpu_sleep_stats differs from ArmCpuSleep.h");

extern "C" {
int armcpu_sleep_register(const struct armcpu_sleep_board *board) __attribute__((weak_import));
int armcpu_sleep_register_deep(int (*)(void), void (*)(void)) __attribute__((weak_import));
int armcpu_sleep_psci_control(int set, uint32_t value) __attribute__((weak_import));
int armcpu_sleep_wake_after(uint32_t seconds) __attribute__((weak_import));
int armcpu_sleep_register_pending(int (*)(void)) __attribute__((weak_import));
extern volatile struct armcpu_sleep_stats armcpu_sleep_stats __attribute__((weak_import));
extern volatile uint32_t armcpu_sleep_deep[ARMCPU_SLEEP_DEEP_SLOTS] __attribute__((weak_import));
extern volatile int32_t armcpu_sleep_osi_rc __attribute__((weak_import));
extern volatile uint32_t arm64_platform_sleep_allowed;   // XNU, patches/xnu/fuxi-platform-sleep.patch

int fuxi_touch_sleep_should_wake(void) __attribute__((weak_import));
extern volatile uint32_t native_legacy_panel_off __attribute__((weak_import));   // LegacyDisplayProbe.cpp
void qcom_dsi_backlight_display_power(bool on) __attribute__((weak_import));
void qcom_pmic_flash_sleep_quiesce(void) __attribute__((weak_import));
void qcom_camera_idle(void) __attribute__((weak_import));
void sheng_wifi_awdl_sleep_quiesce(void) __attribute__((weak_import));
void sheng_wifi_sleep_radio(int sleeping) __attribute__((weak_import));
int sheng_wifi_wow_armed(void) __attribute__((weak_import));
void sheng_bt_sleep_resume(void) __attribute__((weak_import));
void sheng_bt_sleep_rx_mask(int masked) __attribute__((weak_import));        // BluetoothProbe.cpp
void sheng_audio_sleep_resume(void) __attribute__((weak_import));            // AudioProbe.cpp
int fuxi_ipcc_sleep_enter(void) __attribute__((weak_import));                // AdspProbe.cpp
int fuxi_ipcc_sleep_should_wake(void) __attribute__((weak_import));
void fuxi_ipcc_sleep_leave(void) __attribute__((weak_import));
void fuxi_ipcc_sleep_resume(void) __attribute__((weak_import));
void sheng_wifi_wake(void) __attribute__((weak_import));                     // WifiProbe.cpp
void boot_reset_watchdog_ping(void) __attribute__((weak_import));
int boot_reset_watchdog_sleep_suspend(void) __attribute__((weak_import));
void boot_reset_watchdog_sleep_resume(void) __attribute__((weak_import));
int boot_reset_watchdog(uint32_t deadline, char *text, unsigned cap) __attribute__((weak_import));
int boot_reset_watchdog_disarm(void) __attribute__((weak_import));
int boot_reset_wdt_active(void) __attribute__((weak_import));
int fuxi_icc_flush_sleep_sets(void) __attribute__((weak_import));            // FuxiIcc.cpp
int fuxi_mm_display_sleep(int asleep) __attribute__((weak_import));          // FuxiMmRails.cpp
extern volatile uint32_t native_ufs_bus_votes[2] __attribute__((weak_import));   // ShengUfs: cast, taken back
void boot_reset_psci_emergency(void) __attribute__((weak_import));

// [0] state (0 unused, 1 probing, 2 registered, negative error), [1] prepares, [2] restores,
// [3] button wakes, [4] touch wakes, [5] rejected checks, [6] last wake intid, [7] RTC alarm wakes, [8] modem wakes,
// [9] sleeps ended before the wait by an event a driver had already taken
volatile int32_t native_sleep_board_stats[10];
// Sleep stats and the sleeping flag read by ThermalProbe, ThermalLevel, GpuPowerProbe, CpuFreqProbe and ArmCpu.
volatile int32_t sheng_sleep_stats[8];
volatile uint32_t sheng_system_sleeping;

int fuxi_sleep_auto_control(int set, int value);
int fuxi_sleep_after_control(int set, int value);
int fuxi_sleep_test_control(int set, int value);
int fuxi_sleep_modem_wake_control(int set, int value);
int fuxi_sleep_ack(void);
int fuxi_sleep_text(char *text, unsigned capacity);
}

namespace {
constexpr uint32_t kSpmiWakeIntid  = 32u + 481u;                       // SPMI arbiter via PDC pin 1
constexpr uint32_t kTouchWakeIntid = 32u + FTB_TLMM_SUMMARY_GIC_SPI;   // ST FTM5 touch, TLMM GPIO 25
constexpr uint32_t kIpccWakeIntid  = 32u + 229u;                       // IPCC, every remote processor's doorbells
constexpr IOOptionBits kWakeEventSource = 0x1;
constexpr uint32_t kStateCore = 0x40000004u, kStateL3 = 0x41000044u, kStateLlcc = 0x4100c344u;   // kalama.dtsi idle-states
constexpr uint32_t kMinAfter = 5, kMaxAfter = 20, kDefaultAfter = 15;
constexpr uint32_t kRtcMargin = 2;      // the RTC counts whole seconds; it fires after the core's timer when both can
constexpr uint32_t kAckSeconds = 180;

enum FuxiWakeSource {
    FuxiWakeNone = 0,
    FuxiWakePower = 1,
    FuxiWakeTouch = 2,
    FuxiWakeAlarm = 3,
    FuxiWakeModem = 4,
    FuxiWakeWifi = 5,
};

volatile int gWakeSource = FuxiWakeNone;
uint32_t gBaseAfter;                    // platform-sleep-wake-after=<seconds>
volatile uint32_t gAuto = 1;
// The counter at which an alarm scheduled by the system is due, 0 none: calendar alarms and the relative debug wake.
constexpr unsigned kAlarmKeys = 4;
volatile uint64_t gAlarmDue[kAlarmKeys];
volatile uint32_t gDebugWakeSeconds;

// The running test.
volatile uint32_t gTestBusy, gTestStage, gTestAfter = kDefaultAfter, gPassed;
volatile uint32_t gAckPending, gAckSeq;        // the test that waits for its ack, 0 none
bool gWdtOurs;                                 // the watchdog was armed here
volatile int32_t gTestResult, gRtcRc, gWdtRc = -1;
volatile uint32_t gEventSeq, gLastEvent;       // sleep/wake notifications, for the test thread
uint32_t gTestSleeps;
char gWdtText[96];

constexpr uint32_t kWifiWakeIntid = 32u + 141u;   // PCIe0 msi0 (WifiProbe.cpp)
constexpr uint32_t kDataWakeIntid = 32u + 432u;   // the IPA's GSI, received mobile data (QcomIpaV55.h QCOM_IPA_V55_GSI_INTID)
// The buttons and the touch screen always; the modem and its data with kern.unixnu_sleep_modem_wake, Wi-Fi with wake on wireless LAN armed.
uint32_t gWakeSpis[5] = {kSpmiWakeIntid, kTouchWakeIntid};
volatile uint32_t gModemWake = 1;
bool gIpccEntered;
uint32_t gPowerEdges;                          // fuxi_power_key_edges as the system went to sleep
volatile uint32_t *gRsc;                       // the RSC of the application processor, mapped by a test in a shared state
QcomRscLayout gRscLayout;
constexpr uint32_t kTcsOffset = 0xd00;
bool gSharedState, gRscBusy;
int gDisplayRc;                                // the last fuxi_mm_display_sleep
bool gUfsHeld;                                 // the last sleep began with the storage's bandwidth still voted
bool gSleepVotes;                              // platform-sleep-votes=1: the bandwidth clients' sleep and wake sets go into the TCSs

// While iOS may not sleep by itself, every sleep is a test's and ends within its seconds, with the watchdog left armed; that covers a
// sleep that begins after its test gave up waiting for it.
bool bounded() {return gAuto == 0u || gTestBusy != 0u;}

uint64_t counterNow() {
    uint64_t v;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v));
    return v;
}
uint64_t counterHz() {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v ? v : 19200000ull;
}

// Seconds until this sleep has to end by itself, 0 for no limit.
uint32_t secondsToWake() {
    uint32_t after = bounded() ? gTestAfter : gBaseAfter;
    const uint32_t debug = gDebugWakeSeconds;
    if (debug && (!after || debug < after)) after = debug;
    const uint64_t now = counterNow(), hz = counterHz();
    for (unsigned i = 0; i < kAlarmKeys; ++i) {
        const uint64_t due = __atomic_load_n(&gAlarmDue[i], __ATOMIC_ACQUIRE);
        if (!due) continue;
        const uint64_t left = due > now ? (due - now) / hz + 1 : 1;
        if (!after || left < after) after = left > 0x7fffffffull ? 0x7fffffffu : static_cast<uint32_t>(left);
    }
    return after;
}

// On the boot core with interrupts masked, the other cores off.
void fuxiSleepPrepare(void) {
    gWakeSource = FuxiWakeNone;
    const uint32_t after = secondsToWake();
    gRtcRc = after ? fuxi_rtc_alarm_arm(after + kRtcMargin) : 0;
    for (unsigned tries = 0; gRtcRc && tries < 3; ++tries) gRtcRc = fuxi_rtc_alarm_arm(after + kRtcMargin);
    if (&sheng_bt_sleep_rx_mask) sheng_bt_sleep_rx_mask(1);
    gIpccEntered = gModemWake && &fuxi_ipcc_sleep_enter && fuxi_ipcc_sleep_enter();
    // A request still in an active or fast path TCS keeps the RSC from its low power sequence (rpmh-rsc.c rpmh_rsc_ctrlr_is_busy).
    gRscBusy = false;
    if (gSharedState && gRsc) {
        static const uint8_t kActive[] = {0, 1, 2, 7};
        for (uint8_t t : kActive)
            gRscBusy = gRscBusy || !(gRsc[(kTcsOffset + gRscLayout.tcs_stride * t + gRscLayout.status) / 4] & 1u);
        // _rpmh_flush: the framework clears the four TCSs and writes the sets its clients asked for, or refuses.
        if (gSleepVotes && !gRscBusy) gRscBusy = fuxi_icc_flush_sleep_sets() != 0;
    }
    gUfsHeld = &native_ufs_bus_votes && native_ufs_bus_votes[0] >= native_ufs_bus_votes[1];
    native_sleep_board_stats[1] = native_sleep_board_stats[1] + 1;
    sheng_sleep_stats[1] = sheng_sleep_stats[1] + 1;
}

// Asked by ArmCpu before the wait. The power key is taken by buttonsIrq until interrupts are masked: a press after the system decided
// to sleep has left nothing pending and would be answered only by the next press. Without the RTC alarm, a sleep that has a time to end at
// would go on past it: the power state stops the core's own timer.
int fuxiSleepPending(void) {
    const bool key = __atomic_load_n(&fuxi_power_key_edges, __ATOMIC_ACQUIRE) != gPowerEdges;
    if (!key && !gRscBusy && !gRtcRc) return 0;
    if (key) gWakeSource = FuxiWakePower;
    native_sleep_board_stats[9] = native_sleep_board_stats[9] + 1;
    return 1;
}

int fuxiSleepShouldWake(uint32_t intid) {
    if (intid == kIpccWakeIntid) {
        if (gIpccEntered && fuxi_ipcc_sleep_should_wake()) {
            gWakeSource = FuxiWakeModem;
            native_sleep_board_stats[8] = native_sleep_board_stats[8] + 1;
            native_sleep_board_stats[6] = static_cast<int32_t>(intid);
            return 1;
        }
        native_sleep_board_stats[5] = native_sleep_board_stats[5] + 1;
        return 0;
    }
    if (intid == kWifiWakeIntid || intid == kDataWakeIntid) {   // in M3 the endpoint raises its line only to wake the host
        gWakeSource = intid == kWifiWakeIntid ? FuxiWakeWifi : FuxiWakeModem;
        native_sleep_board_stats[6] = static_cast<int32_t>(intid);
        return 1;
    }
    if (intid == kSpmiWakeIntid) {
        const int source = fuxi_buttons_sleep_should_wake();
        if (source == FuxiButtonsWakePower) {
            gWakeSource = FuxiWakePower;
            native_sleep_board_stats[3] = native_sleep_board_stats[3] + 1;
            sheng_sleep_stats[3] = sheng_sleep_stats[3] + 1;
        } else if (source == FuxiButtonsWakeAlarm) {
            gWakeSource = FuxiWakeAlarm;
            native_sleep_board_stats[7] = native_sleep_board_stats[7] + 1;
        }
        if (source != FuxiButtonsWakeNone) {
            native_sleep_board_stats[6] = static_cast<int32_t>(intid);
            return 1;
        }
    } else if (intid == kTouchWakeIntid && &fuxi_touch_sleep_should_wake && fuxi_touch_sleep_should_wake()) {
        gWakeSource = FuxiWakeTouch;
        native_sleep_board_stats[4] = native_sleep_board_stats[4] + 1;
        native_sleep_board_stats[6] = static_cast<int32_t>(intid);
        sheng_sleep_stats[2] = sheng_sleep_stats[2] + 1;
        return 1;
    }
    native_sleep_board_stats[5] = native_sleep_board_stats[5] + 1;
    return 0;
}

void fuxiSleepRestore(void) {
    // A fired alarm is left for buttonsIrq, which turns it off and counts it; one still pending in the RTC is of no more use.
    if (gWakeSource != FuxiWakeAlarm) fuxi_rtc_alarm_disarm();
    if (gIpccEntered) fuxi_ipcc_sleep_leave();
    gIpccEntered = false;
    if (&sheng_bt_sleep_rx_mask) sheng_bt_sleep_rx_mask(0);
    native_sleep_board_stats[2] = native_sleep_board_stats[2] + 1;
}

void fuxiSleepTick(void) {
    if (&boot_reset_watchdog_ping) boot_reset_watchdog_ping();
}

// Before a wait in a PSCI state. A test keeps the watchdog armed, freshly fed, for a sleep shorter than its 30 s; otherwise it goes
// off for the sleep, as qcom_wdt_core.c qcom_wdt_pet_suspend does.
int fuxiTickSuspend(void) {
    if (bounded()) {
        fuxiSleepTick();
        return 0;
    }
    return (&boot_reset_watchdog_sleep_suspend) ? boot_reset_watchdog_sleep_suspend() : -1;
}

void fuxiTickResume(void) {
    if (&boot_reset_watchdog_sleep_resume) boot_reset_watchdog_sleep_resume();
    fuxiSleepTick();
}

struct armcpu_sleep_board gFuxiSleepBoard = {
    .prepare = fuxiSleepPrepare,
    .should_wake = fuxiSleepShouldWake,
    .restore = fuxiSleepRestore,
    .wake_spis = gWakeSpis,
    .wake_spi_count = 2,
    .tick = fuxiSleepTick,
    .tick_s = 10,
};

const char *wakeReasonName(int source) {
    switch (source) {
    case FuxiWakePower: return "fuxi power";
    case FuxiWakeTouch: return "fuxi tap-to-wake";
    case FuxiWakeAlarm: return "fuxi alarm";
    case FuxiWakeModem: return "fuxi modem";
    case FuxiWakeWifi: return "fuxi wifi";
    default: return "fuxi wake";
    }
}

bool panelOn() {return &native_legacy_panel_off && __atomic_load_n(&native_legacy_panel_off, __ATOMIC_ACQUIRE) == 0u;}

// Users of a resource before what they use, as the device order and links of Linux's dpm_suspend do: the panel, the camera and its
// flash, audio, the radios (Wi-Fi before Bluetooth, which shares its supplies), and the GPU, CPU and memory votes last. Idle sleep
// finds the panel dark already; a sleep on demand waits for the fade (185 ms) and DCS 0x28 (20 ms) before the memory votes drop.
void quiesceDrivers() {
    const bool lit = panelOn();
    if (&qcom_dsi_backlight_display_power) qcom_dsi_backlight_display_power(false);
    if (lit) IOSleep(300);
    if (&qcom_camera_idle) qcom_camera_idle();
    if (&qcom_pmic_flash_sleep_quiesce) qcom_pmic_flash_sleep_quiesce();
    if (&sheng_audio_sleep_quiesce) sheng_audio_sleep_quiesce();
    if (&sheng_wifi_awdl_sleep_quiesce) sheng_wifi_awdl_sleep_quiesce();
    if (&sheng_wifi_sleep_radio) sheng_wifi_sleep_radio(1);
    if (&sheng_bt_sleep_quiesce) sheng_bt_sleep_quiesce();
    __atomic_store_n(&sheng_system_sleeping, 1u, __ATOMIC_RELEASE);
    if (&sheng_gpu_sleep_quiesce) sheng_gpu_sleep_quiesce();
    if (&fuxi_mm_display_sleep && !panelOn()) gDisplayRc = fuxi_mm_display_sleep(1);
    if (&sheng_cpufreq_sleep_quiesce) sheng_cpufreq_sleep_quiesce();
}

// The other way round. The governors run again first (at will-power-on, before the power tree raises the framebuffer).
void resumeGovernors() {
    __atomic_store_n(&sheng_system_sleeping, 0u, __ATOMIC_RELEASE);
    if (!&fuxi_mm_display_sleep) return;
    if (const int error = fuxi_mm_display_sleep(0)) {
        gDisplayRc = error;
        IOLog("[fuxi-sleep] the display clock did not come back: %d\n", error);
    }
}

void resumeDrivers() {
    resumeGovernors();
    if (&fuxi_ipcc_sleep_resume) fuxi_ipcc_sleep_resume();
    if (&sheng_bt_sleep_resume) sheng_bt_sleep_resume();
    if (&sheng_wifi_sleep_radio) sheng_wifi_sleep_radio(0);
    if (&sheng_wifi_wake) sheng_wifi_wake();   // frames and link events of the sleep wait in the rings
    if (&sheng_audio_sleep_resume) sheng_audio_sleep_resume();
    // The panel follows the framebuffer's power state (LegacyDisplayProbe.cpp native_legacy_pm_observed): a wake by an alarm, or by
    // a key SpringBoard has not answered yet, leaves it dark, and the framebuffer turns it on when iOS does.
    if (panelOn() && &qcom_dsi_backlight_display_power) qcom_dsi_backlight_display_power(true);
}

void noteEvent(uint32_t message) {
    gLastEvent = message;
    __atomic_fetch_add(&gEventSeq, 1u, __ATOMIC_ACQ_REL);
}

IOReturn fuxiSleepWake(void *, void *, natural_t message, IOService *, void *, vm_size_t) {
    IOPMrootDomain *root = IOService::getPMRootDomain();
    switch (message) {
    case kIOMessageSystemWillSleep:
        gPowerEdges = __atomic_load_n(&fuxi_power_key_edges, __ATOMIC_ACQUIRE);
        quiesceDrivers();
        gFuxiSleepBoard.wake_spi_count = 2;
        if (gModemWake) {
            gWakeSpis[gFuxiSleepBoard.wake_spi_count++] = kIpccWakeIntid;
            gWakeSpis[gFuxiSleepBoard.wake_spi_count++] = kDataWakeIntid;
        }
        if (&sheng_wifi_wow_armed && sheng_wifi_wow_armed()) gWakeSpis[gFuxiSleepBoard.wake_spi_count++] = kWifiWakeIntid;
        if (&armcpu_sleep_wake_after) (void)armcpu_sleep_wake_after(secondsToWake());
        sheng_sleep_stats[6] = sheng_sleep_stats[6] + 1;
        noteEvent(message);
        break;
    case kIOMessageSystemWillNotSleep:
        resumeDrivers();
        if (&armcpu_sleep_wake_after) (void)armcpu_sleep_wake_after(gBaseAfter);
        noteEvent(message);
        break;
    case kIOMessageSystemWillPowerOn:
        resumeGovernors();
        if (root && gWakeSource != FuxiWakeNone)
            root->claimSystemWakeEvent(root, kWakeEventSource, wakeReasonName(gWakeSource));
        break;
    case kIOMessageSystemHasPoweredOn: {
        resumeDrivers();
        if (&armcpu_sleep_wake_after) (void)armcpu_sleep_wake_after(gBaseAfter);
        gDebugWakeSeconds = 0;
        const uint64_t now = counterNow();
        for (unsigned i = 0; i < kAlarmKeys; ++i) {
            uint64_t due = __atomic_load_n(&gAlarmDue[i], __ATOMIC_ACQUIRE);
            if (due && due <= now) (void)__atomic_compare_exchange_n(&gAlarmDue[i], &due, 0ull, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        }
        sheng_sleep_stats[7] = sheng_sleep_stats[7] + 1;
        if (root && (gWakeSource == FuxiWakePower || gWakeSource == FuxiWakeTouch))
            root->requestUserActive(root, wakeReasonName(gWakeSource));
        const volatile struct armcpu_sleep_stats &st = armcpu_sleep_stats;
        IOLog("[fuxi-sleep] woke by %s (reason %u intid %u) after %llu ms; sleeps %u spurious %u masked %u ticks %u unarmed %u "
              "cpu_off failures %u rtc rc %d\n", wakeReasonName(gWakeSource), st.last_reason, st.last_intid,
              static_cast<unsigned long long>(st.asleep_ticks / (counterHz() / 1000)), st.entries, st.spurious, st.masked, st.ticks,
              st.unarmed, st.cpu_off_failures, gRtcRc);
        noteEvent(message);
        break;
    }
    default:
        break;
    }
    return kIOReturnSuccess;
}

// ---- Alarms the system schedules (IOPMSchedulePowerEvent, IOPMrootDomain::setPMSetting) ----
const char kAlarmNames[kAlarmKeys][36] __attribute__((section("__DATA_CONST,__const"))) = {
    kIOPMSettingAutoWakeCalendarKey, kIOPMSettingMaintenanceWakeCalendarKey, kIOPMSettingSleepServiceWakeCalendarKey,
    kIOPMSettingDebugWakeRelativeKey,
};
OSObject *gAlarmHandle;

// Seconds since 1970 of a UTC calendar date, 0 when it names none (days from the civil date, Gregorian).
uint64_t calendarSeconds(const IOPMCalendarStruct *c) {
    if (c->year < 1970 || c->year > 2100 || !c->month || c->month > 12 || !c->day) return 0;
    const uint32_t y = c->year - (c->month <= 2 ? 1u : 0u), m = c->month > 2 ? c->month - 3u : c->month + 9u;
    const uint64_t days = 365ull * y + y / 4 - y / 100 + y / 400 + (153u * m + 2u) / 5u + c->day - 1u - 719468ull;
    return days * 86400ull + c->hour * 3600ull + c->minute * 60ull + c->second;
}

IOReturn alarmSetting(OSObject *, const OSSymbol *type, OSObject *value, uintptr_t) {
    const char *name = type ? type->getCStringNoCopy() : nullptr;
    for (unsigned i = 0; name && i < kAlarmKeys; ++i) {
        if (strcmp(name, kAlarmNames[i])) continue;
        if (OSNumber *n = OSDynamicCast(OSNumber, value)) {
            if (i == kAlarmKeys - 1) gDebugWakeSeconds = n->unsigned32BitValue();
            break;
        }
        OSData *data = OSDynamicCast(OSData, value);
        if (!data || data->getLength() < sizeof(IOPMCalendarStruct)) break;
        IOPMCalendarStruct calendar;
        memcpy(&calendar, data->getBytesNoCopy(), sizeof calendar);
        const uint64_t at = calendarSeconds(&calendar);
        clock_sec_t now = 0;
        clock_usec_t micro = 0;
        clock_get_calendar_microtime(&now, &micro);
        const uint64_t left = at > now ? at - now : 1;
        __atomic_store_n(&gAlarmDue[i], at ? counterNow() + left * counterHz() : 0ull, __ATOMIC_RELEASE);
        break;
    }
    return kIOReturnSuccess;
}

void registerAlarms(IOPMrootDomain *root) {
    const OSSymbol *keys[kAlarmKeys + 1] = {};
    bool all = true;
    for (unsigned i = 0; i < kAlarmKeys; ++i) all = (keys[i] = OSSymbol::withCString(kAlarmNames[i])) != nullptr && all;
    const IOReturn rc = all ? root->registerPMSettingController(keys, alarmSetting, nullptr, 0, &gAlarmHandle) : kIOReturnNoMemory;
    for (unsigned i = 0; i < kAlarmKeys; ++i) if (keys[i]) keys[i]->release();
    IOLog("[fuxi-sleep] system alarms: 0x%x\n", rc);
}

// ---- Tests ----
bool armGuard() {
    if (&boot_reset_wdt_active && boot_reset_wdt_active()) {gWdtRc = 0; return true;}
    if (!&boot_reset_watchdog) return false;
    int rc = 5;
    for (unsigned i = 0; i < 15 && (rc = boot_reset_watchdog(0, gWdtText, sizeof gWdtText)) == 5; ++i) IOSleep(1000);
    for (unsigned i = 0; !rc && i < 100 && !boot_reset_wdt_active(); ++i) IOSleep(10);
    if (!rc && !boot_reset_wdt_active()) rc = 6;
    gWdtRc = rc;
    gWdtOurs = gWdtOurs || rc == 0;
    return rc == 0;
}

int testAlarm(uint32_t after) {
    const int32_t before = __atomic_load_n(&fuxi_rtc_alarm_stats[2], __ATOMIC_ACQUIRE);
    const uint64_t start = counterNow();
    gRtcRc = fuxi_rtc_alarm_arm(after);
    if (gRtcRc) return -10;
    for (;;) {
        const uint64_t ms = (counterNow() - start) / (counterHz() / 1000);
        if (__atomic_load_n(&fuxi_rtc_alarm_stats[2], __ATOMIC_ACQUIRE) != before)
            return ms + 1500 < after * 1000ull ? -11 : 0;   // the counter ticks up to a second after it was read
        if (ms > (after + 3) * 1000ull) {fuxi_rtc_alarm_disarm(); return -12;}
        IOSleep(50);
    }
}

int testHooks(uint32_t after) {
    if (!armGuard()) return -20;
    quiesceDrivers();
    IOSleep(after * 1000u);
    resumeDrivers();
    return 0;
}

// What Linux has in place before it enters a state that takes the shared levels down:
// - the RSC runs its sleep TCSs on the way in and its wake TCSs on the way out. Linux clears them and writes its own votes on the last
//   core before it powers the cluster down (rpmh-rsc.c rpmh_rsc_pd_cb, tcs_invalidate). With platform-sleep-votes=1 fuxiSleepPrepare
//   does that; otherwise the four are cleared here. kern.unixnu_soc_sleep shows what they hold.
// - the always-on interrupt controller forwards the wake pin as a level (qcom-pdc.c spi_configure_type; kalama.dtsi pdc reg 1
//   0x174000f0, one bit per SPI).
bool prepareSharedState() {
    constexpr uint64_t kRscBase = 0x17a20000, kSpiConfig = 0x174000f0;
    constexpr uint32_t kFirstSleepTcs = 3, kSleepWakeTcs = 4;   // apps_rsc qcom,tcs-config 3 active, 2 sleep, 2 wake, 1 fast path
    IODeviceMemory *memory = nullptr;
    IOMemoryMap *map = nullptr;
    if (!gRsc) {
        memory = IODeviceMemory::withRange(kRscBase, 0x10000);
        map = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (memory) memory->release();
        if (!map) return false;
        gRsc = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());   // kept: fuxiSleepPrepare reads it
        gRscLayout = qcom_rsc_layout(gRsc[0]);
    }
    bool ok = true;
    for (uint32_t t = kFirstSleepTcs; !gSleepVotes && t < kFirstSleepTcs + kSleepWakeTcs; ++t) {
        volatile uint32_t *enable = gRsc + (kTcsOffset + gRscLayout.tcs_stride * t + gRscLayout.cmd_enable) / 4;
        *enable = 0;
        __asm__ volatile("dsb sy" ::: "memory");
        for (unsigned i = 0; i < 1000 && *enable; ++i) IODelay(1);
        ok = ok && *enable == 0;
    }
    memory = IODeviceMemory::withRange(kSpiConfig, 0x64);
    map = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (memory) memory->release();
    if (!map) return false;
    volatile uint32_t *config = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress()) + (kSpmiWakeIntid - 32u) / 32u;
    const uint32_t bit = 1u << ((kSpmiWakeIntid - 32u) % 32u);
    if (!(*config & bit)) *config = *config | bit;
    __asm__ volatile("dsb sy" ::: "memory");
    ok = ok && (*config & bit);
    map->release();
    return ok;
}

int testSleep(uint32_t stage) {
    static const uint32_t kStates[] = {0u, kStateCore, kStateL3, kStateLlcc};
    IOPMrootDomain *root = IOService::getPMRootDomain();
    if (!root || sheng_sleep_stats[0] != 2 || !&armcpu_sleep_psci_control || !&armcpu_sleep_wake_after) return -30;
    if (!armGuard()) return -20;
    if (stage > 4 && !prepareSharedState()) return -21;
    gSharedState = stage > 4;
    const int previous = armcpu_sleep_psci_control(0, 0);
    if (armcpu_sleep_psci_control(1, kStates[stage - 3])) return -31;
    const uint32_t entries = armcpu_sleep_stats.entries, seen = __atomic_load_n(&gEventSeq, __ATOMIC_ACQUIRE);
    const uint32_t errors = armcpu_sleep_deep[ArmcpuDeepErrors];
    __atomic_store_n(&arm64_platform_sleep_allowed, 1u, __ATOMIC_RELEASE);
    int rc = root->sleepSystem() == kIOReturnSuccess ? -33 : -32;
    // Awake time only: this thread does not run while the system sleeps.
    for (unsigned ms = 0; rc == -33 && ms < 60000; ms += 50) {
        IOSleep(50);
        if (__atomic_load_n(&gEventSeq, __ATOMIC_ACQUIRE) == seen) continue;
        if (gLastEvent == kIOMessageSystemWillNotSleep) rc = -34;
        else if (gLastEvent == kIOMessageSystemHasPoweredOn) rc = 0;
    }
    __atomic_store_n(&arm64_platform_sleep_allowed, gAuto, __ATOMIC_RELEASE);
    (void)armcpu_sleep_psci_control(1, static_cast<uint32_t>(previous));
    gSharedState = false;
    gTestSleeps = armcpu_sleep_stats.entries - entries;
    if (rc) return rc;
    if (!gTestSleeps) return -35;                                      // the CPUs never waited
    if (gRtcRc) return -36;                                            // no RTC alarm
    if (armcpu_sleep_stats.last_reason == ArmcpuWakePending) return -41;   // the power key was used, or the RSC was busy
    if (armcpu_sleep_stats.last_reason == ArmcpuWakeStorm) return -37;
    if (stage > 3 && armcpu_sleep_deep[ArmcpuDeepErrors] != errors) return -38;   // the firmware refused the state
    if (stage > 4 && (!&armcpu_sleep_osi_rc || armcpu_sleep_osi_rc != 0)) return -39;             // no OS-initiated mode: the core state was used
    return 0;
}

void ackThread(void *test, wait_result_t) {
    const uint32_t mine = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(test));
    thread_set_thread_name(current_thread(), "fuxi-sleep-ack");
    for (unsigned s = 0; s < kAckSeconds; ++s) {
        IOSleep(1000);
        if (__atomic_load_n(&gAckPending, __ATOMIC_ACQUIRE) != mine) return;
    }
    IOLog("[fuxi-sleep] no kern.unixnu_sleep_ack within %u s of the test: reset\n", kAckSeconds);
    IOSleep(500);
    if (&boot_reset_psci_emergency) boot_reset_psci_emergency();
}

void testThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "fuxi-sleep-test");
    const uint32_t stage = gTestStage, after = gTestAfter;
    IOLog("[fuxi-sleep] test %u: %u s\n", stage, after);
    if (stage >= 2) {
        const uint32_t mine = __atomic_add_fetch(&gAckSeq, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&gAckPending, mine, __ATOMIC_RELEASE);
        thread_t thread = nullptr;
        if (kernel_thread_start(ackThread, reinterpret_cast<void *>(static_cast<uintptr_t>(mine)), &thread) == KERN_SUCCESS)
            thread_deallocate(thread);
        else
            __atomic_store_n(&gAckPending, 0u, __ATOMIC_RELEASE);
    }
    const bool covered = stage < 2 || __atomic_load_n(&gAckPending, __ATOMIC_ACQUIRE);
    const int rc = !covered ? -40 : stage == 1 ? testAlarm(after) : stage == 2 ? testHooks(after) : testSleep(stage);
    gTestResult = rc;
    if (!rc && stage > gPassed) gPassed = stage;
    IOLog("[fuxi-sleep] test %u: result %d\n", stage, rc);
    __atomic_store_n(&gTestBusy, 0u, __ATOMIC_RELEASE);
}

void fuxiSleepThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "fuxi-sleep");
    int rc = -1;
    for (unsigned tries = 0; tries <= 240; ++tries) {
        rc = armcpu_sleep_register(&gFuxiSleepBoard);
        if (rc == 0) break;
        IOSleep(250);
    }
    sheng_sleep_stats[5] = rc;
    if (rc != 0) {
        native_sleep_board_stats[0] = -3;
        sheng_sleep_stats[0] = -3;
        IOLog("[fuxi-sleep] ArmCpu refused wake sources (%d)\n", rc);
        return;
    }
    if (&armcpu_sleep_register_deep) (void)armcpu_sleep_register_deep(fuxiTickSuspend, fuxiTickResume);
    if (&armcpu_sleep_register_pending) (void)armcpu_sleep_register_pending(fuxiSleepPending);
    uint32_t psciArg = 0;
    if (!PE_parse_boot_argn("platform-sleep-psci", &psciArg, sizeof psciArg) && &armcpu_sleep_psci_control)
        (void)armcpu_sleep_psci_control(1, kStateCore);

    IONotifier *notifier = nullptr;
    for (unsigned tries = 0; tries <= 240 && !notifier; ++tries) {
        if (IOPMrootDomain *root = IOService::getPMRootDomain()) {
            notifier = registerSleepWakeInterest(fuxiSleepWake, nullptr, nullptr);
            if (notifier) registerAlarms(root);
        }
        if (!notifier) IOSleep(250);
    }
    native_sleep_board_stats[0] = notifier ? 2 : -4;
    sheng_sleep_stats[0] = notifier ? 2 : -4;
    if (!notifier) __atomic_store_n(&arm64_platform_sleep_allowed, 0u, __ATOMIC_RELEASE);
    IOLog("[fuxi-sleep] %s: wake INTIDs %u spmi (power, rtc alarm), %u touch; automatic sleep %s\n",
          notifier ? "ready" : "no sleep/wake interest", kSpmiWakeIntid, kTouchWakeIntid, gAuto ? "on" : "off");
}
}  // namespace

extern "C" int fuxi_sleep_auto_control(int set, int value) {
    if (sheng_sleep_stats[0] != 2) return -1;
    if (!set) return static_cast<int>(gAuto);
    if (value < 0 || value > 1) return -2;
    gAuto = static_cast<uint32_t>(value);
    if (!__atomic_load_n(&gTestBusy, __ATOMIC_ACQUIRE)) __atomic_store_n(&arm64_platform_sleep_allowed, gAuto, __ATOMIC_RELEASE);
    return 0;
}

extern "C" int fuxi_sleep_modem_wake_control(int set, int value) {
    if (!set) return static_cast<int>(gModemWake);
    if (value < 0 || value > 1) return -2;
    if (!&fuxi_ipcc_sleep_enter) return -1;
    gModemWake = static_cast<uint32_t>(value);
    return 0;
}

extern "C" int fuxi_sleep_after_control(int set, int value) {
    if (!set) return static_cast<int>(gTestAfter);
    if (value < static_cast<int>(kMinAfter) || value > static_cast<int>(kMaxAfter)) return -2;
    if (__atomic_load_n(&gTestBusy, __ATOMIC_ACQUIRE)) return -3;
    gTestAfter = static_cast<uint32_t>(value);
    return 0;
}

extern "C" int fuxi_sleep_test_control(int set, int value) {
    if (!set) return gTestResult;
    if (value < 1 || value > 6 || (value > 2 && sheng_sleep_stats[0] != 2)) return -2;
    if (static_cast<uint32_t>(value) > gPassed + 1u) return -4;
    if (__atomic_exchange_n(&gTestBusy, 1u, __ATOMIC_ACQ_REL)) return -3;
    gTestStage = static_cast<uint32_t>(value);
    gTestResult = -1;
    thread_t thread = nullptr;
    if (kernel_thread_start(testThread, nullptr, &thread) != KERN_SUCCESS) {
        __atomic_store_n(&gTestBusy, 0u, __ATOMIC_RELEASE);
        return -5;
    }
    thread_deallocate(thread);
    return 0;
}

// The phone is reachable after a test: no reset, and the watchdog goes off again.
extern "C" int fuxi_sleep_ack(void) {
    if (__atomic_load_n(&gTestBusy, __ATOMIC_ACQUIRE)) return -3;
    __atomic_store_n(&gAckPending, 0u, __ATOMIC_RELEASE);
    if (gWdtOurs && &boot_reset_watchdog_disarm) {
        gWdtRc = boot_reset_watchdog_disarm();
        gWdtOurs = false;
    }
    return 0;
}

extern "C" int fuxi_sleep_text(char *text, unsigned capacity) {
    if (!text || !capacity) return EINVAL;
    const volatile struct armcpu_sleep_stats *st = &armcpu_sleep_stats;
    const volatile uint32_t *deep = armcpu_sleep_deep;
    clock_sec_t wall = 0;
    clock_usec_t micro = 0;
    clock_get_calendar_microtime(&wall, &micro);
    snprintf(text, capacity,
             "time=%lu state=%d auto=%u allowed=%u passed=%u busy=%u stage=%u result=%d after=%u ack=%u panel=%u\n"
             "wake=%s intid=%d prepares=%d restores=%d power=%d touch=%d alarm=%d modem=%d refused=%d early=%d willsleep=%d poweredon=%d\n"
             "cpu phase=%u sleeps=%u test_sleeps=%u reason=%u intid=%u ms=%llu spurious=%u masked=%u ticks=%u unarmed=%u off_fail=%u\n"
             "psci state=0x%x attempts=%u powerdowns=%u inline=%u errors=%u rc=%d refused=%u source=%u osi=%d\n"
             "rtc state=%d apid=%d armed=%d fired=%d rc=%d counter=%d alarm=%d ctrl=0x%x | display=%d ufs_held=%u | wdt rc=%d active=%d %s\n",
             static_cast<unsigned long>(wall), sheng_sleep_stats[0], gAuto, arm64_platform_sleep_allowed, gPassed, gTestBusy, gTestStage, gTestResult, gTestAfter,
             gAckPending ? 1u : 0u, panelOn() ? 1u : 0u, wakeReasonName(gWakeSource), native_sleep_board_stats[6], native_sleep_board_stats[1],
             native_sleep_board_stats[2], native_sleep_board_stats[3], native_sleep_board_stats[4], native_sleep_board_stats[7],
             native_sleep_board_stats[8], native_sleep_board_stats[5], native_sleep_board_stats[9], sheng_sleep_stats[6], sheng_sleep_stats[7], st->phase, st->entries, gTestSleeps,
             st->last_reason, st->last_intid, static_cast<unsigned long long>(st->asleep_ticks / (counterHz() / 1000)), st->spurious,
             st->masked, st->ticks, st->unarmed, st->cpu_off_failures, deep[ArmcpuDeepState], deep[ArmcpuDeepAttempts],
             deep[ArmcpuDeepPowerdowns], deep[ArmcpuDeepInline], deep[ArmcpuDeepErrors], static_cast<int>(deep[ArmcpuDeepLastRc]),
             deep[ArmcpuDeepTickRefused], deep[ArmcpuDeepLastSource],
             &armcpu_sleep_osi_rc ? armcpu_sleep_osi_rc : -99, fuxi_rtc_alarm_stats[0],
             fuxi_rtc_alarm_stats[4], fuxi_rtc_alarm_stats[1], fuxi_rtc_alarm_stats[2], fuxi_rtc_alarm_stats[3],
             fuxi_rtc_alarm_stats[5], fuxi_rtc_alarm_stats[6], static_cast<unsigned>(fuxi_rtc_alarm_stats[7]), gDisplayRc, gUfsHeld ? 1u : 0u, gWdtRc,
             &boot_reset_wdt_active ? boot_reset_wdt_active() : -1, gWdtText);
    return 0;
}

extern "C" void fuxi_sleep_probe(void) {
    if (&sheng_power_policy_probe) sheng_power_policy_probe();
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("platform-sleep", &enabled, sizeof enabled) || enabled != 1 || sheng_sleep_stats[0])
        return;
    uint32_t value = 0;
    if (PE_parse_boot_argn("platform-sleep-votes", &value, sizeof value)) gSleepVotes = value == 1 && &fuxi_icc_flush_sleep_sets;
    if (PE_parse_boot_argn("platform-sleep-auto", &value, sizeof value)) gAuto = value == 1 ? 1u : 0u;
    __atomic_store_n(&arm64_platform_sleep_allowed, gAuto, __ATOMIC_RELEASE);
    value = 0;
    if (PE_parse_boot_argn("platform-sleep-wake-after", &value, sizeof value)) gBaseAfter = value;
    native_sleep_board_stats[0] = 1;
    sheng_sleep_stats[0] = 1;
    if (!armcpu_sleep_register) {
        native_sleep_board_stats[0] = -1;
        sheng_sleep_stats[0] = -1;
        return;
    }
    thread_t thread = nullptr;
    if (kernel_thread_start(fuxiSleepThread, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        native_sleep_board_stats[0] = -5;
        sheng_sleep_stats[0] = -5;
    }
}
