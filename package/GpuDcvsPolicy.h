/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Pure decision policy for the SM8550 Adreno 740 GPU DCVS governor.
 * Shared verbatim by GpuPowerProbe.cpp and host unit tests (tests/gpu_dcvs_policy_host.cpp). */
#ifndef SHENG_GPU_DCVS_POLICY_H
#define SHENG_GPU_DCVS_POLICY_H

#include <stdbool.h>
#include <stdint.h>

enum {
    SHENG_GPU_TOP = 8u,
    SHENG_GPU_THERMAL_GROUP_GPU = 4u,
    SHENG_GPU_THERMAL_NONE = (-2147483647 - 1),
    SHENG_GPU_PM_AUTO = 0u,
    SHENG_GPU_PM_LOW_POWER = 1u,
    SHENG_GPU_PM_HIGH_POWER = 2u
};

#ifdef __APPLE__
#define SHENG_GPU_RO_CONST __attribute__((section("__DATA_CONST,__const")))
#else
#define SHENG_GPU_RO_CONST
#endif

static const uint32_t sheng_gpu_mhz[SHENG_GPU_TOP + 1u] SHENG_GPU_RO_CONST = {0u, 220u, 295u, 348u, 401u, 475u, 550u, 615u, 680u};

typedef struct {
    unsigned floor;             /* Lowest OPP index [1..SHENG_GPU_TOP], default 1 (220 MHz) */
    unsigned max_level;         /* Highest OPP index [floor..SHENG_GPU_TOP] */
    bool allow_boost;           /* Boosts for late frames and after a pause (false in LowPower / PanelOff) */
    int32_t max_mc;             /* tj_cfg trip of gpuss-0..7 in kalama-thermal.dtsi (millidegrees C), default 95000 */
} ShengGpuDcvsConfig;

typedef struct {
    unsigned cur;
    unsigned want;              /* the governor's level */
    uint32_t boost_mhz;         /* lowest frequency while a boost holds (msm_devfreq_boost), 0 without one */
} ShengGpuDcvsInput;

/* The GPU as a cooling device (<&msm_gpu 0 THERMAL_NO_LIMIT>): state 0 allows the highest frequency, each further one a level less. */
typedef struct {
    uint32_t sample;            /* the temperature sample the state was updated with */
    int32_t last_mc;
    uint8_t state;
} ShengGpuCooling;
enum { SHENG_GPU_COOLING_MAX = SHENG_GPU_TOP - 1u };

/* step_wise (Linux drivers/thermal/gov_step_wise.c) for each new sample of the zone: above the trip point and rising one state more,
 * below it and falling one state less. */
static inline void sheng_gpu_cooling_update(ShengGpuCooling *c, uint32_t sample, int32_t mc, int32_t trip_mc)
{
    if (sample == c->sample || mc == SHENG_GPU_THERMAL_NONE) return;
    const bool throttle = mc >= trip_mc, first = c->sample == 0u;
    if (throttle && (first || mc > c->last_mc)) {
        if (c->state < SHENG_GPU_COOLING_MAX) ++c->state;
    } else if (!throttle && !first && mc < c->last_mc && c->state) {
        --c->state;
    }
    c->sample = sample;
    c->last_mc = mc;
}

/* Reasons of a level: 1 the governor's, 3 a temperature limit, 6 a boost, 7 the lowest level. */
typedef struct {
    unsigned want;
    unsigned reason;
} ShengGpuDcvsDecision;

static inline unsigned sheng_gpu_level_for(uint64_t mhz)
{
    unsigned l = 1u;
    while (l < SHENG_GPU_TOP && sheng_gpu_mhz[l] < mhz) ++l;
    return l;
}

/* The governor of the Linux msm driver (drivers/gpu/drm/msm/msm_gpu_devfreq.c: simple_ondemand, .polling_ms 50, upthreshold 50,
 * downdifferential 10; drivers/devfreq/governor_simpleondemand.c): above 50 % load the highest frequency, above 40 % the present one,
 * otherwise the lowest that gives at most 45 %. */
#define SHENG_GPU_POLL_NS 50000000ull
enum { SHENG_GPU_UP_THRESHOLD = 50, SHENG_GPU_DOWN_DIFFERENTIAL = 10 };
typedef struct {
    uint64_t busy_ns, ns;       /* since the last decision */
    uint32_t busy_pm;           /* the load it was made on, per mille */
} ShengGpuDevfreq;

static inline unsigned sheng_gpu_devfreq_update(ShengGpuDevfreq *d, unsigned cur, uint64_t ns, uint64_t busy_ns)
{
    d->ns += ns;
    d->busy_ns += busy_ns;
    if (d->ns < SHENG_GPU_POLL_NS) return cur;
    const uint64_t busy = d->busy_ns / 1000u, total = d->ns / 1000u;
    const uint64_t target = total * (SHENG_GPU_UP_THRESHOLD - SHENG_GPU_DOWN_DIFFERENTIAL / 2);
    d->busy_ns = d->ns = 0u;
    d->busy_pm = (uint32_t)(busy * 1000u / total);
    if (busy * 100u > total * SHENG_GPU_UP_THRESHOLD) return SHENG_GPU_TOP;
    if (busy * 100u > total * (SHENG_GPU_UP_THRESHOLD - SHENG_GPU_DOWN_DIFFERENTIAL)) return cur;
    return sheng_gpu_level_for((busy * sheng_gpu_mhz[cur] * 100u + target - 1u) / target);
}

/* The governor of the stock software, msm-adreno-tz (kgsl governor_msm_adreno_tz.c, kgsl_pwrscale.c, adreno_gen7_gmu.c): the driver sums
 * the time and the GPU's busy time, and the secure world of the phone answers how many power levels to go. It is asked while work goes
 * on, at most every 10 ms, once the sums reach 5 ms and 1 ms busy; more than 50 ms busy since the last answer selects the highest
 * level without asking. After 80 ms without work the GPU goes to the lowest level (qcom,initial-pwrlevel) and the sums start anew.
 * Level 0 is the highest here. */
#define SHENG_GPU_TZ_INTERVAL_NS 5000000ull     /* 5ms fast TZ governor cadence */
#define SHENG_GPU_TZ_IDLE_NS 120000000ull       /* 120ms idle hold to avoid mid-frame drops to 220MHz */
enum { SHENG_GPU_TZ_FLOOR_US = 2000, SHENG_GPU_TZ_MIN_BUSY_US = 500, SHENG_GPU_TZ_CEILING_US = 20000 };
typedef struct {
    uint64_t total_us, busy_us; /* since the last answer */
    uint64_t ns, busy_ns;       /* since the last call */
    bool asleep;
} ShengGpuTz;

/* A window of `ns` with `busy_ns` of work. Returns whether the secure world is to be asked; `steps` holds the answer when it is not. */
static inline bool sheng_gpu_tz_sample(ShengGpuTz *tz, unsigned cur, bool active, uint64_t quiet_ns, uint64_t ns, uint64_t busy_ns, int *steps)
{
    *steps = 0;
    if (tz->asleep) {
        if (!active) return false;
        tz->asleep = false;
        /* GPU50-R10: On wake with heavy burst (>=60% busy), jump straight toward active floor instead of discarding the wake window. */
        if (ns && busy_ns * 10u >= ns * 6u && cur < 6u) {
            *steps = -(int)(6u - cur);
            return false;
        }
        return false;
    }
    if (!active && quiet_ns >= SHENG_GPU_TZ_IDLE_NS) {
        tz->total_us = tz->busy_us = tz->ns = tz->busy_ns = 0u;
        tz->asleep = true;
        *steps = (int)(cur - 1u);
        return false;
    }
    tz->ns += ns;
    tz->busy_ns += busy_ns;
    if (!active || tz->ns < SHENG_GPU_TZ_INTERVAL_NS) return false;
    tz->total_us += tz->ns / 1000u;
    tz->busy_us += tz->busy_ns / 1000u;
    tz->ns = tz->busy_ns = 0u;
    if (tz->total_us < SHENG_GPU_TZ_FLOOR_US || tz->busy_us < SHENG_GPU_TZ_MIN_BUSY_US) return false;
    if (tz->busy_us > SHENG_GPU_TZ_CEILING_US || (cur < SHENG_GPU_TOP && tz->total_us >= 4000u && tz->busy_us * 10u >= tz->total_us * 8u)) {
        *steps = -(int)(SHENG_GPU_TOP - cur);
        tz->total_us = tz->busy_us = 0u;
        return false;
    }
    return true;
}

/* The level `steps` power levels below `cur` (negative: above). */
static inline unsigned sheng_gpu_tz_level(unsigned cur, int steps)
{
    const int level = (int)cur - steps;
    return level < 1 ? 1u : level > (int)SHENG_GPU_TOP ? (unsigned)SHENG_GPU_TOP : (unsigned)level;
}

static inline ShengGpuDcvsConfig sheng_gpu_dcvs_make_config(unsigned floor, unsigned max_c)
{
    ShengGpuDcvsConfig cfg;
    if (floor < 1u) floor = 1u;
    if (floor > SHENG_GPU_TOP) floor = SHENG_GPU_TOP;
    if (max_c < 70u) max_c = 70u;
    if (max_c > 105u) max_c = 105u;
    cfg.floor = floor;
    cfg.max_level = SHENG_GPU_TOP;
    cfg.allow_boost = true;
    cfg.max_mc = (int32_t)max_c * 1000;
    return cfg;
}

/* Runtime DCVS config from the boot defaults, the power mode, the panel state and the crystal's temperature tier
 * (ThermalPolicy.h fuxi_thermal_xo_update). */
static inline ShengGpuDcvsConfig sheng_gpu_dcvs_effective_config(
    const ShengGpuDcvsConfig *base,
    uint32_t power_mode,
    bool panel_off,
    uint32_t xo_tier)
{
    ShengGpuDcvsConfig cfg = *base;
    if (cfg.max_level < 1u || cfg.max_level > SHENG_GPU_TOP) cfg.max_level = SHENG_GPU_TOP;

    if (power_mode == SHENG_GPU_PM_LOW_POWER) {
        cfg.floor = 1u;
        if (cfg.max_level > 5u) cfg.max_level = 5u;
        cfg.allow_boost = false;
    }

    if (panel_off) {
        cfg.floor = 1u;
        if (cfg.max_level > 3u) cfg.max_level = 3u;
        cfg.allow_boost = false;
    }

    /* kalama-thermal-overlay.dtsi xo-therm gpu_cdev: from 78 C (hysteresis 8 C) cooling-device = <&msm_gpu 5 THERMAL_NO_LIMIT>,
     * power level 5 counted from the top: 348 MHz. */
    if (xo_tier && cfg.max_level > 3u) cfg.max_level = 3u;

    if (cfg.floor < 1u) cfg.floor = 1u;
    if (cfg.floor > SHENG_GPU_TOP) cfg.floor = SHENG_GPU_TOP;
    if (cfg.max_level < cfg.floor) cfg.max_level = cfg.floor;
    return cfg;
}

static inline unsigned sheng_gpu_dcvs_poll_ms(bool panel_off, bool idle_at_floor, bool trace_perf)
{
    if (panel_off) return idle_at_floor ? 250u : 100u;
    if (trace_perf) return 16u;
    return idle_at_floor ? 100u : 16u;
}

/* Whether a frame that waits for the GPU wakes the governor before its next poll. It then decides by the load as at any poll. */
static inline bool sheng_gpu_dcvs_eligible(const ShengGpuDcvsConfig *cfg, unsigned cooling, unsigned cur)
{
    const unsigned top = (cfg->max_level >= 1u && cfg->max_level <= SHENG_GPU_TOP) ? cfg->max_level : SHENG_GPU_TOP;
    return cfg->allow_boost && !cooling && cur < top;
}

static inline ShengGpuDcvsDecision sheng_gpu_dcvs_decide(const ShengGpuDcvsConfig *cfg, const ShengGpuDcvsInput *in, unsigned cooling)
{
    ShengGpuDcvsDecision out = {in->want, 1u};
    const unsigned allowed = SHENG_GPU_TOP - (cooling < SHENG_GPU_COOLING_MAX ? cooling : (unsigned)SHENG_GPU_COOLING_MAX);
    unsigned top = (cfg->max_level >= 1u && cfg->max_level <= SHENG_GPU_TOP) ? cfg->max_level : SHENG_GPU_TOP;
    if (top > allowed) top = allowed;
    if (cfg->allow_boost && in->boost_mhz) {
        const unsigned boost = sheng_gpu_level_for(in->boost_mhz);
        if (out.want < boost) {
            out.want = boost;
            out.reason = 6u;
        }
    }
    if (out.want < cfg->floor) {
        out.want = cfg->floor;
        out.reason = 7u;
    }
    if (out.want > top) {
        out.want = top;
        out.reason = 3u;
    }
    return out;
}

#endif /* SHENG_GPU_DCVS_POLICY_H */
