/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Pure-C Xiaomi 13 (fuxi, SM8550) thermal & DCVS policy helpers aligned with MiCode fuxi
 * hardware limits and full UniXNU SM8550 render/game-knee/anti-LMh/charging-bypass parity. */
#ifndef SHENG_THERMAL_POLICY_H
#define SHENG_THERMAL_POLICY_H
#include <stdint.h>
#include "ThermalProbe.h"

#ifndef SHENG_THERMAL_RO_CONST
#ifdef __APPLE__
#define SHENG_THERMAL_RO_CONST __attribute__((section("__DATA_CONST,__const")))
#else
#define SHENG_THERMAL_RO_CONST
#endif
#endif

/* Official MiCode Xiaomi 13 (fuxi, kalama-thermal.dtsi / sm8550.dtsi) thermal ceilings (millidegrees C). */
enum {
    FUXI_THERM_BOOST_MAX_MC      = 95000,  /* SM8550 cpu-*-step / turbo ceiling (matches UniXNU-sheng) */
    FUXI_THERM_XO_WARN_MC        = 78000,  /* pmk8550_xo_therm passive throttle (hyst 8 C -> clears < 70 C) */
    FUXI_THERM_XO_WARN_HYST_MC   = 8000,
    FUXI_THERM_XO_CRIT_MC        = 80000,  /* pmk8550_xo_therm critical hotplug/clamp (hyst 10 C -> clears < 70 C) */
    FUXI_THERM_XO_CRIT_HYST_MC   = 10000,
    FUXI_THERM_DDR_TRIP_MC       = 90000,  /* kalama-thermal.dtsi ddr0-config trip (hyst 5 C -> clears < 85 C) */
    FUXI_THERM_DDR_CLEAR_MC      = 85000,
    FUXI_THERM_GPU_CRIT_MC       = 95000,  /* kalama-thermal.dtsi gpuss-0..7 (hyst 5 C; enforced by GpuDcvsPolicy.h) */
    FUXI_THERM_MODEM_WARN_MC     = 102000, /* SDX70 MPSS passive ceiling (modem-only, does not clamp CPU/GPU) */
    FUXI_THERM_MODEM_CRIT_MC     = 105000, /* SDX70 MPSS critical ceiling (modem-only, does not clamp CPU/GPU) */
    FUXI_THERM_GOLD_WARN_MC      = 108000, /* Gold/Prime passive emergency */
    FUXI_THERM_GOLD_CRIT_MC      = 110000, /* Gold/Prime critical shutdown */
    FUXI_THERM_SILVER_WARN_MC    = 110000, /* Silver passive emergency */
    FUXI_THERM_SILVER_CRIT_MC    = 112000  /* Silver critical shutdown */
};

/* Check thermal snapshot freshness, tolerating <= 100 ms forward clock skew. */
static inline int sheng_thermal_snapshot_fresh(
    uint32_t sample_count,
    uint64_t sample_ns,
    uint64_t now_ns,
    uint64_t max_age_ns)
{
    if (!sample_count || !sample_ns) return 0;
    if (now_ns >= sample_ns) return (now_ns - sample_ns) <= max_age_ns;
    return (sample_ns - now_ns) <= 100000000ull;
}

/* Update DDR/mem-thermal hysteresis state (MiCode kalama-thermal.dtsi ddr0-config: trip 90 C, clear < 85 C). */
static inline void sheng_thermal_mem_update(int *active, int32_t mem_mc)
{
    if (!active) return;
    if (mem_mc == THERMAL_NONE) {
        *active = 0;
    } else if (mem_mc >= FUXI_THERM_DDR_TRIP_MC) {
        *active = 1;
    } else if (mem_mc < FUXI_THERM_DDR_CLEAR_MC) {
        *active = 0;
    }
}

/* Update stateful pmk8550_xo_therm hysteresis tier (MiCode kalama-thermal.dtsi xo-therm):
 *   tier 0: nominal
 *   tier 1: passive (trip 78 C, hyst 8 C -> clears < 70 C; maps to pressure >= 3 / APC1 + msm_gpu clamp)
 *   tier 2: critical (trip 80 C, hyst 10 C -> clears < 70 C; maps to pressure >= 4 / APC1 hotplug clamp)
 * An unreadable sensor (THERMAL_NONE) clears immediately so sleep/fault cannot hold a stale latch. */
static inline uint32_t fuxi_thermal_xo_update(uint8_t *tier, int32_t xo_mc)
{
    if (!tier) return 0u;
    if (xo_mc == THERMAL_NONE) {
        *tier = 0u;
        return 0u;
    }
    const int32_t crit_thr = (*tier >= 2u)
        ? (FUXI_THERM_XO_CRIT_MC - FUXI_THERM_XO_CRIT_HYST_MC)
        : FUXI_THERM_XO_CRIT_MC;
    const int32_t warn_thr = (*tier >= 1u)
        ? (FUXI_THERM_XO_WARN_MC - FUXI_THERM_XO_WARN_HYST_MC)
        : FUXI_THERM_XO_WARN_MC;
    if (xo_mc >= crit_thr) {
        *tier = 2u;
    } else if (xo_mc >= warn_thr) {
        *tier = 1u;
    } else {
        *tier = 0u;
    }
    return *tier;
}

/* Distinguish genuine heavy rendering from light 60/120 Hz compositor/spinner redraws. */
static inline int sheng_cpufreq_heavy_framing(
    int framing,
    int boost,
    uint32_t d1_busy_pm,
    uint32_t d2_busy_pm,
    uint32_t sum_busy_pm)
{
    if (!framing) return 0;
    if (d2_busy_pm >= 350u || d1_busy_pm >= 400u || sum_busy_pm >= 1800u) return 1;
    if (boost && (d2_busy_pm >= 150u || d1_busy_pm >= 200u)) return 1;
    return 0;
}

/* Decide shared L3 + LPDDR5X/ACV memory BCM tier (0=min, 1=mid, 2=max), synced with 3-mode power profile.
 * Note: d1 has 4 Gold cores so a single 100%-busy Gold thread reports d1_busy_pm == 250; balanced/perf
 * thresholds recognize 1T memory/compute workloads while keeping idle (busy < 50) strictly at tier 0. */
static inline uint32_t sheng_cpufreq_mem_tier_ex(
    uint32_t power_mode,
    int display_on,
    int heavy_framing,
    int boost,
    uint32_t d0_busy_pm,
    uint32_t d1_busy_pm,
    uint32_t d2_busy_pm,
    uint32_t sum_busy_pm)
{
    if (!display_on) return 0u;
    if (power_mode == 1u) {
        /* Power Save (省电): conservative LPDDR5X tiering, zero idle cost. */
        if (heavy_framing || d2_busy_pm >= 750u || d1_busy_pm >= 600u || sum_busy_pm >= 3200u) return 2u;
        if (boost || d2_busy_pm >= 350u || d1_busy_pm >= 300u || d0_busy_pm >= 600u || sum_busy_pm >= 1600u) return 1u;
        return 0u;
    }
    if (power_mode == 2u) {
        /* Performance (性能): immediate LPDDR5X-8533 tier 2 on any 1T/MT compute or HID burst, idle still tier 0. */
        if (heavy_framing || boost || d2_busy_pm >= 200u || d1_busy_pm >= 150u || sum_busy_pm >= 900u) return 2u;
        if (d2_busy_pm >= 100u || d1_busy_pm >= 100u || d0_busy_pm >= 300u || sum_busy_pm >= 500u) return 1u;
        return 0u;
    }
    /* Balanced (均衡): full LPDDR5X-8533 on 1T Prime/Gold load (1 full Prime or Gold core) while light/idle stays tier 0. */
    if (heavy_framing || d2_busy_pm >= 350u || (d1_busy_pm >= 245u && sum_busy_pm >= 850u) || sum_busy_pm >= 1800u) return 2u;
    if (boost || d2_busy_pm >= 200u || d1_busy_pm >= 280u || d0_busy_pm >= 480u || sum_busy_pm >= 1200u) return 1u;
    return 0u;
}

static inline uint32_t sheng_cpufreq_mem_tier(
    int display_on,
    int heavy_framing,
    int boost,
    uint32_t d0_busy_pm,
    uint32_t d1_busy_pm,
    uint32_t d2_busy_pm,
    uint32_t sum_busy_pm)
{
    return sheng_cpufreq_mem_tier_ex(0u, display_on, heavy_framing, boost,
                                     d0_busy_pm, d1_busy_pm, d2_busy_pm, sum_busy_pm);
}

/* Domain-aware active thermal cap (% of non-turbo max), aligned with SM8550 silicon / MiCode kalama-thermal.dtsi
 * and UniXNU-sheng:
 * - Board safety overrides always win: SLEEPING (4) -> E floor / P 50%; TRAPPING (3) -> E floor / P 65%.
 * - E-cluster (d0, 3xA510 on separate VDD_APC0 rail) sheds progressively at d0 90/94/98 C or P 95/98/102 C.
 * - Gold (d1) stays 100% below 98 C and ramps smoothly 100% -> 65% across 98..106 C (HW LMh regulates sub-ms).
 * - Prime (d2) stays 100% below 100 C and ramps smoothly 100% -> 65% across 100..107 C.
 * - DDR mem-thermal active (>= 90 C, clears < 85 C) bounds d1/d2 to <= 85% and d0 to <= 66%. */
static inline uint32_t sheng_thermal_domain_cap_pct(
    unsigned domain,
    int32_t domain_mc,
    int32_t p_hot_mc,
    uint32_t pressure_level,
    int p_lmh_active,
    int e_shed_enabled,
    int mem_thermal_active)
{
    if (pressure_level >= 4u) return domain == 0u ? 0u : 50u;
    if (pressure_level == 3u) return domain == 0u ? 0u : 65u;

    uint32_t pct = 100u;
    if (domain == 0u) {
        if (e_shed_enabled) {
            (void)p_lmh_active;
            if ((domain_mc != THERMAL_NONE && domain_mc >= 98000) ||
                (p_hot_mc != THERMAL_NONE && p_hot_mc >= 102000)) {
                pct = 73u;
            } else if ((domain_mc != THERMAL_NONE && domain_mc >= 94000) ||
                       (p_hot_mc != THERMAL_NONE && p_hot_mc >= 98000)) {
                pct = 83u;
            } else if ((domain_mc != THERMAL_NONE && domain_mc >= 90000) ||
                       (p_hot_mc != THERMAL_NONE && p_hot_mc >= 95000)) {
                pct = 89u;
            }
        } else if (domain_mc != THERMAL_NONE && domain_mc >= 98000) {
            if (domain_mc >= 106000) pct = 65u;
            else pct = 100u - (uint32_t)(((uint64_t)(domain_mc - 98000) * 35ull) / 8000ull);
        }
        if (mem_thermal_active && pct > 66u) pct = 66u;
        return pct;
    }

    if (domain == 1u) {
        if (domain_mc != THERMAL_NONE && domain_mc >= 98000) {
            if (domain_mc >= 106000) pct = 65u;
            else pct = 100u - (uint32_t)(((uint64_t)(domain_mc - 98000) * 35ull) / 8000ull);
        }
    } else {
        if (domain_mc != THERMAL_NONE && domain_mc >= 100000) {
            if (domain_mc >= 107000) pct = 65u;
            else pct = 100u - (uint32_t)(((uint64_t)(domain_mc - 100000) * 35ull) / 7000ull);
        }
    }

    if (mem_thermal_active && pct > 85u) pct = 85u;
    return pct;
}

static inline uint32_t sheng_thermal_domain_cap_khz(
    unsigned domain,
    uint32_t non_turbo_max_khz,
    uint32_t e_floor_khz,
    int32_t domain_mc,
    int32_t p_hot_mc,
    uint32_t pressure_level,
    int p_lmh_active,
    int e_shed_enabled,
    int mem_thermal_active)
{
    const uint32_t pct = sheng_thermal_domain_cap_pct(
        domain, domain_mc, p_hot_mc, pressure_level, p_lmh_active, e_shed_enabled, mem_thermal_active);
    uint64_t cap = ((uint64_t)non_turbo_max_khz * (uint64_t)pct) / 100ull;
    if (domain == 0u && e_floor_khz && non_turbo_max_khz >= 1500000u && cap < e_floor_khz) {
        cap = e_floor_khz;
    }
    if (cap > non_turbo_max_khz) cap = non_turbo_max_khz;
    return (uint32_t)cap;
}

/* Sustained 3D / GPU-render workload detector (UniXNU SM8550 parity). */
struct sheng_render_workload_state {
    uint8_t duty;
    uint8_t active;
};

static inline int sheng_render_workload_update(
    struct sheng_render_workload_state *st,
    int framing,
    int has_gpu_render,
    int prime_is_render,
    uint32_t gpu_busy_pm)
{
    if (!st) return framing ? 1 : 0;
    if (!framing || !has_gpu_render) {
        st->duty = st->duty > 2u ? (uint8_t)(st->duty - 2u) : 0u;
        if (st->duty <= 3u) st->active = 0u;
        return st->active ? 1 : 0;
    }
    const uint32_t gpu_thr = st->active ? 200u : 250u;
    if (gpu_busy_pm >= gpu_thr) {
        st->duty = 16u;
        st->active = 1u;
        return 1;
    }
    if (prime_is_render) {
        st->duty = (uint8_t)(st->duty + 2u > 16u ? 16u : st->duty + 2u);
    } else if (st->duty > 0u) {
        --st->duty;
    }
    if (!st->active && st->duty >= 10u) st->active = 1u;
    else if (st->active && st->duty <= 3u) st->active = 0u;
    return st->active ? 1 : 0;
}

struct sheng_game_knee_state {
    uint8_t duty;
    uint8_t active;
};

static inline int sheng_game_knee_update(
    struct sheng_game_knee_state *st,
    int enabled,
    int render_framing,
    uint32_t gpu_busy_pm,
    uint32_t d1_busy_pm,
    uint32_t d2_busy_pm)
{
    if (!st || !enabled) {
        if (st) { st->duty = 0u; st->active = 0u; }
        return 0;
    }
    if (!render_framing) {
        st->duty = st->duty > 2u ? (uint8_t)(st->duty - 2u) : 0u;
        if (st->duty <= 3u) st->active = 0u;
        return st->active ? 1 : 0;
    }
    if (d1_busy_pm >= 880u || d2_busy_pm >= 900u) {
        st->duty = 0u;
        st->active = 0u;
        return 0;
    }
    const int want_on = st->active
        ? (gpu_busy_pm >= 720u)
        : (gpu_busy_pm >= 800u && d1_busy_pm < 750u && d2_busy_pm < 780u);
    if (want_on) st->duty = (uint8_t)(st->duty + 2u > 16u ? 16u : st->duty + 2u);
    else if (st->duty > 0u) --st->duty;
    if (!st->active && st->duty >= 10u) st->active = 1u;
    else if (st->active && st->duty <= 3u) st->active = 0u;
    return st->active ? 1 : 0;
}

static inline uint32_t sheng_game_knee_cap_khz(
    unsigned domain,
    uint32_t non_turbo_max_khz,
    int32_t domain_mc,
    int32_t p_hot_mc,
    int enabled,
    int game_knee_active)
{
    if (!enabled || !game_knee_active) return non_turbo_max_khz;
    int32_t eff_mc = domain_mc;
    if (p_hot_mc != THERMAL_NONE) {
        const int32_t adj = p_hot_mc - 4000;
        if (eff_mc == THERMAL_NONE || adj > eff_mc) eff_mc = adj;
    }
    if (domain == 2u) {
        if (non_turbo_max_khz < 2500000u) return non_turbo_max_khz;
        uint32_t cap = 2515200u;
        if (eff_mc != THERMAL_NONE && eff_mc >= 82000) cap = 2323200u;
        return cap < non_turbo_max_khz ? cap : non_turbo_max_khz;
    }
    if (domain == 1u) {
        if (non_turbo_max_khz < 2000000u) return non_turbo_max_khz;
        uint32_t cap = 2054400u;
        if (eff_mc != THERMAL_NONE && eff_mc >= 82000) cap = 1920000u;
        return cap < non_turbo_max_khz ? cap : non_turbo_max_khz;
    }
    return non_turbo_max_khz;
}

static inline uint32_t sheng_game_knee_l3_cap_khz(
    int32_t p_hot_mc,
    int enabled,
    int game_knee_active)
{
    if (!enabled || !game_knee_active) return 0u;
    return (p_hot_mc != THERMAL_NONE && p_hot_mc >= 80000) ? 1536000u : 1651200u;
}

static inline uint32_t sheng_game_knee_mem_bcm_max_tier(
    int enabled,
    int game_knee_active,
    uint32_t policy_max_tier)
{
    if (!enabled || !game_knee_active || policy_max_tier <= 1u) return policy_max_tier;
    return 1u;
}

struct sheng_mem_bcm_cap_state {
    uint8_t hot_latch;
};

static inline uint32_t sheng_mem_bcm_effective_max_tier(
    struct sheng_mem_bcm_cap_state *st,
    int enabled,
    int render_framing,
    uint32_t gpu_busy_pm,
    int game_knee_active,
    int32_t p_hot_mc,
    int mem_thermal_active,
    uint32_t live_therm_level,
    uint32_t policy_max_tier)
{
    uint8_t hot = st ? st->hot_latch : 0u;
    if (p_hot_mc == THERMAL_NONE) hot = 0u;
    else if (p_hot_mc >= 84000) hot = 1u;
    else if (p_hot_mc < 80000) hot = 0u;
    if (st) st->hot_latch = hot;
    if (policy_max_tier <= 1u) return policy_max_tier;
    /* MiCode kalama-thermal.dtsi ddr0-config (90 C / 5 C hyst -> &ddr_cdev): cap DDR tier unconditionally. */
    if (mem_thermal_active != 0) return 1u;
    if (!enabled) return policy_max_tier;
    if (game_knee_active) return 1u;
    if (render_framing && gpu_busy_pm >= 500u &&
        (hot != 0u || live_therm_level >= 2u)) {
        return 1u;
    }
    return policy_max_tier;
}

static inline uint32_t sheng_anti_lmh_cap_khz(
    unsigned domain,
    uint32_t non_turbo_max_khz,
    int32_t p_hot_mc,
    int enabled,
    int render_framing,
    uint32_t gpu_busy_pm)
{
    if (!enabled || !render_framing || gpu_busy_pm < 500u ||
        p_hot_mc == THERMAL_NONE || p_hot_mc < 82000)
        return non_turbo_max_khz;
    if (domain == 2u) {
        if (non_turbo_max_khz < 2500000u) return non_turbo_max_khz;
        uint32_t cap = 2515200u;
        if (p_hot_mc >= 90000) cap = 2092800u;
        else if (p_hot_mc >= 86000) cap = 2323200u;
        return cap < non_turbo_max_khz ? cap : non_turbo_max_khz;
    }
    if (domain == 1u) {
        if (non_turbo_max_khz < 2000000u) return non_turbo_max_khz;
        uint32_t cap = 2188800u;
        if (p_hot_mc >= 90000) cap = 1920000u;
        else if (p_hot_mc >= 86000) cap = 2054400u;
        return cap < non_turbo_max_khz ? cap : non_turbo_max_khz;
    }
    return non_turbo_max_khz;
}

/* Automatic PMIC thermal charging-bypass policy (via XM_PROP_SMART_CHG 0x70). */
typedef struct {
    uint8_t active;
    uint8_t hot_pending;
    uint64_t hot_since_ms;
} ShengBatteryThermalBypass;

static inline uint32_t sheng_battery_thermal_bypass_step(
    ShengBatteryThermalBypass *st,
    int enabled,
    uint32_t user_limit_pct,
    int external_connected,
    int soc_pct,
    int32_t max_soc_mc,
    int32_t batt_temp_mc,
    uint64_t now_ms)
{
    if (!st) return user_limit_pct;
    if (user_limit_pct != 0u) {
        st->active = 0u; st->hot_pending = 0u; st->hot_since_ms = 0u;
        return user_limit_pct;
    }
    if (!enabled || !external_connected || soc_pct < 0 || max_soc_mc == THERMAL_NONE) {
        st->active = 0u; st->hot_pending = 0u; st->hot_since_ms = 0u;
        return 0u;
    }
    if (!st->active) {
        const int batt_hot = (batt_temp_mc == THERMAL_NONE) || (batt_temp_mc >= 40000);
        if (soc_pct >= 60 && max_soc_mc >= 80000 && batt_hot) {
            if (!st->hot_pending) {
                st->hot_pending = 1u;
                st->hot_since_ms = now_ms;
            } else if (now_ms >= st->hot_since_ms && now_ms - st->hot_since_ms >= 30000u) {
                st->active = 1u;
                st->hot_pending = 0u;
            }
        } else {
            st->hot_pending = 0u; st->hot_since_ms = 0u;
        }
    } else if (soc_pct < 58 || max_soc_mc < 70000 ||
               (batt_temp_mc != THERMAL_NONE && batt_temp_mc < 36000)) {
        st->active = 0u; st->hot_pending = 0u; st->hot_since_ms = 0u;
    }
    return st->active ? 60u : 0u;
}

static inline uint32_t sheng_battery_thermal_bypass_step_v2(
    ShengBatteryThermalBypass *st,
    int enabled,
    uint32_t user_limit_pct,
    int external_connected,
    int soc_pct,
    int32_t max_soc_mc,
    int32_t batt_temp_mc,
    int32_t virtual_skin_mc,
    uint64_t now_ms)
{
    if (!st) return user_limit_pct;
    if (user_limit_pct != 0u) {
        st->active = 0u; st->hot_pending = 0u; st->hot_since_ms = 0u;
        return user_limit_pct;
    }
    if (!enabled || !external_connected || soc_pct < 0 ||
        (max_soc_mc == THERMAL_NONE && batt_temp_mc == THERMAL_NONE && virtual_skin_mc == THERMAL_NONE)) {
        st->active = 0u; st->hot_pending = 0u; st->hot_since_ms = 0u;
        return 0u;
    }
    if (!st->active) {
        const int soc_hot = (max_soc_mc != THERMAL_NONE) && (max_soc_mc >= 80000) &&
                            ((batt_temp_mc == THERMAL_NONE) || (batt_temp_mc >= 40000));
        const int charge_hot = ((virtual_skin_mc != THERMAL_NONE) && (virtual_skin_mc >= 44000)) ||
                               ((batt_temp_mc != THERMAL_NONE) && (batt_temp_mc >= 45000));
        if (soc_pct >= 60 && (soc_hot || charge_hot)) {
            if (!st->hot_pending) {
                st->hot_pending = 1u;
                st->hot_since_ms = now_ms;
            } else if (now_ms >= st->hot_since_ms && now_ms - st->hot_since_ms >= 30000u) {
                st->active = 1u;
                st->hot_pending = 0u;
            }
        } else {
            st->hot_pending = 0u; st->hot_since_ms = 0u;
        }
    } else {
        const int soc_cool = (max_soc_mc == THERMAL_NONE) || (max_soc_mc < 70000) ||
                             ((batt_temp_mc != THERMAL_NONE) && (batt_temp_mc < 36000));
        const int skin_cool = (virtual_skin_mc == THERMAL_NONE) || (virtual_skin_mc < 40000);
        const int batt_cool = (batt_temp_mc == THERMAL_NONE) || (batt_temp_mc < 41000);
        if (soc_pct < 58 || (soc_cool && skin_cool && batt_cool)) {
            st->active = 0u; st->hot_pending = 0u; st->hot_since_ms = 0u;
        }
    }
    return st->active ? 60u : 0u;
}

static inline uint32_t sheng_battery_thermal_bypass_update(
    uint8_t *active,
    int enabled,
    uint32_t user_limit_pct,
    int external_connected,
    int soc_pct,
    int32_t max_soc_mc)
{
    if (!active) return user_limit_pct;
    if (user_limit_pct != 0u) { *active = 0u; return user_limit_pct; }
    if (!enabled || !external_connected || soc_pct < 0 || max_soc_mc == THERMAL_NONE) {
        *active = 0u;
        return 0u;
    }
    if (!*active) {
        if (soc_pct >= 60 && max_soc_mc >= 80000) *active = 1u;
    } else if (soc_pct < 58 || max_soc_mc < 70000) {
        *active = 0u;
    }
    return *active ? 60u : 0u;
}

static inline uint32_t sheng_d0_framing_cap_khz(
    uint32_t non_turbo_max_khz,
    uint32_t e_floor_khz,
    int enabled,
    int framing,
    uint32_t d2_busy_pm,
    int d2_clipped,
    int d2_severe_clip,
    int p_lmh_active,
    unsigned gold_shed_level)
{
    if (!enabled || (!framing && !gold_shed_level) || d2_busy_pm < 500u || non_turbo_max_khz < 1500000u)
        return non_turbo_max_khz;
    uint32_t cap = 1344000u;
    if (d2_severe_clip) cap = 902400u;
    else if (d2_clipped || p_lmh_active) cap = 1017600u;
    if (e_floor_khz && cap < e_floor_khz) cap = e_floor_khz;
    if (cap > non_turbo_max_khz) cap = non_turbo_max_khz;
    return cap;
}

static inline uint32_t sheng_d1_lmh_cap_khz(
    uint32_t non_turbo_max_khz,
    uint32_t cap_khz,
    int enabled,
    int framing,
    uint32_t d2_busy_pm,
    int d2_clipped,
    unsigned d1_hot_cores,
    int32_t p_hot_mc,
    unsigned gold_shed_level)
{
    if (!enabled || (!framing && !gold_shed_level) || d2_busy_pm < 500u || non_turbo_max_khz < 2000000u)
        return non_turbo_max_khz;
    uint32_t base = cap_khz ? cap_khz : 2323200u;
    if (base < 2188800u) base = 2188800u;
    if (base > non_turbo_max_khz) base = non_turbo_max_khz;
    const uint32_t tighter = base > 2188800u ? 2188800u : base;

    if (gold_shed_level >= 1u && d2_clipped) {
        const uint32_t shed_clip_cap = 2054400u;
        return shed_clip_cap < non_turbo_max_khz ? shed_clip_cap : non_turbo_max_khz;
    }
    if (d2_clipped || d1_hot_cores >= 3u) {
        return tighter < non_turbo_max_khz ? tighter : non_turbo_max_khz;
    }
    if (d1_hot_cores >= 2u || gold_shed_level != 0u) {
        if (p_hot_mc != THERMAL_NONE && p_hot_mc >= 85000) {
            return tighter < non_turbo_max_khz ? tighter : non_turbo_max_khz;
        }
        return base;
    }
    if (p_hot_mc != THERMAL_NONE && p_hot_mc >= 90000) {
        const uint32_t warm_cap = 2457600u;
        return warm_cap < non_turbo_max_khz ? warm_cap : non_turbo_max_khz;
    }
    return non_turbo_max_khz;
}

#define SHENG_CPU_MASK_ALL         0xFFu
#define SHENG_CPU_MASK_SHED_A710_1 0xBFu
#define SHENG_CPU_MASK_SHED_A710_2 0x9Fu

struct sheng_gold_shed_state {
    uint8_t active;
    uint8_t stage2_clip_armed;
    uint64_t hold_ns;
    uint64_t stage2_clip_ns;
    uint64_t stage2_hold_ns;
    uint64_t mt_sat_ns;
    uint64_t mt_hold_ns;
};

static inline uint32_t sheng_gold_shed_update_ex(
    struct sheng_gold_shed_state *st,
    unsigned shed_mode,
    int ready,
    int framing,
    uint32_t d2_busy_pm,
    int d2_clipped,
    int d2_stage2_clip,
    unsigned d1_hot_cores,
    uint32_t pressure_level,
    uint64_t dt_ns,
    uint32_t gpu_busy_pm,
    uint32_t d1_sum_busy_pm)
{
    if (!st) return SHENG_CPU_MASK_ALL;
    if (shed_mode == 0u || !ready || pressure_level >= 3u) {
        st->active = 0u; st->stage2_clip_armed = 0u; st->hold_ns = 0ull;
        st->stage2_clip_ns = 0ull; st->stage2_hold_ns = 0ull;
        st->mt_sat_ns = 0ull; st->mt_hold_ns = 0ull;
        return SHENG_CPU_MASK_ALL;
    }
    if (shed_mode != 2u) {
        if (st->mt_hold_ns > 0ull) {
            if (framing && gpu_busy_pm >= 450u && (d1_hot_cores >= 3u || d1_sum_busy_pm >= 2000u)) {
                st->mt_hold_ns = 1500000000ull;
            } else {
                st->mt_hold_ns = st->mt_hold_ns > dt_ns ? st->mt_hold_ns - dt_ns : 0ull;
            }
        } else {
            if (framing && gpu_busy_pm >= 500u && (d1_hot_cores >= 3u || d1_sum_busy_pm >= 2400u)) {
                if (dt_ns >= 40000000ull - st->mt_sat_ns) {
                    st->mt_sat_ns = 0ull;
                    st->mt_hold_ns = 1500000000ull;
                } else {
                    st->mt_sat_ns += dt_ns;
                }
            } else {
                st->mt_sat_ns = st->mt_sat_ns > dt_ns ? st->mt_sat_ns - dt_ns : 0ull;
            }
        }
        if (st->mt_hold_ns > 0ull) {
            st->active = 0u; st->stage2_clip_armed = 0u; st->hold_ns = 0ull;
            st->stage2_clip_ns = 0ull; st->stage2_hold_ns = 0ull;
            return SHENG_CPU_MASK_ALL;
        }
    }
    const uint8_t init_level = (shed_mode == 2u) ? 2u : 1u;
    if (!st->active) {
        if (framing && d2_busy_pm >= 500u && (d2_clipped || d1_hot_cores >= 3u)) {
            st->active = init_level;
            st->stage2_clip_armed = 0u;
            st->hold_ns = 1000000000ull;
            st->stage2_clip_ns = 0ull;
            st->stage2_hold_ns = (init_level == 2u) ? 1500000000ull : 0ull;
            return (st->active >= 2u) ? SHENG_CPU_MASK_SHED_A710_2 : SHENG_CPU_MASK_SHED_A710_1;
        }
        return SHENG_CPU_MASK_ALL;
    }
    if (framing && d2_busy_pm >= 400u) {
        st->hold_ns = 1000000000ull;
        if (shed_mode == 2u) {
            st->active = 2u; st->stage2_clip_armed = 0u; st->stage2_clip_ns = 0ull; st->stage2_hold_ns = 1500000000ull;
            return SHENG_CPU_MASK_SHED_A710_2;
        }
        if (shed_mode == 1u) {
            st->active = 1u; st->stage2_clip_armed = 0u; st->stage2_clip_ns = 0ull; st->stage2_hold_ns = 0ull;
            return SHENG_CPU_MASK_SHED_A710_1;
        }
        if (st->active == 1u) {
            if (d2_stage2_clip) {
                if (!st->stage2_clip_armed) {
                    st->stage2_clip_armed = 1u;
                } else if (dt_ns >= 800000000ull - st->stage2_clip_ns) {
                    st->active = 2u; st->stage2_clip_armed = 0u; st->stage2_clip_ns = 0ull; st->stage2_hold_ns = 1500000000ull;
                    return SHENG_CPU_MASK_SHED_A710_2;
                } else {
                    st->stage2_clip_ns += dt_ns;
                }
            } else {
                st->stage2_clip_armed = 0u;
                st->stage2_clip_ns = st->stage2_clip_ns > dt_ns ? st->stage2_clip_ns - dt_ns : 0ull;
            }
            return SHENG_CPU_MASK_SHED_A710_1;
        }
        if (d2_stage2_clip || d2_clipped) {
            st->stage2_hold_ns = 1500000000ull;
            return SHENG_CPU_MASK_SHED_A710_2;
        }
        if (st->stage2_hold_ns > dt_ns) {
            st->stage2_hold_ns -= dt_ns;
            return SHENG_CPU_MASK_SHED_A710_2;
        }
        st->active = 1u; st->stage2_clip_armed = 0u; st->stage2_clip_ns = 0ull; st->stage2_hold_ns = 0ull;
        return SHENG_CPU_MASK_SHED_A710_1;
    }
    st->stage2_clip_armed = 0u;
    st->stage2_clip_ns = 0ull;
    if (shed_mode >= 3u && st->active >= 2u) {
        if (st->stage2_hold_ns > dt_ns) st->stage2_hold_ns -= dt_ns;
        else { st->active = 1u; st->stage2_hold_ns = 0ull; }
    }
    if (st->hold_ns > dt_ns) {
        st->hold_ns -= dt_ns;
        return (st->active >= 2u) ? SHENG_CPU_MASK_SHED_A710_2 : SHENG_CPU_MASK_SHED_A710_1;
    }
    st->active = 0u; st->hold_ns = 0ull; st->stage2_hold_ns = 0ull;
    return SHENG_CPU_MASK_ALL;
}

static inline uint32_t sheng_gold_shed_update(
    struct sheng_gold_shed_state *st,
    unsigned shed_mode,
    int ready,
    int framing,
    uint32_t d2_busy_pm,
    int d2_clipped,
    int d2_stage2_clip,
    unsigned d1_hot_cores,
    uint32_t pressure_level,
    uint64_t dt_ns)
{
    return sheng_gold_shed_update_ex(st, shed_mode, ready, framing, d2_busy_pm,
                                     d2_clipped, d2_stage2_clip, d1_hot_cores,
                                     pressure_level, dt_ns, 0u, 0u);
}

/* GPU DCVS thermal policy (MiCode gpuss-0..7 95 C / 5 C hyst + xo-therm pressure_level >= 3)
 * lives solely in GpuDcvsPolicy.h to avoid diverging duplicate policy tables. */

/* Official Xiaomi 13 (fuxi, HyperOS OS3.0.309.0 odm/etc/thermal-normal.conf) 3-mode skin thermal policy:
 *   mode 0 = Balanced (均衡): official HyperOS thermal-normal.conf thresholds verbatim (offset = 0 C)
 *   mode 1 = Power Save (省电): 1 tier cooler (-5 C = -5000 mC)
 *   mode 2 = Performance (性能): 1 tier warmer (+5 C = +5000 mC) */
enum {
    FUXI_THERMAL_STEP_MC = 5000
};

static inline int32_t fuxi_thermal_mode_offset_mc(uint32_t power_mode)
{
    if (power_mode == 1u) return -FUXI_THERMAL_STEP_MC;
    if (power_mode == 2u) return FUXI_THERMAL_STEP_MC;
    return 0;
}

typedef struct {
    int32_t trig_mc;
    int32_t clr_mc;
    uint32_t khz;
} FuxiSkinStep;

/* [NORMAL-SS-CPU0] from Xiaomi 13 OS3.0.309.0 odm/etc/thermal-normal.conf */
static const FuxiSkinStep kFuxiSkinCpu0[2] SHENG_THERMAL_RO_CONST = {
    { 45000, 43000, 1459200u },
    { 48000, 46000, 1113600u },
};

/* [NORMAL-SS-CPU3] from Xiaomi 13 OS3.0.309.0 odm/etc/thermal-normal.conf */
static const FuxiSkinStep kFuxiSkinCpu3[9] SHENG_THERMAL_RO_CONST = {
    { 39000, 37000, 1920000u },
    { 41000, 39000, 1651200u },
    { 42000, 41000, 1286400u },
    { 43000, 42000, 1171200u },
    { 45000, 44000, 1056000u },
    { 46000, 45000,  940800u },
    { 47000, 46000,  844800u },
    { 48000, 47000,  729600u },
    { 50000, 48000,  614400u },
};

/* [NORMAL-SS-CPU7] from Xiaomi 13 OS3.0.309.0 odm/etc/thermal-normal.conf */
static const FuxiSkinStep kFuxiSkinCpu7[7] SHENG_THERMAL_RO_CONST = {
    { 39000, 37000, 1843200u },
    { 41000, 39000, 1593600u },
    { 42000, 41000, 1248000u },
    { 43000, 42000, 1132800u },
    { 46000, 45000,  998400u },
    { 47000, 46000,  864000u },
    { 48000, 47000,  729600u },
};

/* Evaluate stateful hysteresis skin-temp CPU ceiling (returns 0 if uncapped, else kHz cap). */
static inline uint32_t fuxi_official_skin_cap_khz(
    unsigned domain,
    int32_t skin_mc,
    uint32_t power_mode,
    uint8_t *active_step)
{
    if (!active_step) return 0u;
    if (skin_mc == THERMAL_NONE || domain > 2u) {
        *active_step = 0u;
        return 0u;
    }
    const FuxiSkinStep *tbl = (domain == 0u) ? kFuxiSkinCpu0
                            : (domain == 1u) ? kFuxiSkinCpu3
                                             : kFuxiSkinCpu7;
    const unsigned count = (domain == 0u) ? 2u : (domain == 1u ? 9u : 7u);
    const int32_t off = fuxi_thermal_mode_offset_mc(power_mode);
    unsigned cur = *active_step;
    if (cur > count) cur = count;
    while (cur < count && skin_mc >= tbl[cur].trig_mc + off) ++cur;
    while (cur > 0u && skin_mc <= tbl[cur - 1u].clr_mc + off) --cur;
    *active_step = (uint8_t)cur;
    return cur > 0u ? tbl[cur - 1u].khz : 0u;
}
#endif
