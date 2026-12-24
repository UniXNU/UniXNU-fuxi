/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host ASan+UBSan unit test for SM8550/A740 GpuIfpc.h fail-closed MMIO & restart gates. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "GpuIfpc.h"

struct mock_gpu {
    uint32_t gx_status;
    uint32_t ahb_status;
    uint32_t fence_ctrl;
    uint32_t keepalive;
    uint32_t gpu_reg_val;
    int oob_wake_ok;
    unsigned oob_acquires;
    unsigned oob_releases;
    unsigned ahb_clears;
    uint32_t last_ahb_clear_mask;
    unsigned clear_while_fenced;
    unsigned fence_open_after_polls;
    unsigned fence_polls;
    unsigned gpu_reads;
    unsigned gpu_writes;
    unsigned keepalive_ons;
    unsigned keepalive_offs;
    unsigned seq;
    unsigned oob_acquire_seq;
    unsigned gx_read_seq;
    unsigned oob_release_seq;
};

static int mock_read_gmu(void *cookie, uint32_t reg, uint32_t *out) {
    struct mock_gpu *m = (struct mock_gpu *)cookie;
    if (reg == SHENG_GMU_REG_GX_STATUS) *out = m->gx_status;
    else if (reg == SHENG_GMU_REG_AHB_FENCE_STATUS) *out = m->ahb_status;
    else if (reg == SHENG_GMU_REG_AO_AHB_FENCE_CTRL) {
        if (m->fence_open_after_polls > 0u) {
            m->fence_polls++;
            if (m->fence_polls >= m->fence_open_after_polls) m->fence_ctrl = 0u;
        }
        *out = m->fence_ctrl;
    } else *out = 0u;
    return 0;
}

static int mock_write_gmu(void *cookie, uint32_t reg, uint32_t val) {
    struct mock_gpu *m = (struct mock_gpu *)cookie;
    if (reg == SHENG_GMU_REG_KEEPALIVE) {
        m->keepalive = val;
        if (val) m->keepalive_ons++;
        else m->keepalive_offs++;
    } else if (reg == SHENG_GMU_REG_AHB_FENCE_STATUS_CLR) {
        if (m->fence_ctrl != 0u) m->clear_while_fenced++;
        m->last_ahb_clear_mask = val;
        m->ahb_status &= ~val;
        m->ahb_clears++;
    }
    return 0;
}

static int mock_read_gpu(void *cookie, uint32_t reg, uint32_t *out) {
    struct mock_gpu *m = (struct mock_gpu *)cookie;
    (void)reg;
    m->gpu_reads++;
    m->gx_read_seq = ++m->seq;
    *out = m->gpu_reg_val;
    return 0;
}

static int mock_write_gpu(void *cookie, uint32_t reg, uint32_t val) {
    struct mock_gpu *m = (struct mock_gpu *)cookie;
    (void)reg;
    m->gpu_writes++;
    m->gpu_reg_val = val;
    return 0;
}

static void mock_barrier(void *cookie) { (void)cookie; }
static void mock_delay_us(void *cookie, unsigned us) { (void)cookie; (void)us; }

static int mock_oob_acquire(void *cookie, int *did_set_oob) {
    struct mock_gpu *m = (struct mock_gpu *)cookie;
    m->oob_acquires++;
    m->oob_acquire_seq = ++m->seq;
    if (!m->oob_wake_ok) {
        if (did_set_oob) *did_set_oob = 0;
        return -2;
    }
    m->gx_status = 0u;
    m->fence_ctrl = 0u;
    if (did_set_oob) *did_set_oob = 1;
    return 0;
}

static void mock_oob_release(void *cookie, int did_set_oob) {
    struct mock_gpu *m = (struct mock_gpu *)cookie;
    if (did_set_oob) {
        m->oob_releases++;
        m->oob_release_seq = ++m->seq;
    }
}

int main(void) {
    const struct sheng_gpu_ifpc_ops base_ops = {
        .read_gmu = mock_read_gmu,
        .read_gpu = mock_read_gpu,
        .write_gpu = mock_write_gpu,
        .barrier = mock_barrier,
        .delay_us = mock_delay_us,
    };
    const struct sheng_gpu_ifpc_guard_ops guard_ops = {
        .base = &base_ops,
        .write_gmu = mock_write_gmu,
        .irq_disable = NULL,
        .irq_restore = NULL,
        .oob_acquire = mock_oob_acquire,
        .oob_release = mock_oob_release,
    };

    /* 1. Sticky historical drop bits (0x3 in 0x23b13) while GX is live & unfenced MUST NOT poison fenced_read,
     *    AND thread-context fenced_read MUST STILL acquire ACKed OOB_GPU_SET strictly BEFORE reading GX
     *    (prevents fx_t14 GMU GX-collapse-mid-read GPU_NOC bus hang -> TZ FIQ hard reset). */
    {
        struct mock_gpu m = {
            .gx_status = 0u,
            .ahb_status = 0x3u,
            .fence_ctrl = 0u,
            .gpu_reg_val = 0x12345678u,
            .oob_wake_ok = 1,
        };
        sheng_gpu_ifpc_keepalive_t ka = {0};
        uint32_t out = 0u;
        assert(sheng_gpu_ifpc_fenced_read(&guard_ops, &m, &ka, 0x0210u * 4u, &out) == 0);
        assert(out == 0x12345678u);
        assert(m.gpu_reads == 1u);
        assert(m.oob_acquires == 1u && m.oob_releases == 1u);
        assert(m.oob_acquire_seq > 0u && m.oob_acquire_seq < m.gx_read_seq && m.gx_read_seq < m.oob_release_seq);
        assert(m.keepalive == 0u && m.keepalive_ons == 1u && m.keepalive_offs == 1u);
        assert(sheng_gpu_ifpc_keepalive_refcount(&ka) == 0u);
    }

    /* 1b. Even if gx_status momentarily reads 0, OOB_GPU_SET failure MUST fail closed with ZERO GX reads! */
    {
        struct mock_gpu m = {
            .gx_status = 0u,
            .ahb_status = 0u,
            .fence_ctrl = 0u,
            .gpu_reg_val = 0x55aa55aau,
            .oob_wake_ok = 0,
        };
        sheng_gpu_ifpc_keepalive_t ka = {0};
        uint32_t out = 0xdeadbeefu;
        assert(sheng_gpu_ifpc_fenced_read(&guard_ops, &m, &ka, 0x08a0u, &out) < 0);
        assert(out == 0u && m.gpu_reads == 0u);
        assert(m.oob_acquires == 1u && m.oob_releases == 0u);
        assert(m.keepalive == 0u && m.keepalive_ons == 0u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 0u);
    }

    /* 2. Collapsed GX (0x3) with sticky 0x23b13 -> wakes via OOB_GPU_SET WITHOUT clearing 0x23b14=0x7, reads GX, releases OOB+KA. */
    {
        struct mock_gpu m = {
            .gx_status = 0x3u,
            .ahb_status = 0x3u,
            .fence_ctrl = 0x1u,
            .gpu_reg_val = 0xfeedbeefu,
            .oob_wake_ok = 1,
        };
        sheng_gpu_ifpc_keepalive_t ka = {0};
        uint32_t out = 0u;
        assert(sheng_gpu_ifpc_fenced_read(&guard_ops, &m, &ka, 0x0210u * 4u, &out) == 0);
        assert(out == 0xfeedbeefu);
        assert(m.oob_acquires == 1u && m.oob_releases == 1u);
        assert(m.ahb_clears == 0u && m.ahb_status == 0x3u); /* never clobber concurrent WPTR/preempt drop bits */
        assert(m.gpu_reads == 1u);
        assert(m.keepalive == 0u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 0u);
    }

    /* 2b. Keepalive-only read (oob_acquire=NULL, used by ringRead/preemptRead) fails closed without OOB wake. */
    {
        struct sheng_gpu_ifpc_guard_ops ro_ops = guard_ops;
        ro_ops.oob_acquire = NULL;
        ro_ops.oob_release = NULL;
        struct mock_gpu m = {
            .gx_status = 0x3u,
            .ahb_status = 0x0u,
            .fence_ctrl = 0x1u,
            .gpu_reg_val = 0xdeadbeefu,
            .oob_wake_ok = 1,
        };
        sheng_gpu_ifpc_keepalive_t ka = {0};
        uint32_t out = 0x11111111u;
        assert(sheng_gpu_ifpc_fenced_read(&ro_ops, &m, &ka, 0x08a0u, &out) < 0);
        assert(out == 0u && m.gpu_reads == 0u && m.oob_acquires == 0u && m.ahb_clears == 0u);
        assert(m.keepalive == 0u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 0u);
    }

    /* 2c. A740 IFPC restore register list includes UCHE_CMDQ_CONFIG, CP_AHB_CNTL, CP_LPAC_PROTECT_CNTL. */
    {
        assert(SHENG_A740_IFPC_REG_COUNT == 61u);
        int has_uche = 0, has_ahb = 0, has_lpac = 0;
        for (unsigned i = 0; i < SHENG_A740_IFPC_REG_COUNT; ++i) {
            if (ShengA740IfpcRegs[i] == 0x00000e3cu) has_uche = 1;
            if (ShengA740IfpcRegs[i] == 0x0000098du) has_ahb = 1;
            if (ShengA740IfpcRegs[i] == 0x00000b09u) has_lpac = 1;
        }
        assert(has_uche && has_ahb && has_lpac);
    }

    /* 3. Collapsed GX when OOB wake fails -> fails closed with ZERO raw GX MMIO touches. */
    {
        struct mock_gpu m = {
            .gx_status = 0x3u,
            .ahb_status = 0x1u,
            .fence_ctrl = 0x1u,
            .gpu_reg_val = 0xdeadcafeu,
            .oob_wake_ok = 0,
        };
        sheng_gpu_ifpc_keepalive_t ka = {0};
        uint32_t out = 0xaaaaaaaau;
        assert(sheng_gpu_ifpc_fenced_read(&guard_ops, &m, &ka, 0x0210u * 4u, &out) < 0);
        assert(out == 0u);
        assert(m.gpu_reads == 0u);
        assert(m.oob_acquires == 1u && m.oob_releases == 0u);
        assert(m.keepalive == 0u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 0u);
    }

    /* 4. evaluate_restart ignores sticky 0x23b13 drop bits when GX is live & unfenced, and fails closed under live GMU IFPC/ACD. */
    {
        struct mock_gpu m = { .gx_status = 0u, .ahb_status = 0x3u, .fence_ctrl = 0u };
        struct sheng_gpu_restart_gate_result res;
        sheng_gpu_ifpc_evaluate_restart(&base_ops, &m, 1, 1, 1, &res);
        assert(res.verdict == SHENG_GPU_RESTART_FAIL_CLOSED_GMU);
        assert(res.gx_readable == 1 && res.restore_ifpc_on_fail == 0);

        sheng_gpu_ifpc_evaluate_restart(&base_ops, &m, 0, 1, 0, &res);
        assert(res.verdict == SHENG_GPU_RESTART_ALLOW_SW_RESET);
        assert(res.gx_readable == 1);

        sheng_gpu_ifpc_evaluate_restart(&base_ops, &m, 1, 0, 1, &res);
        assert(res.verdict == SHENG_GPU_RESTART_ABORT_OOB_FAILED);
        assert(res.gx_readable == 0 && res.keep_ifpc_active == 1);
    }

    /* 5. Load-gated IFPC pause/resume hysteresis + light-compositor 500 ms resume + immediate panel_off resume. */
    assert(sheng_gpu_ifpc_should_pause(5u, 1u, 100u, 0, 0, 0, 0) == 1);
    assert(sheng_gpu_ifpc_should_pause(1u, 1u, 50u, 0, 0, 100000000ull, 1) == 1);
    assert(sheng_gpu_ifpc_should_pause(1u, 1u, 50u, 0, 0, 200000000ull, 1) == 0);
    assert(sheng_gpu_ifpc_should_pause(8u, 1u, 900u, 1, 1, 0, 1) == 0);
    /* Sustained 1-2% busy 120 Hz compositor (quiet_ns == 0) resumes IFPC at light_ns >= 500 ms and stays resumed. */
    assert(sheng_gpu_ifpc_should_pause_ex(1u, 1u, 20u, 0, 0, 0ull, 499000000ull, 1) == 1);
    assert(sheng_gpu_ifpc_should_pause_ex(1u, 1u, 20u, 0, 0, 0ull, 500000000ull, 1) == 0);
    assert(sheng_gpu_ifpc_should_pause_ex(2u, 1u, 79u, 0, 0, 0ull, 500000000ull, 1) == 0);
    assert(sheng_gpu_ifpc_should_pause_ex(1u, 1u, 20u, 0, 0, 0ull, 500000000ull, 0) == 0);
    /* Busy >= 80 pm, cur_level >= 3, or active_render == 1 must NOT resume via light_ns. */
    assert(sheng_gpu_ifpc_should_pause_ex(1u, 1u, 80u, 0, 0, 0ull, 900000000ull, 1) == 1);
    assert(sheng_gpu_ifpc_should_pause_ex(3u, 1u, 20u, 0, 0, 0ull, 900000000ull, 1) == 1);
    assert(sheng_gpu_ifpc_should_pause_ex(1u, 1u, 20u, 1, 0, 0ull, 900000000ull, 1) == 1);

    /* 6. irq_poll_fence waits up to 500 us (A740 GMU IFPC wake takes ~200-400 us). */
    {
        struct mock_gpu m = { .fence_ctrl = 1u, .fence_open_after_polls = 350u };
        assert(sheng_gpu_ifpc_irq_poll_fence(&base_ops, &m) == 0);
        assert(m.fence_polls == 350u);
    }

    /* 7. fenced_write_safe polls AO_AHB_FENCE_CTRL==0 BEFORE clearing ONLY drop_mask in 0x23b14. */
    {
        struct mock_gpu m = {
            .gx_status = 0u,
            .ahb_status = 0x3u, /* both bit 0 and bit 1 initially set */
            .fence_ctrl = 1u,
            .fence_open_after_polls = 25u,
        };
        uint32_t retries = 0u;
        assert(sheng_gpu_ifpc_fenced_write_safe(&guard_ops, &m, 0x0807u, 0x42u, 0x1u, &retries) == 0);
        assert(retries == 1u);
        assert(m.clear_while_fenced == 0u);
        assert(m.last_ahb_clear_mask == 0x1u);
        assert(m.ahb_status == 0x2u); /* bit 1 untouched */
        assert(m.gpu_writes == 2u && m.gpu_reg_val == 0x42u);
    }

    /* 7b. fenced_write_safe bounded timeout (<=10 retries, never writes into closed fence). */
    {
        struct mock_gpu m = {
            .gx_status = 0x3u,
            .ahb_status = 0x1u,
            .fence_ctrl = 0x1u,
        };
        uint32_t retries = 0u;
        assert(sheng_gpu_ifpc_fenced_write_safe(&guard_ops, &m, 0x0807u, 0x77u, 0x1u, &retries) == -3);
        assert(retries == 10u);
        assert(m.gpu_writes == 1u); /* only initial trigger write, never 200 blind writes */
        assert(m.clear_while_fenced == 0u && m.ahb_clears == 0u);
    }

    /* 8. Refcounted keepalive across nested load-pause + IRQ holder. */
    {
        struct mock_gpu m = {0};
        sheng_gpu_ifpc_keepalive_t ka = {0};
        assert(sheng_gpu_ifpc_keepalive_acquire(&guard_ops, &m, &ka) == 0);
        assert(m.keepalive == 1u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 1u);
        assert(sheng_gpu_ifpc_keepalive_acquire(&guard_ops, &m, &ka) == 0);
        assert(m.keepalive == 1u && m.keepalive_ons == 1u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 2u);
        assert(sheng_gpu_ifpc_keepalive_release(&guard_ops, &m, &ka) == 0);
        assert(m.keepalive == 1u && m.keepalive_offs == 0u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 1u);
        assert(sheng_gpu_ifpc_keepalive_release(&guard_ops, &m, &ka) == 0);
        assert(m.keepalive == 0u && m.keepalive_offs == 1u && sheng_gpu_ifpc_keepalive_refcount(&ka) == 0u);
    }

    printf("PASS: gpu_ifpc_host (sticky-0x23b13, OOB wake+clear, fail-closed, restart gate, 500us poll, fenced_write_safe, nested KA)\n");
    return 0;
}
