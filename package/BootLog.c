// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi 13 (fuxi, SM8550) persistent UFS boot log (boot argument log=1).
// Writes a bounded 1 MiB FXUFSLOG v2 snapshot (header block 0 + up to 255 blocks of the
// newest XNU msgbuf stream plus display/UBWC/AppSync/Wi-Fi telemetry) into NativeUfs's
// reserved 32 MiB log window at the tail of userdata (isolated from APFS Data).
#include <kern/thread.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <string.h>

struct boot_log_msgbuf {
    int32_t msg_magic;
    int32_t msg_size;
    int32_t msg_bufx;
    int32_t msg_bufr;
    char *msg_bufc;
};
extern struct boot_log_msgbuf *msgbufp;

extern int native_ufs_log_open(uint64_t *first_lba, uint64_t *blocks, const char **why) __attribute__((weak_import));
extern int native_ufs_log_write(uint64_t rel, uint32_t blocks, const void *src) __attribute__((weak_import));
extern int native_ufs_log_sync(void) __attribute__((weak_import));

extern volatile int32_t native_dpu9_stats[8] __attribute__((weak_import));
extern volatile uint32_t native_dpu9_ubwc_diag[10] __attribute__((weak_import));
extern volatile int32_t native_dpu9_ubwc_mode __attribute__((weak_import));
extern volatile uint32_t native_legacy_formats[10] __attribute__((weak_import));
extern volatile int32_t native_appsync_sb_stage __attribute__((weak_import));
extern volatile int32_t native_appsync_sb_status __attribute__((weak_import));
extern volatile uint32_t native_wifi_aspm[6] __attribute__((weak_import));

enum {
    kLogBlock = 4096u,
    kLogMsgFirst = 1u,
    kLogMsgBlocks = 255u,       /* 1,044,480 B msgbuf window */
    kLogChunkBlocks = 16u,      /* 64 KiB streaming buffer */
    kLogPeriodMs = 2000u,
    kLogVersion = 2u,
};

struct fuxi_ufs_log_hdr {
    char magic[8];              /* "FXUFSLOG" */
    uint32_t version;           /* 2 */
    uint32_t rounds;
    uint64_t first_lba;
    uint64_t window_blocks;
    uint32_t msg_bytes;
    uint32_t errors;
    uint32_t ubwc_mode;
    uint32_t msg_size;
    uint32_t msg_bufx;
    uint32_t msg_wraps;
    int32_t dpu9_stats[8];
    uint32_t dpu9_ubwc_diag[10];
    uint32_t legacy_formats[10];
    int32_t appsync_sb_stage;
    int32_t appsync_sb_status;
    uint32_t wifi_aspm[6];
};

volatile uint32_t boot_log_state;   /* 0 waiting, 1 open, 2 disabled, 3 refused */
volatile uint32_t boot_log_rounds;
volatile uint32_t boot_log_errors;
const char *volatile boot_log_open_refusal = "fuxi: waiting";

static uint64_t gFirstLba;
static uint64_t gWindowBlocks;
static int gOpen;
static int gThreadStarted;
static int32_t gLastBufx = -1;
static int32_t gLastSize = -1;
static uint32_t gWraps;

static uint8_t gHdr[kLogBlock] __attribute__((aligned(4096)));
static uint8_t gChunk[kLogChunkBlocks * kLogBlock] __attribute__((aligned(4096)));

static void boot_log_sleep_ms(uint32_t ms) {
    uint64_t deadline = 0;
    clock_interval_to_deadline(ms, kMillisecondScale, &deadline);
    assert_wait_deadline((event_t)&gOpen, THREAD_UNINT, deadline);
    thread_block(THREAD_CONTINUE_NULL);
}

static int boot_log_try_open(void) {
    if (gOpen) return 1;
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("log", &enabled, sizeof(enabled)) || enabled != 1u) {
        boot_log_state = 2u;
        boot_log_open_refusal = "off";
        return 0;
    }
    if (!&native_ufs_log_open || !&native_ufs_log_write || !&native_ufs_log_sync) {
        boot_log_state = 3u;
        boot_log_open_refusal = "no native_ufs_log symbols";
        return 0;
    }
    uint64_t first = 0, blocks = 0;
    const char *why = "unknown";
    if (!native_ufs_log_open(&first, &blocks, &why)) {
        boot_log_open_refusal = why ? why : "open refused";
        return 0;
    }
    if (blocks < (uint64_t)(kLogMsgFirst + kLogMsgBlocks)) {
        boot_log_state = 3u;
        boot_log_open_refusal = "window too small";
        return 0;
    }
    gFirstLba = first;
    gWindowBlocks = blocks;
    gOpen = 1;
    boot_log_state = 1u;
    boot_log_open_refusal = "";
    return 1;
}

static uint32_t boot_log_write_msgbuf(int32_t *out_size, int32_t *out_bufx) {
    struct boot_log_msgbuf *m = msgbufp;
    if (!m || !m->msg_bufc || m->msg_size <= 0) {
        *out_size = 0;
        *out_bufx = 0;
        return 0u;
    }
    const int32_t size = m->msg_size;
    int32_t bufx = m->msg_bufx;
    if (bufx < 0 || bufx >= size) bufx = 0;
    if (gLastBufx >= 0 && bufx < gLastBufx) gWraps++;
    *out_size = size;
    *out_bufx = bufx;

    const uint32_t max_bytes = kLogMsgBlocks * kLogBlock;
    const uint32_t total = ((uint32_t)size < max_bytes) ? (uint32_t)size : max_bytes;
    /* Only re-write msgbuf blocks when new bytes arrived (still always write header). */
    if (bufx == gLastBufx && size == gLastSize) return total;

    const char *ring = m->msg_bufc;
    uint32_t start = (uint32_t)bufx;
    if ((uint32_t)size > max_bytes) {
        /* Keep the newest max_bytes ending at bufx. */
        start = ((uint32_t)bufx + (uint32_t)size - max_bytes) % (uint32_t)size;
    }

    uint32_t written = 0;
    uint32_t rel = kLogMsgFirst;
    while (written < total) {
        const uint32_t remain = total - written;
        const uint32_t chunk_bytes = remain < sizeof(gChunk) ? remain : (uint32_t)sizeof(gChunk);
        const uint32_t chunk_blocks = (chunk_bytes + kLogBlock - 1u) / kLogBlock;
        const uint32_t padded = chunk_blocks * kLogBlock;
        for (uint32_t i = 0; i < chunk_bytes; ++i) {
            gChunk[i] = (uint8_t)ring[(start + written + i) % (uint32_t)size];
        }
        if (padded > chunk_bytes) {
            memset(gChunk + chunk_bytes, 0, padded - chunk_bytes);
        }
        if (!native_ufs_log_write(rel, chunk_blocks, gChunk)) {
            boot_log_errors++;
            break;
        }
        written += chunk_bytes;
        rel += chunk_blocks;
    }
    gLastBufx = bufx;
    gLastSize = size;
    return written;
}

static void boot_log_flush_round(void) {
    if (!boot_log_try_open()) return;
    int32_t msg_size = 0, msg_bufx = 0;
    const uint32_t msg_bytes = boot_log_write_msgbuf(&msg_size, &msg_bufx);

    memset(gHdr, 0, sizeof(gHdr));
    struct fuxi_ufs_log_hdr *h = (struct fuxi_ufs_log_hdr *)gHdr;
    memcpy(h->magic, "FXUFSLOG", 8);
    h->version = kLogVersion;
    h->rounds = boot_log_rounds + 1u;
    h->first_lba = gFirstLba;
    h->window_blocks = gWindowBlocks;
    h->msg_bytes = msg_bytes;
    h->errors = boot_log_errors;
    h->ubwc_mode = &native_dpu9_ubwc_mode ? (uint32_t)native_dpu9_ubwc_mode : 0u;
    h->msg_size = (uint32_t)msg_size;
    h->msg_bufx = (uint32_t)msg_bufx;
    h->msg_wraps = gWraps;
    if (&native_dpu9_stats) {
        for (unsigned i = 0; i < 8u; ++i) h->dpu9_stats[i] = native_dpu9_stats[i];
    }
    if (&native_dpu9_ubwc_diag) {
        for (unsigned i = 0; i < 10u; ++i) h->dpu9_ubwc_diag[i] = native_dpu9_ubwc_diag[i];
    }
    if (&native_legacy_formats) {
        for (unsigned i = 0; i < 10u; ++i) h->legacy_formats[i] = native_legacy_formats[i];
    }
    h->appsync_sb_stage = &native_appsync_sb_stage ? native_appsync_sb_stage : -1;
    h->appsync_sb_status = &native_appsync_sb_status ? native_appsync_sb_status : -1;
    if (&native_wifi_aspm) {
        for (unsigned i = 0; i < 6u; ++i) h->wifi_aspm[i] = native_wifi_aspm[i];
    }

    if (native_ufs_log_write(0u, 1u, gHdr) && native_ufs_log_sync()) {
        boot_log_rounds++;
    } else {
        boot_log_errors++;
    }
}

static void fuxi_boot_log_thread(void *arg, wait_result_t wr) {
    (void)arg;
    (void)wr;
    thread_set_thread_name(current_thread(), "fuxi-boot-log");
    for (;;) {
        boot_log_flush_round();
        if (boot_log_state == 2u) return;
        boot_log_sleep_ms(kLogPeriodMs);
    }
}

static void fuxi_boot_log_start(void) {
    if (__atomic_exchange_n(&gThreadStarted, 1, __ATOMIC_ACQ_REL)) return;
    thread_t thr = THREAD_NULL;
    if (kernel_thread_start(fuxi_boot_log_thread, NULL, &thr) == KERN_SUCCESS && thr) {
        thread_deallocate(thr);
    } else {
        __atomic_store_n(&gThreadStarted, 0, __ATOMIC_RELEASE);
    }
}

void boot_log_tick(unsigned now) {
    (void)now;
    fuxi_boot_log_start();
}

void boot_log_startup_result(const char *stage, int result) {
    (void)stage;
    (void)result;
    fuxi_boot_log_start();
}

void boot_log_flush_now(void) {
    boot_log_flush_round();
}
