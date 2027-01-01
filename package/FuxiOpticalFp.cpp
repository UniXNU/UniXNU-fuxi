/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * FuxiOpticalFp.cpp - Xiaomi 13 (fuxi, SM8550) Goodix Shenzhen optical under-display
 * fingerprint driver:
 *   - TLMM GPIO 41 (reset) & GPIO 40 (IRQ) control (L9B 3.3V always-on)
 *   - Samsung E6 hardware LHBM 1000-nit spotlight synchronization (qcom_dsi_backlight_set_lhbm)
 *   - FTM5 FOD touch tracking ([4420..6380] x [20520..22480] in 10x super-res)
 *   - SM8550 QTEE gffuxi TA (GF_TARGET_BIO/ALGO/SENSOR) & keymaster64 session
 *   - /dev/fuxi-fp character device (mode 0600, root:wheel) for /usr/lib/libBKDM1.dylib
 *   - IODeviceTree:/arm-io/mesa node (DeviceMesaType=0 for 1-touch unlock)
 */
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/libkern.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <miscfs/devfs/devfs.h>
#include <string.h>

#include "AppsSmmuLock.h"
#include "FuxiFpAbi.h"
#include "FuxiOpticalFp.h"
#include "FuxiQtee.h"
#include "QcomRpmh.h"

extern "C" int32_t qcom_dsi_backlight_set_lhbm(uint32_t mode) __attribute__((weak_import));
extern "C" uint32_t qcom_dsi_backlight_get_lhbm(void) __attribute__((weak_import));
extern "C" int native_aks_bio_unlocked(void) __attribute__((weak_import));
extern "C" void read_random(void *buffer, unsigned int numBytes);
extern "C" uint32_t crc32(uint32_t crc, const void *buf, size_t len);

namespace {

constexpr uint64_t kTlmmBase      = 0x0f100000ULL;
constexpr uint32_t kGpioIrq       = 40u; /* 0x28: goodix,gpio-irq */
constexpr uint32_t kGpioReset     = 41u; /* 0x29: goodix,gpio-reset */
constexpr uint64_t kPageSize16K   = 0x4000ULL;
constexpr uint64_t kPageMask16K   = kPageSize16K - 1ULL;

/* Goodix Shenzhen TA targets & commands (from odm_a/lib64/libgf_hal.so) */
enum : uint32_t {
    kGfTargetBio            = 1000u,
    kGfTargetAlgo           = 1001u,
    kGfTargetSensor         = 1002u,

    /* GF_TARGET_SENSOR (1002) commands */
    kGfCmdSensorPreDetect   = 0u,
    kGfCmdSensorDetect      = 1u,
    kGfCmdSensorInit        = 2u,
    kGfCmdSensorCaptureImg  = 3u,
    kGfCmdSensorSleep       = 8u,
    kGfCmdSensorWakeup      = 9u,

    /* GF_TARGET_BIO (1000) commands */
    kGfCmdAuthSetGroup      = 0u,
    kGfCmdAuthAuthenticate  = 1u,
    kGfCmdAuthPreEnroll     = 2u,
    kGfCmdAuthEnroll        = 3u,
    kGfCmdAuthPostEnroll    = 4u,
    kGfCmdAuthGetId         = 5u,
    kGfCmdAuthRemove        = 6u,
    kGfCmdAuthEnumerate     = 7u,
    kGfCmdAuthCancel        = 8u,
    kGfCmdAuthSaveTemplates = 9u,
    kGfCmdAuthSetHmacKey    = 10u,
    kGfCmdAuthPostAuth      = 12u,
    kGfCmdAuthInitFinished  = 13u,

    /* GF_TARGET_ALGO (1001) commands */
    kGfCmdAlgoInit          = 0u,
    kGfCmdAlgoEnroll        = 1u,
    kGfCmdAlgoAuthenticate  = 2u,
    kGfCmdAlgoPostAuth      = 3u,

    /* Keymaster64 / Gatekeeper QCBOR command IDs */
    kKmCmdGetAuthTokenKey   = 0x00205u,
    kKmCmdGetHmacParams     = 0x0220eu,
    kKmCmdComputeHmac       = 0x0220fu,
    kKmCmdGkEnroll          = 0x21001u,
    kKmCmdGkVerify          = 0x21002u,
    kKmCmdGkDeleteUser      = 0x21003u,
};

constexpr uint32_t kDefaultEnrollSteps     = 12u;
constexpr uint32_t kIosGkUid               = 501u;
constexpr uint32_t kGkSecretLen            = 32u;
constexpr uint32_t kGkHandleLen            = 58u;
constexpr uint32_t kGkRecordMagic          = 0x314b4746u; /* 'FGK1' */
constexpr uint32_t kIdStoreMagic           = 0x31444946u; /* 'FID1' */
constexpr uint32_t kIdStoreMagicV2         = 0x32444946u; /* 'FID2' */
constexpr char kGkFilePath[]               = "/private/var/ngpu/fuxi-fp/gk_ios_501.bin";
constexpr char kIdentitiesFilePath[]       = "/private/var/ngpu/fuxi-fp/identities.bin";

struct FpGkRecord {
    uint32_t magic;
    uint32_t uid;
    uint64_t sid;
    uint8_t  secret[kGkSecretLen];
    uint8_t  handle[kGkHandleLen];
    uint16_t reserved;
    uint32_t crc;
} __attribute__((packed));

struct FpIdStore {
    uint32_t magic;
    uint32_t count;
    uint32_t ta_backed;
    struct fuxi_fp_identity_rec items[FUXI_FP_MAX_IDENTITIES];
    uint32_t crc;
} __attribute__((packed));

struct FpIdStoreV2 {
    uint32_t magic;
    uint32_t count;
    uint32_t ta_backed;
    struct fuxi_fp_identity_rec items[FUXI_FP_MAX_IDENTITIES];
    uint32_t ta_fids[FUXI_FP_MAX_IDENTITIES];
    uint32_t crc;
} __attribute__((packed));

struct HwAuthToken69 {
    uint8_t  version;
    uint64_t challenge;
    uint64_t user_id;
    uint64_t authenticator_id;
    uint32_t authenticator_type_be;
    uint64_t timestamp_be;
    uint8_t  hmac[32];
} __attribute__((packed));

struct MmioPin {
    IOMemoryDescriptor *desc;
    IOMemoryMap *map;
    volatile uint32_t *base;
};

static bool mapTlmmPin(uint32_t gpio, MmioPin *out) {
    memset(out, 0, sizeof(*out));
    uint64_t pa = kTlmmBase + (uint64_t)gpio * 0x1000ULL;
    uint64_t pagePa = pa & ~kPageMask16K;
    uint64_t off = pa - pagePa;
    IOMemoryDescriptor *d = IOMemoryDescriptor::withPhysicalAddress(
        (IOPhysicalAddress)pagePa, kPageSize16K, kIODirectionInOut);
    if (!d) return false;
    IOMemoryMap *m = d->map(kIOMapInhibitCache);
    if (!m) { d->release(); return false; }
    out->desc = d;
    out->map = m;
    out->base = reinterpret_cast<volatile uint32_t *>(m->getVirtualAddress() + off);
    return true;
}

static void unmapTlmmPin(MmioPin *p) {
    if (!p) return;
    if (p->map) p->map->release();
    if (p->desc) p->desc->release();
    memset(p, 0, sizeof(*p));
}

struct GfQseeEnvelope {
    uint64_t cmd_ion_addr;   /* +0x00: patched by TZ from oi[0] (offset 0x00) */
    uint32_t payload_len;    /* +0x08 */
    uint32_t seq_num;        /* +0x0c */
    uint64_t timestamp_ms;   /* +0x10 */
    uint32_t reserved2;      /* +0x18 */
    int32_t  ta_status;      /* +0x1c: TA return status in rsp */
    uint64_t carve_ion_addr; /* +0x20: patched by TZ from oi[1] (offset 0x20) */
    uint32_t carve_ion_size; /* +0x28 */
    uint32_t reserved4[5];
} __attribute__((packed));

struct GfCmdHeader {
    uint8_t  reset_flag;     /* +0x00: 0 on input; TA sets 1 if HW reset requested */
    uint8_t  reserved0[3];   /* +0x01..0x03 */
    uint32_t target_id;      /* +0x04: 1000=BIO, 1001=ALGO, 1002=SENSOR */
    uint32_t cmd_id;         /* +0x08: GF_CMD_* */
    int32_t  result;         /* +0x0c: gf_error_t returned by TA */
} __attribute__((packed));

IOLock *gFpLock = nullptr;
volatile uint32_t gFodDown = 0;
volatile int32_t gFodX10 = 0;
volatile int32_t gFodY10 = 0;
volatile uint32_t gCancelSeq = 0;
volatile uint32_t gPanelOn = 1;
volatile uint32_t gActiveOp = FUXI_FP_OP_IDLE;

struct ProbeState {
    uint32_t probed;
    uint32_t dev_ready;
    int32_t  qtee_rc;
    int32_t  gffuxi_rc;
    uint32_t gffuxi_obj;
    uint32_t gffuxi_arch;
    int32_t  km_rc;
    uint32_t km_obj;
    int32_t  detect_rc;
    int32_t  pre_det_res;
    int32_t  wakeup_res;
    uint32_t detect_ta_res;
    int32_t  sensor_init_res;
    int32_t  algo_init_res;
    int32_t  auth_init_res;
    uint32_t chip_w0;
    uint32_t chip_w1;
    uint32_t chip_w2;
    uint32_t chip_w3;
    uint32_t gpio41_cfg;
    uint32_t gpio41_io;
    uint32_t gpio40_cfg;
    uint32_t gpio40_io;
    uint32_t mesa_published;
    int32_t  last_ta_status;
    int32_t  last_errno;
    int32_t  km_hmac_res;
    int32_t  hmac_set_res;
    int32_t  gk_res;
    int32_t  auth_enroll_res;
    int32_t  last_enr_rc;
    int32_t  last_enr_ta;
    int32_t  last_save_ta;
    int32_t  last_auth_ta;
    uint32_t last_enr_fid;
    uint32_t last_enr_rem;
    uint64_t authenticator_id;
} gProbe = {};

struct fuxi_qtee_compat_app gFpApp = {};
struct fuxi_qtee_compat_app gKmApp = {};
uint32_t gIonRgnHandle = 0;
uint8_t *gIonVa = nullptr;
size_t gIonSize = 0;
uint32_t gCarveRgnHandle = 0;
uint8_t *gCarveVa = nullptr;
size_t gCarveSize = 0;
uint32_t gCmdSeq = 0;
bool gTaInitialized = false;
bool gLdoc11On = false;
bool gKmHmacReady = false;
bool gTaHmacSent = false;
bool gGkLoaded = false;
FpGkRecord gGkRec = {};
bool gIdentitiesLoaded = false;
bool gTaEnrollSessionActive = false;
bool gTaTemplatesActive = false;

/* In-kernel identity catalog (max 5 Touch ID fingers). */
struct fuxi_fp_identity_rec gIdentities[FUXI_FP_MAX_IDENTITIES] = {};
uint32_t gIdentityTaFids[FUXI_FP_MAX_IDENTITIES] = {};
uint32_t gIdentityCount = 0;
struct fuxi_fp_identity_rec gPendingEnroll = {};
uint32_t gPendingSlot = 0;
uint32_t gPendingTaFid = 0;
uint32_t gEnrollStepsDone = 0;
uint32_t gEnrollTotalSteps = kDefaultEnrollSteps;
bool gEnrollActive = false;

int gDevMajor = -1;
void *gDevNode = nullptr;

static inline uint32_t fpLe32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t fpLe64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline void fpPutLe32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static int fpApfsRwExact(const char *path, bool writeMode, void *buf, size_t len) {
    vfs_context_t ctx = vfs_context_kernel();
    vnode_t vp = NULLVP;
    int flags = writeMode ? (FWRITE | O_NONBLOCK | O_CREAT | O_TRUNC) : (FREAD | O_NONBLOCK);
    int err = vnode_open(path, flags, 0600, VNODE_LOOKUP_NOFOLLOW_ANY, &vp, ctx);
    if (err != 0) return err;
    int resid = 0;
    err = vn_rdwr(writeMode ? UIO_WRITE : UIO_READ, vp, reinterpret_cast<caddr_t>(buf), (int)len, 0,
                  UIO_SYSSPACE, writeMode ? (IO_SYNC | IO_UNIT) : 0,
                  vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
    if (err == 0 && resid != 0) err = EIO;
    if (err == 0 && writeMode) err = VNOP_FSYNC(vp, MNT_WAIT, ctx);
    int cerr = vnode_close(vp, writeMode ? FWRITE : FREAD, ctx);
    return err != 0 ? err : cerr;
}

static void loadIdentitiesLocked() {
    if (gIdentitiesLoaded) return;
    FpIdStoreV2 disk2 = {};
    if (fpApfsRwExact(kIdentitiesFilePath, false, &disk2, sizeof(disk2)) == 0 &&
        disk2.magic == kIdStoreMagicV2 && disk2.count <= FUXI_FP_MAX_IDENTITIES &&
        crc32(0u, &disk2, offsetof(FpIdStoreV2, crc)) == disk2.crc) {
        gIdentityCount = disk2.count;
        gTaTemplatesActive = (disk2.ta_backed != 0u && disk2.count > 0u);
        memcpy(gIdentities, disk2.items, sizeof(gIdentities));
        memcpy(gIdentityTaFids, disk2.ta_fids, sizeof(gIdentityTaFids));
        gIdentitiesLoaded = true;
        return;
    }
    FpIdStore disk = {};
    if (fpApfsRwExact(kIdentitiesFilePath, false, &disk, sizeof(disk)) == 0 &&
        disk.magic == kIdStoreMagic && disk.count <= FUXI_FP_MAX_IDENTITIES &&
        crc32(0u, &disk, offsetof(FpIdStore, crc)) == disk.crc) {
        gIdentityCount = disk.count;
        gTaTemplatesActive = (disk.ta_backed != 0u && disk.count > 0u);
        memcpy(gIdentities, disk.items, sizeof(gIdentities));
        memset(gIdentityTaFids, 0, sizeof(gIdentityTaFids));
    }
    gIdentitiesLoaded = true;
}

static void saveIdentitiesLocked() {
    FpIdStoreV2 disk = {};
    disk.magic = kIdStoreMagicV2;
    disk.count = gIdentityCount;
    disk.ta_backed = gTaTemplatesActive ? 1u : 0u;
    memcpy(disk.items, gIdentities, sizeof(gIdentities));
    memcpy(disk.ta_fids, gIdentityTaFids, sizeof(gIdentityTaFids));
    disk.crc = crc32(0u, &disk, offsetof(FpIdStoreV2, crc));
    (void)fpApfsRwExact(kIdentitiesFilePath, true, &disk, sizeof(disk));
}

/* ---- Minimal QCBOR codec for SM8550 keymaster64 Gatekeeper ---- */
static size_t cborPutHead(uint8_t *dst, size_t cap, uint8_t major, uint64_t val) {
    uint8_t mt = (uint8_t)(major << 5);
    if (val < 24ULL) { if (cap < 1) return 0; dst[0] = (uint8_t)(mt | (uint8_t)val); return 1; }
    if (val <= 0xffULL) { if (cap < 2) return 0; dst[0] = (uint8_t)(mt | 24u); dst[1] = (uint8_t)val; return 2; }
    if (val <= 0xffffULL) { if (cap < 3) return 0; dst[0] = (uint8_t)(mt | 25u); dst[1] = (uint8_t)(val >> 8); dst[2] = (uint8_t)val; return 3; }
    if (val <= 0xffffffffULL) { if (cap < 5) return 0; dst[0] = (uint8_t)(mt | 26u); dst[1] = (uint8_t)(val >> 24); dst[2] = (uint8_t)(val >> 16); dst[3] = (uint8_t)(val >> 8); dst[4] = (uint8_t)val; return 5; }
    if (cap < 9) return 0;
    dst[0] = (uint8_t)(mt | 27u);
    for (int i = 0; i < 8; ++i) dst[1 + i] = (uint8_t)(val >> (56 - 8 * i));
    return 9;
}

static size_t cborPutBstr(uint8_t *dst, size_t cap, const uint8_t *data, size_t len) {
    size_t h = cborPutHead(dst, cap, 2u, len);
    if (h == 0 || cap - h < len) return 0;
    if (len > 0) memcpy(dst + h, data, len);
    return h + len;
}

static bool cborGetHead(const uint8_t *buf, size_t len, size_t *off, uint8_t *major, uint64_t *val, bool *indef) {
    if (*off >= len) return false;
    uint8_t b = buf[(*off)++], ai = b & 0x1fu;
    *major = b >> 5; *indef = false;
    if (ai < 24u) { *val = ai; return true; }
    if (ai == 24u) { if (*off + 1 > len) return false; *val = buf[(*off)++]; return true; }
    if (ai == 25u) { if (*off + 2 > len) return false; *val = ((uint64_t)buf[*off] << 8) | buf[*off + 1]; *off += 2; return true; }
    if (ai == 26u) { if (*off + 4 > len) return false; *val = ((uint64_t)buf[*off] << 24) | ((uint64_t)buf[*off + 1] << 16) | ((uint64_t)buf[*off + 2] << 8) | buf[*off + 3]; *off += 4; return true; }
    if (ai == 27u) { if (*off + 8 > len) return false; uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | buf[*off + i]; *off += 8; *val = v; return true; }
    if (ai == 31u) { *indef = true; *val = 0; return true; }
    return false;
}

static bool cborSkip(const uint8_t *buf, size_t len, size_t *off, int depth) {
    uint8_t m = 0; uint64_t v = 0; bool indef = false;
    if (depth > 8 || !cborGetHead(buf, len, off, &m, &v, &indef)) return false;
    if (m == 0u || m == 1u || m == 7u) return !indef;
    if (m == 2u || m == 3u) { if (indef || v > len - *off) return false; *off += (size_t)v; return true; }
    if (m == 4u || m == 5u) {
        uint64_t mult = (m == 5u) ? 2ULL : 1ULL;
        if (indef) {
            while (*off < len && buf[*off] != 0xffu) {
                for (uint64_t k = 0; k < mult; ++k) if (!cborSkip(buf, len, off, depth + 1)) return false;
            }
            if (*off >= len || buf[*off] != 0xffu) return false;
            (*off)++; return true;
        }
        for (uint64_t i = 0; i < v * mult; ++i) if (!cborSkip(buf, len, off, depth + 1)) return false;
        return true;
    }
    if (m == 6u) return cborSkip(buf, len, off, depth + 1);
    return false;
}

static int32_t kmUnwrapCbor(const uint8_t *rsp, size_t cap, const uint8_t **cborOut, size_t *lenOut) {
    if (!rsp || cap < 8) return -1;
    int32_t st = (int32_t)fpLe32(rsp);
    uint32_t clen = fpLe32(rsp + 4);
    if (st != 0) return st;
    if (clen > cap - 8) return -2;
    *cborOut = rsp + 8; *lenOut = clen;
    return 0;
}

static int gfSendCmdLocked(uint32_t target_id, uint32_t cmd_id, void *payload, size_t payload_len,
                           int32_t *ta_status_out = nullptr);

static int kmEnsureHmacAndMintTokenLocked(uint64_t challenge, HwAuthToken69 *tokOut) {
    if (gKmApp.obj == 0 || !tokOut) return ENODEV;
    uint8_t *rsp = static_cast<uint8_t *>(IOMallocData(2048));
    if (!rsp) return ENOMEM;

    int rc = 0;
    /* 1. Derive keymaster64 shared HMAC key once per boot (0x220e + 0x220f) */
    if (!gKmHmacReady) {
        uint8_t req[128] = {};
        fpPutLe32(req, kKmCmdGetHmacParams);
        memset(rsp, 0, 2048);
        rc = fuxi_qtee_compat_send(&gKmApp, req, 4, rsp, 2048);
        uint8_t seed[32] = {}, nonce[32] = {};
        int32_t st = -1;
        if (rc == 0) {
            const uint8_t *cbor = nullptr; size_t clen = 0, off = 0; uint8_t m = 0; uint64_t pairs = 0; bool indef = false;
            st = kmUnwrapCbor(rsp, 2048, &cbor, &clen);
            bool gs = false, gn = false;
            if (st == 0 && cborGetHead(cbor, clen, &off, &m, &pairs, &indef) && m == 5u) {
                for (uint64_t i = 0; indef ? (off < clen && cbor[off] != 0xffu) : (i < pairs); ++i) {
                    uint8_t km = 0, vm = 0; uint64_t key = 0, vlen = 0; bool ki = false, vi = false;
                    if (!cborGetHead(cbor, clen, &off, &km, &key, &ki) || km != 0u || ki) { st = -3; break; }
                    if (key == 41u || key == 42u) {
                        if (!cborGetHead(cbor, clen, &off, &vm, &vlen, &vi) || vm != 2u || vi || vlen != 32u || vlen > clen - off) { st = -3; break; }
                        memcpy(key == 41u ? seed : nonce, cbor + off, 32u); off += 32u;
                        if (key == 41u) gs = true; else gn = true;
                    } else if (!cborSkip(cbor, clen, &off, 0)) { st = -3; break; }
                }
                if (st == 0 && (!gs || !gn)) st = -4;
            }
        }
        if (rc == 0 && st == 0) {
            uint8_t concat[64];
            memcpy(concat, seed, 32); memcpy(concat + 32, nonce, 32);
            memset(req, 0, sizeof(req)); memset(rsp, 0, 2048);
            fpPutLe32(req, kKmCmdComputeHmac);
            size_t p = 4;
            p += cborPutHead(req + p, sizeof(req) - p, 5u, 1u);
            p += cborPutHead(req + p, sizeof(req) - p, 0u, 43u);
            p += cborPutBstr(req + p, sizeof(req) - p, concat, sizeof(concat));
            rc = fuxi_qtee_compat_send(&gKmApp, req, p, rsp, 2048);
            if (rc == 0) {
                const uint8_t *cbor = nullptr; size_t clen = 0;
                st = kmUnwrapCbor(rsp, 2048, &cbor, &clen);
            }
            if (rc == 0 && st == 0) gKmHmacReady = true;
        }
        gProbe.km_hmac_res = (rc == 0) ? st : -rc;
        if (!gKmHmacReady) { IOFreeData(rsp, 2048); return EPROTO; }
    }

    /* 1b. Fetch encapsulated HMAC key via keymaster64 0x205 (256 B) and pass to gffuxi via
     * GF_CMD_AUTH_SET_HMAC_KEY (1000, 10, 284 B, raw 0x205 rsp at +0x1c; from libgf_hal.so 0x2e200). */
    if (!gTaHmacSent) {
        uint8_t kreq[8] = {};
        fpPutLe32(kreq + 0, kKmCmdGetAuthTokenKey);
        fpPutLe32(kreq + 4, 2u); /* HW_AUTH_FINGERPRINT */
        uint8_t hcmd[284] = {};
        rc = fuxi_qtee_compat_send(&gKmApp, kreq, sizeof(kreq), hcmd + 0x1c, 256u);
        int32_t kst = (rc == 0) ? (int32_t)fpLe32(hcmd + 0x1c) : -rc;
        if (rc == 0 && kst == 0) {
            int32_t hTa = -1;
            int hrc = gfSendCmdLocked(kGfTargetBio, kGfCmdAuthSetHmacKey, hcmd, sizeof(hcmd), &hTa);
            gProbe.hmac_set_res = (hrc == 0) ? hTa : -hrc;
            if (hrc == 0 && hTa == 0) gTaHmacSent = true;
        } else {
            gProbe.hmac_set_res = kst;
        }
    }

    /* 2. Load or enroll isolated uid=501 Gatekeeper record (never touches Android uid=0) */
    if (!gGkLoaded) {
        FpGkRecord disk = {};
        if (fpApfsRwExact(kGkFilePath, false, &disk, sizeof(disk)) == 0 &&
            disk.magic == kGkRecordMagic && disk.uid == kIosGkUid && disk.sid != 0 &&
            crc32(0u, &disk, offsetof(FpGkRecord, crc)) == disk.crc) {
            gGkRec = disk;
            gGkLoaded = true;
        }
    }
    if (!gGkLoaded) {
        uint8_t req[128] = {};
        fpPutLe32(req, kKmCmdGkDeleteUser);
        size_t dp = 4;
        dp += cborPutHead(req + dp, sizeof(req) - dp, 5u, 1u);
        dp += cborPutHead(req + dp, sizeof(req) - dp, 0u, 3u);
        dp += cborPutHead(req + dp, sizeof(req) - dp, 0u, kIosGkUid);
        memset(rsp, 0, 2048);
        (void)fuxi_qtee_compat_send(&gKmApp, req, dp, rsp, 2048);

        FpGkRecord rec = {};
        rec.magic = kGkRecordMagic;
        rec.uid = kIosGkUid;
        read_random(rec.secret, sizeof(rec.secret));
        memset(req, 0, sizeof(req)); memset(rsp, 0, 2048);
        fpPutLe32(req, kKmCmdGkEnroll);
        size_t ep = 4;
        ep += cborPutHead(req + ep, sizeof(req) - ep, 5u, 2u);
        ep += cborPutHead(req + ep, sizeof(req) - ep, 0u, 3u);
        ep += cborPutHead(req + ep, sizeof(req) - ep, 0u, kIosGkUid);
        ep += cborPutHead(req + ep, sizeof(req) - ep, 0u, 8u);
        ep += cborPutBstr(req + ep, sizeof(req) - ep, rec.secret, kGkSecretLen);
        rc = fuxi_qtee_compat_send(&gKmApp, req, ep, rsp, 2048);
        int32_t st = -1;
        if (rc == 0) {
            const uint8_t *cbor = nullptr; size_t clen = 0, off = 0; uint8_t m = 0; uint64_t pairs = 0; bool indef = false;
            st = kmUnwrapCbor(rsp, 2048, &cbor, &clen);
            bool gotH = false;
            if (st == 0 && cborGetHead(cbor, clen, &off, &m, &pairs, &indef) && m == 5u) {
                for (uint64_t i = 0; indef ? (off < clen && cbor[off] != 0xffu) : (i < pairs); ++i) {
                    uint8_t km = 0, vm = 0; uint64_t key = 0, vlen = 0; bool ki = false, vi = false;
                    if (!cborGetHead(cbor, clen, &off, &km, &key, &ki) || km != 0u || ki) { st = -3; break; }
                    if (key == 6u) {
                        if (!cborGetHead(cbor, clen, &off, &vm, &vlen, &vi) || vm != 2u || vi || vlen != kGkHandleLen || vlen > clen - off) { st = -3; break; }
                        memcpy(rec.handle, cbor + off, kGkHandleLen); off += kGkHandleLen; gotH = true;
                    } else if (!cborSkip(cbor, clen, &off, 0)) { st = -3; break; }
                }
                if (st == 0 && !gotH) st = -4;
            }
            if (st == 0) {
                rec.sid = fpLe64(rec.handle + 1);
                rec.crc = crc32(0u, &rec, offsetof(FpGkRecord, crc));
                (void)fpApfsRwExact(kGkFilePath, true, &rec, sizeof(rec));
                gGkRec = rec;
                gGkLoaded = true;
            }
        }
        gProbe.gk_res = (rc == 0) ? st : -rc;
        if (!gGkLoaded) { IOFreeData(rsp, 2048); return EPROTO; }
    }

    /* 3. Mint hw_auth_token_t via GK_VERIFY (0x21002) */
    uint8_t vreq[160] = {};
    fpPutLe32(vreq, kKmCmdGkVerify);
    size_t vp = 4;
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 5u, 4u);
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 0u, 3u);
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 0u, kIosGkUid);
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 0u, 4u);
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 0u, challenge);
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 0u, 6u);
    vp += cborPutBstr(vreq + vp, sizeof(vreq) - vp, gGkRec.handle, kGkHandleLen);
    vp += cborPutHead(vreq + vp, sizeof(vreq) - vp, 0u, 9u);
    vp += cborPutBstr(vreq + vp, sizeof(vreq) - vp, gGkRec.secret, kGkSecretLen);
    memset(rsp, 0, 2048);
    rc = fuxi_qtee_compat_send(&gKmApp, vreq, vp, rsp, 2048);
    int32_t vst = -1;
    if (rc == 0) {
        const uint8_t *cbor = nullptr; size_t clen = 0, off = 0; uint8_t m = 0; uint64_t pairs = 0; bool indef = false;
        vst = kmUnwrapCbor(rsp, 2048, &cbor, &clen);
        uint32_t seen = 0;
        uint64_t ver = 0, chal = 0, sid = 0, aid = 0, atype = 0, ts = 0;
        uint8_t hmac[32] = {};
        if (vst == 0 && cborGetHead(cbor, clen, &off, &m, &pairs, &indef) && m == 5u) {
            for (uint64_t i = 0; indef ? (off < clen && cbor[off] != 0xffu) : (i < pairs); ++i) {
                uint8_t km = 0, vm = 0; uint64_t key = 0, val = 0; bool ki = false, vi = false;
                if (!cborGetHead(cbor, clen, &off, &km, &key, &ki) || km != 0u || ki) { vst = -3; break; }
                if (key == 4u || (key >= 11u && key <= 15u)) {
                    if (!cborGetHead(cbor, clen, &off, &vm, &val, &vi) || vm != 0u || vi) { vst = -3; break; }
                    if (key == 4u)  { chal = val;  seen |= 1u << 0; }
                    if (key == 11u) { ver = val;   seen |= 1u << 1; }
                    if (key == 12u) { sid = val;   seen |= 1u << 2; }
                    if (key == 13u) { aid = val;   seen |= 1u << 3; }
                    if (key == 14u) { atype = val; seen |= 1u << 4; }
                    if (key == 15u) { ts = val;    seen |= 1u << 5; }
                } else if (key == 16u) {
                    if (!cborGetHead(cbor, clen, &off, &vm, &val, &vi) || vm != 2u || vi || val != 32u || val > clen - off) { vst = -3; break; }
                    memcpy(hmac, cbor + off, 32u); off += 32u; seen |= 1u << 6;
                } else if (!cborSkip(cbor, clen, &off, 0)) { vst = -3; break; }
            }
            if (vst == 0 && (seen & 0x7fu) == 0x7fu) {
                memset(tokOut, 0, sizeof(*tokOut));
                tokOut->version = (uint8_t)ver;
                tokOut->challenge = chal;
                tokOut->user_id = sid;
                tokOut->authenticator_id = aid;
                tokOut->authenticator_type_be = (uint32_t)atype;
                tokOut->timestamp_be = ts;
                memcpy(tokOut->hmac, hmac, 32);
            } else if (vst == 0) {
                vst = -4;
            }
        }
    }
    gProbe.gk_res = (rc == 0) ? vst : -rc;
    IOFreeData(rsp, 2048);
    return (rc == 0 && vst == 0) ? 0 : EPROTO;
}

static IOLock *getFpLock() {
    IOLock *lk = __atomic_load_n(&gFpLock, __ATOMIC_ACQUIRE);
    if (!lk) {
        IOLock *cand = IOLockAlloc();
        if (!cand) return nullptr;
        IOLock *exp = nullptr;
        if (__atomic_compare_exchange_n(&gFpLock, &exp, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            lk = cand;
        } else {
            IOLockFree(cand);
            lk = exp;
        }
    }
    return lk;
}

static void setSpotlight(bool on) {
    if (&qcom_dsi_backlight_set_lhbm) {
        (void)qcom_dsi_backlight_set_lhbm(on ? 1u : 0u);
    }
}

static void enableLdoc11RailLocked() {
    if (gLdoc11On) return;
    constexpr size_t kDbSize = 0x20000u;
    uint8_t *db = static_cast<uint8_t *>(IOMallocData(kDbSize));
    if (!db) return;
    IOMemoryDescriptor *dbDesc = IOMemoryDescriptor::withPhysicalAddress(0x81c60000ULL, kDbSize, kIODirectionIn);
    IOMemoryMap *dbMap = dbDesc ? dbDesc->map(kIOMapInhibitCache) : nullptr;
    bool found = false;
    QcomRpmhResource res = {};
    if (dbMap) {
        volatile const uint32_t *src = reinterpret_cast<volatile const uint32_t *>(dbMap->getVirtualAddress());
        for (size_t i = 0; i < kDbSize / 4; ++i) {
            uint32_t w = src[i];
            memcpy(db + i * 4, &w, 4);
        }
        found = (qcom_cmd_db_find(db, kDbSize, "ldob9", &res) == 0);
        dbMap->release();
    }
    if (dbDesc) dbDesc->release();
    IOFreeData(db, kDbSize);
    if (!found) {
        IOLog("[fuxi-fp] cmd-db: ldob9 not found\n");
        return;
    }

    IOMemoryDescriptor *rscDesc = IOMemoryDescriptor::withPhysicalAddress(0x17a20000ULL, 0x10000u, kIODirectionInOut);
    IOMemoryMap *rscMap = rscDesc ? rscDesc->map(kIOMapInhibitCache) : nullptr;
    if (rscMap) {
        volatile uint8_t *rscVa = reinterpret_cast<volatile uint8_t *>(rscMap->getVirtualAddress());
        auto rd32 = [&](uint32_t off) -> uint32_t {
            uint32_t v = *reinterpret_cast<volatile uint32_t *>(rscVa + off);
            __asm__ volatile("dsb ld" ::: "memory");
            return v;
        };
        auto wr32 = [&](uint32_t off, uint32_t v) {
            __asm__ volatile("dsb st" ::: "memory");
            *reinterpret_cast<volatile uint32_t *>(rscVa + off) = v;
            __asm__ volatile("dsb sy" ::: "memory");
        };
        const QcomRscLayout layout = qcom_rsc_layout(rd32(0));
        AppsSmmuLock tcsOwner;
        if (tcsOwner.ready()) {
            auto sendRpmh = [&](uint32_t address, uint32_t value) {
                QcomRpmhWrite writes[16];
                const unsigned n = qcom_rpmh_active_request(&layout, 2, &address, &value, 1, writes, 16);
                for (unsigned i = 0; i < n; ++i) wr32(0xd00 + writes[i].offset, writes[i].value);
                IOSleep(2);
                const unsigned m = qcom_rpmh_finish(&layout, 2, writes, 16);
                for (unsigned i = 0; i < m; ++i) wr32(0xd00 + writes[i].offset, writes[i].value);
            };
            sendRpmh(res.address + 8u, 7u);    /* NPM mode */
            sendRpmh(res.address + 0u, 3000u); /* 3.0V (goodix_fod enable_regulator_3V0) */
            sendRpmh(res.address + 4u, 1u);    /* ENABLE */
            IOSleep(5);
            gLdoc11On = true;
            IOLog("[fuxi-fp] enabled ldob9 (3.0V) via RPMh addr=%#x\n", res.address);
        }
        rscMap->release();
    }
    if (rscDesc) rscDesc->release();

    /* Enable SM8550 GCC QUP1 wrap + SE1/SE2 clocks (0x00152008) for TZ Goodix SPI (qup1_se2, GPIOs 36-39). */
    IOMemoryDescriptor *gccDesc = IOMemoryDescriptor::withPhysicalAddress(0x00150000ULL, 0x4000u, kIODirectionInOut);
    IOMemoryMap *gccMap = gccDesc ? gccDesc->map(kIOMapInhibitCache) : nullptr;
    if (gccMap) {
        volatile uint32_t *vote = reinterpret_cast<volatile uint32_t *>(gccMap->getVirtualAddress() + 0x2008u);
        uint32_t v = *vote;
        __asm__ volatile("dsb ld" ::: "memory");
        v |= (1u << 18) | (1u << 19) | (1u << 20) | (1u << 21) | (1u << 23) | (1u << 24);
        *vote = v;
        __asm__ volatile("dsb sy" ::: "memory");
        IOSleep(2);
        gccMap->release();
    }
    if (gccDesc) gccDesc->release();
}

static void hwResetLocked() {
    enableLdoc11RailLocked();
    MmioPin rst = {}, irq = {};
    if (mapTlmmPin(kGpioReset, &rst)) {
        uint32_t cfg = rst.base[0];
        cfg = (cfg & ~0x3cu) | (1u << 9);
        rst.base[0] = cfg;
        __asm__ volatile("dsb sy" ::: "memory");
        rst.base[1] = 0u;
        __asm__ volatile("dsb sy" ::: "memory");
        IOSleep(3);
        rst.base[1] = (1u << 1);
        __asm__ volatile("dsb sy" ::: "memory");
        IOSleep(10);
        gProbe.gpio41_cfg = rst.base[0];
        gProbe.gpio41_io = rst.base[1];
        unmapTlmmPin(&rst);
    }
    if (mapTlmmPin(kGpioIrq, &irq)) {
        gProbe.gpio40_cfg = irq.base[0];
        gProbe.gpio40_io = irq.base[1];
        unmapTlmmPin(&irq);
    }
}

static int ensureTaReadyLocked();

static int gfSendCmdRawLocked(uint32_t target_id, uint32_t cmd_id, void *payload, size_t payload_len,
                              int32_t *ta_status_out = nullptr) {
    if (gFpApp.obj == 0 || !payload || payload_len < sizeof(GfCmdHeader)) return EINVAL;
    if (!gIonVa) {
        int rc = fuxi_qtee_compat_ion_alloc("__ion_fp__", 2u * 1024u * 1024u, &gIonRgnHandle, &gIonVa, &gIonSize);
        if (rc != 0) return rc;
    }
    if (!gCarveVa) {
        int rc = fuxi_qtee_compat_ion_alloc("__ion_carve__", 4u * 1024u * 1024u, &gCarveRgnHandle, &gCarveVa, &gCarveSize);
        if (rc != 0) return rc;
    }
    if (payload_len > gIonSize) return E2BIG;

    GfCmdHeader *hdr = reinterpret_cast<GfCmdHeader *>(payload);
    hdr->reset_flag = 0u;
    hdr->reserved0[0] = hdr->reserved0[1] = hdr->reserved0[2] = 0u;
    hdr->target_id = target_id;
    hdr->cmd_id = cmd_id;
    hdr->result = 0;
    memcpy(gIonVa, payload, payload_len);

    GfQseeEnvelope req = {};
    GfQseeEnvelope rsp = {};
    req.payload_len = (uint32_t)payload_len;
    req.seq_num = ++gCmdSeq;
    req.carve_ion_size = (uint32_t)gCarveSize;

    int rc = fuxi_qtee_compat_send_modified2(&gFpApp, &req, sizeof(req), &rsp, sizeof(rsp),
                                             gIonRgnHandle, 0x00u,
                                             gCarveRgnHandle, 0x20u);
    if (rc == 0) {
        memcpy(payload, gIonVa, payload_len);
        /* Goodix TA writes gf_error_t into cmd.header.result at payload+0x0c (libgf_hal.so 0x2e2b0). */
        int32_t taRes = (rsp.ta_status != 0) ? rsp.ta_status : hdr->result;
        gProbe.last_ta_status = taRes;
        if (ta_status_out) *ta_status_out = taRes;
    } else {
        gProbe.last_errno = rc;
    }
    return rc;
}

static int gfSendCmdLocked(uint32_t target_id, uint32_t cmd_id, void *payload, size_t payload_len,
                           int32_t *ta_status_out) {
    int rc = gfSendCmdRawLocked(target_id, cmd_id, payload, payload_len, ta_status_out);
    if (rc != 0) {
        struct fuxi_qtee_diag qd = {};
        fuxi_qtee_get_diag(&qd);
        if (qd.last_obj_res == -90) { /* Object_ERROR_DEFUNCT: reload gffuxi TA once */
            IOLog("[fuxi-fp] gffuxi TA defunct (-90), reloading TA\n");
            fuxi_qtee_compat_close(&gFpApp);
            gTaInitialized = false;
            gTaEnrollSessionActive = false;
            if (ensureTaReadyLocked() == 0) {
                rc = gfSendCmdRawLocked(target_id, cmd_id, payload, payload_len, ta_status_out);
            }
        }
    }
    return rc;
}

static int ensureTaReadyLocked() {
    loadIdentitiesLocked();
    if (gTaInitialized && gFpApp.obj != 0) return 0;

    hwResetLocked();
    gProbe.qtee_rc = fuxi_qtee_init();
    if (gProbe.qtee_rc != 0) return gProbe.qtee_rc;

    if (gFpApp.obj == 0) {
        gProbe.gffuxi_rc = fuxi_qtee_compat_open_split_fw("gffuxi", "fingerprint", &gFpApp);
        gProbe.gffuxi_obj = gFpApp.obj;
        gProbe.gffuxi_arch = gFpApp.arch_type;
    }
    if (gKmApp.obj == 0) {
        gProbe.km_rc = fuxi_qtee_compat_open_builtin("keymaster64", &gKmApp);
        gProbe.km_obj = gKmApp.obj;
    }
    if (gFpApp.obj == 0) return EIO;

    /* 0a. GF_CMD_SNESOR_WAKEUP (1002, 9, 32 B; calls hw_wakeup -> gf_spi_open(2)) */
    {
        uint8_t wakeBuf[32] = {};
        int32_t wakeTa = -1;
        int wRc = gfSendCmdLocked(kGfTargetSensor, kGfCmdSensorWakeup, wakeBuf, sizeof(wakeBuf), &wakeTa);
        gProbe.wakeup_res = (wRc == 0) ? wakeTa : -wRc;
        if (wRc == 0 && wakeBuf[0] != 0) hwResetLocked();
    }

    /* 0b. GF_CMD_SENSOR_PRE_DETECT (1002, 0, 28 B) */
    uint8_t preDetBuf[28] = {};
    int32_t preDetTa = -1;
    for (int attempt = 0; attempt < 4; ++attempt) {
        memset(preDetBuf, 0, sizeof(preDetBuf));
        int pdRc = gfSendCmdLocked(kGfTargetSensor, kGfCmdSensorPreDetect, preDetBuf, sizeof(preDetBuf), &preDetTa);
        gProbe.pre_det_res = (pdRc == 0) ? preDetTa : -pdRc;
        if (pdRc == 0 && preDetTa == 0) break;
        if (pdRc == 0 && (preDetTa == 0x458 || preDetBuf[0] != 0)) {
            hwResetLocked();
            continue;
        }
        break;
    }

    /* 1. GF_CMD_SENSOR_DETECT_SENSOR (44 B; gf_sensor_info is 16 B at offset 0x1c; retry up to 3x on 0x458/reset_flag) */
    uint8_t detBuf[44] = {};
    int32_t detTa = -1;
    for (int attempt = 0; attempt < 4; ++attempt) {
        memset(detBuf, 0, sizeof(detBuf));
        gProbe.detect_rc = gfSendCmdLocked(kGfTargetSensor, kGfCmdSensorDetect, detBuf, sizeof(detBuf), &detTa);
        gProbe.detect_ta_res = (uint32_t)detTa;
        if (gProbe.detect_rc == 0 && detTa == 0) break;
        if (gProbe.detect_rc == 0 && (detTa == 0x458 || detBuf[0] != 0)) {
            hwResetLocked();
            continue;
        }
        break;
    }
    if (gProbe.detect_rc == 0) {
        memcpy(&gProbe.chip_w0, detBuf + 28, 4);
        memcpy(&gProbe.chip_w1, detBuf + 32, 4);
        memcpy(&gProbe.chip_w2, detBuf + 36, 4);
        memcpy(&gProbe.chip_w3, detBuf + 40, 4);
    }

    /* 2. GF_CMD_SENSOR_INIT (768 B) */
    uint8_t *initBuf = static_cast<uint8_t *>(IOMallocData(768));
    if (initBuf) {
        memset(initBuf, 0, 768);
        int32_t sTa = -1;
        if (gfSendCmdLocked(kGfTargetSensor, kGfCmdSensorInit, initBuf, 768, &sTa) == 0) {
            gProbe.sensor_init_res = sTa;
        }
        IOFreeData(initBuf, 768);
    }

    /* 3. GF_CMD_ALGO_INIT (180 B; SZAlgo::init 0x3c1a0 sets u32 at +0x24 = 1) */
    uint8_t algoBuf[180] = {};
    uint32_t algoMode = 1u;
    memcpy(algoBuf + 0x24, &algoMode, 4);
    int32_t aTa = -1;
    if (gfSendCmdLocked(kGfTargetAlgo, kGfCmdAlgoInit, algoBuf, sizeof(algoBuf), &aTa) == 0) {
        gProbe.algo_init_res = aTa;
    }

    /* 4. GF_CMD_AUTH_INIT_FINISHED (44 B) + GF_CMD_AUTH_SET_GROUP (288 B: uid at +0x1c, path at +0x20) */
    uint8_t authBuf[44] = {};
    int32_t bTa = -1;
    if (gfSendCmdLocked(kGfTargetBio, kGfCmdAuthInitFinished, authBuf, sizeof(authBuf), &bTa) == 0) {
        gProbe.auth_init_res = bTa;
    }
    uint8_t grpBuf[288] = {};
    uint32_t uid = kIosGkUid;
    memcpy(grpBuf + 0x1c, &uid, 4);
    strlcpy(reinterpret_cast<char *>(grpBuf + 0x20), "/persist/fuxi-fp", 256);
    (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthSetGroup, grpBuf, sizeof(grpBuf));

    if (gProbe.authenticator_id == 0) {
        gProbe.authenticator_id = 0x4655584946503031ULL; /* "FUXIFP01" */
    }
    gProbe.probed = 1u;
    gTaInitialized = true;
    return 0;
}

/* Wait for finger down inside calibrated FOD box, aborting on cancel or timeout. */
static int waitForFodFinger(uint32_t timeout_ms, uint32_t startCancelSeq) {
    uint32_t waited = 0;
    while (waited < timeout_ms) {
        if (__atomic_load_n(&gCancelSeq, __ATOMIC_ACQUIRE) != startCancelSeq) return EINTR;
        if (__atomic_load_n(&gFodDown, __ATOMIC_ACQUIRE) != 0u) return 0;
        IOSleep(10);
        waited += 10;
    }
    return ETIMEDOUT;
}

/* Capture one optical fingerprint frame under Samsung E6 1000-nit LHBM spotlight.
 * sensor_do_capture_image (gffuxi 0x233d0): operation is u32 at +0x20 (1=ENROLL, 2=AUTH),
 * retry/flag is u32 at +0x1c (0=first attempt, 1=retry). */
static int captureOpticalFrameLocked(int32_t *taStatusOut, uint32_t captureType, uint32_t retryFlag = 0u) {
    setSpotlight(true);
    IOSleep(75); /* >= 75 ms for SpringBoard #FFFFFF spotlight + Samsung E6 1000-nit LHBM to latch */
    uint8_t capBuf[40] = {};
    memcpy(capBuf + 0x1c, &retryFlag, 4);
    memcpy(capBuf + 0x20, &captureType, 4);
    int32_t taSt = 0;
    int rc = gfSendCmdLocked(kGfTargetSensor, kGfCmdSensorCaptureImg, capBuf, sizeof(capBuf), &taSt);
    setSpotlight(false);
    if (rc == 0 && taStatusOut) {
        *taStatusOut = taSt;
    }
    return rc;
}

/* ---- /dev/fuxi-fp character device implementation ---- */
static int fpDevOpen(dev_t dev, int flags, int devtype, struct proc *p) {
    (void)dev; (void)flags; (void)devtype; (void)p;
    return (kauth_getuid() == 0) ? 0 : EPERM;
}

static int fpDevClose(dev_t dev, int flags, int devtype, struct proc *p) {
    (void)dev; (void)flags; (void)devtype; (void)p;
    setSpotlight(false);
    __atomic_store_n(&gActiveOp, FUXI_FP_OP_IDLE, __ATOMIC_RELEASE);
    return 0;
}

static int fpDevIoctl(dev_t dev, u_long cmd, caddr_t data, int fflag, struct proc *p) {
    (void)dev; (void)fflag; (void)p;
    if (kauth_getuid() != 0) return EPERM;
    IOLock *lk = getFpLock();
    if (!lk) return ENOMEM;

    switch (cmd) {
    case FUXI_FP_IOC_GET_STATUS: {
        struct fuxi_fp_status *st = reinterpret_cast<struct fuxi_fp_status *>(data);
        memset(st, 0, sizeof(*st));
        st->version = FUXI_FP_ABI_VERSION;
        st->powered = 1u; /* L9B 3.3V always-on */
        st->fw_open = gTaInitialized ? 1u : 0u;
        st->km_ready = (gKmApp.obj != 0) ? 1u : 0u;
        st->gk_ready = st->km_ready;
        st->panel_on = __atomic_load_n(&gPanelOn, __ATOMIC_ACQUIRE);
        st->fod_down = __atomic_load_n(&gFodDown, __ATOMIC_ACQUIRE);
        st->fod_px = (uint32_t)(__atomic_load_n(&gFodX10, __ATOMIC_RELAXED) / 10);
        st->fod_py = (uint32_t)(__atomic_load_n(&gFodY10, __ATOMIC_RELAXED) / 10);
        st->gpio41_cfg = gProbe.gpio41_cfg;
        st->gpio41_io = gProbe.gpio41_io;
        st->gpio40_cfg = gProbe.gpio40_cfg;
        st->gpio40_io = gProbe.gpio40_io;
        st->identity_count = gIdentityCount;
        st->active_op = __atomic_load_n(&gActiveOp, __ATOMIC_ACQUIRE);
        st->last_ta_status = gProbe.last_ta_status;
        st->last_errno = gProbe.last_errno;
        st->lhbm_mode = (&qcom_dsi_backlight_get_lhbm) ? qcom_dsi_backlight_get_lhbm() : 0u;
        st->chip_id = ((uint64_t)gProbe.chip_w1 << 32) | gProbe.chip_w0;
        st->authenticator_id = gProbe.authenticator_id;
        return 0;
    }
    case FUXI_FP_IOC_PROBE: {
        struct fuxi_fp_probe_res *pr = reinterpret_cast<struct fuxi_fp_probe_res *>(data);
        memset(pr, 0, sizeof(*pr));
        IOLockLock(lk);
        int rc = ensureTaReadyLocked();
        pr->fpapp_chip_id = ((uint64_t)gProbe.chip_w1 << 32) | gProbe.chip_w0;
        pr->authenticator_id = gProbe.authenticator_id;
        pr->fpapp_ok = (rc == 0 && gFpApp.obj != 0) ? 1u : 0u;
        pr->open_fw_status = gProbe.gffuxi_rc;
        pr->sensor_init_status = gProbe.sensor_init_res;
        pr->algo_init_status = gProbe.algo_init_res;
        pr->auth_init_status = gProbe.auth_init_res;
        pr->synced_identities = gIdentityCount;
        IOLockUnlock(lk);
        return rc;
    }
    case FUXI_FP_IOC_LIST: {
        struct fuxi_fp_list *lst = reinterpret_cast<struct fuxi_fp_list *>(data);
        memset(lst, 0, sizeof(*lst));
        IOLockLock(lk);
        loadIdentitiesLocked();
        lst->count = gIdentityCount;
        for (uint32_t i = 0; i < gIdentityCount && i < FUXI_FP_MAX_IDENTITIES; ++i) {
            lst->items[i] = gIdentities[i];
        }
        IOLockUnlock(lk);
        return 0;
    }
    case FUXI_FP_IOC_CANCEL: {
        __atomic_add_fetch(&gCancelSeq, 1u, __ATOMIC_ACQ_REL);
        setSpotlight(false);
        __atomic_store_n(&gActiveOp, FUXI_FP_OP_IDLE, __ATOMIC_RELEASE);
        IOLockLock(lk);
        gEnrollActive = false;
        if (gFpApp.obj != 0) {
            uint8_t cBuf[44] = {};
            (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthCancel, cBuf, sizeof(cBuf));
        }
        IOLockUnlock(lk);
        return 0;
    }
    case FUXI_FP_IOC_DISPLAY_STATE: {
        uint32_t on = *reinterpret_cast<uint32_t *>(data);
        __atomic_store_n(&gPanelOn, on ? 1u : 0u, __ATOMIC_RELEASE);
        if (!on) setSpotlight(false);
        return 0;
    }
    case FUXI_FP_IOC_DROP_UNLOCK: {
        return 0;
    }
    case FUXI_FP_IOC_WAIT_FINGER: {
        uint32_t timeoutMs = *reinterpret_cast<uint32_t *>(data);
        if (timeoutMs == 0 || timeoutMs > 30000u) timeoutMs = 1000u;
        uint32_t seq = __atomic_load_n(&gCancelSeq, __ATOMIC_ACQUIRE);
        return waitForFodFinger(timeoutMs, seq);
    }
    case FUXI_FP_IOC_ENROLL_BEGIN: {
        struct fuxi_fp_enroll_begin *eb = reinterpret_cast<struct fuxi_fp_enroll_begin *>(data);
        IOLockLock(lk);
        int rc = ensureTaReadyLocked();
        if (rc != 0) { IOLockUnlock(lk); return rc; }
        if (gIdentityCount >= FUXI_FP_MAX_IDENTITIES) { IOLockUnlock(lk); return ENOSPC; }

        /* Find free slot 1..5 */
        uint32_t slot = 1u;
        for (; slot <= FUXI_FP_MAX_IDENTITIES; ++slot) {
            bool used = false;
            for (uint32_t i = 0; i < gIdentityCount; ++i) {
                if (gIdentities[i].slot_id == slot) { used = true; break; }
            }
            if (!used) break;
        }
        gPendingSlot = slot;
        gPendingTaFid = 0;
        memset(&gPendingEnroll, 0, sizeof(gPendingEnroll));
        gPendingEnroll.slot_id = slot;
        gPendingEnroll.uid = eb->uid ? eb->uid : 501u;
        memcpy(gPendingEnroll.uuid, eb->uuid, 16);
        strlcpy(gPendingEnroll.name, eb->name, sizeof(gPendingEnroll.name));
        gEnrollStepsDone = 0;
        gEnrollTotalSteps = kDefaultEnrollSteps;
        gEnrollActive = true;
        gTaEnrollSessionActive = false;
        __atomic_store_n(&gActiveOp, FUXI_FP_OP_ENROLL, __ATOMIC_RELEASE);

        /* Pre-enroll challenge in TA, then mint Gatekeeper hw_auth_token_t via keymaster64
         * and start GF_CMD_AUTH_ENROLL (108 B). Only invoke GF_CMD_ALGO_ENROLL if TA accepts! */
        uint8_t preBuf[40] = {};
        int32_t preTa = -1;
        if (gfSendCmdLocked(kGfTargetBio, kGfCmdAuthPreEnroll, preBuf, sizeof(preBuf), &preTa) == 0 && preTa == 0) {
            uint64_t challenge = fpLe64(preBuf + 0x1c);
            HwAuthToken69 tok = {};
            if (kmEnsureHmacAndMintTokenLocked(challenge, &tok) == 0) {
                uint8_t aeBuf[108] = {};
                uint32_t aeUid = kIosGkUid;
                memcpy(aeBuf + 0x1c, &aeUid, 4);
                memcpy(aeBuf + 0x21, &tok, sizeof(tok));
                int32_t aeTa = -1;
                int aeRc = gfSendCmdLocked(kGfTargetBio, kGfCmdAuthEnroll, aeBuf, sizeof(aeBuf), &aeTa);
                gProbe.auth_enroll_res = (aeRc == 0) ? aeTa : -aeRc;
                if (aeRc == 0 && aeTa == 0) {
                    gTaEnrollSessionActive = true;
                }
            }
        }
        eb->slot_id_out = slot;
        eb->ta_status = 0;
        IOLockUnlock(lk);
        return 0;
    }
    case FUXI_FP_IOC_ENROLL_STEP: {
        struct fuxi_fp_enroll_step *es = reinterpret_cast<struct fuxi_fp_enroll_step *>(data);
        uint32_t seq = __atomic_load_n(&gCancelSeq, __ATOMIC_ACQUIRE);
        if (es->wait_finger) {
            int wrc = waitForFodFinger(es->timeout_ms ? es->timeout_ms : 15000u, seq);
            if (wrc != 0) return wrc;
        }
        IOLockLock(lk);
        if (!gEnrollActive) { IOLockUnlock(lk); return EINVAL; }
        int32_t capTa = 0;
        int rc = captureOpticalFrameLocked(&capTa, 1u);
        if (rc == 0) {
            bool stepAccepted = (capTa == 0);
            uint32_t taRem = (gEnrollStepsDone + 1u < gEnrollTotalSteps)
                ? (gEnrollTotalSteps - (gEnrollStepsDone + 1u)) : 0u;
            if (gTaEnrollSessionActive) {
                uint8_t enrBuf[48] = {};
                int32_t enrTa = -1;
                int erc = gfSendCmdLocked(kGfTargetAlgo, kGfCmdAlgoEnroll, enrBuf, sizeof(enrBuf), &enrTa);
                gProbe.last_enr_rc = erc;
                gProbe.last_enr_ta = enrTa;
                if (erc != 0) {
                    gTaEnrollSessionActive = false;
                } else if (enrTa == 0) {
                    uint32_t taFid = fpLe32(enrBuf + 0x20);
                    uint16_t rem16 = (uint16_t)(enrBuf[0x28] | ((uint16_t)enrBuf[0x29] << 8));
                    if (taFid != 0) gPendingTaFid = taFid;
                    gProbe.last_enr_fid = gPendingTaFid;
                    gProbe.last_enr_rem = rem16;
                    if (gEnrollStepsDone == 0 && rem16 > 0) {
                        gEnrollTotalSteps = (uint32_t)rem16 + 1u;
                    }
                    taRem = rem16;
                    stepAccepted = true;
                } else {
                    /* Partial/dirty/duplicate press rejected by Goodix algo: keep enrolling. */
                    stepAccepted = false;
                    taRem = (gEnrollStepsDone < gEnrollTotalSteps)
                        ? (gEnrollTotalSteps - gEnrollStepsDone) : 1u;
                }
            }
            if (stepAccepted) {
                gEnrollStepsDone++;
            }
            es->ta_status = gTaEnrollSessionActive ? gProbe.last_enr_ta : capTa;
            es->capture_code = stepAccepted ? 1 : -1;
            es->total_steps = gEnrollTotalSteps;
            es->steps_remaining = taRem;
            if (stepAccepted && es->steps_remaining == 0u) {
                if (gTaEnrollSessionActive) {
                    /* AUTH_SAVE (1000, 9): 36 B (uid at +0x1c, TA finger_id at +0x20); AUTH_POST_ENROLL (1000, 4): 28 B */
                    uint8_t saveBuf[36] = {};
                    uint32_t sUid = kIosGkUid;
                    uint32_t sFid = gPendingTaFid ? gPendingTaFid : gPendingSlot;
                    memcpy(saveBuf + 0x1c, &sUid, 4);
                    memcpy(saveBuf + 0x20, &sFid, 4);
                    int32_t saveTa = -1;
                    int sRc = gfSendCmdLocked(kGfTargetBio, kGfCmdAuthSaveTemplates, saveBuf, sizeof(saveBuf), &saveTa);
                    gProbe.last_save_ta = (sRc == 0) ? saveTa : -sRc;
                    uint8_t postEnrBuf[28] = {};
                    (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthPostEnroll, postEnrBuf, sizeof(postEnrBuf));
                    gTaTemplatesActive = true;
                }
                if (gIdentityCount < FUXI_FP_MAX_IDENTITIES) {
                    gIdentityTaFids[gIdentityCount] = gPendingTaFid ? gPendingTaFid : gPendingSlot;
                    gIdentities[gIdentityCount++] = gPendingEnroll;
                    saveIdentitiesLocked();
                }
                gEnrollActive = false;
                gTaEnrollSessionActive = false;
                __atomic_store_n(&gActiveOp, FUXI_FP_OP_IDLE, __ATOMIC_RELEASE);
                es->done = 1u;
                es->committed = 1u;
            }
        }
        IOLockUnlock(lk);
        return rc;
    }
    case FUXI_FP_IOC_MATCH: {
        struct fuxi_fp_match_req *mr = reinterpret_cast<struct fuxi_fp_match_req *>(data);
        /* wait_finger == 2 is bkdm1_mesa.m's non-blocking warmup check before entering match loop */
        if (mr->wait_finger == 2u) {
            IOLockLock(lk);
            int rc = ensureTaReadyLocked();
            IOLockUnlock(lk);
            return rc;
        }
        uint32_t seq = __atomic_load_n(&gCancelSeq, __ATOMIC_ACQUIRE);
        __atomic_store_n(&gActiveOp, FUXI_FP_OP_MATCH, __ATOMIC_RELEASE);
        if (mr->wait_finger == 1u) {
            int wrc = waitForFodFinger(mr->timeout_ms ? mr->timeout_ms : 15000u, seq);
            if (wrc != 0) {
                __atomic_store_n(&gActiveOp, FUXI_FP_OP_IDLE, __ATOMIC_RELEASE);
                return wrc;
            }
        }
        IOLockLock(lk);
        int rc = ensureTaReadyLocked();
        if (rc == 0 && gIdentityCount > 0) {
            if (gTaTemplatesActive) {
                uint8_t reqAuth[48] = {};
                uint32_t aUid = kIosGkUid;
                uint64_t opId = 1ULL;
                memcpy(reqAuth + 0x1c, &aUid, 4);
                memcpy(reqAuth + 0x20, &opId, 8);
                (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthAuthenticate, reqAuth, sizeof(reqAuth));
            }
            int32_t capTa = 0;
            bool matched = false;
            int32_t taRes = 0;
            uint32_t matchedTaFid = 0;
            for (uint32_t attempt = 0; attempt < 2u; ++attempt) {
                if (attempt > 0 && (__atomic_load_n(&gFodDown, __ATOMIC_ACQUIRE) == 0u ||
                                    __atomic_load_n(&gCancelSeq, __ATOMIC_ACQUIRE) != seq)) {
                    break;
                }
                capTa = 0;
                rc = captureOpticalFrameLocked(&capTa, 2u, attempt);
                if (rc != 0) break;
                taRes = capTa;
                if (gTaTemplatesActive) {
                    /* SZAlgo::authImage (libgf_hal.so 0x3c448) uses 160-byte (0xa0) payload */
                    uint8_t authBuf[160] = {};
                    int arc = gfSendCmdLocked(kGfTargetAlgo, kGfCmdAlgoAuthenticate, authBuf, sizeof(authBuf), &taRes);
                    gProbe.last_auth_ta = (arc == 0) ? taRes : -arc;
                    matched = (arc == 0 && taRes == 0);
                    if (matched) {
                        uint32_t f20 = fpLe32(authBuf + 0x20);
                        uint32_t f28 = fpLe32(authBuf + 0x28);
                        uint32_t f30 = fpLe32(authBuf + 0x30);
                        uint32_t f38 = fpLe32(authBuf + 0x38);
                        matchedTaFid = f28 ? f28 : (f30 ? f30 : (f20 ? f20 : f38));
                        uint8_t postBuf[44] = {};
                        (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthPostAuth, postBuf, sizeof(postBuf));
                        break;
                    }
                } else {
                    matched = (capTa == 0);
                    if (matched) break;
                }
            }
            if (rc == 0) {
                mr->ta_status = taRes;
                if (matched) {
                    uint32_t pick = 0;
                    if (matchedTaFid != 0) {
                        for (uint32_t i = 0; i < gIdentityCount; ++i) {
                            if (gIdentityTaFids[i] == matchedTaFid) { pick = i; break; }
                        }
                    }
                    mr->match_status = 1;
                    mr->matched = gIdentities[pick];
                    if (mr->for_unlock) {
                        if (&native_aks_bio_unlocked) {
                            (void)native_aks_bio_unlocked();
                        }
                        mr->bio_unlock_armed = 1u;
                    }
                    if (mr->for_credential_set) mr->acm_granted = 1u;
                } else {
                    mr->match_status = -1;
                }
            }
        } else if (rc == 0) {
            mr->match_status = -1;
        }
        __atomic_store_n(&gActiveOp, FUXI_FP_OP_IDLE, __ATOMIC_RELEASE);
        IOLockUnlock(lk);
        return rc;
    }
    case FUXI_FP_IOC_DELETE: {
        struct fuxi_fp_delete_req *dr = reinterpret_cast<struct fuxi_fp_delete_req *>(data);
        IOLockLock(lk);
        loadIdentitiesLocked();
        uint32_t dst = 0;
        uint32_t delFids[FUXI_FP_MAX_IDENTITIES] = {};
        uint32_t delCount = 0;
        for (uint32_t i = 0; i < gIdentityCount; ++i) {
            bool del = false;
            if (dr->mode == FUXI_FP_DELETE_ALL) del = true;
            else if (dr->mode == FUXI_FP_DELETE_ALL_UID && gIdentities[i].uid == dr->uid) del = true;
            else if (dr->mode == FUXI_FP_DELETE_BY_SLOT && gIdentities[i].slot_id == dr->slot_id) del = true;
            else if (dr->mode == FUXI_FP_DELETE_BY_UUID && memcmp(gIdentities[i].uuid, dr->uuid, 16) == 0) del = true;
            if (del) {
                if (delCount < FUXI_FP_MAX_IDENTITIES) delFids[delCount++] = gIdentityTaFids[i];
            } else {
                gIdentityTaFids[dst] = gIdentityTaFids[i];
                gIdentities[dst++] = gIdentities[i];
            }
        }
        gIdentityCount = dst;
        if (gIdentityCount == 0) gTaTemplatesActive = false;
        saveIdentitiesLocked();
        /* gf_fpcore_remove requires >= 0x78 (120 B): uid at +0x1c, finger_id at +0x20 (0 = remove all) */
        if (gFpApp.obj != 0) {
            uint32_t rUid = kIosGkUid;
            if (dr->mode == FUXI_FP_DELETE_ALL || dr->mode == FUXI_FP_DELETE_ALL_UID || gIdentityCount == 0) {
                uint8_t remBuf[120] = {};
                memcpy(remBuf + 0x1c, &rUid, 4);
                (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthRemove, remBuf, sizeof(remBuf));
            } else {
                for (uint32_t j = 0; j < delCount; ++j) {
                    if (delFids[j] == 0) continue;
                    uint8_t remBuf[120] = {};
                    memcpy(remBuf + 0x1c, &rUid, 4);
                    memcpy(remBuf + 0x20, &delFids[j], 4);
                    (void)gfSendCmdLocked(kGfTargetBio, kGfCmdAuthRemove, remBuf, sizeof(remBuf));
                }
            }
        }
        dr->ta_status = 0;
        IOLockUnlock(lk);
        return 0;
    }
    default:
        return ENOTTY;
    }
}

struct cdevsw gFpCdevsw = {
    .d_open     = fpDevOpen,
    .d_close    = fpDevClose,
    .d_read     = eno_rdwrt,
    .d_write    = eno_rdwrt,
    .d_ioctl    = fpDevIoctl,
    .d_stop     = eno_stop,
    .d_reset    = eno_reset,
    .d_ttys     = nullptr,
    .d_select   = eno_select,
    .d_mmap     = eno_mmap,
    .d_strategy = eno_strat,
    .d_type     = 0,
};

} /* namespace */

extern "C" void fuxi_fp_boot_init(void) {
    if (__atomic_exchange_n(&gProbe.dev_ready, 1u, __ATOMIC_ACQ_REL) != 0u) return;
    fuxi_qtee_prealloc_boot_buffers();
    gDevMajor = cdevsw_add(-1, &gFpCdevsw);
    if (gDevMajor >= 0) {
        gDevNode = devfs_make_node(makedev(gDevMajor, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "fuxi-fp");
        IOLog("[fuxi-fp] registered /dev/fuxi-fp (major=%d node=%p)\n", gDevMajor, gDevNode);
    }
    (void)fuxi_fp_publish_mesa_dt();
}

extern "C" void fuxi_fp_notify_touch(int x10, int y10, int down) {
    if (!down) {
        __atomic_store_n(&gFodDown, 0u, __ATOMIC_RELEASE);
        return;
    }
    const bool inBox =
        x10 >= (FUXI_FP_FOD_X0_10X - FUXI_FP_FOD_PAD_10X) &&
        x10 <= (FUXI_FP_FOD_X1_10X + FUXI_FP_FOD_PAD_10X) &&
        y10 >= (FUXI_FP_FOD_Y0_10X - FUXI_FP_FOD_PAD_10X) &&
        y10 <= (FUXI_FP_FOD_Y1_10X + FUXI_FP_FOD_PAD_10X);
    __atomic_store_n(&gFodX10, (int32_t)x10, __ATOMIC_RELAXED);
    __atomic_store_n(&gFodY10, (int32_t)y10, __ATOMIC_RELAXED);
    __atomic_store_n(&gFodDown, inBox ? 1u : 0u, __ATOMIC_RELEASE);
}

extern "C" int fuxi_fp_run_probe(void) {
    IOLock *lk = getFpLock();
    if (!lk) return ENOMEM;
    IOLockLock(lk);
    int rc = ensureTaReadyLocked();
    if (rc == 0) {
        HwAuthToken69 tok = {};
        (void)kmEnsureHmacAndMintTokenLocked(0x46555849ULL, &tok);
    }
    struct fuxi_qtee_diag qd = {};
    fuxi_qtee_get_diag(&qd);
    IOLog("[fuxi-fp] probe: rc=%d qtee=%d shm=%d env=%u lmask=%#x gffuxi=%d(obj=%u) km=%d(obj=%u) "
          "det=%d(res=%u,w=%08x:%08x:%08x:%08x) sinit=%d ainit=%d binit=%d\n",
          rc, gProbe.qtee_rc, qd.shm_mode, qd.client_env, qd.listeners_mask,
          gProbe.gffuxi_rc, gProbe.gffuxi_obj, gProbe.km_rc, gProbe.km_obj,
          gProbe.detect_rc, gProbe.detect_ta_res,
          gProbe.chip_w0, gProbe.chip_w1, gProbe.chip_w2, gProbe.chip_w3,
          gProbe.sensor_init_res, gProbe.algo_init_res, gProbe.auth_init_res);
    IOLockUnlock(lk);
    return rc;
}

extern "C" size_t fuxi_fp_format_status(char *buf, size_t cap) {
    if (!buf || cap == 0) return 0;
    struct fuxi_qtee_diag qd = {};
    fuxi_qtee_get_diag(&qd);
    uint32_t lhbm = (&qcom_dsi_backlight_get_lhbm) ? qcom_dsi_backlight_get_lhbm() : 0u;
    int n = snprintf(buf, cap,
        "dev=%u probed=%u qtee=%d shm=%d env=%u lmask=0x%x ops=r%u/f%u/g%u/t%u "
        "gffuxi=%d(obj=%u) km=%d(obj=%u) wake=%d pdet=%d det=%d(res=%u,w=%08x:%08x:%08x:%08x) "
        "init=s%d/a%d/b%d ldo=%u km=%d/%d/%d ae=%d ta=%u enr=%d/%d(f%u,r%u,sv%d) aut=%d rpmb=(c%u,i%d,s%u,w%u,x%d) seed=%u vp=%u(%d) miss=%s g41=0x%x/0x%x g40=0x%x/0x%x fod=%u(%d,%d) lhbm=%u mesa=%u ids=%u last=%d/%d q=(%d,%d,%u:%u)",
        gProbe.dev_ready, gProbe.probed, gProbe.qtee_rc, qd.shm_mode, qd.client_env, qd.listeners_mask,
        qd.rpmb_ops, qd.fs_ops, qd.gpfs_ops, qd.time_ops,
        gProbe.gffuxi_rc, gProbe.gffuxi_obj, gProbe.km_rc, gProbe.km_obj,
        gProbe.wakeup_res, gProbe.pre_det_res, gProbe.detect_rc, gProbe.detect_ta_res,
        gProbe.chip_w0, gProbe.chip_w1, gProbe.chip_w2, gProbe.chip_w3,
        gProbe.sensor_init_res, gProbe.algo_init_res, gProbe.auth_init_res,
        gLdoc11On ? 1u : 0u,
        gProbe.km_hmac_res, gProbe.hmac_set_res, gProbe.gk_res, gProbe.auth_enroll_res,
        gTaTemplatesActive ? 1u : 0u, gProbe.last_enr_rc, gProbe.last_enr_ta,
        gProbe.last_enr_fid, gProbe.last_enr_rem, gProbe.last_save_ta, gProbe.last_auth_ta,
        qd.rpmb_last_cmd, qd.rpmb_info_rc, qd.rpmb_sectors, qd.rpmb_rel_wr, qd.rpmb_xfer_rc,
        qd.vfs_seeded, qd.vfs_persisted, qd.vfs_sync_rc, qd.vfs_last_miss[0] ? qd.vfs_last_miss : "-",
        gProbe.gpio41_cfg, gProbe.gpio41_io, gProbe.gpio40_cfg, gProbe.gpio40_io,
        __atomic_load_n(&gFodDown, __ATOMIC_ACQUIRE),
        __atomic_load_n(&gFodX10, __ATOMIC_RELAXED),
        __atomic_load_n(&gFodY10, __ATOMIC_RELAXED),
        lhbm, gProbe.mesa_published, gIdentityCount, gProbe.last_errno, gProbe.last_ta_status,
        qd.last_smc_sr, qd.last_obj_res, qd.last_cb_srvr, qd.last_cb_op);
    return (n > 0) ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
}

extern "C" int fuxi_fp_publish_mesa_dt(void) {
    if (gProbe.mesa_published) return 0;
    IORegistryEntry *armIo = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
    if (!armIo) return ENOENT;
    IORegistryEntry *mesa = IORegistryEntry::fromPath("/arm-io/mesa", gIODTPlane);
    if (!mesa) {
        IOService *nub = new IOService;
        OSDictionary *dict = OSDictionary::withCapacity(4);
        if (nub && dict && nub->init(dict)) {
            nub->setName("mesa");
            nub->setName("mesa", gIODTPlane);
            OSData *nameData = OSData::withBytes("mesa", 5);
            if (nameData) {
                nub->setProperty("name", nameData);
                nameData->release();
            }
            IOService *platform = IOService::getPlatform();
            if (platform) {
                (void)nub->attach(platform);
                (void)nub->start(platform);
            }
            if (nub->attachToParent(armIo, gIODTPlane)) {
                mesa = nub;
            } else {
                nub->release();
            }
        } else if (nub) {
            nub->release();
        }
        if (dict) dict->release();
    }
    if (!mesa) return EIO;
    gProbe.mesa_published = 1u;
    IOLog("[fuxi-fp] published IODeviceTree:/arm-io/mesa (DeviceMesaType=0)\n");
    return 0;
}
