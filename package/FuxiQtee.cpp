/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * FuxiQtee.cpp - SM8550 (Xiaomi 13 / fuxi) QTEE ShmBridge, SMCInvoke transport,
 * QSEE listeners (RPMB 0x2000, FS 0x0a, GPFS 0x7000, TIME 0x0b), and
 * CQSEEComCompatAppLoader (UID 122) TA loader & session transport.
 *
 * Adapted for SM8550 from the REDMI K90 (annibale) QTEE reference, serialized
 * with ShengScm's global yielding SMC lock and backed by ShengUfs LU 0xC4 RPMB
 * and AdspFirmware's modem FAT16 split-MDT reader.
 */
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <kern/clock.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/mount.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <stdarg.h>
#include <string.h>

#include "FuxiQtee.h"
#include "ShengScm.h"

extern "C" uint32_t crc32(uint32_t crc, const void *buf, size_t len);

/* Existing UniXNU-fuxi kernel exports (ShengUfs & AdspFirmware). */
extern "C" int native_ufs_rpmb_info(uint32_t *sectors512, uint32_t *rel_wr_count) __attribute__((weak_import));
extern "C" int native_ufs_rpmb_transfer(int to_device, void *buf, uint32_t frames) __attribute__((weak_import));
extern "C" int native_ufs_part_find(const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks) __attribute__((weak_import));
extern "C" int native_ufs_part_read(uint32_t lun, uint64_t lba, uint32_t blocks, void *dst) __attribute__((weak_import));
extern "C" int sheng_fw_open(const char *path, void **handle, uint64_t *size) __attribute__((weak_import));
extern "C" int sheng_fw_read(void *handle, uint64_t offset, void *to, size_t length) __attribute__((weak_import));
extern "C" void sheng_fw_close(void *handle) __attribute__((weak_import));

namespace {

/* ---- SMCCC / QCOM SCM constants ---- */
constexpr uint64_t kSmcShmEnable      = 0x42000c1cULL;
constexpr uint64_t kSmcShmCreate      = 0x42000c1eULL;
constexpr uint64_t kSmcQseosDeregLid  = 0x72000202ULL;
constexpr uint64_t kSmcInvokeLegacy   = 0x72000600ULL;
constexpr uint64_t kSmcCbRsp          = 0x72000601ULL;
constexpr uint64_t kSmcInvoke         = 0x72000602ULL;

constexpr uint64_t kInvokeParamId     = 0x224ULL; /* 4 args: RW, VAL, RW, VAL */
constexpr uint64_t kCbRspParamId      = 0x22ULL;  /* 2 args: RW, VAL */

constexpr uint32_t kPermRw            = 6u;
constexpr uint32_t kVmidHlos          = 3u;
constexpr int64_t  kShmNotSupported   = 4LL;
constexpr uint64_t kResultInboundReq  = 3ULL;

/* SMCInvoke object handles & operations */
constexpr uint32_t kObjNull           = 0u;
constexpr uint32_t kObjRoot           = 1u;
constexpr uint32_t kOpRetain          = 0xfffeu;
constexpr uint32_t kOpRelease         = 0xffffu;

constexpr uint32_t kRootOpRegCred     = 5u;
constexpr uint32_t kRootOpRegLegacy   = 2u;
constexpr uint32_t kClientEnvOpOpen   = 0u;

constexpr uint32_t kUidRegListener    = 87u;
constexpr uint32_t kUidCompatLoader   = 122u;

constexpr uint32_t kCompatOpRegion    = 0u;
constexpr uint32_t kCompatOpLookup    = 2u;
constexpr uint32_t kCompatAppSend     = 0u;
constexpr uint32_t kCompatAppDisconn  = 1u;
constexpr uint32_t kCompatAppUnload   = 2u;

constexpr int32_t  kObjOk             = 0;
constexpr int32_t  kObjErrInvalid     = 2;
constexpr int32_t  kObjErrBadObj      = -2;
constexpr int32_t  kObjErrBusy        = -99;

constexpr uint16_t kKrnlSrvrId        = 0u;
constexpr uint16_t kMemRgnSrvrId      = 1u;
constexpr uint16_t kMemMapSrvrId      = 2u;
constexpr uint16_t kCbObjSrvrId       = 0x10u;

constexpr size_t   kMsgBufSize        = 131072u;
constexpr size_t   kListenerBufSize   = 65536u;
constexpr size_t   kGpfsBufSize       = 524288u; /* >= GPFILE_SERVICE_BUF_LEN (504 KB) */
constexpr size_t   kFsMaxDataLen      = 20000u;  /* TZ_CM_MAX_DATA_LEN from Qualcomm minkipc cmn.h */
constexpr uint32_t kNumListeners      = 4u;
constexpr uint32_t kMaxCallbacks      = 4096u;
constexpr uint32_t kMaxArgs           = 16u;
constexpr uint32_t kMaxDynSlots       = 4u;
constexpr uint16_t kDynObjIdBase      = 16u;
constexpr size_t   kMaxMbnSize        = 24u * 1024u * 1024u;

/* Isolated QTEE VFS (read-only Android persist seed + APFS-backed TA persistence) */
constexpr uint32_t kVfsMaxNodes       = 512u;
constexpr uint32_t kVfsMaxFds         = 32u;
constexpr size_t   kVfsPathMax        = 256u;
constexpr size_t   kVfsMaxFileSize    = 4u * 1024u * 1024u;
constexpr size_t   kVfsMaxTotalBytes  = 24u * 1024u * 1024u;
constexpr uint32_t kQteeVfsMagic      = 0x31534651u; /* 'QFS1' */
constexpr char     kQteeVfsStorePath[] = "/private/var/ngpu/fuxi-fp/qtee_vfs.bin";

constexpr uint32_t kLinuxORdWr        = 0x0002u;
constexpr uint32_t kLinuxOCreat       = 0x0040u;
constexpr uint32_t kLinuxOTrunc       = 0x0200u;
constexpr uint32_t kLinuxOAppend      = 0x0400u;

static inline uint32_t handleMakeLocal(uint16_t srvr, uint16_t objid) {
    return (uint32_t)((((0x8000u | (objid & 0x7fffu)) << 16) | (srvr & 0xffffu)));
}
static inline bool handleIsLocal(uint32_t h) { return (h & 0x80000000u) != 0; }
static inline uint16_t handleSrvr(uint32_t h) { return (uint16_t)(h & 0xffffu); }
static inline uint16_t handleObjId(uint32_t h) { return (uint16_t)((h >> 16) & 0x7fffu); }

static inline uint32_t countsPack(uint32_t bi, uint32_t bo, uint32_t oi, uint32_t oo) {
    return (bi & 0xfu) | ((bo & 0xfu) << 4) | ((oi & 0xfu) << 8) | ((oo & 0xfu) << 12);
}
static inline size_t align8(size_t x) { return (x + 7u) & ~7u; }

static inline uint32_t rdU32(const uint8_t *p) { uint32_t v; memcpy(&v, p, sizeof(v)); return v; }
static inline void wrU32(uint8_t *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
static inline void wrI32(uint8_t *p, int32_t v) { memcpy(p, &v, sizeof(v)); }
static inline void wrU64(uint8_t *p, uint64_t v) { memcpy(p, &v, sizeof(v)); }

/* ARM64 clean+invalidate D-cache to PoC without relying on unexported XNU symbols. */
static void flushDcachePoC(const void *addr, size_t len) {
    if (!addr || !len) return;
    uintptr_t start = reinterpret_cast<uintptr_t>(addr) & ~uintptr_t(63);
    uintptr_t end = reinterpret_cast<uintptr_t>(addr) + len;
    __asm__ volatile("dsb sy" ::: "memory");
    for (uintptr_t p = start; p < end; p += 64) {
        __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

struct QteeMsgHdr {
    uint32_t tzhandle;
    uint32_t op;
    uint32_t counts;
};

union QteeTzArg {
    struct {
        uint32_t offset;
        uint32_t size;
    } b;
    int32_t handle;
    uint64_t raw;
} __attribute__((packed, aligned(4)));

struct QteeCbReq {
    int32_t result;
    QteeMsgHdr hdr;
    QteeTzArg args[];
};

struct QteeMapInfo {
    uint64_t paddr;
    uint64_t len;
    uint32_t perms;
} __attribute__((packed));

struct QteeShm {
    IOBufferMemoryDescriptor *desc;
    uint8_t *va;
    uint64_t pa;
    size_t size;
    uint64_t bridge_handle;
    bool registered;
};

struct QteeBufArg {
    void *ptr;
    size_t size;
    size_t out_len;
    size_t raw_len;
};

struct QteeListener {
    uint32_t lid;
    const char *name;
    void (*dispatch)(uint8_t *buf, size_t len);
    QteeShm shm;
    uint32_t reg_obj;
    uint32_t cbo_handle;
    uint32_t mem_rgn_handle;
    uint32_t mem_map_handle;
    bool active;
};

struct QteeDynRegion {
    bool used;
    char fw_base[32];
    uint32_t arch_type;
    size_t image_len;
    QteeShm shm;
    uint32_t mem_rgn_handle;
    uint32_t mem_map_handle;
};

struct VfsNode {
    bool used;
    bool is_dir;
    bool persisted; /* true for TA-created/modified files persisted on APFS */
    uint64_t ino;
    char path[kVfsPathMax];
    uint8_t *data;
    size_t size;
    size_t cap;
};

struct VfsFd {
    bool used;
    uint32_t node_idx;
    uint32_t flags;
    size_t offset;
};

struct VfsDir {
    bool used;
    char prefix[kVfsPathMax];
    uint32_t cursor;
};

IOLock *gQteeLock = nullptr;
bool gInited = false;
bool gShmEnabled = false;
int32_t gShmMode = 0;
uint64_t gInvokeSmcId = kSmcInvoke;
int32_t gLastErr = 0;

QteeShm gInShm = {};
QteeShm gOutShm = {};
uint32_t gClientEnv = kObjNull;
uint32_t gCompatLoader = kObjNull;
QteeDynRegion gDynRegions[kMaxDynSlots] = {};

VfsNode gVfsNodes[kVfsMaxNodes] = {};
VfsFd gVfsFds[kVfsMaxFds] = {};
size_t gVfsTotalBytes = 0;
uint64_t gVfsNextIno = 100u;
int32_t gFsLastErrno = 0;
bool gVfsDirty = false;
bool gVfsApfsLoaded = false;
uint32_t gVfsPersistedCount = 0;
int32_t gVfsSyncRc = 0;

uint32_t gRpmbOps = 0, gFsOps = 0, gGpfsOps = 0, gTimeOps = 0;
int32_t gLastSmcSr = 0, gLastObjRes = 0;
uint32_t gLastCbSrvr = 0, gLastCbOp = 0;
uint32_t gRpmbSizeMult = 0;
uint32_t gRpmbRelWr = 1u;
bool gRpmbInited = false;
uint32_t gRpmbLastCmd = 0;
int32_t gRpmbInfoRc = 0;
uint32_t gRpmbSectors = 0;
int32_t gRpmbXferRc = 0;
uint32_t gVfsSeededCount = 0;
bool gVfsSeeded = false;
char gVfsLastMiss[96] = {};
char gVfsTrace[1400] = {};
size_t gVfsTracePos = 0;

static void vfsTraceAppend(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void vfsTraceAppend(const char *fmt, ...) {
    if (gVfsTracePos >= sizeof(gVfsTrace) - 4u) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(gVfsTrace + gVfsTracePos, sizeof(gVfsTrace) - gVfsTracePos, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t adv = (size_t)n;
        if (gVfsTracePos + adv >= sizeof(gVfsTrace)) gVfsTracePos = sizeof(gVfsTrace) - 1u;
        else gVfsTracePos += adv;
    }
}

static IOLock *getQteeLock() {
    IOLock *lk = __atomic_load_n(&gQteeLock, __ATOMIC_ACQUIRE);
    if (!lk) {
        IOLock *cand = IOLockAlloc();
        if (!cand) return nullptr;
        IOLock *exp = nullptr;
        if (__atomic_compare_exchange_n(&gQteeLock, &exp, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            lk = cand;
        } else {
            IOLockFree(cand);
            lk = exp;
        }
    }
    return lk;
}

/* ---- Low-level ARM SMCCC SMC64 transport (serialized with ShengScm) ---- */
static int64_t qteeSmc64(uint64_t smc_id, uint64_t arginfo,
                         uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                         uint64_t *r1_out, uint64_t *r2_out, uint64_t *r3_out) {
    uint64_t x0 = smc_id, x1 = arginfo, x2 = a0, x3 = a1, x4 = a2, x5 = a3, x6 = 0;
    unsigned busy_tries = 0;
    const bool yielding = sheng_scm_yielding(smc_id) != 0;

    for (unsigned tries = 0; tries < 2000u; ++tries) {
        if (yielding) sheng_scm_lock();
        register uint64_t rx0 __asm__("x0") = x0;
        register uint64_t rx1 __asm__("x1") = x1;
        register uint64_t rx2 __asm__("x2") = x2;
        register uint64_t rx3 __asm__("x3") = x3;
        register uint64_t rx4 __asm__("x4") = x4;
        register uint64_t rx5 __asm__("x5") = x5;
        register uint64_t rx6 __asm__("x6") = x6;
        register uint64_t rx7 __asm__("x7") = 0;

        __asm__ volatile("smc #0"
            : "+r"(rx0), "+r"(rx1), "+r"(rx2), "+r"(rx3), "+r"(rx4), "+r"(rx5), "+r"(rx6), "+r"(rx7)
            :
            : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
        if (yielding) sheng_scm_unlock();

        if (rx0 == 1ULL) {
            /* QCOM_SCM_INTERRUPTED: resume with session ID in x6 */
            x0 = 1ULL;
            x6 = rx6;
            IODelay(200);
            continue;
        }
        int64_t sr0 = (rx0 >> 32) == 0 ? (int64_t)(int32_t)rx0 : (int64_t)rx0;
        if (sr0 == 2 || sr0 == 3) {
            /* QCOM_SCM_WAITQ_SLEEP (2) / QCOM_SCM_WAITQ_WAKE (3) */
            IOSleep(1);
            x0 = 1ULL;
            x1 = 1ULL;
            x2 = rx2;
            x3 = x4 = x5 = x6 = 0;
            continue;
        }
        if ((sr0 == -12 || sr0 == -3145800) && busy_tries < 200u) {
            busy_tries++;
            x0 = smc_id; x1 = arginfo; x2 = a0; x3 = a1; x4 = a2; x5 = a3; x6 = 0;
            IOSleep(20);
            continue;
        }
        if (r1_out) *r1_out = rx1;
        if (r2_out) *r2_out = rx2;
        if (r3_out) *r3_out = rx3;
        return sr0;
    }
    return -ETIMEDOUT;
}

/* ---- ShmBridge management ---- */
static void qteeShmEnable() {
    uint64_t r1 = 0;
    int64_t sr = qteeSmc64(kSmcShmEnable, 0, 0, 0, 0, 0, &r1, nullptr, nullptr);
    int64_t st = (sr != 0) ? sr : (int64_t)(int32_t)r1;
    if (st == 0 || st == 15) {
        gShmEnabled = true;
    } else if (st == kShmNotSupported) {
        gShmEnabled = false;
    } else {
        gShmEnabled = true;
    }
    IOLog("[fuxi-qtee] shmbridge enable sr=%lld r1=%lld -> enabled=%u\n",
          (long long)sr, (long long)r1, gShmEnabled ? 1u : 0u);
}

static int qteeShmCreateTry(uint64_t pa, size_t size, int32_t mode, uint64_t *handle_out) {
    uint64_t a0, a1, a2, a3, r1 = 0, r2 = 0;
    if (mode == 1) {
        a0 = pa;
        a1 = pa | kPermRw;
        a2 = (uint64_t)size | (1ULL << 1) | ((uint64_t)kPermRw << 2);
        a3 = 0ULL;
    } else {
        a0 = pa | kPermRw;
        a1 = pa | kPermRw;
        a2 = (uint64_t)size | (1ULL << 9);
        a3 = kVmidHlos;
    }
    int64_t sr = qteeSmc64(kSmcShmCreate, 4ULL, a0, a1, a2, a3, &r1, &r2, nullptr);
    if (sr == 0 && (int32_t)r1 == 0) {
        *handle_out = r2;
        return 0;
    }
    IOLog("[fuxi-qtee] shmbridge create mode=%d pa=%#llx sz=%zu failed (sr=%lld r1=%lld)\n",
          mode, (unsigned long long)pa, size, (long long)sr, (long long)(int32_t)r1);
    return EIO;
}

struct PreallocShm {
    IOBufferMemoryDescriptor *desc;
    uint8_t *va;
    uint64_t pa;
    size_t   cap;
    bool     claimed;
};
constexpr size_t kPreallocSlots = 4u;
PreallocShm gPreallocPool[kPreallocSlots] = {};

static int qteeShmAlloc(QteeShm *shm, size_t size) {
    memset(shm, 0, sizeof(*shm));
    size_t allocSz = (size + 0x3fffu) & ~size_t(0x3fffu);

    IOBufferMemoryDescriptor *desc = nullptr;
    uint64_t pa = 0;
    uint8_t *va = nullptr;

    /* Prefer best-fit early-boot contiguous buffer for large (>=256 KiB) TA/ION buffers. */
    int bestIdx = -1;
    if (allocSz >= 256u * 1024u) {
        for (size_t i = 0; i < kPreallocSlots; ++i) {
            if (!gPreallocPool[i].claimed && gPreallocPool[i].desc && gPreallocPool[i].cap >= allocSz) {
                if (bestIdx < 0 || gPreallocPool[i].cap < gPreallocPool[bestIdx].cap) {
                    bestIdx = (int)i;
                }
            }
        }
    }
    if (bestIdx >= 0) {
        gPreallocPool[bestIdx].claimed = true;
        desc = gPreallocPool[bestIdx].desc;
        pa = gPreallocPool[bestIdx].pa;
        va = gPreallocPool[bestIdx].va;
        allocSz = gPreallocPool[bestIdx].cap;
    } else {
        desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task,
            (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous,
            allocSz,
            ~UINT64_C(4095));
        if (!desc) return ENOMEM;
        if (desc->prepare(kIODirectionInOut) != kIOReturnSuccess) {
            desc->release();
            return ENOMEM;
        }
        IOByteCount segLen = 0;
        pa = desc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
        va = static_cast<uint8_t *>(desc->getBytesNoCopy());
        if (!va || !pa || segLen < allocSz) {
            desc->complete(kIODirectionInOut);
            desc->release();
            return EFAULT;
        }
    }
    memset(va, 0, allocSz);
    flushDcachePoC(va, allocSz);
    shm->desc = desc;
    shm->va = va;
    shm->pa = pa;
    shm->size = allocSz;

    if (gShmEnabled) {
        int e = EIO;
        if (gShmMode != 0) {
            e = qteeShmCreateTry(pa, allocSz, gShmMode, &shm->bridge_handle);
        } else if (qteeShmCreateTry(pa, allocSz, 1, &shm->bridge_handle) == 0) {
            gShmMode = 1;
            e = 0;
        } else if (qteeShmCreateTry(pa, allocSz, 2, &shm->bridge_handle) == 0) {
            gShmMode = 2;
            e = 0;
        }
        if (e == 0) {
            shm->registered = true;
        } else {
            gShmEnabled = false;
        }
    }
    return 0;
}

static void qteeShmFree(QteeShm *shm) {
    if (!shm || !shm->desc) return;
    for (size_t i = 0; i < kPreallocSlots; ++i) {
        if (gPreallocPool[i].desc == shm->desc) {
            gPreallocPool[i].claimed = false;
            memset(shm, 0, sizeof(*shm));
            return;
        }
    }
    shm->desc->complete(kIODirectionInOut);
    shm->desc->release();
    memset(shm, 0, sizeof(*shm));
}

/* ---- Isolated QTEE VFS (FS 0x0a + GPFS 0x7000) ---- */
static void vfsNormPath(const char *raw, char *out, size_t out_cap) {
    char tmp[kVfsPathMax];
    const char *p = raw ? raw : "";
    if (strncmp(p, "/mnt/vendor/persist", 19) == 0 && (p[19] == '/' || p[19] == '\0')) {
        snprintf(tmp, sizeof(tmp), "/persist%s", p + 19);
    } else if (strncmp(p, "/vendor/persist", 15) == 0 && (p[15] == '/' || p[15] == '\0')) {
        snprintf(tmp, sizeof(tmp), "/persist%s", p + 15);
    } else if (p[0] != '/') {
        snprintf(tmp, sizeof(tmp), "/persist/%s", p);
    } else {
        strlcpy(tmp, p, sizeof(tmp));
    }
    size_t n = 0;
    for (size_t i = 0; tmp[i] != '\0' && n + 1 < out_cap; ++i) {
        if (tmp[i] == '/' && n > 0 && out[n - 1] == '/') continue;
        out[n++] = tmp[i];
    }
    while (n > 1 && out[n - 1] == '/') --n;
    out[n] = '\0';
}

static int vfsFind(const char *norm) {
    for (uint32_t i = 0; i < kVfsMaxNodes; ++i) {
        if (gVfsNodes[i].used && strcmp(gVfsNodes[i].path, norm) == 0) return (int)i;
    }
    return -1;
}

static int vfsAllocNode(const char *norm, bool is_dir) {
    for (uint32_t i = 0; i < kVfsMaxNodes; ++i) {
        if (!gVfsNodes[i].used) {
            memset(&gVfsNodes[i], 0, sizeof(gVfsNodes[i]));
            gVfsNodes[i].used = true;
            gVfsNodes[i].is_dir = is_dir;
            gVfsNodes[i].ino = gVfsNextIno++;
            strlcpy(gVfsNodes[i].path, norm, sizeof(gVfsNodes[i].path));
            return (int)i;
        }
    }
    return -1;
}

static int vfsEnsureDir(const char *norm) {
    char cur[kVfsPathMax];
    size_t len = strlen(norm);
    if (len == 0 || len >= sizeof(cur)) return -1;
    strlcpy(cur, norm, sizeof(cur));
    for (size_t i = 1; i <= len; ++i) {
        if (cur[i] != '/' && cur[i] != '\0') continue;
        char saved = cur[i];
        cur[i] = '\0';
        int idx = vfsFind(cur);
        if (idx < 0) {
            idx = vfsAllocNode(cur, true);
            if (idx < 0) return -1;
        }
        cur[i] = saved;
    }
    return vfsFind(norm);
}

/* ---- Read-only ext4 walker for UFS persist (NEVER writes Android persist) ---- */
struct PersistPart {
    bool valid;
    uint32_t lun;
    uint64_t first;
    uint64_t blocks;
} gPersistPart = {};

static int persistPartRead(uint64_t byteOff, void *dst, size_t len) {
    if (!gPersistPart.valid || !dst || len == 0 || !&native_ufs_part_read) return -1;
    uint8_t *out = static_cast<uint8_t *>(dst);
    uint8_t blk[4096];
    size_t done = 0;
    while (done < len) {
        uint64_t pos = byteOff + done;
        uint64_t lba = pos / 4096ULL;
        size_t offInBlk = (size_t)(pos % 4096ULL);
        if (lba >= gPersistPart.blocks) return -1;
        if (native_ufs_part_read(gPersistPart.lun, gPersistPart.first + lba, 1u, blk) == 0) return -1;
        size_t take = 4096u - offInBlk;
        if (take > len - done) take = len - done;
        memcpy(out + done, blk + offInBlk, take);
        done += take;
    }
    return 0;
}

static inline uint16_t rdU16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

struct Ext4Sb {
    uint32_t block_size;
    uint32_t inodes_per_grp;
    uint32_t inodes_count;
    uint16_t inode_size;
    uint16_t desc_size;
};

static int ext4ReadInode(const Ext4Sb *sb, uint32_t ino, uint8_t *inodeBuf, size_t cap) {
    if (ino == 0 || ino > sb->inodes_count || cap < 128u) return -1;
    uint32_t grp = (ino - 1u) / sb->inodes_per_grp;
    uint32_t idx = (ino - 1u) % sb->inodes_per_grp;
    uint64_t descOff = (sb->block_size == 1024u ? 2048ULL : (uint64_t)sb->block_size) + (uint64_t)grp * sb->desc_size;
    uint8_t desc[64] = {};
    size_t dsz = sb->desc_size < sizeof(desc) ? sb->desc_size : sizeof(desc);
    if (persistPartRead(descOff, desc, dsz) != 0) return -1;
    uint64_t itabBlk = rdU32(desc + 8);
    if (sb->desc_size >= 64u) itabBlk |= (uint64_t)rdU32(desc + 40) << 32;
    if (itabBlk == 0) return -1;
    uint64_t inodeOff = itabBlk * sb->block_size + (uint64_t)idx * sb->inode_size;
    size_t isz = sb->inode_size < cap ? sb->inode_size : cap;
    return persistPartRead(inodeOff, inodeBuf, isz);
}

static int ext4WalkExtents(const Ext4Sb *sb, const uint8_t *hdr, int depthGuard, uint8_t *dst, size_t fileSize) {
    if (rdU16(hdr) != 0xf30au || depthGuard > 4) return -1;
    uint16_t entries = rdU16(hdr + 2);
    uint16_t depth = rdU16(hdr + 6);
    if (depth == 0) {
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t *ex = hdr + 12u + (size_t)i * 12u;
            uint32_t eeBlk = rdU32(ex);
            uint16_t eeLen = rdU16(ex + 4);
            uint64_t pblk = (uint64_t)rdU32(ex + 8) | ((uint64_t)rdU16(ex + 6) << 32);
            bool unwritten = (eeLen > 32768u);
            uint32_t nblks = unwritten ? (eeLen - 32768u) : eeLen;
            for (uint32_t b = 0; b < nblks; ++b) {
                size_t foff = (size_t)(eeBlk + b) * sb->block_size;
                if (foff >= fileSize) break;
                size_t take = sb->block_size < (fileSize - foff) ? sb->block_size : (fileSize - foff);
                if (unwritten) memset(dst + foff, 0, take);
                else if (persistPartRead((pblk + b) * sb->block_size, dst + foff, take) != 0) return -1;
            }
        }
        return 0;
    }
    uint8_t *blk = static_cast<uint8_t *>(IOMallocData(sb->block_size));
    if (!blk) return -1;
    int rc = 0;
    for (uint16_t i = 0; i < entries && rc == 0; ++i) {
        const uint8_t *ix = hdr + 12u + (size_t)i * 12u;
        uint64_t leafBlk = (uint64_t)rdU32(ix + 4) | ((uint64_t)rdU16(ix + 8) << 32);
        if (leafBlk == 0 || persistPartRead(leafBlk * sb->block_size, blk, sb->block_size) != 0) { rc = -1; break; }
        rc = ext4WalkExtents(sb, blk, depthGuard + 1, dst, fileSize);
    }
    IOFreeData(blk, sb->block_size);
    return rc;
}

static uint8_t *ext4ReadFile(const Ext4Sb *sb, const uint8_t *inode, size_t *sizeOut) {
    uint64_t sz = (uint64_t)rdU32(inode + 4);
    uint16_t mode = rdU16(inode);
    uint32_t flags = rdU32(inode + 32);
    if ((mode & 0xf000u) == 0x8000u) sz |= (uint64_t)rdU32(inode + 108) << 32;
    if (sz == 0 || sz > kVfsMaxFileSize) { *sizeOut = 0; return nullptr; }
    uint8_t *buf = static_cast<uint8_t *>(IOMallocData((size_t)sz));
    if (!buf) { *sizeOut = 0; return nullptr; }
    memset(buf, 0, (size_t)sz);
    *sizeOut = (size_t)sz;
    if (flags & 0x80000u) {
        if (ext4WalkExtents(sb, inode + 40, 0, buf, (size_t)sz) != 0) { IOFreeData(buf, (size_t)sz); *sizeOut = 0; return nullptr; }
        return buf;
    }
    for (uint32_t i = 0; i < 12u; ++i) {
        uint32_t pblk = rdU32(inode + 40 + i * 4u);
        size_t foff = (size_t)i * sb->block_size;
        if (foff >= sz) break;
        if (pblk == 0) continue;
        size_t take = sb->block_size < ((size_t)sz - foff) ? sb->block_size : ((size_t)sz - foff);
        if (persistPartRead((uint64_t)pblk * sb->block_size, buf + foff, take) != 0) { IOFreeData(buf, (size_t)sz); *sizeOut = 0; return nullptr; }
    }
    return buf;
}

static uint32_t ext4LookupChild(const Ext4Sb *sb, uint32_t dirIno, const char *name) {
    uint8_t inode[256] = {};
    if (ext4ReadInode(sb, dirIno, inode, sizeof(inode)) != 0) return 0;
    size_t dirSz = 0;
    uint8_t *dirData = ext4ReadFile(sb, inode, &dirSz);
    if (!dirData || dirSz == 0) return 0;
    size_t nlen = strlen(name);
    uint32_t found = 0;
    for (size_t off = 0; off + 8u <= dirSz;) {
        uint32_t ino = rdU32(dirData + off);
        uint16_t recLen = rdU16(dirData + off + 4);
        uint8_t elen = dirData[off + 6];
        if (recLen < 8u || off + recLen > dirSz) break;
        if (ino != 0 && elen == nlen && memcmp(dirData + off + 8, name, nlen) == 0) { found = ino; break; }
        off += recLen;
    }
    IOFreeData(dirData, dirSz);
    return found;
}

static void ext4ImportDir(const Ext4Sb *sb, uint32_t dirIno, const char *vfsDir, int depth, uint32_t *imported) {
    if (depth > 4) return;
    (void)vfsEnsureDir(vfsDir);
    uint8_t inode[256] = {};
    if (ext4ReadInode(sb, dirIno, inode, sizeof(inode)) != 0) return;
    size_t dirSz = 0;
    uint8_t *dirData = ext4ReadFile(sb, inode, &dirSz);
    if (!dirData || dirSz == 0) return;
    for (size_t off = 0; off + 8u <= dirSz;) {
        uint32_t ino = rdU32(dirData + off);
        uint16_t recLen = rdU16(dirData + off + 4);
        uint8_t elen = dirData[off + 6];
        if (recLen < 8u || off + recLen > dirSz) break;
        if (ino != 0 && elen > 0 && elen < 128u && off + 8u + elen <= dirSz) {
            char name[128];
            memcpy(name, dirData + off + 8, elen);
            name[elen] = '\0';
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
                char childPath[kVfsPathMax];
                snprintf(childPath, sizeof(childPath), "%s/%s", vfsDir, name);
                uint8_t cinode[256] = {};
                if (ext4ReadInode(sb, ino, cinode, sizeof(cinode)) == 0) {
                    uint16_t mode = rdU16(cinode) & 0xf000u;
                    if (mode == 0x4000u) {
                        ext4ImportDir(sb, ino, childPath, depth + 1, imported);
                    } else if (mode == 0x8000u) {
                        size_t fsz = 0;
                        uint8_t *fdata = ext4ReadFile(sb, cinode, &fsz);
                        if (fdata && fsz > 0 && gVfsTotalBytes + fsz <= kVfsMaxTotalBytes) {
                            int idx = vfsAllocNode(childPath, false);
                            if (idx >= 0) {
                                gVfsNodes[idx].data = fdata;
                                gVfsNodes[idx].size = fsz;
                                gVfsNodes[idx].cap = fsz;
                                gVfsTotalBytes += fsz;
                                (*imported)++;
                                if (*imported <= 12u || strncmp(childPath, "/persist/goodix", 15) == 0) {
                                    vfsTraceAppend("S:%s(%zu)\n", childPath, fsz);
                                }
                                fdata = nullptr;
                            }
                        }
                        if (fdata) IOFreeData(fdata, fsz);
                    }
                }
            }
        }
        off += recLen;
    }
    IOFreeData(dirData, dirSz);
}

static void vfsSeedFromPersistLocked() {
    if (gVfsSeeded) return;
    gVfsSeeded = true;
    (void)vfsEnsureDir("/persist/data/pfm/licenses");
    (void)vfsEnsureDir("/persist/secnvm");
    (void)vfsEnsureDir("/persist/goodix");
    (void)vfsEnsureDir("/persist/fingerprint");
    (void)vfsEnsureDir("/persist/fuxi-fp");
    if (!&native_ufs_part_find || !&native_ufs_part_read) return;
    if (native_ufs_part_find("persist", &gPersistPart.lun, &gPersistPart.first, &gPersistPart.blocks) == 0) return;
    gPersistPart.valid = true;
    uint8_t sbBuf[2048] = {};
    if (persistPartRead(0, sbBuf, sizeof(sbBuf)) != 0) return;
    const uint8_t *s = sbBuf + 1024;
    uint16_t magic = rdU16(s + 0x38);
    uint32_t logBs = rdU32(s + 0x18);
    uint32_t incompat = rdU32(s + 0x60);
    Ext4Sb sb = {};
    sb.block_size = (logBs <= 4u) ? (1024u << logBs) : 0u;
    sb.inodes_count = rdU32(s + 0x00);
    sb.inodes_per_grp = rdU32(s + 0x28);
    sb.inode_size = rdU16(s + 0x58);
    sb.desc_size = (incompat & 0x80u) ? rdU16(s + 0xfe) : 32u;
    if (magic != 0xef53u || sb.block_size < 1024u || sb.inodes_per_grp == 0 || sb.inode_size < 128u || sb.inode_size > 1024u) return;
    static const char *kDirs[] = { "goodix", "fingerprint", "qti_fp", "secnvm", "data" };
    for (size_t i = 0; i < sizeof(kDirs) / sizeof(kDirs[0]); ++i) {
        uint32_t ino = ext4LookupChild(&sb, 2u, kDirs[i]);
        if (ino != 0) {
            char vdir[64];
            snprintf(vdir, sizeof(vdir), "/persist/%s", kDirs[i]);
            ext4ImportDir(&sb, ino, vdir, 0, &gVfsSeededCount);
        }
    }
    IOLog("[fuxi-qtee] seeded VFS read-only from persist ext4: %u files (%zu B)\n", gVfsSeededCount, gVfsTotalBytes);
}

struct QteeVfsHdr {
    uint32_t magic;
    uint32_t count;
    uint32_t payload_bytes;
    uint32_t crc;
} __attribute__((packed));

struct QteeVfsRecHdr {
    uint16_t path_len;
    uint16_t reserved;
    uint32_t data_len;
} __attribute__((packed));

static int qteeApfsReadAll(const char *path, uint8_t **outBuf, size_t *outLen) {
    *outBuf = nullptr;
    *outLen = 0;
    vfs_context_t ctx = vfs_context_kernel();
    vnode_t vp = NULLVP;
    int err = vnode_open(path, FREAD | O_NONBLOCK, 0, VNODE_LOOKUP_NOFOLLOW_ANY, &vp, ctx);
    if (err != 0) return err;
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_data_size);
    err = vnode_getattr(vp, &va, ctx);
    size_t sz = (err == 0 && VATTR_IS_SUPPORTED(&va, va_data_size)) ? (size_t)va.va_data_size : 0;
    if (err == 0 && (sz < sizeof(QteeVfsHdr) || sz > kVfsMaxTotalBytes)) err = EINVAL;
    uint8_t *buf = nullptr;
    if (err == 0) {
        buf = static_cast<uint8_t *>(IOMallocData(sz));
        if (!buf) err = ENOMEM;
    }
    if (err == 0) {
        int resid = 0;
        err = vn_rdwr(UIO_READ, vp, reinterpret_cast<caddr_t>(buf), (int)sz, 0,
                      UIO_SYSSPACE, 0, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
        if (err == 0 && resid != 0) err = EIO;
    }
    (void)vnode_close(vp, FREAD, ctx);
    if (err != 0) {
        if (buf) IOFreeData(buf, sz);
        return err;
    }
    *outBuf = buf;
    *outLen = sz;
    return 0;
}

static int qteeApfsWriteAll(const char *path, const void *buf, size_t len) {
    vfs_context_t ctx = vfs_context_kernel();
    vnode_t vp = NULLVP;
    int err = vnode_open(path, FWRITE | O_NONBLOCK | O_CREAT | O_TRUNC, 0600,
                         VNODE_LOOKUP_NOFOLLOW_ANY, &vp, ctx);
    if (err != 0) return err;
    int resid = 0;
    err = vn_rdwr(UIO_WRITE, vp, reinterpret_cast<caddr_t>(const_cast<void *>(buf)), (int)len, 0,
                  UIO_SYSSPACE, IO_SYNC | IO_UNIT, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
    if (err == 0 && resid != 0) err = EIO;
    if (err == 0) {
        struct vnode_attr va;
        VATTR_INIT(&va);
        VATTR_SET(&va, va_data_size, (uint64_t)len);
        (void)vnode_setattr(vp, &va, ctx);
        err = VNOP_FSYNC(vp, MNT_WAIT, ctx);
    }
    int cerr = vnode_close(vp, FWRITE, ctx);
    return err != 0 ? err : cerr;
}

static void vfsLoadFromApfsLocked() {
    if (gVfsApfsLoaded) return;
    gVfsApfsLoaded = true;
    uint8_t *raw = nullptr;
    size_t rawLen = 0;
    if (qteeApfsReadAll(kQteeVfsStorePath, &raw, &rawLen) != 0) return;
    QteeVfsHdr hdr = {};
    memcpy(&hdr, raw, sizeof(hdr));
    if (hdr.magic != kQteeVfsMagic || hdr.count > kVfsMaxNodes ||
        sizeof(hdr) + (size_t)hdr.payload_bytes > rawLen) {
        IOFreeData(raw, rawLen);
        return;
    }
    const size_t validEnd = sizeof(hdr) + (size_t)hdr.payload_bytes;
    uint32_t c = crc32(0u, raw, offsetof(QteeVfsHdr, crc));
    if (hdr.payload_bytes > 0) c = crc32(c, raw + sizeof(hdr), hdr.payload_bytes);
    if (c != hdr.crc) {
        IOLog("[fuxi-qtee] qtee_vfs.bin CRC mismatch, ignoring\n");
        IOFreeData(raw, rawLen);
        return;
    }
    size_t off = sizeof(hdr);
    uint32_t loaded = 0;
    for (uint32_t i = 0; i < hdr.count; ++i) {
        if (off + sizeof(QteeVfsRecHdr) > validEnd) break;
        QteeVfsRecHdr rh = {};
        memcpy(&rh, raw + off, sizeof(rh));
        off += sizeof(rh);
        if (rh.path_len == 0 || rh.path_len >= kVfsPathMax || rh.data_len > kVfsMaxFileSize ||
            off + rh.path_len + rh.data_len > validEnd) break;
        char path[kVfsPathMax];
        memcpy(path, raw + off, rh.path_len);
        path[rh.path_len] = '\0';
        off += rh.path_len;
        const uint8_t *fdata = raw + off;
        off += rh.data_len;

        char norm[kVfsPathMax];
        vfsNormPath(path, norm, sizeof(norm));
        char parent[kVfsPathMax];
        strlcpy(parent, norm, sizeof(parent));
        char *sl = strrchr(parent, '/');
        if (sl && sl != parent) { *sl = '\0'; (void)vfsEnsureDir(parent); }

        int idx = vfsFind(norm);
        if (idx < 0) idx = vfsAllocNode(norm, false);
        if (idx < 0) break;
        VfsNode &nd = gVfsNodes[idx];
        if (nd.data) {
            gVfsTotalBytes -= nd.cap;
            IOFreeData(nd.data, nd.cap);
            nd.data = nullptr; nd.size = 0; nd.cap = 0;
        }
        if (rh.data_len > 0) {
            if (gVfsTotalBytes + rh.data_len > kVfsMaxTotalBytes) break;
            uint8_t *copy = static_cast<uint8_t *>(IOMallocData(rh.data_len));
            if (!copy) break;
            memcpy(copy, fdata, rh.data_len);
            nd.data = copy;
            nd.size = rh.data_len;
            nd.cap = rh.data_len;
            gVfsTotalBytes += rh.data_len;
        }
        nd.is_dir = false;
        nd.persisted = true;
        loaded++;
    }
    gVfsPersistedCount = loaded;
    IOLog("[fuxi-qtee] loaded %u persisted VFS files (%u B) from APFS\n", loaded, hdr.payload_bytes);
    IOFreeData(raw, rawLen);
}

static void vfsSaveToApfsLocked() {
    if (!gVfsDirty) return;
    uint32_t count = 0;
    size_t payloadBytes = 0;
    for (uint32_t i = 0; i < kVfsMaxNodes; ++i) {
        const VfsNode &nd = gVfsNodes[i];
        if (!nd.used || nd.is_dir || !nd.persisted) continue;
        size_t plen = strlen(nd.path);
        if (plen == 0 || plen >= kVfsPathMax) continue;
        count++;
        payloadBytes += sizeof(QteeVfsRecHdr) + plen + nd.size;
    }
    size_t totalLen = sizeof(QteeVfsHdr) + payloadBytes;
    uint8_t *out = static_cast<uint8_t *>(IOMallocData(totalLen));
    if (!out) { gVfsSyncRc = -ENOMEM; return; }
    QteeVfsHdr hdr = {};
    hdr.magic = kQteeVfsMagic;
    hdr.count = count;
    hdr.payload_bytes = (uint32_t)payloadBytes;
    size_t off = sizeof(hdr);
    for (uint32_t i = 0; i < kVfsMaxNodes; ++i) {
        const VfsNode &nd = gVfsNodes[i];
        if (!nd.used || nd.is_dir || !nd.persisted) continue;
        size_t plen = strlen(nd.path);
        if (plen == 0 || plen >= kVfsPathMax) continue;
        QteeVfsRecHdr rh = {};
        rh.path_len = (uint16_t)plen;
        rh.data_len = (uint32_t)nd.size;
        memcpy(out + off, &rh, sizeof(rh)); off += sizeof(rh);
        memcpy(out + off, nd.path, plen); off += plen;
        if (nd.size > 0 && nd.data) { memcpy(out + off, nd.data, nd.size); off += nd.size; }
    }
    memcpy(out, &hdr, sizeof(hdr));
    uint32_t c = crc32(0u, out, offsetof(QteeVfsHdr, crc));
    if (payloadBytes > 0) c = crc32(c, out + sizeof(hdr), payloadBytes);
    hdr.crc = c;
    memcpy(out, &hdr, sizeof(hdr));

    int err = qteeApfsWriteAll(kQteeVfsStorePath, out, totalLen);
    IOFreeData(out, totalLen);
    gVfsSyncRc = err;
    if (err == 0) {
        gVfsDirty = false;
        gVfsPersistedCount = count;
    } else {
        IOLog("[fuxi-qtee] vfsSaveToApfs failed err=%d (count=%u bytes=%zu)\n", err, count, totalLen);
    }
}

static int vfsCreateOrOpen(const char *raw_path, uint32_t flags) {
    char norm[kVfsPathMax];
    vfsNormPath(raw_path, norm, sizeof(norm));
    int idx = vfsFind(norm);
    if (idx < 0) {
        if (!(flags & kLinuxOCreat)) {
            strlcpy(gVfsLastMiss, norm, sizeof(gVfsLastMiss));
            gFsLastErrno = ENOENT;
            return -1;
        }
        /* Ensure parent directory exists */
        char parent[kVfsPathMax];
        strlcpy(parent, norm, sizeof(parent));
        char *sl = strrchr(parent, '/');
        if (sl && sl != parent) {
            *sl = '\0';
            vfsEnsureDir(parent);
        }
        idx = vfsAllocNode(norm, false);
        if (idx < 0) { gFsLastErrno = ENOSPC; return -1; }
        gVfsNodes[idx].persisted = true;
        gVfsDirty = true;
    } else if (flags & kLinuxOTrunc) {
        gVfsNodes[idx].size = 0;
        gVfsNodes[idx].persisted = true;
        gVfsDirty = true;
    }
    for (uint32_t i = 0; i < kVfsMaxFds; ++i) {
        if (!gVfsFds[i].used) {
            gVfsFds[i].used = true;
            gVfsFds[i].node_idx = (uint32_t)idx;
            gVfsFds[i].flags = flags;
            gVfsFds[i].offset = (flags & kLinuxOAppend) ? gVfsNodes[idx].size : 0;
            gFsLastErrno = 0;
            return (int)(i + 10);
        }
    }
    gFsLastErrno = EMFILE;
    return -1;
}

static int vfsWriteFd(int fd, const uint8_t *src, size_t len) {
    if (fd < 10 || fd >= (int)(10 + kVfsMaxFds)) { gFsLastErrno = EBADF; return -1; }
    VfsFd &f = gVfsFds[fd - 10];
    if (!f.used) { gFsLastErrno = EBADF; return -1; }
    VfsNode &nd = gVfsNodes[f.node_idx];
    if (f.offset + len > kVfsMaxFileSize) { gFsLastErrno = EFBIG; return -1; }
    if (f.offset + len > nd.cap) {
        size_t newCap = (f.offset + len + 4095u) & ~size_t(4095u);
        if (gVfsTotalBytes + (newCap - nd.cap) > kVfsMaxTotalBytes) { gFsLastErrno = ENOSPC; return -1; }
        uint8_t *nb = static_cast<uint8_t *>(IOMallocData(newCap));
        if (!nb) { gFsLastErrno = ENOMEM; return -1; }
        if (nd.data) {
            if (nd.size) memcpy(nb, nd.data, nd.size);
            IOFreeData(nd.data, nd.cap);
        }
        gVfsTotalBytes += (newCap - nd.cap);
        nd.data = nb;
        nd.cap = newCap;
    }
    if (len) memcpy(nd.data + f.offset, src, len);
    f.offset += len;
    if (f.offset > nd.size) nd.size = f.offset;
    nd.persisted = true;
    gVfsDirty = true;
    gFsLastErrno = 0;
    return (int)len;
}

static int vfsReadFd(int fd, uint8_t *dst, size_t len) {
    if (fd < 10 || fd >= (int)(10 + kVfsMaxFds)) { gFsLastErrno = EBADF; return -1; }
    VfsFd &f = gVfsFds[fd - 10];
    if (!f.used) { gFsLastErrno = EBADF; return -1; }
    VfsNode &nd = gVfsNodes[f.node_idx];
    if (f.offset >= nd.size) return 0;
    size_t avail = nd.size - f.offset;
    size_t take = (len < avail) ? len : avail;
    if (take && nd.data) memcpy(dst, nd.data + f.offset, take);
    f.offset += take;
    gFsLastErrno = 0;
    return (int)take;
}

static void vfsCloseFd(int fd) {
    if (fd >= 10 && fd < (int)(10 + kVfsMaxFds)) gVfsFds[fd - 10].used = false;
}

static void vfsUnlink(const char *raw_path) {
    char norm[kVfsPathMax];
    vfsNormPath(raw_path, norm, sizeof(norm));
    int idx = vfsFind(norm);
    if (idx < 0) return;
    if (gVfsNodes[idx].persisted) gVfsDirty = true;
    if (gVfsNodes[idx].data) {
        gVfsTotalBytes -= gVfsNodes[idx].cap;
        IOFreeData(gVfsNodes[idx].data, gVfsNodes[idx].cap);
    }
    memset(&gVfsNodes[idx], 0, sizeof(gVfsNodes[idx]));
}

/* ---- Listener 0x0a: FSStorage (Qualcomm libfsservice fs_msg.h, 0x201..0x21c) ---- */
static void fillTzStat(uint8_t *stBuf, const VfsNode &nd) {
    memset(stBuf, 0, 96u);
    wrU32(stBuf + 12u, (uint32_t)nd.ino);
    wrU32(stBuf + 16u, nd.is_dir ? 0040755u : 0100644u);
    wrU32(stBuf + 20u, 1u);
    wrU64(stBuf + 44u, (uint64_t)nd.size);
    wrU32(stBuf + 52u, 4096u);
    wrU64(stBuf + 56u, (uint64_t)((nd.size + 511u) / 512u));
    wrU64(stBuf + 88u, nd.ino);
}

static void listenerDispatchFs(uint8_t *buf, size_t buf_len) {
    if (buf_len < 64u) return;
    gFsOps++;
    uint32_t cmd = rdU32(buf);
    if (gFsOps <= 48u) {
        char p4[48] = {};
        if (buf[4] >= 0x20 && buf[4] <= 0x7e) {
            size_t k = 0;
            while (k + 1 < sizeof(p4) && buf[4 + k] >= 0x20 && buf[4 + k] <= 0x7e) { p4[k] = (char)buf[4 + k]; k++; }
        }
        vfsTraceAppend("F:%#x(%#x,%s)\n", cmd, rdU32(buf + 4), p4);
    }
    switch (cmd) {
    case 0x202u: { /* TZ_FS_MSG_CMD_FILE_OPEN: path[256] at +4, flags at +260 -> rsp: cmd, ret */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        uint32_t flags = rdU32(buf + 260);
        int fd = vfsCreateOrOpen(path, flags);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, fd);
        return;
    }
    case 0x203u: { /* TZ_FS_MSG_CMD_FILE_OPENAT */
        char path[kVfsPathMax];
        memcpy(path, buf + 8, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        uint32_t flags = rdU32(buf + 264);
        int fd = vfsCreateOrOpen(path, flags);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, fd);
        return;
    }
    case 0x204u: { /* TZ_FS_MSG_CMD_FILE_UNLINKAT */
        char path[kVfsPathMax];
        memcpy(path, buf + 8, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        vfsUnlink(path);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, 0);
        return;
    }
    case 0x206u: { /* TZ_FS_MSG_CMD_FILE_CREAT */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        int fd = vfsCreateOrOpen(path, kLinuxORdWr | kLinuxOCreat | kLinuxOTrunc);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, fd);
        return;
    }
    case 0x207u: { /* TZ_FS_MSG_CMD_FILE_READ: fd +4, count +8 -> rsp: cmd +0, buf[20000] +4, ret +20004 */
        int fd = (int)rdU32(buf + 4);
        uint32_t cnt = rdU32(buf + 8);
        if (cnt > kFsMaxDataLen) cnt = (uint32_t)kFsMaxDataLen;
        if (4u + kFsMaxDataLen + 4u > buf_len) {
            wrU32(buf + 0, cmd);
            return;
        }
        int r = vfsReadFd(fd, buf + 4, cnt);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4u + kFsMaxDataLen, r);
        return;
    }
    case 0x208u: { /* TZ_FS_MSG_CMD_FILE_WRITE: fd +4, buf[20000] +8, count +20008 -> rsp: cmd +0, ret +4 */
        int fd = (int)rdU32(buf + 4);
        uint32_t cnt = (8u + kFsMaxDataLen + 4u <= buf_len) ? rdU32(buf + 8u + kFsMaxDataLen) : 0u;
        if (cnt > kFsMaxDataLen) cnt = (uint32_t)kFsMaxDataLen;
        int r = vfsWriteFd(fd, buf + 8, cnt);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, r);
        return;
    }
    case 0x209u: { /* TZ_FS_MSG_CMD_FILE_CLOSE */
        vfsCloseFd((int)rdU32(buf + 4));
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, 0);
        return;
    }
    case 0x20au: { /* TZ_FS_MSG_CMD_FILE_LSEEK: fd +4, off +8, whence +12 */
        int fd = (int)rdU32(buf + 4);
        int32_t off = (int32_t)rdU32(buf + 8);
        int32_t whence = (int32_t)rdU32(buf + 12);
        int32_t res = -1;
        if (fd >= 10 && fd < (int)(10 + kVfsMaxFds) && gVfsFds[fd - 10].used) {
            VfsFd &f = gVfsFds[fd - 10];
            int64_t base = (whence == 0) ? 0 : (whence == 1 ? (int64_t)f.offset : (int64_t)gVfsNodes[f.node_idx].size);
            int64_t next = base + off;
            if (next >= 0 && next <= (int64_t)kVfsMaxFileSize) {
                f.offset = (size_t)next;
                res = (int32_t)next;
            }
        }
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, res);
        return;
    }
    case 0x20cu:   /* TZ_FS_MSG_CMD_FILE_UNLINK */
    case 0x20du:   /* TZ_FS_MSG_CMD_FILE_RMDIR */
    case 0x213u: { /* TZ_FS_MSG_CMD_FILE_REMOVE */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        vfsUnlink(path);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, 0);
        return;
    }
    case 0x20eu: { /* TZ_FS_MSG_CMD_FILE_FSTAT: fd +4 -> rsp: cmd +0, tz_stat(96) +4, ret +100 */
        int fd = (int)rdU32(buf + 4);
        wrU32(buf + 0, cmd);
        if (fd >= 10 && fd < (int)(10 + kVfsMaxFds) && gVfsFds[fd - 10].used) {
            fillTzStat(buf + 4, gVfsNodes[gVfsFds[fd - 10].node_idx]);
            wrI32(buf + 100, 0);
        } else {
            memset(buf + 4, 0, 96u);
            wrI32(buf + 100, -1);
        }
        return;
    }
    case 0x20fu: { /* TZ_FS_MSG_CMD_FILE_LSTAT: path[256] +4 -> rsp: cmd +0, tz_stat(96) +4, ret +100 */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        char norm[kVfsPathMax];
        vfsNormPath(path, norm, sizeof(norm));
        int idx = vfsFind(norm);
        wrU32(buf + 0, cmd);
        if (idx >= 0) {
            fillTzStat(buf + 4, gVfsNodes[idx]);
            wrI32(buf + 100, 0);
        } else {
            memset(buf + 4, 0, 96u);
            wrI32(buf + 100, -1);
        }
        return;
    }
    case 0x210u: { /* TZ_FS_MSG_CMD_FILE_MKDIR */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        char norm[kVfsPathMax];
        vfsNormPath(path, norm, sizeof(norm));
        int ok = vfsEnsureDir(norm) >= 0 ? 0 : -1;
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, ok);
        return;
    }
    case 0x211u: { /* TZ_FS_MSG_CMD_FILE_TESTDIR */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        char norm[kVfsPathMax];
        vfsNormPath(path, norm, sizeof(norm));
        int idx = vfsFind(norm);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, (idx >= 0 && gVfsNodes[idx].is_dir) ? 0 : -1);
        return;
    }
    case 0x217u: { /* TZ_FS_MSG_CMD_FILE_RENAME: from[256] +4, to[256] +260 */
        char from[kVfsPathMax], to[kVfsPathMax], nf[kVfsPathMax], nt[kVfsPathMax];
        memcpy(from, buf + 4, kVfsPathMax - 1); from[kVfsPathMax - 1] = '\0';
        memcpy(to, buf + 260, kVfsPathMax - 1); to[kVfsPathMax - 1] = '\0';
        vfsNormPath(from, nf, sizeof(nf));
        vfsNormPath(to, nt, sizeof(nt));
        int idx = vfsFind(nf);
        wrU32(buf + 0, cmd);
        if (idx >= 0) {
            vfsUnlink(nt);
            strlcpy(gVfsNodes[idx].path, nt, sizeof(gVfsNodes[idx].path));
            gVfsNodes[idx].persisted = true;
            gVfsDirty = true;
            wrI32(buf + 4, 0);
        } else {
            gFsLastErrno = ENOENT;
            wrI32(buf + 4, -1);
        }
        return;
    }
    case 0x21cu: { /* TZ_FS_MSG_CMD_FILE_GET_ERRNO */
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, gFsLastErrno);
        return;
    }
    default:
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, 0);
        return;
    }
}

/* ---- Listener 0x7000: GPFILE_SERVICE (Qualcomm libfsservice gpfs_msg.h, cmd 0..12) ---- */
static void listenerDispatchGpfs(uint8_t *buf, size_t buf_len) {
    if (buf_len < 64u) return;
    gGpfsOps++;
    uint32_t cmd = rdU32(buf);
    if (gGpfsOps <= 32u) {
        char p4[48] = {};
        if (buf[4] >= 0x20 && buf[4] <= 0x7e) {
            size_t k = 0;
            while (k + 1 < sizeof(p4) && buf[4 + k] >= 0x20 && buf[4 + k] <= 0x7e) { p4[k] = (char)buf[4 + k]; k++; }
        }
        vfsTraceAppend("G:%#x(%#x,%#x,%s)\n", cmd, rdU32(buf + 4), rdU32(buf + 8), p4);
    }
    switch (cmd) {
    case 0u:       /* Legacy GPFILE_READ */
    case 4u:       /* TZ_GPFS_MSG_CMD_DATA_FILE_READ */
    case 8u: {     /* TZ_GPFS_MSG_CMD_PERSIST_FILE_READ */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        int32_t off = (int32_t)rdU32(buf + 260);
        uint32_t len = rdU32(buf + 264);
        char norm[kVfsPathMax];
        vfsNormPath(path, norm, sizeof(norm));
        int idx = vfsFind(norm);
        wrU32(buf + 0, cmd);
        if (idx < 0 || gVfsNodes[idx].is_dir || off < 0) {
            strlcpy(gVfsLastMiss, norm, sizeof(gVfsLastMiss));
            wrI32(buf + 4, ENOENT); /* err */
            wrU32(buf + 8, 0u);     /* num_bytes_read */
            return;
        }
        VfsNode &nd = gVfsNodes[idx];
        size_t uoff = (size_t)off;
        size_t avail = (uoff < nd.size) ? (nd.size - uoff) : 0;
        size_t take = (len < avail) ? len : avail;
        if (take > buf_len - 12u) take = buf_len - 12u;
        if (take && nd.data) memcpy(buf + 12, nd.data + uoff, take);
        wrI32(buf + 4, 0);              /* err = 0 (success) */
        wrU32(buf + 8, (uint32_t)take); /* num_bytes_read */
        return;
    }
    case 1u:       /* Legacy GPFILE_WRITE */
    case 5u:       /* TZ_GPFS_MSG_CMD_DATA_FILE_WRITE */
    case 9u: {     /* TZ_GPFS_MSG_CMD_PERSIST_FILE_WRITE */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        int32_t off = (int32_t)rdU32(buf + 260);
        uint32_t len = rdU32(buf + 264);
        /* backup flag at +268, data starts at +272 (tz_gpfile_write_req_t) */
        if (len > buf_len - 272u) len = (uint32_t)(buf_len - 272u);
        int fd = (off >= 0) ? vfsCreateOrOpen(path, kLinuxORdWr | kLinuxOCreat) : -1;
        int r = -1;
        if (fd >= 0) {
            gVfsFds[fd - 10].offset = (size_t)off;
            r = vfsWriteFd(fd, buf + 272, len);
            vfsCloseFd(fd);
        }
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, r >= 0 ? 0 : (gFsLastErrno ? gFsLastErrno : EIO));
        wrU32(buf + 8, r >= 0 ? (uint32_t)r : 0u);
        return;
    }
    case 2u:       /* Legacy GPFILE_REMOVE */
    case 6u:       /* TZ_GPFS_MSG_CMD_DATA_FILE_REMOVE */
    case 10u: {    /* TZ_GPFS_MSG_CMD_PERSIST_FILE_REMOVE */
        char path[kVfsPathMax];
        memcpy(path, buf + 4, kVfsPathMax - 1); path[kVfsPathMax - 1] = '\0';
        vfsUnlink(path);
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, 0);
        return;
    }
    case 3u:       /* Legacy GPFILE_RENAME */
    case 7u:       /* TZ_GPFS_MSG_CMD_DATA_FILE_RENAME */
    case 11u: {    /* TZ_GPFS_MSG_CMD_PERSIST_FILE_RENAME */
        char from[kVfsPathMax], to[kVfsPathMax], nf[kVfsPathMax], nt[kVfsPathMax];
        memcpy(from, buf + 4, kVfsPathMax - 1); from[kVfsPathMax - 1] = '\0';
        memcpy(to, buf + 260, kVfsPathMax - 1); to[kVfsPathMax - 1] = '\0';
        vfsNormPath(from, nf, sizeof(nf));
        vfsNormPath(to, nt, sizeof(nt));
        int idx = vfsFind(nf);
        wrU32(buf + 0, cmd);
        if (idx >= 0) {
            vfsUnlink(nt);
            strlcpy(gVfsNodes[idx].path, nt, sizeof(gVfsNodes[idx].path));
            gVfsNodes[idx].persisted = true;
            gVfsDirty = true;
            wrI32(buf + 4, 0);
        } else {
            wrI32(buf + 4, ENOENT);
        }
        return;
    }
    case 12u: {    /* TZ_GPFS_MSG_CMD_GPFS_VERSION */
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, 0);
        wrU32(buf + 8, 2u); /* GP_FS_VERSION = 2 */
        return;
    }
    default:
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, -1);
        wrU32(buf + 8, 0u);
        return;
    }
}

/* ---- Listener 0x0b: TIME (libdrmtime.so) ---- */
static void unixToTm(uint64_t sec, int32_t tm_out[9]) {
    int64_t days = (int64_t)(sec / 86400ULL);
    int32_t rem = (int32_t)(sec % 86400ULL);
    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint32_t doe = (uint32_t)(z - era * 146097LL);
    uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t)yoe + era * 400LL;
    uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint32_t mp = (5u * doy + 2u) / 153u;
    uint32_t d = doy - (153u * mp + 2u) / 5u + 1u;
    uint32_t m = mp < 10u ? mp + 3u : mp - 9u;
    if (m <= 2u) y++;
    bool leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
    uint32_t yday = (m >= 3u) ? (doy + (leap ? 60u : 59u)) : (doy - 306u);
    tm_out[0] = rem % 60;
    tm_out[1] = (rem / 60) % 60;
    tm_out[2] = rem / 3600;
    tm_out[3] = (int32_t)d;
    tm_out[4] = (int32_t)(m - 1u);
    tm_out[5] = (int32_t)(y - 1900);
    tm_out[6] = (int32_t)((days + 4LL) % 7LL);
    tm_out[7] = (int32_t)yday;
    tm_out[8] = 0;
}

static void listenerDispatchTime(uint8_t *buf, size_t buf_len) {
    if (buf_len < 64u) return;
    gTimeOps++;
    uint32_t cmd = rdU32(buf);
    clock_sec_t sec = 0;
    clock_nsec_t nsec = 0;
    clock_get_calendar_nanotime(&sec, &nsec);
    switch (cmd) {
    case 0x302u:
        wrU32(buf + 0, 0); wrU32(buf + 4, (uint32_t)sec); wrU32(buf + 8, 0); wrI32(buf + 12, 0);
        return;
    case 0x303u: {
        int32_t tm[9];
        unixToTm((uint64_t)sec, tm);
        wrU32(buf + 0, 0);
        for (int i = 0; i < 9; ++i) wrI32(buf + 4 + i * 4, tm[i]);
        wrI32(buf + 40, 0);
        return;
    }
    case 0x304u:
        wrU32(buf + 0, 0); wrU64(buf + 4, (uint64_t)sec * 1000ULL + (uint64_t)(nsec / 1000000u));
        return;
    case 0x305u:
        wrU32(buf + 0, 0); wrU32(buf + 4, (uint32_t)sec); wrU32(buf + 8, (uint32_t)nsec); wrI32(buf + 12, 0);
        return;
    case 0x306u:
        wrU32(buf + 0, 0); wrI32(buf + 4, 0);
        return;
    default:
        wrU32(buf + 0, 0); wrI32(buf + 4, -1);
        return;
    }
}

/* ---- Listener 0x2000: RPMB (ShengUfs W-LUN 0xC4) ---- */
static void listenerDispatchRpmb(uint8_t *buf, size_t buf_len) {
    if (buf_len < 64u) return;
    gRpmbOps++;
    uint32_t cmd = rdU32(buf);
    gRpmbLastCmd = cmd;
    /* Built-in TAs (e.g. keymaster64) may have already run RPMB_INIT in ABL/UEFI and issue
     * RPMB_READ (258) directly; query UFS RPMB geometry (real relWr + TUR) on first op. */
    if (!gRpmbInited && &native_ufs_rpmb_info) {
        uint32_t sectors512 = 0, relWr = 1;
        int irc = native_ufs_rpmb_info(&sectors512, &relWr);
        gRpmbInfoRc = irc;
        gRpmbSectors = sectors512;
        if (irc == 0 && sectors512 > 0) {
            gRpmbSizeMult = sectors512 / 256u;
            gRpmbRelWr = relWr ? relWr : 1u;
            gRpmbInited = true;
        }
    }
    switch (cmd) {
    case 257u: { /* RPMB_INIT */
        uint32_t ver = rdU32(buf + 4);
        int32_t st = gRpmbInited ? 0 : -1;
        uint32_t maxFrames = (uint32_t)((buf_len - 20u) / 512u);
        uint32_t rel = gRpmbRelWr ? gRpmbRelWr : 1u;
        if (rel > maxFrames) rel = maxFrames;
        wrU32(buf + 0, 257u);
        wrU32(buf + 4, ver >= 2u ? 2u : 1u);
        wrI32(buf + 8, st);
        wrU32(buf + 12, gRpmbSizeMult);
        wrU32(buf + 16, rel);
        if (ver >= 2u) {
            wrU32(buf + 20, 9u); /* UFS */
            memset(buf + 24, 0, 16u);
        }
        return;
    }
    case 258u: { /* RPMB_READ */
        uint32_t numBlks = rdU32(buf + 4);
        uint32_t reqOff = rdU32(buf + 12);
        uint32_t maxChunk = gRpmbRelWr ? gRpmbRelWr : 1u;
        uint32_t totalBytes = numBlks * 512u;
        int e = (&native_ufs_rpmb_transfer) ? 0 : -1;
        if (e != 0 || numBlks == 0 || reqOff >= buf_len || buf_len - reqOff < 512u || totalBytes > buf_len - 20u) {
            wrI32(buf + 4, -1); wrU32(buf + 8, 0); wrU32(buf + 12, 20u);
            return;
        }
        uint32_t numReqs = (numBlks + maxChunk - 1u) / maxChunk;
        uint32_t reqBytes = numReqs * 512u;
        if (reqBytes > buf_len - reqOff) { reqBytes = 512u; numReqs = 1u; }
        uint8_t *reqCopy = static_cast<uint8_t *>(IOMallocData(reqBytes));
        if (!reqCopy) {
            wrI32(buf + 4, -1); wrU32(buf + 8, 0); wrU32(buf + 12, 20u);
            return;
        }
        memcpy(reqCopy, buf + reqOff, reqBytes);
        uint32_t done = 0;
        for (uint32_t r = 0; done < numBlks && e == 0; ++r) {
            uint32_t cnt = (maxChunk < numBlks - done) ? maxChunk : (numBlks - done);
            uint32_t ridx = (r < numReqs) ? r : 0;
            uint8_t *rf = reqCopy + ridx * 512u;
            uint16_t reqType = ((uint16_t)rf[510] << 8) | rf[511];
            uint32_t spiBlks = (reqType == 0x0002u) ? 1u : cnt;
            e = native_ufs_rpmb_transfer(1, rf, 1u);
            if (e == 0) e = native_ufs_rpmb_transfer(0, buf + 20u + done * 512u, spiBlks);
            gRpmbXferRc = e;
            done += cnt;
        }
        IOFreeData(reqCopy, reqBytes);
        wrU32(buf + 0, 258u);
        wrI32(buf + 4, e == 0 ? 0 : -1);
        wrU32(buf + 8, e == 0 ? totalBytes : 0);
        wrU32(buf + 12, 20u);
        return;
    }
    case 259u: { /* RPMB_WRITE */
        uint32_t numBlks = rdU32(buf + 4);
        uint32_t reqOff = rdU32(buf + 12);
        uint32_t relWr = rdU32(buf + 20);
        if (!relWr) relWr = 1u;
        int e = (&native_ufs_rpmb_transfer) ? 0 : -1;
        if (e != 0 || numBlks == 0 || reqOff >= buf_len || (uint64_t)numBlks * 512u > buf_len - reqOff) {
            wrI32(buf + 4, -1); wrU32(buf + 8, 0); wrU32(buf + 12, 20u);
            return;
        }
        uint8_t resultReq[512] = {};
        uint8_t respFrame[512] = {};
        resultReq[510] = 0x00u; resultReq[511] = 0x05u;
        uint32_t done = 0;
        while (done < numBlks && e == 0) {
            uint32_t cnt = (relWr < numBlks - done) ? relWr : (numBlks - done);
            e = native_ufs_rpmb_transfer(1, buf + reqOff + done * 512u, cnt);
            if (e == 0) e = native_ufs_rpmb_transfer(1, resultReq, 1u);
            if (e == 0) e = native_ufs_rpmb_transfer(0, respFrame, 1u);
            gRpmbXferRc = e;
            done += cnt;
        }
        if (e == 0) memcpy(buf + 20u, respFrame, 512u);
        wrU32(buf + 0, 259u);
        wrI32(buf + 4, e == 0 ? 0 : -1);
        wrU32(buf + 8, e == 0 ? 512u : 0);
        wrU32(buf + 12, 20u);
        return;
    }
    default:
        wrU32(buf + 0, cmd);
        wrI32(buf + 4, -1);
        return;
    }
}

QteeListener gListeners[kNumListeners] = {
    { 0x2000u, "rpmb", listenerDispatchRpmb, {}, 0, 0, 0, 0, false },
    { 0x000au, "fs",   listenerDispatchFs,   {}, 0, 0, 0, 0, false },
    { 0x000bu, "time", listenerDispatchTime, {}, 0, 0, 0, 0, false },
    { 0x7000u, "gpfs", listenerDispatchGpfs, {}, 0, 0, 0, 0, false },
};

static bool dynRegionMapInfo(uint16_t objid, uint64_t *pa_out, uint64_t *len_out, uint32_t *map_h_out) {
    if (objid < kDynObjIdBase) return false;
    uint32_t slot = (uint32_t)(objid - kDynObjIdBase);
    if (slot >= kMaxDynSlots || !gDynRegions[slot].used) return false;
    *pa_out = gDynRegions[slot].shm.pa;
    *len_out = gDynRegions[slot].shm.size;
    *map_h_out = gDynRegions[slot].mem_map_handle;
    return true;
}

static void handleInboundCb() {
    QteeCbReq *cb = reinterpret_cast<QteeCbReq *>(gOutShm.va);
    uint32_t h = cb->hdr.tzhandle;
    uint32_t op = cb->hdr.op & 0xffffu;
    uint32_t counts = cb->hdr.counts;

    if (!handleIsLocal(h)) {
        cb->result = kObjErrBadObj;
        return;
    }
    uint16_t srvr = handleSrvr(h);
    uint16_t objid = handleObjId(h);
    gLastCbSrvr = srvr;
    gLastCbOp = op;

    if (srvr == kKrnlSrvrId) {
        if (op == 0u) { /* MAP_REGION */
            if (counts != countsPack(0, 1, 1, 1) ||
                cb->args[0].b.offset + sizeof(QteeMapInfo) > gOutShm.size) {
                cb->result = kObjErrInvalid;
                return;
            }
            uint32_t rgnH = (uint32_t)cb->args[1].handle;
            uint16_t rgnIdx = handleObjId(rgnH);
            if (!handleIsLocal(rgnH) || handleSrvr(rgnH) != kMemRgnSrvrId || rgnIdx < 1u) {
                cb->result = kObjErrBadObj;
                return;
            }
            uint64_t pa = 0, len = 0;
            uint32_t mapH = 0;
            if (rgnIdx <= kNumListeners) {
                QteeListener &l = gListeners[rgnIdx - 1u];
                pa = l.shm.pa; len = l.shm.size; mapH = l.mem_map_handle;
            } else if (!dynRegionMapInfo(rgnIdx, &pa, &len, &mapH)) {
                cb->result = kObjErrBadObj;
                return;
            }
            QteeMapInfo info = { pa, len, kPermRw };
            memcpy(gOutShm.va + cb->args[0].b.offset, &info, sizeof(info));
            cb->args[2].handle = (int32_t)mapH;
            cb->result = kObjOk;
            return;
        }
        if (op == 1u) { cb->result = kObjOk; return; } /* YIELD */
        if (op == 2u) { /* SLEEP */
            if (counts == countsPack(1, 0, 0, 0) &&
                cb->args[0].b.size >= 4u && cb->args[0].b.offset + 4u <= gOutShm.size) {
                uint32_t ms = rdU32(gOutShm.va + cb->args[0].b.offset);
                IOSleep(ms > 5000u ? 5000u : ms);
                cb->result = kObjOk;
            } else {
                cb->result = kObjErrInvalid;
            }
            return;
        }
        cb->result = kObjErrInvalid;
        return;
    }

    if (srvr == kMemMapSrvrId || srvr == kMemRgnSrvrId) {
        cb->result = (op == kOpRelease || op == kOpRetain) ? kObjOk : kObjErrInvalid;
        return;
    }

    if (srvr == kCbObjSrvrId && objid >= 1u && objid <= kNumListeners) {
        QteeListener &l = gListeners[objid - 1u];
        if (op == 0u) {
            flushDcachePoC(l.shm.va, l.shm.size);
            l.dispatch(l.shm.va, l.shm.size);
            flushDcachePoC(l.shm.va, l.shm.size);
            if (counts == 0x4020u) {
                cb->args[0].b.size &= ~3u;
                if (cb->args[1].b.size >= 4u && cb->args[1].b.offset + 4u <= gOutShm.size) {
                    wrU32(gOutShm.va + cb->args[1].b.offset, 0);
                }
                for (int i = 2; i < 6; ++i) cb->args[i].handle = 0;
            }
            cb->result = kObjOk;
            return;
        }
        cb->result = (op == 1u || op == kOpRetain || op == kOpRelease) ? kObjOk : kObjErrInvalid;
        return;
    }
    cb->result = kObjErrBadObj;
}

static int qteeInvoke(uint32_t obj, uint32_t op,
                      QteeBufArg *bi, uint32_t n_bi,
                      QteeBufArg *bo, uint32_t n_bo,
                      const uint32_t *oi, uint32_t n_oi,
                      uint32_t *oo, uint32_t n_oo,
                      int32_t *obj_res_out) {
    uint32_t nTotal = n_bi + n_bo + n_oi + n_oo;
    if (nTotal > kMaxArgs || !gInShm.va || !gOutShm.va) return EINVAL;

    memset(gInShm.va, 0, gInShm.size);
    memset(gOutShm.va, 0, gOutShm.size);

    QteeMsgHdr *hdr = reinterpret_cast<QteeMsgHdr *>(gInShm.va);
    QteeTzArg *args = reinterpret_cast<QteeTzArg *>(gInShm.va + sizeof(*hdr));
    size_t off = align8(sizeof(*hdr) + (size_t)nTotal * sizeof(*args));
    uint32_t idx = 0;

    hdr->tzhandle = obj;
    hdr->op = op;
    hdr->counts = countsPack(n_bi, n_bo, n_oi, n_oo);

    for (uint32_t i = 0; i < n_bi; ++i, ++idx) {
        if (off + bi[i].size > gInShm.size) return E2BIG;
        args[idx].b.offset = (uint32_t)off;
        args[idx].b.size = (uint32_t)bi[i].size;
        if (bi[i].size && bi[i].ptr) memcpy(gInShm.va + off, bi[i].ptr, bi[i].size);
        off += align8(bi[i].size);
    }
    for (uint32_t i = 0; i < n_bo; ++i, ++idx) {
        if (off + bo[i].size > gInShm.size) return E2BIG;
        bo[i].out_len = 0; bo[i].raw_len = 0;
        args[idx].b.offset = (uint32_t)off;
        args[idx].b.size = (uint32_t)bo[i].size;
        off += align8(bo[i].size);
    }
    for (uint32_t i = 0; i < n_oi; ++i, ++idx) args[idx].handle = (int32_t)oi[i];
    for (uint32_t i = 0; i < n_oo; ++i, ++idx) args[idx].handle = 0;

    flushDcachePoC(gInShm.va, gInShm.size);
    flushDcachePoC(gOutShm.va, gOutShm.size);

    uint64_t respType = 0, r2 = 0, r3 = 0;
    int64_t sr = qteeSmc64(gInvokeSmcId, kInvokeParamId,
                           gInShm.pa, gInShm.size, gOutShm.pa, gOutShm.size,
                           &respType, &r2, &r3);
    if (sr == -1 && gInvokeSmcId == kSmcInvoke) {
        gInvokeSmcId = kSmcInvokeLegacy;
        sr = qteeSmc64(gInvokeSmcId, kInvokeParamId,
                       gInShm.pa, gInShm.size, gOutShm.pa, gOutShm.size,
                       &respType, &r2, &r3);
    }
    if (sr != 0) {
        gLastSmcSr = (int32_t)sr;
        IOLog("[fuxi-qtee] smc invoke obj=%u op=%u failed sr=%lld\n", obj, op, (long long)sr);
        return EIO;
    }

    uint32_t cbIter = 0;
    while (respType == kResultInboundReq) {
        if (++cbIter > kMaxCallbacks) return ELOOP;
        flushDcachePoC(gOutShm.va, gOutShm.size);
        handleInboundCb();
        flushDcachePoC(gOutShm.va, gOutShm.size);
        sr = qteeSmc64(kSmcCbRsp, kCbRspParamId, gOutShm.pa, gOutShm.size, 0, 0, &respType, &r2, &r3);
        if (sr != 0) { gLastSmcSr = (int32_t)sr; return EIO; }
    }

    flushDcachePoC(gInShm.va, gInShm.size);
    int32_t objRes = (int32_t)r2;
    gLastObjRes = objRes;
    if (obj_res_out) *obj_res_out = objRes;
    if (objRes != kObjOk) return 0;

    for (uint32_t i = 0; i < n_bo; ++i) {
        uint32_t ai = n_bi + i;
        uint32_t roff = args[ai].b.offset;
        uint32_t rlen = args[ai].b.size;
        if (roff > gInShm.size || rlen > gInShm.size - roff) return EPROTO;
        bo[i].raw_len = rlen;
        size_t copyLen = (rlen < bo[i].size) ? rlen : bo[i].size;
        if (copyLen && bo[i].ptr) memcpy(bo[i].ptr, gInShm.va + roff, copyLen);
        bo[i].out_len = copyLen;
    }
    for (uint32_t i = 0; i < n_oo; ++i) {
        oo[i] = (uint32_t)args[n_bi + n_bo + n_oi + i].handle;
    }
    return 0;
}

static int clientEnvOpen(uint32_t uid, uint32_t *obj_out) {
    uint32_t uidLe = uid;
    QteeBufArg bi = { &uidLe, sizeof(uidLe), 0, 0 };
    int32_t res = -1;
    int e = qteeInvoke(gClientEnv, kClientEnvOpOpen, &bi, 1, nullptr, 0, nullptr, 0, obj_out, 1, &res);
    if (e != 0 || res != kObjOk || *obj_out == kObjNull) {
        IOLog("[fuxi-qtee] IClientEnv_open(uid=%u) failed e=%d res=%d obj=%u\n", uid, e, res, *obj_out);
        return e != 0 ? e : EIO;
    }
    return 0;
}

static int ensureInitLocked() {
    if (gInited) return 0;
    if (!gInShm.va && !gOutShm.va) qteeShmEnable();
    if (!gInShm.va && qteeShmAlloc(&gInShm, kMsgBufSize) != 0) { gLastErr = -ENOMEM; return ENOMEM; }
    if (!gOutShm.va && qteeShmAlloc(&gOutShm, kMsgBufSize) != 0) { gLastErr = -ENOMEM; return ENOMEM; }

    if (gClientEnv == kObjNull) {
        uint32_t cred = kObjNull;
        int32_t res = -1;
        int e = qteeInvoke(kObjRoot, kRootOpRegCred, nullptr, 0, nullptr, 0, &cred, 1, &gClientEnv, 1, &res);
        if (e == 0 && res == kObjErrInvalid) {
            e = qteeInvoke(kObjRoot, kRootOpRegLegacy, nullptr, 0, nullptr, 0, &cred, 1, &gClientEnv, 1, &res);
        }
        if (e != 0 || res != kObjOk || gClientEnv == kObjNull) {
            IOLog("[fuxi-qtee] root clientEnv failed e=%d res=%d\n", e, res);
            gLastErr = e != 0 ? -e : res;
            return e != 0 ? e : EIO;
        }
        IOLog("[fuxi-qtee] clientEnv opened handle=%u shm_mode=%d\n", gClientEnv, gShmMode);
    }

    vfsSeedFromPersistLocked();
    vfsLoadFromApfsLocked();

    for (uint32_t i = 0; i < kNumListeners; ++i) {
        QteeListener &l = gListeners[i];
        if (l.active) continue;
        size_t lsz = (l.lid == 0x7000u) ? kGpfsBufSize : kListenerBufSize;
        if (!l.shm.va && qteeShmAlloc(&l.shm, lsz) != 0) continue;
        l.cbo_handle = handleMakeLocal(kCbObjSrvrId, (uint16_t)(i + 1u));
        l.mem_rgn_handle = handleMakeLocal(kMemRgnSrvrId, (uint16_t)(i + 1u));
        l.mem_map_handle = handleMakeLocal(kMemMapSrvrId, (uint16_t)(i + 1u));
        if (clientEnvOpen(kUidRegListener, &l.reg_obj) != 0) continue;
        uint32_t lid = l.lid;
        QteeBufArg bi = { &lid, sizeof(lid), 0, 0 };
        uint32_t oi[2] = { l.cbo_handle, l.mem_rgn_handle };
        int32_t res = -1;
        int e = qteeInvoke(l.reg_obj, 0u, &bi, 1, nullptr, 0, oi, 2, nullptr, 0, &res);
        if (e == 0 && res == kObjErrBusy) {
            uint64_t dr1 = 0, dr2 = 0, dr3 = 0;
            qteeSmc64(kSmcQseosDeregLid, 1ULL, lid, 0, 0, 0, &dr1, &dr2, &dr3);
            res = -1;
            e = qteeInvoke(l.reg_obj, 0u, &bi, 1, nullptr, 0, oi, 2, nullptr, 0, &res);
        }
        if (e == 0 && res == kObjOk) {
            l.active = true;
            IOLog("[fuxi-qtee] listener %s (lid=%#x) active pa=%#llx\n", l.name, l.lid, (unsigned long long)l.shm.pa);
        } else {
            IOLog("[fuxi-qtee] listener %s (lid=%#x) failed e=%d res=%d\n", l.name, l.lid, e, res);
        }
    }

    gInited = true;
    gLastErr = 0;
    return 0;
}

static int ensureCompatLoaderLocked() {
    if (gCompatLoader != kObjNull) return 0;
    return clientEnvOpen(kUidCompatLoader, &gCompatLoader);
}

} /* namespace */

extern "C" void fuxi_qtee_prealloc_boot_buffers(void) {
    static const size_t kSizes[kPreallocSlots] = {
        4u * 1024u * 1024u, /* gffuxi split MBN (~3.5 MB) */
        4u * 1024u * 1024u, /* __ion_carve__ (4 MB, matches libgf_hal.so 0x2f068) */
        2u * 1024u * 1024u, /* __ion_fp__ (2 MB, matches libgf_hal.so 0x2e984) */
        512u * 1024u,       /* GPFS 0x7000 listener buffer (504 KB required by QTEE) */
    };
    for (size_t i = 0; i < kPreallocSlots; ++i) {
        if (gPreallocPool[i].desc) continue;
        size_t sz = kSizes[i];
        IOBufferMemoryDescriptor *d = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task,
            (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous,
            sz, ~UINT64_C(4095));
        if (!d) {
            IOLog("[fuxi-qtee] prealloc slot %zu (%zu B) failed\n", i, sz);
            continue;
        }
        if (d->prepare(kIODirectionInOut) != kIOReturnSuccess) {
            d->release();
            continue;
        }
        IOByteCount segLen = 0;
        uint64_t pa = d->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
        uint8_t *va = static_cast<uint8_t *>(d->getBytesNoCopy());
        if (!va || !pa || segLen < sz) {
            d->complete(kIODirectionInOut);
            d->release();
            continue;
        }
        gPreallocPool[i].desc = d;
        gPreallocPool[i].va = va;
        gPreallocPool[i].pa = pa;
        gPreallocPool[i].cap = sz;
        gPreallocPool[i].claimed = false;
        IOLog("[fuxi-qtee] prealloc slot %zu (%zu B) pa=%#llx\n", i, sz, (unsigned long long)pa);
    }
}

extern "C" int fuxi_qtee_init(void) {
    IOLock *lk = getQteeLock();
    if (!lk) return ENOMEM;
    IOLockLock(lk);
    int rc = ensureInitLocked();
    IOLockUnlock(lk);
    return rc;
}

extern "C" void fuxi_qtee_get_diag(struct fuxi_qtee_diag *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->initialized = gInited ? 1u : 0u;
    out->shm_mode = gShmMode;
    out->client_env = gClientEnv;
    uint32_t mask = 0;
    for (uint32_t i = 0; i < kNumListeners; ++i) {
        if (gListeners[i].active) mask |= (1u << i);
    }
    out->listeners_mask = mask;
    out->rpmb_ops = gRpmbOps;
    out->fs_ops = gFsOps;
    out->gpfs_ops = gGpfsOps;
    out->time_ops = gTimeOps;
    out->last_err = gLastErr;
    out->last_smc_sr = gLastSmcSr;
    out->last_obj_res = gLastObjRes;
    out->last_cb_srvr = gLastCbSrvr;
    out->last_cb_op = gLastCbOp;
    out->rpmb_last_cmd = gRpmbLastCmd;
    out->rpmb_info_rc = gRpmbInfoRc;
    out->rpmb_sectors = gRpmbSectors;
    out->rpmb_rel_wr = gRpmbRelWr;
    out->rpmb_xfer_rc = gRpmbXferRc;
    out->vfs_seeded = gVfsSeededCount;
    out->vfs_persisted = gVfsPersistedCount;
    out->vfs_sync_rc = gVfsSyncRc;
    strlcpy(out->vfs_last_miss, gVfsLastMiss, sizeof(out->vfs_last_miss));
}

extern "C" size_t fuxi_qtee_copy_vfs_trace(char *dst, size_t cap) {
    if (!dst || cap == 0) return 0;
    size_t n = strlcpy(dst, gVfsTrace[0] ? gVfsTrace : "empty", cap);
    return n < cap ? n : cap - 1;
}

extern "C" int fuxi_qtee_compat_open_builtin(const char *app_name, struct fuxi_qtee_compat_app *app_out) {
    if (!app_name || !app_out) return EINVAL;
    memset(app_out, 0, sizeof(*app_out));
    IOLock *lk = getQteeLock();
    if (!lk) return ENOMEM;
    IOLockLock(lk);
    int rc = ensureInitLocked();
    if (rc == 0) rc = ensureCompatLoaderLocked();
    if (rc == 0) {
        QteeBufArg bi = { const_cast<char *>(app_name), strlen(app_name), 0, 0 };
        uint32_t arch = 2u;
        QteeBufArg bo = { &arch, sizeof(arch), 0, 0 };
        uint32_t appObj = kObjNull;
        int32_t res = -1;
        rc = qteeInvoke(gCompatLoader, kCompatOpLookup, &bi, 1, &bo, 1, nullptr, 0, &appObj, 1, &res);
        if (rc == 0 && res == kObjOk && appObj != kObjNull) {
            app_out->obj = appObj;
            app_out->arch_type = arch ? arch : 2u;
            app_out->rgn_slot = 0;
            app_out->is_external = false;
            IOLog("[fuxi-qtee] lookup builtin '%s' ok obj=%u arch=%u\n", app_name, appObj, app_out->arch_type);
        } else {
            IOLog("[fuxi-qtee] lookup builtin '%s' failed rc=%d res=%d\n", app_name, rc, res);
            if (rc == 0) rc = EIO;
        }
    }
    IOLockUnlock(lk);
    return rc;
}

extern "C" int fuxi_qtee_compat_open_split_fw(const char *fw_base, const char *app_name,
                                              struct fuxi_qtee_compat_app *app_out) {
    if (!fw_base || !app_name || !app_out) return EINVAL;
    memset(app_out, 0, sizeof(*app_out));
    if (!&sheng_fw_open || !&sheng_fw_read || !&sheng_fw_close) return ENOSYS;

    /* Read split MBN from modem_a FAT16 outside qtee lock. */
    char path[96];
    snprintf(path, sizeof(path), "modem:%s", fw_base);
    void *fwH = nullptr;
    uint64_t fwSize = 0;
    int rc = sheng_fw_open(path, &fwH, &fwSize);
    if (rc != 0 || !fwH || fwSize == 0 || fwSize > kMaxMbnSize) {
        IOLog("[fuxi-qtee] sheng_fw_open('%s') failed rc=%d sz=%llu\n", path, rc, (unsigned long long)fwSize);
        if (fwH) sheng_fw_close(fwH);
        return rc != 0 ? rc : EIO;
    }

    IOLock *lk = getQteeLock();
    if (!lk) { sheng_fw_close(fwH); return ENOMEM; }
    IOLockLock(lk);
    rc = ensureInitLocked();
    if (rc == 0) rc = ensureCompatLoaderLocked();
    if (rc != 0) {
        IOLockUnlock(lk);
        sheng_fw_close(fwH);
        return rc;
    }

    /* Find or reuse a dynamic IMemRegion slot for this firmware. */
    int slot = -1;
    for (uint32_t i = 0; i < kMaxDynSlots; ++i) {
        if (gDynRegions[i].used && strcmp(gDynRegions[i].fw_base, fw_base) == 0) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        for (uint32_t i = 0; i < kMaxDynSlots; ++i) {
            if (!gDynRegions[i].used) { slot = (int)i; break; }
        }
    }
    if (slot < 0) {
        IOLockUnlock(lk);
        sheng_fw_close(fwH);
        return ENOSPC;
    }

    QteeDynRegion &rgn = gDynRegions[slot];
    if (!rgn.used) {
        rc = qteeShmAlloc(&rgn.shm, (size_t)fwSize);
        if (rc != 0) {
            IOLockUnlock(lk);
            sheng_fw_close(fwH);
            return rc;
        }
        /* Read entire assembled split MBN into the contiguous ShmBridge buffer. */
        uint64_t off = 0;
        while (off < fwSize) {
            size_t chunk = (fwSize - off > 65536u) ? 65536u : (size_t)(fwSize - off);
            rc = sheng_fw_read(fwH, off, rgn.shm.va + off, chunk);
            if (rc != 0) break;
            off += chunk;
        }
        sheng_fw_close(fwH);
        if (rc != 0) {
            qteeShmFree(&rgn.shm);
            IOLockUnlock(lk);
            return rc;
        }
        flushDcachePoC(rgn.shm.va, rgn.shm.size);
        rgn.used = true;
        strlcpy(rgn.fw_base, fw_base, sizeof(rgn.fw_base));
        rgn.arch_type = (rgn.shm.va[4] == 2u) ? 2u : 1u;
        rgn.image_len = (size_t)fwSize;
        uint16_t objid = (uint16_t)(kDynObjIdBase + slot);
        rgn.mem_rgn_handle = handleMakeLocal(kMemRgnSrvrId, objid);
        rgn.mem_map_handle = handleMakeLocal(kMemMapSrvrId, objid);
        IOLog("[fuxi-qtee] staged '%s' (%zu B) slot=%d pa=%#llx\n",
              fw_base, rgn.image_len, slot, (unsigned long long)rgn.shm.pa);
    } else {
        sheng_fw_close(fwH);
    }

    QteeBufArg bi = { const_cast<char *>(app_name), strlen(app_name), 0, 0 };
    uint32_t oi = rgn.mem_rgn_handle;
    uint32_t appObj = kObjNull;
    int32_t res = -1;
    rc = qteeInvoke(gCompatLoader, kCompatOpRegion, &bi, 1, nullptr, 0, &oi, 1, &appObj, 1, &res);
    if (rc == 0 && res == kObjOk && appObj != kObjNull) {
        app_out->obj = appObj;
        app_out->arch_type = rgn.arch_type;
        app_out->rgn_slot = (uint16_t)(slot + 1u);
        app_out->is_external = true;
        IOLog("[fuxi-qtee] loadFromRegion '%s' ('%s') OK obj=%u arch=%u\n",
              fw_base, app_name, appObj, app_out->arch_type);
    } else {
        IOLog("[fuxi-qtee] loadFromRegion '%s' ('%s') failed rc=%d res=%d\n",
              fw_base, app_name, rc, res);
        if (rc == 0) rc = EIO;
    }
    IOLockUnlock(lk);
    return rc;
}

extern "C" int fuxi_qtee_compat_send(const struct fuxi_qtee_compat_app *app,
                                     const void *req, size_t req_len,
                                     void *rsp, size_t rsp_len) {
    if (!app || app->obj == kObjNull || !req || !req_len || !rsp || !rsp_len) return EINVAL;
    IOLock *lk = getQteeLock();
    if (!lk) return ENOMEM;
    IOLockLock(lk);

    uint32_t offZero = 0u;
    uint32_t is64 = (app->arch_type == 2u) ? 1u : 0u;
    QteeBufArg bi[4] = {
        { const_cast<void *>(req), req_len, 0, 0 },
        { rsp, rsp_len, 0, 0 },
        { &offZero, sizeof(offZero), 0, 0 },
        { &is64, sizeof(is64), 0, 0 },
    };
    QteeBufArg bo[2] = {
        { nullptr, req_len, 0, 0 },
        { rsp, rsp_len, 0, 0 },
    };
    uint32_t oi[4] = { 0, 0, 0, 0 };
    int32_t res = -1;
    int rc = qteeInvoke(app->obj, kCompatAppSend, bi, 4, bo, 2, oi, 4, nullptr, 0, &res);
    if (gVfsDirty) vfsSaveToApfsLocked();
    IOLockUnlock(lk);
    if (rc != 0) return rc;
    return (res == kObjOk) ? 0 : EIO;
}

extern "C" int fuxi_qtee_compat_ion_alloc(const char *tag, size_t size, uint32_t *rgn_handle_out, uint8_t **va_out, size_t *sz_out) {
    if (!tag || !tag[0] || !size || !rgn_handle_out || !va_out || !sz_out) return EINVAL;
    IOLock *lk = getQteeLock();
    if (!lk) return ENOMEM;
    IOLockLock(lk);
    int rc = ensureInitLocked();
    if (rc != 0) { IOLockUnlock(lk); return rc; }

    int slot = -1;
    for (uint32_t i = 0; i < kMaxDynSlots; ++i) {
        if (gDynRegions[i].used && strcmp(gDynRegions[i].fw_base, tag) == 0) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        for (uint32_t i = 0; i < kMaxDynSlots; ++i) {
            if (!gDynRegions[i].used) { slot = (int)i; break; }
        }
    }
    if (slot < 0) { IOLockUnlock(lk); return ENOSPC; }

    QteeDynRegion &rgn = gDynRegions[slot];
    if (!rgn.used) {
        rc = qteeShmAlloc(&rgn.shm, size);
        if (rc != 0) { IOLockUnlock(lk); return rc; }
        rgn.used = true;
        strlcpy(rgn.fw_base, tag, sizeof(rgn.fw_base));
        rgn.arch_type = 2u;
        rgn.image_len = rgn.shm.size;
        uint16_t objid = (uint16_t)(kDynObjIdBase + (uint32_t)slot);
        rgn.mem_rgn_handle = handleMakeLocal(kMemRgnSrvrId, objid);
        rgn.mem_map_handle = handleMakeLocal(kMemMapSrvrId, objid);
        IOLog("[fuxi-qtee] allocated ION ShmBridge '%s' slot=%d pa=%#llx sz=%zu handle=%#x\n",
              tag, slot, (unsigned long long)rgn.shm.pa, rgn.shm.size, rgn.mem_rgn_handle);
    }
    *rgn_handle_out = rgn.mem_rgn_handle;
    *va_out = rgn.shm.va;
    *sz_out = rgn.shm.size;
    IOLockUnlock(lk);
    return 0;
}

static void flushDynRegionHandle(uint32_t handle) {
    if (handle == 0) return;
    uint16_t objId = handleObjId(handle);
    if (objId >= kDynObjIdBase && (uint32_t)(objId - kDynObjIdBase) < kMaxDynSlots) {
        QteeDynRegion &rgn = gDynRegions[objId - kDynObjIdBase];
        if (rgn.used && rgn.shm.va) {
            flushDcachePoC(rgn.shm.va, rgn.shm.size);
        }
    }
}

extern "C" int fuxi_qtee_compat_send_modified2(const struct fuxi_qtee_compat_app *app,
                                               const void *req, size_t req_len,
                                               void *rsp, size_t rsp_len,
                                               uint32_t ion0_handle, uint32_t ion0_offset,
                                               uint32_t ion1_handle, uint32_t ion1_offset) {
    if (!app || app->obj == kObjNull || !req || !req_len || !rsp || !rsp_len) return EINVAL;
    IOLock *lk = getQteeLock();
    if (!lk) return ENOMEM;
    IOLockLock(lk);

    flushDynRegionHandle(ion0_handle);
    flushDynRegionHandle(ion1_handle);

    uint32_t offsets[4] = { ion0_offset, ion1_offset, 0u, 0u };
    uint32_t is64 = (app->arch_type == 2u) ? 1u : 0u;
    QteeBufArg bi[4] = {
        { const_cast<void *>(req), req_len, 0, 0 },
        { rsp, rsp_len, 0, 0 },
        { offsets, sizeof(offsets), 0, 0 },
        { &is64, sizeof(is64), 0, 0 },
    };
    QteeBufArg bo[2] = {
        { nullptr, req_len, 0, 0 },
        { rsp, rsp_len, 0, 0 },
    };
    uint32_t oi[4] = { ion0_handle, ion1_handle, 0u, 0u };
    int32_t res = -1;
    int rc = qteeInvoke(app->obj, kCompatAppSend, bi, 4, bo, 2, oi, 4, nullptr, 0, &res);

    flushDynRegionHandle(ion0_handle);
    flushDynRegionHandle(ion1_handle);
    if (gVfsDirty) vfsSaveToApfsLocked();
    IOLockUnlock(lk);
    if (rc != 0) return rc;
    return (res == kObjOk) ? 0 : EIO;
}

extern "C" void fuxi_qtee_compat_close(struct fuxi_qtee_compat_app *app) {
    if (!app || app->obj == kObjNull) return;
    IOLock *lk = getQteeLock();
    if (!lk) return;
    IOLockLock(lk);
    int32_t res = 0;
    uint32_t op = app->is_external ? kCompatAppUnload : kCompatAppDisconn;
    (void)qteeInvoke(app->obj, op, nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &res);
    (void)qteeInvoke(app->obj, kOpRelease, nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &res);
    IOLockUnlock(lk);
    memset(app, 0, sizeof(*app));
}
