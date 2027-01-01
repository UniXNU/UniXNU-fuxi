/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * FuxiQtee.h - SM8550 (Xiaomi 13 / fuxi) QTEE ShmBridge, SMCInvoke transport,
 * QSEE listeners (RPMB 0x2000 via ShengUfs LU 0xC4, FS 0x0a, GPFS 0x7000, TIME 0x0b),
 * and CQSEEComCompatAppLoader (UID 122) TA loader & session transport.
 */
#ifndef FUXI_QTEE_H
#define FUXI_QTEE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct fuxi_qtee_compat_app {
    uint32_t obj;
    uint32_t arch_type;     /* 1 = 32-bit, 2 = 64-bit */
    uint16_t rgn_slot;      /* 0 = builtin, >= 1 = cached external ShmBridge slot */
    bool     is_external;
};

struct fuxi_qtee_diag {
    uint32_t initialized;
    int32_t  shm_mode;      /* 0=disabled, 1=hyp-self-owner, 2=hlos-vmid */
    uint32_t client_env;
    uint32_t listeners_mask;/* bit0=rpmb, bit1=fs, bit2=time, bit3=gpfs */
    uint32_t rpmb_ops;
    uint32_t fs_ops;
    uint32_t gpfs_ops;
    uint32_t time_ops;
    int32_t  last_err;
    int32_t  last_smc_sr;
    int32_t  last_obj_res;
    uint32_t last_cb_srvr;
    uint32_t last_cb_op;
    uint32_t rpmb_last_cmd;
    int32_t  rpmb_info_rc;
    uint32_t rpmb_sectors;
    uint32_t rpmb_rel_wr;
    int32_t  rpmb_xfer_rc;
    uint32_t vfs_seeded;
    uint32_t vfs_persisted;
    int32_t  vfs_sync_rc;
    char     vfs_last_miss[96];
};

/* Pre-allocate contiguous DMA buffers at early boot before RAM fragments (prevents ENOMEM). */
void fuxi_qtee_prealloc_boot_buffers(void);

/* Initialize SM8550 QTEE ShmBridge, root clientEnv, and QSEE listeners. */
int fuxi_qtee_init(void);

/* Query QTEE diagnostic state. */
void fuxi_qtee_get_diag(struct fuxi_qtee_diag *out);

/* Copy recent VFS FS/GPFS trace (pure RAM, temporary bring-up probe). */
size_t fuxi_qtee_copy_vfs_trace(char *dst, size_t cap);

/* Open a built-in/already-loaded legacy QSEE TA (e.g. "keymaster64") via UID 122 op=2. */
int fuxi_qtee_compat_open_builtin(const char *app_name, struct fuxi_qtee_compat_app *app_out);

/* Load a split MBN TA from modem FAT16 ("modem:<fw_base>", e.g. "gffuxi") via UID 122 op=0. */
int fuxi_qtee_compat_open_split_fw(const char *fw_base, const char *app_name,
                                   struct fuxi_qtee_compat_app *app_out);

/* Send a synchronous command buffer to an open legacy QSEE TA (ICompatApp op=0, counts=0x0424). */
int fuxi_qtee_compat_send(const struct fuxi_qtee_compat_app *app,
                          const void *req, size_t req_len,
                          void *rsp, size_t rsp_len);

/* Allocate/get a named shared ShmBridge ION payload buffer for QSEECom_send_modified_cmd. */
int fuxi_qtee_compat_ion_alloc(const char *tag, size_t size, uint32_t *rgn_handle_out, uint8_t **va_out, size_t *sz_out);

/* Send a QSEECom_send_modified_cmd with up to 2 ION IMemRegions patched at req + off0 / req + off1. */
int fuxi_qtee_compat_send_modified2(const struct fuxi_qtee_compat_app *app,
                                    const void *req, size_t req_len,
                                    void *rsp, size_t rsp_len,
                                    uint32_t ion0_handle, uint32_t ion0_offset,
                                    uint32_t ion1_handle, uint32_t ion1_offset);

/* Disconnect (builtin, op=1) or unload (external, op=2) and release an ICompatApp handle. */
void fuxi_qtee_compat_close(struct fuxi_qtee_compat_app *app);

#ifdef __cplusplus
}
#endif

#endif /* FUXI_QTEE_H */
