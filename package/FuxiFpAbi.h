/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * FuxiFpAbi.h - Shared kernel/userland ABI for Xiaomi 13 (fuxi, SM8550) Goodix
 * Shenzhen optical under-display fingerprint driver: /dev/fuxi-fp (0600, root:wheel).
 *
 * Compatible with the annibale Touch ID / libBKDM1.dylib userspace protocol.
 */
#ifndef _FUXI_FP_ABI_H_
#define _FUXI_FP_ABI_H_

#include <stdbool.h>
#include <stdint.h>
#include <sys/ioccom.h>

#define FUXI_FP_DEVICE              "/dev/fuxi-fp"
#define FUXI_FP_ABI_VERSION         1u
#define FUXI_FP_MAX_IDENTITIES      5u
#define FUXI_FP_MAX_ACM_CTX         64u

/* Calibrated optical FOD sensor box on Xiaomi 13 1080 x 2400 Samsung E6 panel. */
#define FUXI_FP_PANEL_W             1080u
#define FUXI_FP_PANEL_H             2400u
#define FUXI_FP_FOD_X0              442u
#define FUXI_FP_FOD_Y0              2052u
#define FUXI_FP_FOD_X1              638u
#define FUXI_FP_FOD_Y1              2248u
#define FUXI_FP_FOD_PAD_PX          20u

enum fuxi_fp_op {
    FUXI_FP_OP_IDLE   = 0u,
    FUXI_FP_OP_ENROLL = 1u,
    FUXI_FP_OP_MATCH  = 2u,
    FUXI_FP_OP_DETECT = 3u,
};

struct fuxi_fp_identity_rec {
    uint32_t slot_id;       /* 1..5 */
    uint32_t uid;           /* iOS user ID (501) */
    uint8_t  uuid[16];      /* BiometricKitIdentity UUID */
    char     name[64];      /* User-visible finger name */
};

struct fuxi_fp_status {
    uint32_t version;
    uint32_t powered;
    uint32_t fw_open;
    uint32_t km_ready;
    uint32_t gk_ready;
    uint32_t panel_on;
    uint32_t fod_down;
    uint32_t fod_px;
    uint32_t fod_py;
    uint32_t gpio41_cfg;
    uint32_t gpio41_io;
    uint32_t gpio40_cfg;
    uint32_t gpio40_io;
    uint32_t identity_count;
    uint32_t active_op;
    int32_t  last_ta_status;
    int32_t  last_errno;
    uint32_t lhbm_mode;
    uint64_t chip_id;
    uint64_t gk_sid;
    uint64_t authenticator_id;
};

struct fuxi_fp_probe_res {
    uint64_t fpapp_chip_id;
    uint64_t authenticator_id;
    uint32_t fpapp_ok;
    int32_t  open_fw_status;
    int32_t  sensor_init_status;
    int32_t  algo_init_status;
    int32_t  auth_init_status;
    int32_t  enumerate_status;
    uint32_t ta_finger_count;
    uint32_t synced_identities;
};

struct fuxi_fp_list {
    uint32_t count;
    uint32_t reserved;
    struct fuxi_fp_identity_rec items[FUXI_FP_MAX_IDENTITIES];
};

struct fuxi_fp_enroll_begin {
    uint32_t uid;
    uint8_t  uuid[16];
    char     name[64];
    uint32_t slot_id_out;
    int32_t  ta_status;
};

struct fuxi_fp_enroll_step {
    uint32_t timeout_ms;
    uint32_t wait_finger;
    int32_t  ta_status;
    int32_t  capture_code;
    uint32_t steps_remaining;
    uint32_t total_steps;
    uint32_t done;
    uint32_t committed;
};

struct fuxi_fp_match_req {
    uint32_t uid;                   /* 0xffffffffu = any user */
    uint32_t timeout_ms;
    uint32_t wait_finger;
    uint32_t for_unlock;
    uint32_t for_credential_set;
    uint32_t acm_context_len;
    uint8_t  acm_context[FUXI_FP_MAX_ACM_CTX];
    int32_t  ta_status;
    int32_t  match_status;          /* 1 = match, -1 = no match, 0 = timeout/canceled */
    uint32_t bio_unlock_armed;
    uint32_t acm_granted;
    struct fuxi_fp_identity_rec matched;
};

enum fuxi_fp_delete_mode {
    FUXI_FP_DELETE_BY_UUID = 0u,
    FUXI_FP_DELETE_BY_SLOT = 1u,
    FUXI_FP_DELETE_ALL_UID = 2u,
    FUXI_FP_DELETE_ALL     = 3u,
};

struct fuxi_fp_delete_req {
    uint32_t mode;
    uint32_t slot_id;
    uint32_t uid;
    uint8_t  uuid[16];
    int32_t  ta_status;
};

#define FUXI_FP_IOC_GET_STATUS      _IOR('F', 1, struct fuxi_fp_status)
#define FUXI_FP_IOC_PROBE           _IOR('F', 2, struct fuxi_fp_probe_res)
#define FUXI_FP_IOC_LIST            _IOR('F', 4, struct fuxi_fp_list)
#define FUXI_FP_IOC_ENROLL_BEGIN    _IOWR('F', 5, struct fuxi_fp_enroll_begin)
#define FUXI_FP_IOC_ENROLL_STEP     _IOWR('F', 6, struct fuxi_fp_enroll_step)
#define FUXI_FP_IOC_MATCH           _IOWR('F', 7, struct fuxi_fp_match_req)
#define FUXI_FP_IOC_CANCEL          _IO('F', 8)
#define FUXI_FP_IOC_DELETE          _IOWR('F', 9, struct fuxi_fp_delete_req)
#define FUXI_FP_IOC_DISPLAY_STATE   _IOW('F', 10, uint32_t)
#define FUXI_FP_IOC_DROP_UNLOCK     _IO('F', 11)
#define FUXI_FP_IOC_WAIT_FINGER     _IOWR('F', 12, uint32_t)

#endif /* _FUXI_FP_ABI_H_ */
