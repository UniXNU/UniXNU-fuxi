/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * FuxiOpticalFp.h - Xiaomi 13 (fuxi, SM8550) Goodix Shenzhen optical under-display
 * fingerprint driver & QTEE TA interface.
 */
#ifndef FUXI_OPTICAL_FP_H
#define FUXI_OPTICAL_FP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Calibrated FOD box in FTM5 10x super-resolution units (10800 x 24000). */
#define FUXI_FP_FOD_X0_10X   4420
#define FUXI_FP_FOD_Y0_10X   20520
#define FUXI_FP_FOD_X1_10X   6380
#define FUXI_FP_FOD_Y1_10X   22480
#define FUXI_FP_FOD_PAD_10X  200

/* Initialize /dev/fuxi-fp character device and publish /arm-io/mesa DT node. */
void fuxi_fp_boot_init(void);

/* Notify fingerprint driver of FTM5 touch state (10x super-resolution coords). */
void fuxi_fp_notify_touch(int x10, int y10, int down);

/* Run hardware + QTEE + gffuxi + keymaster64 bring-up probe. */
int fuxi_fp_run_probe(void);

/* Format human-readable live status string for hw.unixnu_fp_status. */
size_t fuxi_fp_format_status(char *buf, size_t cap);

/* Publish /arm-io/mesa DT node (without mesaType) so iOS selects Touch ID. */
int fuxi_fp_publish_mesa_dt(void);

#ifdef __cplusplus
}
#endif

#endif /* FUXI_OPTICAL_FP_H */
