/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * CameraProbe.cpp - Board entry point for Xiaomi 13 (fuxi) SM8550 cameras (drivers/FuxiCamera).
 *
 * Enabled by default (cam=1; pass cam=0 to disable). Runs asynchronously so boot is never blocked,
 * probes all 4 physical sensors (IMX800 rear wide, OV13B10 rear ultrawide, S5K3K1 rear 3.2x tele,
 * OV32C front) plus factory EEPROM/VCM/OIS in kernel space, publishes verified camera-rear and
 * camera-front presence flags on IODeviceTree:/arm-io/isp for MobileGestalt, and exposes them via
 * the pure-kernel Virtual UVC 1.1 host controller (FuxiVirtualUvc.cpp).
 */
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include "QcomCameraDarwin.h"

extern "C" void fuxi_uvc_start(void) __attribute__((weak_import));

namespace {

void publishIspPresenceNode(const QcomCameraInfo &info)
{
    const bool hasRear = (info.rear_probed != 0u || info.ultra_probed != 0u || info.tele_probed != 0u);
    const bool hasFront = (info.front_probed != 0u);
    if (!hasRear && !hasFront) return;

    IORegistryEntry *armIo = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
    if (!armIo) return;

    IORegistryEntry *isp = IORegistryEntry::fromPath("/arm-io/isp", gIODTPlane);
    bool created = false;
    if (!isp) {
        OSDictionary *dict = OSDictionary::withCapacity(4);
        if (dict) {
            isp = new IORegistryEntry;
            if (isp && isp->init(dict)) {
                isp->setName("isp", gIODTPlane);
                if (isp->attachToParent(armIo, gIODTPlane)) {
                    created = true;
                } else {
                    isp->release();
                    isp = nullptr;
                }
            } else if (isp) {
                isp->release();
                isp = nullptr;
            }
            dict->release();
        }
    }

    if (isp) {
        const uint32_t one = 1u;
        if (hasRear) {
            if (OSData *d = OSData::withBytes(&one, sizeof(one))) {
                isp->setProperty("camera-rear", d);
                d->release();
            }
        }
        if (hasFront) {
            if (OSData *d = OSData::withBytes(&one, sizeof(one))) {
                isp->setProperty("camera-front", d);
                d->release();
            }
        }
        if (!created) isp->release();
        else isp->release();
    }
    armIo->release();
}

void cameraWorker(void *, wait_result_t)
{
    thread_set_thread_name(current_thread(), "fuxi-camera");
    /* Allow QcomDwc3 / IOUSBHostFamily initial load to settle before attaching Virtual UVC. */
    IOSleep(4500);
    const int rc = qcom_camera_probe();
    QcomCameraInfo info{};
    qcom_camera_get_info(&info);
    IOLog("[fuxi-cam] probe rc=%d err=%d cci=(%#x,%#x) wide=%u(%#x) ultra=%u(%#x) tele=%u(%#x) front=%u(%#x)\n",
          rc, info.bringup_error, info.cci0_ver, info.cci1_ver,
          info.rear_probed, info.rear_chip_id,
          info.ultra_probed, info.ultra_chip_id,
          info.tele_probed, info.tele_chip_id,
          info.front_probed, info.front_chip_id);
    if (rc == 0) {
        publishIspPresenceNode(info);
        if (&fuxi_uvc_start) {
            fuxi_uvc_start();
        }
    }
    thread_terminate(current_thread());
}
}  // namespace

extern "C" void fuxi_camera_probe(void)
{
    unsigned enabled = 1;
    PE_parse_boot_argn("cam", &enabled, sizeof(enabled));
    if (!enabled) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(cameraWorker, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
