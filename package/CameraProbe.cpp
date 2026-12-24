/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * CameraProbe.cpp - Board entry point for Xiaomi 13 (fuxi) SM8550 cameras (drivers/FuxiCamera).
 *
 * Enabled by default (cam=1; pass cam=0 to disable). Runs asynchronously so boot is never blocked,
 * probes all 4 physical sensors (IMX800 rear wide, OV13B10 rear ultrawide, S5K3K1 rear 3.2x tele,
 * OV32C front) plus factory EEPROM/VCM/OIS in kernel space, publishes the V57AP-aligned
 * IODeviceTree:/arm-io/isp nub for MobileGestalt and AppleH16CamIn, and registers the pure-kernel
 * AppleH16CamIn / AppleH16CamInUserClient bridge (FuxiAppleH16CamIn.cpp). Virtual UVC stays
 * opt-in via cam-uvc=1.
 */
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include "FuxiAppleH16Abi.h"
#include "FuxiAppleH16CamIn.h"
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
    if (!isp) {
        IOService *nub = new IOService;
        OSDictionary *dict = OSDictionary::withCapacity(8);
        if (nub && dict && nub->init(dict)) {
            nub->setName("isp");
            nub->setName("isp", gIODTPlane);
            IOService *platform = IOService::getPlatform();
            if (platform) {
                (void)nub->attach(platform);
                (void)nub->start(platform);
            }
            if (nub->attachToParent(armIo, gIODTPlane)) {
                isp = nub;
            } else {
                nub->release();
            }
        } else if (nub) {
            nub->release();
        }
        if (dict) dict->release();
    }

    if (isp) {
        const uint32_t one = 1u;
        unsigned plat = FUXI_H16_PLATFORM_V57;
        if (!PE_parse_boot_argn("h16-plat", &plat, sizeof(plat))) {
            (void)PE_parse_boot_argn("camPlatform", &plat, sizeof(plat));
        }
        const uint32_t sensorType = static_cast<uint32_t>(plat);
        static const char kCompat[] = "isp,isp-generic-ex\0isp,s5l8960x";
        static const char kDevType[] = "isp";
        static const char kRole[] = "ISP";

        if (OSData *d = OSData::withBytes(kCompat, sizeof(kCompat))) {
            isp->setProperty("compatible", d);
            d->release();
        }
        if (OSData *d = OSData::withBytes(kDevType, sizeof(kDevType))) {
            isp->setProperty("device_type", d);
            d->release();
        }
        if (OSData *d = OSData::withBytes(kRole, sizeof(kRole))) {
            isp->setProperty("role", d);
            d->release();
        }
        if (OSData *d = OSData::withBytes(&sensorType, sizeof(sensorType))) {
            isp->setProperty("sensor-type", d);
            d->release();
        }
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
        if (OSData *d = OSData::withBytes(&one, sizeof(one))) {
            isp->setProperty("face-detection-support", d);
            d->release();
        }
        if (info.rear_probed != 0u || info.tele_probed != 0u) {
            if (OSData *d = OSData::withBytes(&one, sizeof(one))) {
                isp->setProperty("has-sphere", d);
                d->release();
            }
        }
        isp->release();
    }
    armIo->release();
}

void cameraWorker(void *, wait_result_t)
{
    thread_set_thread_name(current_thread(), "fuxi-camera");
    unsigned uvcEnabled = 0;
    PE_parse_boot_argn("cam-uvc", &uvcEnabled, sizeof(uvcEnabled));
    unsigned h16Enabled = 1;
    PE_parse_boot_argn("cam-h16", &h16Enabled, sizeof(h16Enabled));

    /* Let platform / IOSurfaceRoot settle before registering AppleH16CamIn (longer only if Virtual UVC enabled). */
    IOSleep(uvcEnabled ? 4500u : 1500u);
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
        if (h16Enabled) {
            fuxi_apple_h16_camin_start();
        }
        if (uvcEnabled && &fuxi_uvc_start) {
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
