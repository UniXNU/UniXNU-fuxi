# UniXNU fuxi

Part of [UniXNU](https://github.com/UniXNU/UniXNU). Xiaomi 13 (`fuxi`, SM8550), built on [UniXNU-sm8550-common](https://github.com/UniXNU/UniXNU-sm8550-common) and [uefi-fuxi](https://github.com/UniXNU/uefi-fuxi).

Target: **iOS 27.0.1 (`24A446`, V57AP)** — 16 KiB CPU / 4 KiB GPU hybrid, `NativeMetal`, locked 120 Hz DPU 9.0 UBWC 4.0 scanout, pure-kernel audio/haptics/camera/sensors/baseband, and `AppleAuthStore`.

## Build & Boot

1. Run `.github/workflows/package.yml` (`macos-26`, `ram=12gb`; optional `root_image=true` for first-time `userdata-root-sparse.img` generation). Official HyperOS firmware inputs are extracted automatically.
2. First install (12+256 GB LUN 0 `userdata`):
   ```sh
   fastboot flash userdata userdata-root-sparse.img
   fastboot reboot bootloader
   ```
3. Boot:
   ```sh
   fastboot boot boot.img
   ```

Subsystem status and hardware verification records are maintained in [porting.toml](porting.toml).

## Changelog

### 2026-12-26
- **Zero-power-increase CPU & GPU optimizations (SM8550 / Adreno 740)**:
  - Stripped XNU `DEVELOPMENT` sanitizer and debug-tracking overhead (`patches/xnu/fuxi-perf-strip-dev-overhead.patch`: dropped `ubsan_minimal`, `iokitstats`, `iotracking`, `lock_stats`, `config_iotrace`, `importance_trace`, `config_memory_microstackshot`; enabled `config_skip_precise_user_kernel_time`).
  - Improved SM8550 AMP E/P scheduling (`patches/xnu/fuxi-edge-prime-cpu.patch` + `edge-pe-spill=1` in `package/BootWatchdogPolicy.c`): spill 6–8 thread workloads onto the 3 low-power A510 E-cores when P-cores are saturated, allow `BASEPRI_DEFAULT` user threads on idle Prime X3 (CPU 7), and keep `BG`/non-backed-up `UT` background tasks globally on A510 (`VDD_APC0`) to reduce power (`FP32 8T +25.3%~38.3%`, `FP64 8T +13.7%~27.2%`, `GEMM 1T +10.6% / 8T peak +19.3%`, `L3 latency -16.8%`).
  - Routed FMA-heavy Adreno 740/750 compute shaders to VALU (`ir3_nosalu`) in `NativeMetal` (`GPU FP32 +89.1%`, `GPU FP16 +338.2%`, compute time/energy `-55.4%`).
