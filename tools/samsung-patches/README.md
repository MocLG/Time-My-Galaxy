# Samsung KDP/RKP/DEFEX port for KernelSU-Next 3.4.2 and SukiSU Nova 3.0.0

On Samsung firmware whose kernel protects rodata (KDP/RKP), the stock
KernelSU-Next and SukiSU Nova modules hang the device right after loading:
`ksu_patch_text()` writes the syscall table (and other rodata) inside
`stop_machine()`, the store never completes, RCU stalls and the secure
watchdog resets the phone.

Legacy KernelSU 3.2.5 payloads are built with the
`samsung-kdp-rkp-defex` patch (`CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT`): the
module logs `patch_text disabled for this Samsung target` and falls back to
the KDP credential path, DEFEX credential sync and a kretprobe-based
sucompat. Upstream KernelSU-Next / SukiSU Nova have none of that code.

`kernelsu-next-3.4.2-samsung.patch` and `kernelsu-nova-3.0.0-samsung.patch`
are that patch ported to the two forks (source diff against the upstream
tags). They add:

- `kernel/compat/samsung_kdp.c`, `kernel/compat/samsung_defex.c`,
  `kernel/include/ksu_samsung_kdp.h`
- `kernel/Kbuild`: compat objects and the
  `CONFIG_KSU_SAMSUNG_{KDP,RKP,DEFEX,NO_PATCH_TEXT}` ccflags
- `kernel/core/init.c`: KDP/DEFEX init and exit, symbol resolver before
  `prepare_creds`
- `kernel/hook/arm64/patch_memory.c`: `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT`
  makes `ksu_patch_text()` fail with `-EOPNOTSUPP`
- `kernel/hook/arm64/syscall_hook.c`: `ksu_syscall_table_hook()` returns an
  error; the dispatcher is disabled when its slot cannot be patched
- `kernel/hook/syscall_hook_manager.c`: when the dispatcher is unavailable,
  install the Samsung sucompat kprobes (execve/newfstatat/faccessat/statx/
  faccessat2) and the `__arm64_sys_setresuid` kretprobe
- `kernel/hook/tp_marker.c`, `kernel/policy/app_profile.c`: `ksu_put_cred`,
  `ksu_samsung_kdp_commit_creds`, `ksu_samsung_defex_sync_current`
- `kernel/feature/sucompat.c`: `ksu_sucompat_exit` without `__exit`
- `userspace/ksud/src/late_load.rs` + `utils.rs`: no daemonize, stage the
  daemon from `/data/local/tmp/.ksud-stage` before the module load changes
  the security context, `finish_install`, drop the `am` manager restart

## Build

Kernel module, in the DDK container
`ghcr.io/ylarod/ddk-min:android14-6.1-20261202`:

    sed -i "s/6.1.166-dirty/<kernel release>/g" \
        $KDIR/include/generated/utsrelease.h $KDIR/include/config/kernel.release
    CONFIG_KSU=m CONFIG_KSU_SAMSUNG_KDP=y CONFIG_KSU_SAMSUNG_RKP=y \
    CONFIG_KSU_SAMSUNG_DEFEX=y CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT=y \
    CC=clang make -j$(nproc)
    llvm-strip -d kernelsu.ko

`<kernel release>` is the device's `uname -r`, e.g.
`6.1.162-android14-11-abX820XXSBEZK3` for the SM-X820 builds.

Nova computes `KSU_VERSION` from the GitHub commit count; the v3.0.0 build
must report 30000, so `kernel/Kbuild` is pinned to `KSU_VERSION := 30000`
(see the nova patch) when building from a clone whose count differs.

ksud: copy `kernelsu.ko` to
`userspace/ksud/bin/aarch64/android14-6.1_kernelsu.ko` and cross-compile
with NDK r27c and the API 30 clang wrappers (API 24 lacks
`__system_property_read_callback`):

    CC_aarch64_linux_android=aarch64-linux-android30-clang \
    AR_aarch64_linux_android=llvm-ar \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=aarch64-linux-android30-clang \
    LIBCLANG_PATH=/usr/lib/x86_64-linux-gnu \
    cargo build --release --target aarch64-linux-android -p ksud

The resulting `ksud` replaces `payloads/ksud-next-<release>` /
`payloads/ksud-nova-<release>`.

## Result

Verified on SM-X820 (Android 17, `6.1.162-android14-11-abX820XXSBEZK3`):
both modules load, `su -c id` returns `uid=0(root)` with `u:r:ksu:s0`, and
the KDP task-scoped credential path is active.

## Nova late-load does not write "done"

SukiSU Nova's `late_load::run()` completes (module loaded, root live) but
the `wr_load.sh` shell and its `sh -c` child disappear at the same moment
ksud returns; `wr_load.log` never gets `late_rc=0` / `done`. The app's
supervision therefore accepts the loaded module as completion
(`MainActivity.lateLoadLanded()`): `late-load:` in the log tail plus
`kernelsu` in `/proc/modules`.
