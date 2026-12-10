# Time-My-Galaxy

CVE-2026-98260 timerfd exploit and Shizuku launcher for Samsung devices.
Payloads are keyed by the Samsung PDA string from
`ro.build.version.incremental`.

The exploit runs as the Android shell user (uid 2000) and loads the selected
provider, KernelSU 3.2.5 (`me.weishu.kernelsu`) or KernelSU-Next 3.4.2
(`com.rifsxd.ksunext`). It never runs inside the app sandbox. The shell comes
from the app's own adb port when that is set up, and from Shizuku otherwise, so
only the first run on a device needs Shizuku.

Payloads are not bundled in the APK and are not needed to build it. On first
use the app downloads the signed bundle for the running build and keeps it for
offline use. The app needs Android 12 or newer. The green Material 3 interface
has three pages: Exploit, Tools, and History.

## Layout

- `app/` Android app sources and resources
- `payloads/<BUILD>/profile.json` per-build profile
- `payloads/ksud-<release>` KernelSU helper per kernel release
- `payloads/ksud-next-<release>` KernelSU-Next helper per kernel release
- `exploit/` payload sources and build script
- `tools/` firmware porting and packing scripts

## Build

The APK needs JDK 17 and Android SDK platform 35:

```sh
./build.sh
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Payload binaries are compiled separately and are not part of the APK:

```sh
./exploit/build.sh
```

Compiling payloads also needs `aarch64-linux-gnu-gcc`. A signed release APK
needs a keystore properties file:

```sh
./build.sh release /path/to/keystore.properties
```

## Payloads

Supported builds:

- `S731BXXU9CZIF`
- `S731BXXS9CZJ2`
- `S731BXXS8BZG1`
- `S731BXXUACZJC`
- `S731NKSU9CZIF`
- `S731NKSS9BZH2`
- `A376BXXS6BZJ1`
- `S731U1UES7BZF3`
- `X236BXXS7BZI3`
- `X236BXXU7CZK7`
- `A556EXXUIEZJ1`
- `A556EXXSJEZK2`
- `A556BXXSJEZK2`
- `A566BXXSFDZK1`
- `S721BXXUEEZIF`
- `S721BXXUFEZJ6`
- `S721BXXSGEZK1`
- `S721WVLUEEZIF`
- `X210XXSCEZEB`
- `S731BXXSBCZK3`
- `A376BXXS7BZK1`
- `A376BXXU1AZB7`

Each build has a porter-generated `payloads/<BUILD>/profile.json`, and its
kernel release needs a `payloads/ksud-<release>` helper. A
`payloads/ksud-next-<release>` helper adds the KernelSU-Next provider to the
same release. The packer keys both helpers by kernel release, so one file
covers every build with the same kernel. The app downloads only
the manifest and bundle for the running build, verifies the signature and file
hashes, and stores them in app-private storage. If the server is unreachable,
the last saved bundle is verified again and used, so the first run needs
internet.

The packer also signs `index.json`, the catalogue shown under **Supported
builds**. The index is not needed to run an exploit. The porter's `verified`
flag is set only after a run succeeds on that firmware.

## Use

1. Start Shizuku as the shell user. Only the first run needs it: setting up the
   app's adb shell needs root, and root comes from that run.
2. Open the app and approve the automatic Shizuku prompt.
3. Tap **Run exploit**. The app stages the signed payload into
   `/data/local/tmp/wr` and plants it. Leave the phone idle for 10-60 s.
4. Wait for `done`. The app then shows **Root checks** (root, ksud, modules,
   manager) and saves the run to **History** (last 30 runs).

From the second run on, Shizuku does not have to be running at all, not even
after a reboot: staging, the plant, and every root command go over the app's
adb shell. The log names the transport it actually uses.

One plant per boot. Run is disabled until a real reboot. A soft reboot does not
clear the ledger.

**Copy log** copies the current log. **Root command** runs `su -c <command>`
and shows its output; **Run checks** repeats the root checks at any time and
never gates a run. **Restart SystemUI** (root) reloads the interface.
**Soft reboot** runs `ksud soft-reboot`: the kernel stays up and root stays
loaded.

**Export diagnostics** writes every `/data/local/tmp/wr` log and the session
log to one uncapped file and opens the share sheet, without needing root.

**Repair manager** pins the hash-checked manager for the selected provider
without touching `/data/adb`; switching provider swaps managers on the next
run.

**Authorize download mode** sets the DMC byte the bootloader reads before it
accepts Odin, for firmware whose Download Mode shows the D2 screen while a lock
is set. Power off and go straight to Download Mode afterwards, and authorize
again before each attempt. It needs root, changes only that byte, and is an
undocumented Samsung interface: it may not work everywhere and does not unlock
the bootloader.

**KernelSU-Next** on Tools selects the provider: it decides which `ksud` is
staged, the late-load arguments, and which manager is pinned. It is offered only
when the bundle carries `ksud-next`.

**Load custom zip** runs a bundle you supply, once. It holds `wr_timerfd`,
`wr_exec`, one of `ksud` / `ksud-next`, optionally `profile.json` and `tmg.json`
(`{"build": "...", "flavor": "kernelsu" | "kernelsu-next"}`), is checked for
structure and hashes, and is deleted after the run.

**Supported builds** lists the signed index, marks verified, untested and
current builds, and falls back to the running build offline; tap a row to copy
its id.

**Dark mode** and the update check are on Tools. The check runs at most every
12 hours while online and installs a newer release through root or the app's
shell without a dialog.

### Root behaviour

Four switches on Tools decide what a run does beyond planting:

- **Disable modules** writes the `disable` file KernelSU skips into every
  module before `late-load`, from the ksu domain too; a soft reboot applies it.
- **Soft reboot after root** runs `ksud soft-reboot` 8 s after `done`, so the
  run is recorded first.
- **Auto root after reboot** reruns the exploit after a real reboot, never a
  soft one, and switches off rather than loop when a boot finds a run still
  pending. The notification follows the stages, and `su -c id` is polled for
  90 s; a miss leaves the switch on and the run marked unverified.
- **Force the DirtyFrag fallback** makes Run take the fallback before payload
  resolution. It is greyed out on 6.1 kernels, where DirtyFrag does not work.

### Adb shell

After the first successful run the app makes adbd listen on port 2071 with its
own key in `/data/misc/adb/adb_keys`; `persist.adb.tcp.port` keeps it across
reboots. Staging, planting, the live log and every root command use that shell,
with Shizuku only as the fallback. Tapping the transport chip re-probes the
port.

Progress and results arrive as notifications, so the app asks for the
permission on first open; a shell grants it at boot with `pm grant`.

## Process lifetime

The exploit is detached from the shell that planted it and survives closing the
app, restarting or stopping Shizuku, or force-stopping the app. It is still
killable by `SIGKILL`, root, LMKD, or reboot. Because a killed parked run would panic the kernel, after `done`
the app clears `panic_on_oops` and sets `oom_score_adj` to `-1000`. There is no
kill button: reboot is the only safe cleanup, and each boot allows one plant.

A successful plant parks because the fake pipe page it installed must stay
mapped.

## Reporting bugs

If a run fails or the app misbehaves, export diagnostics first. Open
**Tools**, tap **Export diagnostics**, and keep the file it creates. Then open
an issue and state the problem clearly, including the device model, firmware
build, and the diagnostics file.

Attach the exported file to the issue. It contains every log from
`/data/local/tmp/wr` plus the app session log.

## Porting

`tools/port_firmware.py` extracts offsets and metadata from a Samsung firmware
(`.tar.md5`, `boot.img`, `boot.img.lz4`, or raw ARM64 `Image`):

```sh
tools/port_firmware.sh AP_*.tar.md5
```

It needs `python3`, `nm`, `vmlinux-to-elf`, and `lz4`/`zstd`. Output goes to
`port-out/<BUILD>/`, with `offsets.h` for the build and `profile.json` for the
payload directory. Copy `profile.json` into `payloads/<BUILD>/` so the packer
can find the build, then build from the generated header:

```sh
PROFILE=port-out/<BUILD>/offsets.h BUILD=<BUILD> ./exploit/build.sh
```

Use `--verified` only after a run succeeds on that firmware. A build without a
`profile.json` or a matching `ksud` helper is not supported. Get the build id
with `adb shell getprop ro.build.version.incremental`.

`MEMSTART_PAGE` defaults to `0x80000` and is not derivable from firmware. Use
`--memstart-page` if the board reports a different `memstart_addr`.

## Fallback root

When a firmware has no payload and the kernel is not 6.1, the app offers the
DirtyFrag path (CVE-2026-43284) instead; **Force the DirtyFrag fallback** on
Tools makes that path win even when a payload is available, and does not apply
on 6.1, where the chain does not work. It is the mitschud/DirtyFrag chain
(itself derived from diabl0w/DFRoot), ported as a second root path: it writes
through the IpSec page cache into a system library, loads its own
`dfroot-<kmi>.ko`, and hands the manager's `libksud.so` to the kernel. Before it
runs, the fallback pins [diabl0w's KernelSU](https://github.com/diabl0w/KernelSU/releases)
(`KernelSU_samsung-v2.2_32687-release.apk`, `me.weishu.kernelsu`, versionCode
32687), which is the manager that project requires on Samsung. It shares its
package id with stock KernelSU, so the two replace each other: the fallback
installs this manager, and the next normal run pins the payload's own manager
again, because the kernel module comes from the payload's `ksud` and the
manager is the half that has to speak to it. It shares
this app's module and soft-reboot switches, needs the manager installed, and is
GPL-2.0-only like the rest of the project. The two kernel modules under
`app/src/main/jni/ko/` come from that project and must be rebuilt from its
`lkm/dfroot.c` when that file changes.

## Warning

This is a kernel exploit. A failed plant can leave stale timerqueue state and
panic the device. A panic is harmless: the kernel oopses, the device restarts,
and nothing is written to storage on the way down. Run it only on a device you
own and can recover with a hard reboot (Power + Volume Down, about 10 s).

## License

GPL-2.0-only, the same license as the Linux kernel. See `LICENSE`.
