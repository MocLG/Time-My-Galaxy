# Time-My-Galaxy

CVE-2026-98260 timerfd exploit with DirtyFrag support for Samsung devices.
Payloads are keyed by the Samsung PDA string from
`ro.build.version.incremental`.

The exploit runs as the Android shell user (uid 2000) and loads the selected
provider, KernelSU 3.2.5 (`me.weishu.kernelsu`), KernelSU-Next 3.4.2
(`com.rifsxd.ksunext`), or BakaSU 1.0.0 (`com.resukisu.resukisu`). It never runs
inside the app sandbox. The shell comes from the app's own adb port when that is
set up, and from Shizuku otherwise, so only the first run on a device needs
Shizuku.

Payloads are not bundled in the APK and are not needed to build it. On first
use the app downloads the signed bundle for the running build and keeps it for
offline use. The app needs Android 12 or newer. The green Material 3 interface
has three pages: Exploit, Tools, and History.

## Layout

- `app/` Android app sources and resources
- `payloads/<BUILD>/profile.json` per-build profile
- `payloads/ksud-<release>` KernelSU helper per kernel release
- `payloads/ksud-next-<release>` KernelSU-Next helper per kernel release
- `payloads/ksud-bakasu-<release>` BakaSU helper per kernel release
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

Every build below has its own timerfd payload. A firmware that is not listed
has none: on a kernel other than 6.1 the app offers the DirtyFrag fallback
instead (see [Fallback root](#fallback-root)).

Supported builds:

| Build | Device | Build | Device |
| ----- | ------ | ----- | ------ |
| `S731BXXU9CZIF` | SM-S731B | `S731BXXS9CZJ2` | SM-S731B |
| `S731BXXS8BZG1` | SM-S731B | `S731BXXUACZJC` | SM-S731B |
| `S731BXXSBCZK3` | SM-S731B | `S731U1UES7BZF3` | SM-S731U1 |
| `S731NKSU9CZIF` | SM-S731N | `S731NKSS9BZH2` | SM-S731N |
| `A376BXXS6BZJ1` | SM-A376B | `A376BXXS7BZK1` | SM-A376B |
| `A376BXXU1AZB7` | SM-A376B | `A566BXXSFDZK1` | SM-A566B |
| `A556EXXUIEZJ1` | SM-A556E | `A556EXXSJEZK2` | SM-A556E |
| `A556BXXSJEZK2` | SM-A556B | `A376BXXU5BZI6` | SM-A376B |
| `X236BXXS7BZI3` | SM-X236B | `X236BXXU7CZK7` | SM-X236B |
| `S721BXXUEEZIF` | SM-S721B | `S721BXXUFEZJ6` | SM-S721B |
| `S721BXXSGEZK1` | SM-S721B | `S721WVLUEEZIF` | SM-S721W |
| `A556BXXSHDZH6` | SM-A556B | `A576BXXS8BZL1` | SM-A576B |
| `X920XXUBEZJ5` | SM-X920 | `X238UVLU8CZK7` | SM-X238U |
| `A376U1UES7BZK1` | SM-A376U1 | `A376EXXS3AZF6` | SM-A376E |
| `X820XXSBEZK3` | SM-X820 | `M346BXXUEGZK2` | SM-M346B |
| `A556EXXSECZDE` | SM-A556E | `X920XXSBEZK3` | SM-X920X |
| `X926BXXUBEZK4` | SM-X926B | `S731BXXSCCZL1` | SM-S731B |
| `F971BXXS4AZK5` | SM-F971B | `F971BXXU3AZJ8` | SM-F971B |
| `A065FXXUBCZD2` | SM-A065F | `A075FXXS8DZL1` | SM-A075F |
| `A065FXXSHCZL1` | SM-A065F | `A556EXXSKEZL2` | SM-A556E |
| `S916BXXSAGZL3` | SM-S916B | `A166PXXU9EZK4` | SM-A166P |
| `A076BXXS6CZK4` | SM-A076B | `F971BXXS5AZL5` | SM-F971B |
| `S931BXXSEDZL1` | SM-S931B | `E156BXXUCEZK7` | SM-E156B |
| `A075FXXS8DZL7` | SM-A075F | `A346EXXSIGZL2` | SM-A346E |
| `A165FXXSCEZL2` | SM-A165F | `A376EXXS7BZK1` | SM-A376E |
| `X620XXSCDZL1` | SM-X620 | `S938USQSEDZL3` | SM-S938U |
| `A156U1UEUDFZK6` | SM-A156U1 | `A356BXXSEEZL1` | SM-A356B |
| `A366BXXSEDZL1` | SM-A366B | `A566BXXSGDZL1` | SM-A566B |

Each build has a porter-generated `payloads/<BUILD>/profile.json`, and its
kernel release needs a `payloads/ksud-<release>` helper. Kernels with the Rust
ashmem driver have their unused `IMG_ASHMEM_*` offsets stubbed to 0 and work
with the wroot pipe path only. A
`payloads/ksud-next-<release>` helper adds the KernelSU-Next provider to the
same release, and a `payloads/ksud-bakasu-<release>` helper adds the BakaSU
provider; BakaSU is packed for the same releases as KernelSU-Next. The packer
keys each helper by kernel release, so one file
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
run. If a newer manager than the pinned one is installed, the app asks before
reinstalling the pinned older version; choosing to keep it leaves the newer
manager in place and the run continues.

**Authorize download mode** sets the DMC byte the bootloader reads before it
accepts Odin, for firmware whose Download Mode shows the D2 screen while a lock
is set. Power off and go straight to Download Mode afterwards, and authorize
again before each attempt. It needs root, changes only that byte, and is an
undocumented Samsung interface: it may not work everywhere and does not unlock
the bootloader.

The three-button provider selector (KernelSU / KernelSU-Next / BakaSU) on Tools
decides which `ksud` is staged, the late-load arguments, and which manager is
pinned. The KernelSU-Next and BakaSU buttons are enabled only when the loaded
bundle carries `ksud-next` / `ksud-bakasu`; a custom zip forces its flavor.

**Load custom zip** runs a bundle you supply, once. It holds `wr_timerfd`,
`wr_exec`, one of `ksud` / `ksud-next` / `ksud-bakasu`, optionally `profile.json`
and `tmg.json` (`{"build": "...", "flavor": "kernelsu" | "kernelsu-next" | "bakasu"}`),
is checked for structure and hashes, and is deleted after the run.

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

The porter derives the struct layout offsets from the kernel BTF data and
the arm64 vmemmap base from the kernel version and VA layout. Older profiles
without these keys use the 6.1 and 6.6 defaults.

`MEMSTART_PAGE` defaults to `0x80000` as an offline fallback. The payload
measures `memstart_addr` at runtime from the calibrated base and uses the
profile value only when that measurement is not available. Use
`--memstart-page` to set a different fallback.

## Fallback root

When a firmware has no payload and the kernel is not 6.1, the app offers the
DirtyFrag path (CVE-2026-43284) instead; **Force the DirtyFrag fallback** on
Tools makes that path win even when a payload is available, and does not apply
on 6.1, where the chain does not work.

## Warning

This is a kernel exploit. A failed plant can leave stale timerqueue state and
panic the device. A panic is harmless: the kernel oopses, the device restarts,
and nothing is written to storage on the way down. Run it only on a device you
own and can recover with a hard reboot (Power + Volume Down, about 10 s).

## License

GPL-2.0-only, the same license as the Linux kernel. See `LICENSE`.
