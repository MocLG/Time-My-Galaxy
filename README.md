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

**Copy log** copies the current log.

**Root command** runs `su -c <command>` and shows output on Tools and in the
log. **Run checks** repeats the checks at any time. They are informational and
never gate a run.

**Restart SystemUI** reloads the interface and needs uid 0.

**Soft reboot** runs `ksud soft-reboot`, the same path as KernelSU Manager. The
kernel is not rebooted and root stays loaded.

**Export diagnostics** writes every `/data/local/tmp/wr` log plus the session
log to one uncapped text file and opens the share sheet. It works without root
and adds root-only files when `su` is available.

**Repair manager** pins the manager for the selected provider, either KernelSU
3.2.5 or KernelSU-Next 3.4.2, from a hash-checked APK and leaves `/data/adb`
alone. The pin also runs before an exploit but never blocks it. Switching
provider changes which manager the next run installs, and that run removes the
other one.

**Authorize download mode** sets the DMC authorization byte that the bootloader
reads before it accepts Odin. It helps on firmware where Download Mode answers
with the D2 screen while a screen lock is set. When it succeeds, power the phone
off and go straight to Download Mode, because Android restores the original bytes
while it starts. Authorize again before each attempt. The write needs root
and goes through the vendor's own vaultkeeper service, and only that one byte
changes. This is an undocumented Samsung interface: it may not work on every
firmware, and it does not unlock the bootloader.

**KernelSU-Next** on Tools selects the provider. The choice decides which
`ksud` is staged, which late-load arguments the helper passes, and which
manager is pinned. The switch is available only when the bundle for the
running build carries `ksud-next`.

**Load custom zip** runs a bundle you supply instead of the downloaded one, for
one plant. The zip may contain `wr_timerfd`, `wr_exec`, one of `ksud` /
`ksud-next`, an optional `profile.json`, and optionally `tmg.json` (`{"build":
"...", "flavor": "kernelsu" | "kernelsu-next"}`). It is staged like a normal
payload, checked for structure and file hashes, and deleted after the run.

**Supported builds** lists the signed index, marks verified or untested builds
and the current build, and falls back to the running build offline. Tap a row
to copy its build id.

**Dark mode** and the update check are on Tools. The check runs when the app
opens, at most every 12 hours and only while online, and installs a newer
release through root or the app's own shell without an app dialog. The header links the
version, commit, and any newer release.

### Root behaviour

Four switches on Tools decide what a run does beyond planting:

- **Disable modules** marks every installed module disabled, from the helper
  before `late-load` and again from the ksu domain afterwards, so a module that
  crashes the kernel comes back disarmed. The marker is the `disable` file
  KernelSU skips in `/data/adb/modules/<id>/`. On DEFEX builds the kernel
  context cannot create a file inside `/data/adb`, so the empty file is made on
  the same filesystem and renamed into the module directory, which moves the
  inode without writing data; a direct create stays as the fallback. A soft
  reboot reloads modules, so the markers take effect after one.
- **Soft reboot after root** runs `ksud soft-reboot` about 8 s after the helper
  reports `done`, so the app can record the run first. It uses the same ksud
  order as the Soft reboot button: the ksud staged for this run, then
  `/data/adb/ksud`. Its output goes to `wr_load.log`, so a refusal is visible.
- **Auto root after reboot** runs the exploit again after a real reboot. It
  never fires after a soft reboot, and it turns itself off when a boot arrives
  with a run still pending, so an interrupted boot cannot bootloop the phone.
  It plants over the adb shell, so it does not need Shizuku to be started once
  the reboot is done. The run is anchored by a foreground service, and the
  notification has a five-step progress bar with the stage as its title and the
  latest run line under it, so a quiet stretch is visible as slow rather than
  dead; its channel is `IMPORTANCE_DEFAULT` so the start is announced once,
  because a silent notification posted during boot was only noticed after the
  run was over. The last line is then posted as an ordinary notification,
  because the foreground one goes away with the service. Where Android refuses
  the `dataSync` type from a boot receiver it is started as `specialUse`
  instead. Root is confirmed with
  `su -c id`, polled for up to 90 s after `done`, because a shell that is still
  settling after boot is not a failed run: if it never answers, the run is
  recorded as unverified and the switch stays on, since the plant already
  happened and that boot is spent either way.
- **Force the DirtyFrag fallback** makes Run use the fallback before payload
  resolution, so a verified or untested payload is skipped. It is greyed out on
  6.1 kernels, where DirtyFrag does not work at all.

### Adb shell

After the first successful run the app turns adbd into a listener on port 2071,
appends its own key to `/data/misc/adb/adb_keys`, and restarts adbd detached,
because adbd parents the shell that would otherwise stop it. From then on every
root command goes over that shell and Shizuku is only the fallback. The port is
`persist.adb.tcp.port`, so it survives reboots.

The adb shell carries the whole run, not just the tools: the payload is staged
and planted over it. The app cannot write `/data/local/tmp` itself, so it copies
each staged file to its external files directory first, which uid 2000 can read,
and the shell copies it the rest of the way. That is one plain `cp` per file
instead of a byte pipe, so a boot with no Shizuku can plant normally, and the
byte digests are still verified after each copy.

Tapping the transport chip re-probes the port. It reports the adb shell when it
answers and only asks for Shizuku when nothing does.

The payload log is read over the adb shell as well: the app has no long-lived
stream there, so it rereads `run.log` once a second and appends only the new
part. A run without Shizuku is therefore just as readable while it happens as
one over Shizuku.

Progress and results arrive as a notification, so the app asks for the
notification permission on first open. A shell can grant it with no dialog
(`pm grant`), which is what auto root uses at boot, where there is no UI; the
permission prompt is the fallback when no shell answers.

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
