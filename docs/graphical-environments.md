# Graphical User Environments in Bomtree OS

This document defines the architecture for first-class, easily switchable graphical desktop environments in Bomtree OS across `bomtree`, `bomtree-system`, and `bomtree-demo`. It is designed around Bomtree's core invariants: an immutable composefs `/usr`, a mutable factory-synced `/etc`, `systemd` as PID 1, and atomic `soft-reboot` generations.

---

## 1. Overview & Design Goals

- **Zero `/usr` path conflicts:** Multiple desktop environments and display managers must coexist cleanly in a single composefs closure.
- **Easy switching and toggling:** Enable, disable, add, or switch desktops via `/etc/bomtree/system.bt` or a thin `bomtree desktop` CLI, without editing unit files by hand.
- **Fast, safe transitions:** Desktop changes are userspace-only and apply via `systemctl soft-reboot`, with `bomtree rollback` and `systemd-boot` as instant fallbacks.
- **Lightweight browser demo:** Ship a minimal, mouse-friendly Wayland desktop (`labwc`) suitable for `bomtree-demo` (`waarm64` on Wasm/aarch64 with `virgl` → WebGL2).
- **Scale to full desktops:** Reuse the same packaging and activation model later for Sway, Xfce, KDE Plasma, and GNOME.

---

## 2. Three-Layer Conflict-Free Architecture

Because [`MergeManifests`](../internal/composefs/merge.go) fails on any duplicate non-identical file path under `/usr`, desktop environments and display managers must never claim shared paths such as `/usr/lib/systemd/system/display-manager.service` or `/usr/share/factory/etc/systemd/system/default.target`.

Instead, split the graphical stack into three composable layers:

```mermaid
flowchart TD
    subgraph L3["Layer 3: Desktop Meta-Packages (co-installable, zero /usr conflicts)"]
        labwc["bomtree#desktop-labwc"]
        sway["bomtree#desktop-sway"]
        plasma["bomtree#desktop-plasma"]
    end

    subgraph L2["Layer 2: Display Manager / Session Launcher (pluggable)"]
        greetd["bomtree#greetd (default lightweight)"]
        sddm["sddm / gdm / lightdm (future)"]
    end

    subgraph L1["Layer 1: Shared Graphical Foundation"]
        kernel["linux (DRM/KMS/evdev/vsock)"]
        sysd["systemd-logind + dbus + polkit"]
        gfx["mesa + wayland + wlroots + libinput + pixman"]
        assets["fontconfig + fonts + xkeyboard-config"]
        opt["Optional: pipewire/wireplumber + xdg-desktop-portal"]
    end

    labwc --> greetd
    sway --> greetd
    plasma --> sddm
    greetd --> sysd
    sddm --> sysd
    labwc --> gfx
    sway --> gfx
    plasma --> gfx
    gfx --> kernel
    gfx --> assets
    gfx -.-> opt
```

### Layer Ownership Rules

| Layer | Examples | Allowed `/usr` paths |
|---|---|---|
| **Layer 3 — Desktop meta-packages** | `bomtree#desktop-labwc`, `bomtree#desktop-sway`, `bomtree#desktop-plasma` | `/usr/share/wayland-sessions/<name>.desktop` (or `xsessions/`), `/usr/share/factory/etc/<de>/...`, plus `runtime_deps` |
| **Layer 2 — Display manager** | `bomtree#greetd` (+ `tuigreet`, **confirmed default**), later `sddm` / `gdm` / `lightdm` | `/usr/lib/systemd/system/<dm>.service` with `Alias=display-manager.service` and `Conflicts=getty@tty1.service` (never a static `display-manager.service` symlink in `/usr`) |
| **Layer 1 — Shared foundation** | `linux`, `systemd`, `dbus`, `polkit`, `mesa`, `wayland`, `wlroots`, `libinput`, fonts | Standard libraries, drivers, udev rules, fonts, keymaps |

### Why This Fits Bomtree OS

- **Co-installation works out of the box:** Each desktop owns only its own session descriptor and factory config subtree.
- **Userspace-only switching:** [`DetermineRebootMode`](../internal/generation/generation.go) detects an unchanged kernel/initrd and selects `systemctl soft-reboot` (~1–2 s) instead of a full firmware/kernel reboot.
- **Instant recovery:** If a desktop or GPU config fails, users can run `bomtree rollback`, pick the previous generation in `systemd-boot`, or boot with `systemd.unit=multi-user.target` on the kernel command line.

---

## 3. Easy Switching & Enabling / Disabling

Expose a declarative interface in `/etc/bomtree/system.bt`, thin CLI commands in [`cmd/bomtree/desktop.go`](../cmd/bomtree/desktop.go) mirroring [`cmd/bomtree/ops.go`](../cmd/bomtree/ops.go) and [`internal/sysconfig/sysconfig.go`](../internal/sysconfig/sysconfig.go), and standard `systemd` runtime controls.

### 3.1 Declarative Configuration (`/etc/bomtree/system.bt`)

[`SystemDecl`](../internal/eval/workspace.go) and `system()` support dedicated optional `desktop` and `display_manager` fields:

```starlark
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "main"),
}

system(
    profile = "workstation",
    desktop = "labwc",          # None (headless) | "labwc" | ["labwc", "sway"]
    display_manager = "greetd", # optional; defaults to "greetd" (or "none")
    packages = [
        "bomtree#git",
        "bomtree#vim",
    ],
)
```

How `bomtree apply` resolves these fields:

1. Maps each entry in `desktop` to `bomtree#desktop-<name>` (or accepts a full ref such as `custom#desktop-hyprland`) and adds `bomtree#<display_manager>` to the evaluated package roots via `SystemDecl.ResolvedPackages()`.
2. When `desktop` is non-empty, `bomtree apply` manages two symlinks in `/etc/systemd/system/` (tracked in [`etc-state.db`](../internal/etc/etc.go)):
   - `/etc/systemd/system/default.target` → `/usr/lib/systemd/system/graphical.target`
   - `/etc/systemd/system/display-manager.service` → `/usr/lib/systemd/system/<dm>.service`
3. When `desktop` is `None` or omitted, desktop packages drop out of the new generation's closure (reclaimable via `bomtree gc`), and `bomtree apply` resets a tracked `default.target` back to `multi-user.target` and removes the managed `display-manager.service` symlink (only if unmodified by the admin).

### 3.2 CLI Workflow (`bomtree desktop`)

| User goal | Command | Behavior |
|---|---|---|
| Temporarily disable GUI (keep installed) | `bomtree desktop disable [--now]` | Runs `systemctl set-default multi-user.target` (and `systemctl isolate multi-user.target` with `--now`). Drops to `getty@tty1` without rebuilding a generation. |
| Re-enable GUI | `bomtree desktop enable [--now]` | Runs `systemctl set-default graphical.target` (and `systemctl start display-manager.service` with `--now`). |
| Switch active desktop declaratively | `bomtree desktop set sway` | Edits `desktop = "sway"` in `system.bt`, refreshes `system.lock`, runs `bomtree apply`, and prints reboot guidance (`systemctl soft-reboot`). |
| Install multiple desktops side-by-side | `bomtree desktop add sway` | Updates `desktop = ["labwc", "sway"]` in `system.bt`; users pick sessions at the `greetd`/`tuigreet` login screen. |
| Remove GUI completely (headless) | `bomtree desktop remove [--all]` | Clears or removes entries from `desktop` in `system.bt`, refreshes `system.lock`, and runs `bomtree apply`. |
| Inspect status & installed sessions | `bomtree desktop status` / `list` | Reports active target (`graphical.target` vs `multi-user.target`), active DM, configured `desktop` in `system.bt`, and descriptors in `/usr/share/{wayland-sessions,xsessions}/`. |

---

## 4. Existing Blockers & Prerequisite Fixes

### 4.1 `eudev` vs `systemd` composefs path collision (`bomtree` — Option C chosen)

- Eleven recipes currently depend on `bomtree:pkgs/e/eudev/BUILD.bt`: `gvfs`, `kcoreaddons`, `libgudev`, `bomtree:pkgs/l/libinput/BUILD.bt`, `bomtree:pkgs/m/mesa/BUILD.bt`, `qt`, `qttools`, `upower`, `usbutils`, `bomtree:pkgs/w/wlroots/BUILD.bt`, and `xorg-server`.
- Both `eudev` and `bomtree:pkgs/s/systemd/BUILD.bt` install `/usr/bin/udevadm`, `/usr/lib/udev/*`, and `libudev.so.1`, triggering a hard conflict in [`MergeManifests`](../internal/composefs/merge.go).
- **Resolution (Option C — merged in `bomtree-system` PR #50):** `bomtree-system` supports per-dependency output selection (`^<output>`) and per-output `output_deps`. `//pkgs/s/systemd` will declare `outputs = ["out", "libs", "dev"]` with `output_deps` (`"libs"` depending only on `glibc`/core libs, `"out"` depending on `"^libs"` plus full daemon deps), and the 11 graphical consumers migrate from `//pkgs/e/eudev` to `//pkgs/s/systemd^libs`. Meanwhile, `bomtree:pkgs/d/dbus/BUILD.bt` already depends directly on `//pkgs/s/systemd`.

| Option | Pros | Cons |
|---|---|---|
| **A. Depend directly on `//pkgs/s/systemd`** | Zero `bomtree-system` tooling changes; matches existing `dbus` recipe; single `libudev`/`udev` across the OS; single build. | Pulls full `systemd` runtime closure (~15–20 MB: PID 1, `systemctl`, `journald`, `udevd`, `pam`, `kmod`, `libseccomp`, `openssl`) into minimal OCI containers and `bomtree shell` environments that only need `libudev.so.1` (e.g., `mesa`, `qt`, `usbutils`); any `systemd` update triggers rebuilds of all 11 graphical consumers (mass-rebuild via `prepare` branch). |
| **B. Separate `//pkgs/s/systemd-libs` package** | Zero `bomtree-system` tooling changes; keeps OCI containers and `bomtree shell` lean (~1–2 MB); matches Fedora/Arch split; `systemd` daemon/unit-only changes don't force rebuilds of `mesa`/`qt`/`wlroots`. | Two `BUILD.bt` files built from the systemd tarball that must stay version-locked; `pkgs/s/systemd` must exclude `libudev.so*` and `libsystemd.so*` from its own `out` and depend on `//pkgs/s/systemd-libs` (otherwise [`internal/composefs/merge.go`](../internal/composefs/merge.go) flags a `LibConflict` and drops the `/usr/lib/libudev.so.1` symlink). |
| **C. Per-dependency output selection in `bomtree-system`** (`outputs = ["out", "libs", "dev"]`) *(chosen)* | Single recipe, single build, guaranteed version lock, tiny container closures, and conflict-free coexistence with `systemd:out` in OS closures. | Required `bomtree-system` changes across `internal/ref`, `internal/eval`, `internal/sandbox`, `internal/builder`, CLI, lockfile, and SBOM (completed and merged in PR #50). |
| **D. Strip `eudev` to `libudev`-only** *(not recommended)* | Keeps `eudev` recipe separate. | Still collides with `systemd` on `libudev.so.1` (`LibConflict`) and risks subtle `/run/udev` database mismatches with `systemd-udevd`. |

### 4.2 Other Prerequisites

2. **`seatd` logind backend disabled (`bomtree`)**
   - `bomtree:pkgs/s/seatd/BUILD.bt` currently passes `-Dlibseat-logind=disabled`.
   - **Fix:** Build with `-Dlibseat-logind=systemd` (depending on `//pkgs/s/systemd^libs` on Linux) so `wlroots` uses `systemd-logind` automatically for unprivileged DRM master, evdev access, and VT switching without needing a separate `seatd` daemon.

3. **Meta-package support (`bomtree-system` — `kind = "meta"`)**
   - Added `kind = "meta"` (no `src` required; `src` and `patches` rejected) in [`internal/eval/evaluator.go`](../internal/eval/evaluator.go), [`internal/builder/builder.go`](../internal/builder/builder.go), and [`internal/cve/matcher.go`](../internal/cve/matcher.go) so `desktop-*` packages can bundle `runtime_deps` plus an optional `build_cmd` to emit `/usr/share/wayland-sessions/<name>.desktop` and `/usr/share/factory/etc/` defaults without a dummy upstream tarball.

4. **Kernel Kconfig additions (`bomtree`)**
   - `bomtree:pkgs/l/linux/BUILD.bt` already enables `CONFIG_DRM_VIRTIO_GPU=y`, `CONFIG_INPUT_EVDEV=y`, and `CONFIG_VIRTIO_INPUT=y`.
   - **Additions needed:**
     - Explicitly set and assert `CONFIG_DRM_VIRTIO_GPU_KMS=y` (required for `virtio-gpu` connectors, per `bomtree-demo:docs/graphics.md`).
     - Enable `CONFIG_VSOCKETS=y`, `CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_FW_CFG_SYSFS=y`, and `CONFIG_DMI_SYSFS=y` so `bomtree-demo`'s `waarm64` guest agent can be injected via SMBIOS Type 11 credentials + `fw_cfg` and handle live display resize and host↔guest clipboard sharing over `vsock`.
     - Optional: `CONFIG_SND=y` and `CONFIG_SND_VIRTIO=y` for VM audio.

5. **OS overlay carry-forward & user session plumbing (`bomtree-system`)**
   - Added `bomtree-demo-systemd` and `bomtree-demo-systemd-base` (staged in [`setup/build-demo-image.sh`](../setup/build-demo-image.sh)) to `cmdApply` carry-forward in [`cmd/bomtree/m5.go`](../cmd/bomtree/m5.go) so `bomtree apply` inside a systemd VM preserves `bomtreed`, `pam.d`, and `/usr/bin/sh`.
   - Ensure D-Bus user sessions (`dbus.socket` under `/usr/lib/systemd/user/`), `/usr/share/factory/etc/pam.d/greetd` (with `pam_systemd.so` so `XDG_RUNTIME_DIR=/run/user/$UID` is created), and a non-root user (e.g., `demo`) are provisioned.

---

## 5. Lightweight Desktop for `bomtree-demo` (`desktop-labwc`)

### `bomtree-demo` (`waarm64`) Constraints

Per `bomtree-demo:BOMTREE.md`, `bomtree-demo:web/app/public/store.json`, and `bomtree-demo:docs/graphics.md`:

- **Browser-emulated `aarch64` Wasm:** `2 vCPUs`, `1 GiB` RAM (recommend `1.5 GiB` for desktop). Guest CPU is the tightest bottleneck.
- **3D acceleration via `virgl` → WebGL2:** Setting `"display": "3d"` in `waarm64` runs guest Mesa `virgl` on the host GPU at roughly 1/12 the guest CPU cost of `llvmpipe`, with automatic 2D fallback if WebGL2 is unavailable.
- **Download size budget:** `bomtree-os-systemd` is currently ~314 MB compressed qcow2. Keeping the desktop delta small matters for fast browser startup.
- **Mouse-first UX:** First-time visitors expect titlebars, close/maximize buttons, drag/resize, and menus without needing tiling WM keybindings (which often collide with host OS/browser `Super`/`Alt` shortcuts).

### Recommended Default: `desktop-labwc`

`labwc` (an Openbox-inspired Wayland stacking compositor built on `wlroots` 0.18, already packaged in `bomtree:pkgs/w/wlroots/BUILD.bt`) fits all four constraints:

- Floating windows with titlebars, mouse drag/resize, right-click menu, and taskbar.
- Pure C, ~15–25 MB RAM idle.
- Uses `wlroots`'s `gles2` renderer over Mesa `virgl` on `"display": "3d"`, and falls back to `WLR_RENDERER=pixman` on 2D-only browsers.
- Implements `wlr-output-management` and `wlr-data-control` for live browser-window resize and clipboard sharing with `waarm64`'s guest agent (`agent/src/outputs.rs`, `agent/src/clip.rs`).

### Minimal `desktop-labwc` Package Set

| Role | Package | Status in `bomtree` | Notes |
|---|---|---|---|
| Display manager | `greetd` + `tuigreet` | New (2 small Rust pkgs) | `initial_session` autologin for the demo; TUI session picker for multi-DE switching |
| Compositor | `labwc` | New (C/Meson) | Builds on existing `wlroots` 0.18, `cairo`, `pango`, `glib`, `libxml2`, `librsvg` |
| Terminal | `foot` | New (C/Meson, ~2 MB) | Pure Wayland, fast software rendering (no OpenGL requirement) |
| Panel / taskbar | `sfwbar` | New (C/GTK3, ~1 MB) | Start menu, window switcher, clock; GTK3 is already packaged |
| App launcher | `fuzzel` or `wmenu` | New (C/Meson, <500 KB) | Lightweight Wayland launcher |
| Wallpaper & notifications | `swaybg`, `mako` | New (tiny C pkgs) | Bomtree wallpaper + desktop notifications |
| Fonts & icons | `fonts-dejavu`, `hicolor-icon-theme`, `adwaita-icon-theme` | **Already packaged** | Zero new packages needed |
| Graphics & input | `wayland`, `wlroots`, `libinput`, `mesa`, `pixman`, `xkeyboard-config` | **Already packaged** | Requires `eudev` → `systemd^libs` migration |
| Optional secondary DE | `sway` (`desktop-sway`) | New (C/Meson, ~2 MB) | Reuses ~95% of `desktop-labwc`'s closure |

### Shrinking Minimal Images: `mesa[-llvm]`

`bomtree:pkgs/m/mesa/BUILD.bt` links shared LLVM (`//pkgs/l/llvm`) solely for `llvmpipe`/`swrast` (~66 MB compressed). **`virgl` does not need LLVM**, and 2D fallback uses `wlroots`'s `pixman` renderer.

- **Default for normal VMs, bare metal, and the browser demo (`llvm = True`):** Normal workstations, bare-metal installs, standard QEMU/KVM VMs, and the `waarm64` desktop demo image keep LLVM enabled. The demo image ships GNOME Web (`bomtree#epiphany` + `bomtree#glib-networking`), whose `webkitgtk` and `gtk:4` dependencies are cached on `cache.bomtree.org` against default `mesa[llvm=true]`; overriding `mesa[-llvm]` would invalidate those hashes and force a full `webkitgtk` rebuild.
- **Custom minimal builds without WebKitGTK (`mesa[-llvm]`):** Custom headless or lightweight graphical images that omit `webkitgtk`/`epiphany` can still opt out of LLVM (`-Dgallium-drivers=virgl,softpipe -Dllvm=disabled`) via `overrides`:

```starlark
overrides = [
    override(target = "bomtree#mesa", replacement = "bomtree#mesa[-llvm]"),
]
```

---

## 6. Browser Demo Integration (`bomtree-system` + `bomtree-demo`)

### Demo Image Builder ([`setup/build-demo-image.sh`](../setup/build-demo-image.sh))

Add `--desktop none|labwc` (requiring `--init systemd`) to emit `bomtree-os-desktop-<ver>-<sha8>.qcow2` and `manifest-desktop.json`:

1. **Generation 1:** Headless `systemd` base (`desktop = None`).
2. **Generation 2 (default):** `systemd` + `desktop = "labwc"`, configured with:
   - `greetd` `initial_session` autologin for user `demo` directly into `labwc` (zero login friction).
   - `labwc` autostart launching `foot` running `bomtree-tour`, plus a taskbar menu with shortcuts for Terminal, `bomtree generations`, Switch to Sway, and Drop to Console.
3. **Offline pre-cached `desktop-sway` in `/bomtree`:** Sharing `wlroots`, `mesa`, `foot`, `greetd`, and fonts keeps the incremental store cost to ~2–3 MB, letting visitors test live desktop switching completely offline in the browser:

```sh
bomtree desktop disable --now                    # instant drop to TTY console
bomtree desktop enable --now                     # return to labwc
bomtree desktop set sway                         # stage Gen 3 offline from /bomtree
sudo systemctl soft-reboot                       # switch into Sway (~2 s)
bomtree rollback 2 && sudo systemctl soft-reboot # roll back to labwc
```

### `bomtree-demo` Catalog Changes

Register a `bomtree-os-desktop` entry in `bomtree-demo:deploy/disks/demos.json`, `bomtree-demo:scripts/update-demo-image.mjs`, and `bomtree-demo:web/app/public/store.json`:

- `"display": "3d"` (`virgl` on WebGL2 with automatic 2D fallback)
- `"ramMiB": 1536` (headroom for live `bomtree apply` inside the GUI)
- `"mouse": true`, `"clipboard": true`
- `waarm64` automatically injects `waarm64-agent.service` at boot via SMBIOS Type 11 credentials (`CONFIG_DMI_SYSFS=y`) and `fw_cfg` (`CONFIG_FW_CFG_SYSFS=y`) over `vsock` (`CONFIG_VIRTIO_VSOCKETS=y`) for automatic live display resize and clipboard sync — no binary needs to be bundled into the disk image.

---

## 7. Scaling to Full Desktop Environments

The same three-layer pattern extends cleanly to full desktops using packages already largely present in `bomtree`:

- **`desktop-sway`:** `sway` + `waybar`/`swaybar` + `foot` + `fuzzel` + `greetd`
- **`desktop-xfce`:** `xorg-server` (or Wayland via `labwc`) + `xfwm4`/`xfce4-panel`/`xfdesktop`/`thunar` (`libxfce4util`, `xfconf`, `gtk` already exist)
- **`desktop-plasma`:** `kwin` + `plasma-workspace` + `sddm` (`qt`, `breeze-icons`, and ~15 KDE Frameworks packages already exist)
- **`desktop-gnome`:** `mutter` + `gnome-shell` + `gdm` (`gtk`, `libadwaita`, `gsettings-desktop-schemas`, `gvfs`, `adwaita-icon-theme` already exist)

---

## 8. Phased Implementation Roadmap

1. **Phase 1 — Foundation (`bomtree` & `bomtree-system`)**
   - [x] Per-dependency output selection (`^<output>`) and `output_deps` in `bomtree-system` (Option C, merged in PR #50).
   - [x] `kind = "meta"` (optional `src`) support in `bomtree-system`.
   - [x] Split `bomtree:pkgs/s/systemd/BUILD.bt` into `outputs = ["out", "libs", "dev"]` with `output_deps` and migrate the `eudev` consumers to `//pkgs/s/systemd^libs`.
   - [x] Enable `-Dlibseat-logind=systemd` in `bomtree:pkgs/s/seatd/BUILD.bt`.
   - [x] Enable `CONFIG_DRM_VIRTIO_GPU_KMS=y`, `CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_DMI_SYSFS=y`, and `CONFIG_FW_CFG_SYSFS=y` in `bomtree:pkgs/l/linux/BUILD.bt`; add a `llvm` feature flag (default `True`) to `bomtree:pkgs/m/mesa/BUILD.bt` so only the `waarm64` demo overrides to `mesa[-llvm]`.
2. **Phase 2 — Declarative Desktop Management (`bomtree-system`)**
   - [x] Add `desktop` and `display_manager` to `system(...)` in [`internal/eval/workspace.go`](../internal/eval/workspace.go) and AST editors in [`internal/sysconfig/sysconfig.go`](../internal/sysconfig/sysconfig.go).
   - [x] Wire `default.target` / `display-manager.service` management into `bomtree apply` and add `bomtree desktop {list,status,set,add,remove,enable,disable}`.
   - [x] Fix `bomtree-demo-systemd` carry-forward in [`cmd/bomtree/m5.go`](../cmd/bomtree/m5.go).
3. **Phase 3 — Lightweight Desktop Packages (`bomtree`, one package per PR)**
   - [x] Add `greetd`, `tuigreet`, `labwc`, `foot` (with `glibc-locales`), `sfwbar`, `fuzzel`, `swaybg`, `mako`, and `sway`.
   - [x] Add `desktop-labwc` and `desktop-sway` meta-packages with session descriptors and factory configs.
4. **Phase 4 — Browser Demo (`bomtree-system` + `bomtree-demo`)**
   - [x] Add `--desktop labwc` to [`setup/build-demo-image.sh`](../setup/build-demo-image.sh) (Gen 1 headless, Gen 2 `labwc` + offline `sway`, `greetd` autologin, `--materialize-dir=false`, `variant=all` in `.github/workflows/demo-image.yml`, and dynamic `waarm64` guest agent injection via SMBIOS Type 11 / `fw_cfg` / `vsock`).
   - [x] Register `bomtree-os-desktop` (`"display": "3d"`) in `bomtree-demo:deploy/disks/demos.json`, `bomtree-demo:scripts/update-demo-image.mjs`, and `bomtree-demo:web/app/public/store.json`.

---

## 9. Confirmed Decisions

- [x] **`eudev` → `systemd` migration strategy:** **Option C** — per-dependency output selection (`^<output>` and `output_deps`, merged in `bomtree-system` PR #50), migrating consumers to `//pkgs/s/systemd^libs`.
- [x] **Meta-package mechanism:** Add `kind = "meta"` (no `src` required) in `bomtree-system/internal/eval` for desktop bundles.
- [x] **`system.bt` schema:** Use dedicated `desktop` and `display_manager` fields on `system(...)`.
- [x] **Default display manager:** Use `greetd` (+ `tuigreet`) as the simple lightweight default.
- [x] **`mesa[-llvm]` scope:** Keep `llvm = True` as the default for normal VMs, bare-metal installs, and the `waarm64` desktop demo image (so `webkitgtk`/`gtk:4`/`epiphany` hit `cache.bomtree.org`); `mesa[-llvm]` remains available via `overrides` for minimal custom builds without WebKitGTK.
- [x] **Repo location:** Finalized document committed at `docs/graphical-environments.md` in `bomtree-system`.
