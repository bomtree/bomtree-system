#!/usr/bin/env bash
set -euo pipefail

# Build a bootable Bomtree Linux VM disk image completely unprivileged (no sudo/loop mounts).
#
# Usage:
#   ./setup/build-vm-image.sh [options]
#
# Options:
#   --init MODE               systemd (default) or busybox (legacy minimal fallback)
#   --arch ARCH               x86_64 or aarch64 (default: host arch)
#   --out DIR                 output directory (default: ./dist/vm)
#   --size-mb N               total disk image size in MiB (default: 1536 systemd, 256 busybox)
#   --bomtree-bin PATH        prebuilt bomtree CLI binary (for host & target when native)
#   --bomtreed-bin PATH       prebuilt bomtreed daemon binary
#   --busybox-bin PATH        static busybox binary (for initramfs & busybox mode)
#   --kernel PATH             override kernel image (default: dogfood bomtree#linux in systemd mode)
#   --systemd-boot-efi PATH   override systemd-boot EFI binary (default: dogfood bomtree#systemd-boot in systemd mode)
#   --boot-timeout N          systemd-boot loader menu timeout in seconds (default: 3)
#   --repo URL                bomtree package repo URL or local path (default: https://github.com/bomtree/bomtree)
#   --rev REV                 bomtree package repo rev/tag/commit (default: main)
#   --cache URL               remote binary cache URL (optional)
#   --keys FILE               trust policy keys.bt file (required with --cache)
#   --build-store DIR         host build cache store (copies only runtime closure into VM)
#   --stage-gen2              stage a Generation 2 with /usr/share/bomtree/gen2-marker (default stays Gen 1)
#   --extra-kargs STR         extra kernel command-line arguments
#
# Outputs in --out (default ./dist/vm):
#   bomtree-vm.img            GPT disk image (FAT32 ESP + ext4 BOMTREE_ROOT)
#   vmlinuz                   Kernel image (for direct QEMU boot)
#   initrd.img                Bomtree initramfs (for direct QEMU boot)

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

normalize_arch() {
    case "$1" in
        x86_64|amd64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "ERROR: unsupported architecture '$1' (expected x86_64 or aarch64)" >&2; exit 2 ;;
    esac
}

arch_to_goarch() {
    case "$1" in
        x86_64) echo "amd64" ;;
        aarch64) echo "arm64" ;;
    esac
}

HOST_ARCH="$(normalize_arch "$(uname -m)")"
INIT_MODE="systemd"
TARGET_ARCH="$HOST_ARCH"
OUT_DIR="${REPO_ROOT}/dist/vm"
SIZE_MB=""
BOMTREE_BIN=""
BOMTREED_BIN=""
BUSYBOX_BIN=""
KERNEL_PATH=""
SDBOOT_EFI_OVERRIDE=""
BOOT_TIMEOUT=3
PKG_REPO="https://github.com/bomtree/bomtree"
PKG_REV="main"
CACHE_URL=""
KEYS_FILE=""
BUILD_STORE=""
STAGE_GEN2=0
EXTRA_KARGS=""

while [ $# -gt 0 ]; do
    case "$1" in
        --init) INIT_MODE="$2"; shift 2 ;;
        --arch) TARGET_ARCH="$(normalize_arch "$2")"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        --size-mb) SIZE_MB="$2"; shift 2 ;;
        --bomtree-bin) BOMTREE_BIN="$2"; shift 2 ;;
        --bomtreed-bin) BOMTREED_BIN="$2"; shift 2 ;;
        --busybox-bin) BUSYBOX_BIN="$2"; shift 2 ;;
        --kernel) KERNEL_PATH="$2"; shift 2 ;;
        --systemd-boot-efi) SDBOOT_EFI_OVERRIDE="$2"; shift 2 ;;
        --boot-timeout) BOOT_TIMEOUT="$2"; shift 2 ;;
        --repo) PKG_REPO="$2"; shift 2 ;;
        --rev) PKG_REV="$2"; shift 2 ;;
        --cache) CACHE_URL="$2"; shift 2 ;;
        --keys) KEYS_FILE="$2"; shift 2 ;;
        --build-store) BUILD_STORE="$2"; shift 2 ;;
        --stage-gen2) STAGE_GEN2=1; shift ;;
        --extra-kargs) EXTRA_KARGS="$2"; shift 2 ;;
        -h|--help)
            sed -n '3,31p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

case "$INIT_MODE" in
    systemd|busybox) ;;
    *) echo "ERROR: --init must be 'systemd' or 'busybox' (got '$INIT_MODE')" >&2; exit 2 ;;
esac

TARGET_GOARCH="$(arch_to_goarch "$TARGET_ARCH")"
if [ "$TARGET_ARCH" = "aarch64" ]; then
    EFI_DST_NAME="BOOTAA64.EFI"
    SDBOOT_NAME="systemd-bootaa64.efi"
    SERIAL_TTY="ttyAMA0"
    CONSOLE_KARGS="console=tty0 console=ttyAMA0,115200"
else
    EFI_DST_NAME="BOOTX64.EFI"
    SDBOOT_NAME="systemd-bootx64.efi"
    SERIAL_TTY="ttyS0"
    CONSOLE_KARGS="console=tty0 console=ttyS0,115200"
fi
DEFAULT_SDBOOT_EFI="/usr/lib/systemd/boot/efi/${SDBOOT_NAME}"

if [ -z "$SIZE_MB" ]; then
    if [ "$INIT_MODE" = "systemd" ]; then
        SIZE_MB=1536
    else
        SIZE_MB=256
    fi
fi

# Prefer /usr/sbin/mkfs.ext4 to avoid Android SDK's mke2fs on PATH.
MKFS_EXT4=""
for cand in /usr/sbin/mkfs.ext4 /sbin/mkfs.ext4 "$(command -v mkfs.ext4 2>/dev/null || true)"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
        MKFS_EXT4="$cand"
        break
    fi
done
if [ -z "$MKFS_EXT4" ]; then
    echo "ERROR: mkfs.ext4 not found (install e2fsprogs)" >&2
    exit 1
fi

for tool in mkfs.vfat sfdisk mmd mcopy cpio gzip; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found (install dosfstools fdisk mtools cpio gzip)" >&2
        exit 1
    fi
done

if [ -z "$BUSYBOX_BIN" ]; then
    if [ "$TARGET_ARCH" != "$HOST_ARCH" ]; then
        echo "ERROR: cross-building for ${TARGET_ARCH} on ${HOST_ARCH} requires --busybox-bin /path/to/${TARGET_ARCH}-busybox" >&2
        exit 1
    fi
    BUSYBOX_BIN="$(command -v busybox 2>/dev/null || true)"
fi
if [ -z "$BUSYBOX_BIN" ] || [ ! -x "$BUSYBOX_BIN" ]; then
    echo "ERROR: busybox not found (install busybox-static or pass --busybox-bin PATH)" >&2
    exit 1
fi

# In busybox mode, require a readable kernel upfront (auto-detecting host /boot/vmlinuz-* on native builds).
if [ "$INIT_MODE" = "busybox" ]; then
    if [ -z "$KERNEL_PATH" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
        for k in /boot/vmlinuz-*; do
            if [ -f "$k" ] && [ -r "$k" ]; then
                KERNEL_PATH="$k"
                break
            fi
        done
    fi
    if [ -z "$KERNEL_PATH" ] || [ ! -r "$KERNEL_PATH" ]; then
        echo "ERROR: No readable kernel found. Pass --kernel /path/to/vmlinuz (Ubuntu /boot/vmlinuz-* may be mode 0600)." >&2
        exit 1
    fi
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"
WORK="$(mktemp -d -t bomtree-vm-build-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# 1. Build host-native bomtree (for `image stage`) and static target bomtree/bomtreed.
HOST_BOMTREE="${WORK}/bomtree-host"
if [ -n "$BOMTREE_BIN" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
    HOST_BOMTREE="$BOMTREE_BIN"
    TARGET_BOMTREE="$BOMTREE_BIN"
else
    echo "[build-vm] Building host-native bomtree binary..."
    (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$HOST_BOMTREE" ./cmd/bomtree)
    if [ -n "$BOMTREE_BIN" ]; then
        TARGET_BOMTREE="$BOMTREE_BIN"
    elif [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
        TARGET_BOMTREE="$HOST_BOMTREE"
    else
        TARGET_BOMTREE="${WORK}/bomtree-${TARGET_ARCH}"
        echo "[build-vm] Cross-building static bomtree (${TARGET_GOARCH})..."
        (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" go build -trimpath -o "$TARGET_BOMTREE" ./cmd/bomtree)
    fi
fi

if [ -n "$BOMTREED_BIN" ]; then
    TARGET_BOMTREED="$BOMTREED_BIN"
else
    TARGET_BOMTREED="${WORK}/bomtreed-${TARGET_ARCH}"
    echo "[build-vm] Building static bomtreed (${TARGET_GOARCH})..."
    (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" go build -trimpath -o "$TARGET_BOMTREED" ./cmd/bomtreed)
fi

# 2. Initialize target rootfs layout (merged-/usr symlinks + empty mountpoints).
ROOTFS="${WORK}/rootfs"
mkdir -p \
    "${ROOTFS}/usr" \
    "${ROOTFS}/etc" \
    "${ROOTFS}/var/lib/bomtree" \
    "${ROOTFS}/var/lib/systemd" \
    "${ROOTFS}/var/log/journal" \
    "${ROOTFS}/var/tmp" \
    "${ROOTFS}/boot" \
    "${ROOTFS}/bomtree" \
    "${ROOTFS}/proc" \
    "${ROOTFS}/sys" \
    "${ROOTFS}/dev" \
    "${ROOTFS}/run" \
    "${ROOTFS}/tmp" \
    "${ROOTFS}/home" \
    "${ROOTFS}/root"
chmod 1777 "${ROOTFS}/tmp" "${ROOTFS}/var/tmp"
chmod 0700 "${ROOTFS}/root"
ln -s usr/bin "${ROOTFS}/bin"
ln -s usr/sbin "${ROOTFS}/sbin"
ln -s usr/lib "${ROOTFS}/lib"
ln -s usr/lib64 "${ROOTFS}/lib64"

# 3. Build initramfs with static busybox + initramfs-init.sh (+ optional host kernel modules).
echo "[build-vm] Building initramfs..."
INITRD_ROOT="${WORK}/initrd-root"
mkdir -p "${INITRD_ROOT}/bin" "${INITRD_ROOT}/sbin" "${INITRD_ROOT}/proc" "${INITRD_ROOT}/sys" \
         "${INITRD_ROOT}/dev" "${INITRD_ROOT}/run" "${INITRD_ROOT}/sysroot" "${INITRD_ROOT}/lib/modules"
cp "$BUSYBOX_BIN" "${INITRD_ROOT}/bin/busybox"
chmod 0755 "${INITRD_ROOT}/bin/busybox"
for app in sh ash mount umount switch_root poweroff sleep findfs losetup insmod cat sed grep head cut basename readlink mkdir ln ls; do
    ln -sf busybox "${INITRD_ROOT}/bin/${app}"
done
cp "${SCRIPT_DIR}/initramfs-init.sh" "${INITRD_ROOT}/init"
chmod 0755 "${INITRD_ROOT}/init"

if [ -n "$KERNEL_PATH" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
    KVER="$(basename "$KERNEL_PATH" | sed 's/^vmlinuz-//')"
    MOD_DIR="/lib/modules/${KVER}"
    if [ -d "$MOD_DIR" ]; then
        WANT_MODS=(
            virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci
            virtio_blk virtio_net virtio_console hwrng virtio_rng
            crc16 mbcache jbd2 ext4
            fat vfat nls_cp437 nls_iso8859_1 nls_utf8
            autofs4 loop crc32c_generic libcrc32c lz4_decompress erofs overlay
        )
        for mod in "${WANT_MODS[@]}"; do
            found="$(find "$MOD_DIR" -type f \( -name "${mod}.ko" -o -name "${mod}.ko.zst" -o -name "${mod}.ko.xz" -o -name "${mod}.ko.gz" \) 2>/dev/null | head -n 1 || true)"
            if [ -z "$found" ]; then
                continue
            fi
            dst="${INITRD_ROOT}/lib/modules/${mod}.ko"
            case "$found" in
                *.ko) cp "$found" "$dst" ;;
                *.ko.zst) zstd -dq -f "$found" -o "$dst" ;;
                *.ko.xz) xz -dc "$found" > "$dst" ;;
                *.ko.gz) gzip -dc "$found" > "$dst" ;;
            esac
        done
        echo "[build-vm] Bundled $(find "${INITRD_ROOT}/lib/modules" -name '*.ko' | wc -l) kernel module(s) into initramfs"
    fi
fi

INITRD_IMG="${OUT_DIR}/initrd.img"
(cd "$INITRD_ROOT" && find . | sort | cpio -o -H newc --quiet | gzip -1) > "$INITRD_IMG"

ESP_STAGE="${WORK}/esp-stage"
mkdir -p "$ESP_STAGE"
KARGS="$CONSOLE_KARGS"
if [ -n "$EXTRA_KARGS" ]; then
    KARGS="${KARGS} ${EXTRA_KARGS}"
fi
SDBOOT_EFI="$SDBOOT_EFI_OVERRIDE"

if [ "$INIT_MODE" = "busybox" ]; then
    # Legacy minimal busybox VM payload (with udhcpc, tty1 console, and bomtree-smoke).
    APPLETS=(
        sh ash mount umount switch_root poweroff reboot
        ls cat cp mv rm mkdir ln touch grep sed awk head tail find
        uname hostname findfs losetup insmod modprobe sleep sync
        df free ps ip vi id chmod readlink dirname basename cut tr
        wc sort uniq dmesg clear env echo test "[" true false seq
        setsid cttyhack udhcpc ping nslookup which xargs tar gzip gunzip less stat sha256sum
        date pwd whoami kill pgrep tee diff printf expr
    )
    USR_SRC="${WORK}/usr-src"
    mkdir -p \
        "${USR_SRC}/usr/bin" \
        "${USR_SRC}/usr/sbin" \
        "${USR_SRC}/usr/lib" \
        "${USR_SRC}/usr/lib64" \
        "${USR_SRC}/usr/share/factory/etc/bomtree"

    cp "$TARGET_BOMTREE" "${USR_SRC}/usr/bin/bomtree"
    chmod 0755 "${USR_SRC}/usr/bin/bomtree"
    cp "$TARGET_BOMTREED" "${USR_SRC}/usr/bin/bomtreed"
    chmod 0755 "${USR_SRC}/usr/bin/bomtreed"
    cp "$BUSYBOX_BIN" "${USR_SRC}/usr/bin/busybox"
    chmod 0755 "${USR_SRC}/usr/bin/busybox"
    for app in "${APPLETS[@]}"; do
        ln -sf busybox "${USR_SRC}/usr/bin/${app}"
    done
    cp "${SCRIPT_DIR}/vm-init.sh" "${USR_SRC}/usr/sbin/init"
    chmod 0755 "${USR_SRC}/usr/sbin/init"
    ln -sf init "${USR_SRC}/usr/sbin/bomtree-smoke"
    cp "${SCRIPT_DIR}/udhcpc.script" "${USR_SRC}/usr/sbin/udhcpc.script"
    chmod 0755 "${USR_SRC}/usr/sbin/udhcpc.script"

    cat > "${USR_SRC}/usr/share/factory/etc/os-release" <<'EOF'
NAME="Bomtree Linux"
PRETTY_NAME="Bomtree Linux 0.1.0 (VM)"
ID=bomtree
VERSION_ID="0.1.0"
HOME_URL="https://bomtree.org"
EOF
    echo "bomtree-vm" > "${USR_SRC}/usr/share/factory/etc/hostname"
    cat > "${USR_SRC}/usr/share/factory/etc/fstab" <<'EOF'
LABEL=BOMTREE_ROOT  /      ext4  defaults,rw  0  1
LABEL=BOMTREE_ESP   /boot  vfat  defaults,rw,umask=0077  0  2
EOF
    cat > "${USR_SRC}/usr/share/factory/etc/profile" <<'EOF'
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export BOMTREE_STORE=/bomtree
export PS1='[\u@\h \W]# '
EOF
    cat > "${USR_SRC}/usr/share/factory/etc/motd" <<'EOF'
Welcome to Bomtree Linux!
  - /usr is immutable and mounted from /bomtree/
  - /etc and /var are mutable with factory defaults and per-generation snapshots
  - Try: bomtree generations | bomtree etc diff | bomtree store ls
EOF
    echo "root:x:0:0:root:/root:/bin/sh" > "${USR_SRC}/usr/share/factory/etc/passwd"
    printf "root:x:0:\nbomtree:x:990:root\n" > "${USR_SRC}/usr/share/factory/etc/group"
    printf "passwd: files\ngroup:  files\nhosts:  files dns\n" > "${USR_SRC}/usr/share/factory/etc/nsswitch.conf"
    printf "127.0.0.1 localhost\n::1 localhost\n" > "${USR_SRC}/usr/share/factory/etc/hosts"
    ln -sf /run/bomtree/resolv.conf "${USR_SRC}/usr/share/factory/etc/resolv.conf"
    cat > "${USR_SRC}/usr/share/factory/etc/bomtree/system.bt" <<EOF
repos = {
    "bomtree": repo(url = "${PKG_REPO}", rev = "${PKG_REV}"),
}

system(
    profile = "vm",
    packages = [],
)
EOF

    cp "$KERNEL_PATH" "${OUT_DIR}/vmlinuz"
    echo "[build-vm] Staging Bomtree Generation 1 (busybox init, arch=${TARGET_ARCH})..."
    "$HOST_BOMTREE" image stage \
        --store "${ROOTFS}/bomtree" \
        --etc "${ROOTFS}/etc" \
        --var-lib "${ROOTFS}/var/lib/bomtree" \
        --boot "$ESP_STAGE" \
        --usr-src "$USR_SRC" \
        --pkg-name "bomtree-base" \
        --pkg-version "0.1.0" \
        --kernel "${OUT_DIR}/vmlinuz" \
        --initrd "$INITRD_IMG" \
        --root-param "LABEL=BOMTREE_ROOT" \
        --boot-timeout "$BOOT_TIMEOUT" \
        --extra-kargs "$KARGS"

    if [ -z "$SDBOOT_EFI" ] && [ -f "$DEFAULT_SDBOOT_EFI" ]; then
        SDBOOT_EFI="$DEFAULT_SDBOOT_EFI"
    fi
else
    # Full systemd Bomtree Linux OS closure.
    echo "[build-vm] Staging OS overlay and systemd units..."
    USR_OVERLAY="${WORK}/usr-overlay"
    mkdir -p \
        "${USR_OVERLAY}/usr/bin" \
        "${USR_OVERLAY}/usr/lib/bomtree" \
        "${USR_OVERLAY}/usr/lib/systemd/system" \
        "${USR_OVERLAY}/usr/lib/systemd/system-preset" \
        "${USR_OVERLAY}/usr/lib/sysusers.d" \
        "${USR_OVERLAY}/usr/lib/tmpfiles.d" \
        "${USR_OVERLAY}/usr/share/factory/etc/bomtree" \
        "${USR_OVERLAY}/usr/share/factory/etc/pam.d" \
        "${USR_OVERLAY}/usr/share/factory/etc/sudoers.d" \
        "${USR_OVERLAY}/usr/share/factory/etc/systemd/network" \
        "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/serial-getty@${SERIAL_TTY}.service.d"

    cp "$TARGET_BOMTREE" "${USR_OVERLAY}/usr/bin/bomtree"
    chmod 0755 "${USR_OVERLAY}/usr/bin/bomtree"
    cp "$TARGET_BOMTREED" "${USR_OVERLAY}/usr/bin/bomtreed"
    chmod 0755 "${USR_OVERLAY}/usr/bin/bomtreed"
    # Provide /usr/bin/sh -> bash in the OS overlay (keeping bash + busybox conflict-free in bootstrap).
    ln -sf bash "${USR_OVERLAY}/usr/bin/sh"
    # glibc installs ldconfig under /usr/sbin; systemd with -Dsplit-bin=false looks up /usr/bin.
    ln -sf ../sbin/ldconfig "${USR_OVERLAY}/usr/bin/ldconfig"

    cp "${SCRIPT_DIR}/vm-smoke-systemd.sh" "${USR_OVERLAY}/usr/lib/bomtree/vm-smoke-systemd.sh"
    chmod 0755 "${USR_OVERLAY}/usr/lib/bomtree/vm-smoke-systemd.sh"

    cp "${SCRIPT_DIR}/systemd/"*.service "${SCRIPT_DIR}/systemd/"*.timer "${USR_OVERLAY}/usr/lib/systemd/system/"
    cp "${SCRIPT_DIR}/systemd/50-bomtree.preset" "${USR_OVERLAY}/usr/lib/systemd/system-preset/"
    cp "${SCRIPT_DIR}/systemd/sysusers.d/bomtree.conf" "${USR_OVERLAY}/usr/lib/sysusers.d/"
    cp "${SCRIPT_DIR}/systemd/tmpfiles.d/bomtree.conf" "${USR_OVERLAY}/usr/lib/tmpfiles.d/"

    # Static enablement symlinks for core Bomtree OS plumbing.
    mkdir -p \
        "${USR_OVERLAY}/usr/lib/systemd/system/soft-reboot.target.wants" \
        "${USR_OVERLAY}/usr/lib/systemd/system/sysinit.target.wants" \
        "${USR_OVERLAY}/usr/lib/systemd/system/multi-user.target.wants"
    ln -sf ../bomtree-soft-reboot-prepare.service "${USR_OVERLAY}/usr/lib/systemd/system/soft-reboot.target.wants/bomtree-soft-reboot-prepare.service"
    ln -sf ../bomtree-generation-cleanup.service "${USR_OVERLAY}/usr/lib/systemd/system/sysinit.target.wants/bomtree-generation-cleanup.service"
    ln -sf ../bomtree-smoke.service "${USR_OVERLAY}/usr/lib/systemd/system/multi-user.target.wants/bomtree-smoke.service"

    # Factory default enablement symlinks in /etc/systemd/system (admin-disableable via systemctl disable).
    mkdir -p \
        "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/multi-user.target.wants" \
        "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/sockets.target.wants" \
        "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/timers.target.wants" \
        "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/getty.target.wants"
    for svc in bomtreed.service sshd.service systemd-networkd.service systemd-resolved.service systemd-timesyncd.service dbus.service; do
        ln -sf "/usr/lib/systemd/system/${svc}" "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/multi-user.target.wants/${svc}"
    done
    ln -sf /usr/lib/systemd/system/dbus.socket "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/sockets.target.wants/dbus.socket"
    ln -sf /usr/lib/systemd/system/bomtree-gc.timer "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/timers.target.wants/bomtree-gc.timer"
    ln -sf /usr/lib/systemd/system/getty@.service "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/getty.target.wants/getty@tty1.service"

    cat > "${USR_OVERLAY}/usr/share/factory/etc/ld.so.conf" <<'EOF'
/usr/lib
/usr/lib64
EOF

    cat > "${USR_OVERLAY}/usr/lib/os-release" <<'EOF'
NAME="Bomtree Linux"
PRETTY_NAME="Bomtree Linux 0.1.0 (systemd)"
ID=bomtree
VERSION_ID="0.1.0"
HOME_URL="https://bomtree.org"
EOF
    ln -sf ../usr/lib/os-release "${USR_OVERLAY}/usr/share/factory/etc/os-release"
    echo "bomtree-vm" > "${USR_OVERLAY}/usr/share/factory/etc/hostname"
    cat > "${USR_OVERLAY}/usr/share/factory/etc/fstab" <<'EOF'
LABEL=BOMTREE_ROOT  /      ext4  defaults,rw             0  1
LABEL=BOMTREE_ESP   /boot  vfat  defaults,rw,umask=0077  0  2
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/profile" <<'EOF'
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export BOMTREE_STORE=/bomtree
export PS1='[\u@\h \W]# '
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/motd" <<'EOF'
Welcome to Bomtree Linux (systemd)!
  - /usr is immutable composefs mounted from /bomtree/
  - /etc, /var, and /boot are mutable with factory defaults and per-generation snapshots
  - Try: systemctl status | bomtree generations | bomtree etc diff | bomtree store ls
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/shells" <<'EOF'
/bin/sh
/bin/bash
/usr/bin/sh
/usr/bin/bash
EOF
    echo "root:x:0:0:root:/root:/bin/bash" > "${USR_OVERLAY}/usr/share/factory/etc/passwd"
    cat > "${USR_OVERLAY}/usr/share/factory/etc/group" <<'EOF'
root:x:0:
wheel:x:10:root
bomtree:x:990:root
EOF
    ln -sf ../run/systemd/resolve/stub-resolv.conf "${USR_OVERLAY}/usr/share/factory/etc/resolv.conf"
    ln -sf ../proc/self/mounts "${USR_OVERLAY}/usr/share/factory/etc/mtab"

    cat > "${USR_OVERLAY}/usr/share/factory/etc/systemd/network/20-wired.network" <<'EOF'
[Match]
Name=en* eth*

[Network]
DHCP=yes
EOF

    cat > "${USR_OVERLAY}/usr/share/factory/etc/systemd/system/serial-getty@${SERIAL_TTY}.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/usr/bin/agetty -o '-p -f -- \\u' --keep-baud --autologin root 115200,57600,38400,9600 %I $TERM
EOF

    # systemd:263 ships factory defaults for nsswitch.conf, pam.d/system-auth, and pam.d/other.
    cat > "${USR_OVERLAY}/usr/share/factory/etc/pam.d/login" <<'EOF'
auth      include   system-auth
account   include   system-auth
password  include   system-auth
session   include   system-auth
-session  optional  pam_systemd.so
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/pam.d/systemd-user" <<'EOF'
account   include   system-auth
session   include   system-auth
-session  optional  pam_systemd.so
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/pam.d/su" <<'EOF'
auth      sufficient pam_rootok.so
auth      include    system-auth
account   include    system-auth
password  include    system-auth
session   include    system-auth
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/pam.d/sshd" <<'EOF'
auth      include   system-auth
account   include   system-auth
password  include   system-auth
session   include   system-auth
-session  optional  pam_systemd.so
EOF
    cat > "${USR_OVERLAY}/usr/share/factory/etc/pam.d/sudo" <<'EOF'
auth      include   system-auth
account   include   system-auth
password  include   system-auth
session   include   system-auth
EOF

    echo "%wheel ALL=(ALL:ALL) ALL" > "${USR_OVERLAY}/usr/share/factory/etc/sudoers.d/wheel"
    chmod 0440 "${USR_OVERLAY}/usr/share/factory/etc/sudoers.d/wheel"

    if printf '%s' "$PKG_REV" | grep -qE '^[0-9a-f]{40}$'; then
        PKG_SHA="$PKG_REV"
    elif [ -d "$PKG_REPO" ]; then
        PKG_SHA="$(git -C "$PKG_REPO" rev-parse "${PKG_REV}^{commit}" 2>/dev/null || echo "$PKG_REV")"
    else
        PKG_SHA="$(git ls-remote "$PKG_REPO" "refs/heads/${PKG_REV}" "refs/tags/${PKG_REV}^{}" "refs/tags/${PKG_REV}" "$PKG_REV" 2>/dev/null | awk 'NR==1{print $1}')"
        [ -n "$PKG_SHA" ] || PKG_SHA="$PKG_REV"
    fi

    cat > "${USR_OVERLAY}/usr/share/factory/etc/bomtree/system.bt" <<EOF
repos = {
    "bomtree": repo(url = "${PKG_REPO}", rev = "${PKG_SHA}"),
}

system(
    profile = "vm",
    packages = [
        "bomtree#glibc",
        "bomtree#systemd",
        "bomtree#dbus",
        "bomtree#openssh",
        "bomtree#sudo",
        "bomtree#git",
        "bomtree#bash",
        "bomtree#coreutils",
        "bomtree#util-linux",
        "bomtree#iproute2",
        "bomtree#kmod",
        "bomtree#e2fsprogs",
        "bomtree#dosfstools",
        "bomtree#procps",
        "bomtree#pam",
        "bomtree#ca-certificates",
        "bomtree#tzdata",
        "bomtree#grep",
        "bomtree#sed",
        "bomtree#findutils",
        "bomtree#tar",
        "bomtree#gzip",
        "bomtree#less",
        "bomtree#linux",
        "bomtree#systemd-boot",
    ],
)
EOF

    # Mutable /etc files that must NOT live in /usr/share/factory/etc/:
    # - empty /etc/machine-id triggers first-boot commit
    # - /etc/shadow & /etc/gshadow require strict 0600 permissions on ext4
    : > "${ROOTFS}/etc/machine-id"
    chmod 0444 "${ROOTFS}/etc/machine-id"
    echo "root::19000:0:99999:7:::" > "${ROOTFS}/etc/shadow"
    chmod 0600 "${ROOTFS}/etc/shadow"
    printf "root:::\nwheel:::\nbomtree:::\n" > "${ROOTFS}/etc/gshadow"
    chmod 0600 "${ROOTFS}/etc/gshadow"

    if [ -z "$BUILD_STORE" ]; then
        BUILD_STORE="${WORK}/build-store"
    fi
    mkdir -p "$BUILD_STORE"
    if [ ! -d "${BUILD_STORE}/bootstrap/${TARGET_ARCH}/usr" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ] && [ -n "$CACHE_URL" ] && [ -n "$KEYS_FILE" ]; then
        echo "[build-vm] Bootstrapping Stage 1 base (${TARGET_ARCH}) into ${BUILD_STORE} from remote cache..."
        "$HOST_BOMTREE" bootstrap --run --stage 1 \
            --store "$BUILD_STORE" \
            --arch "$TARGET_ARCH" \
            --repo "$PKG_REPO" \
            --rev "$PKG_SHA" \
            --cache "$CACHE_URL" \
            --keys "$KEYS_FILE"
    fi

    STAGE_ARGS=(
        image stage
        --store "${ROOTFS}/bomtree"
        --etc "${ROOTFS}/etc"
        --var-lib "${ROOTFS}/var/lib/bomtree"
        --boot "$ESP_STAGE"
        -f "${USR_OVERLAY}/usr/share/factory/etc/bomtree/system.bt"
        --overlay-usr "$USR_OVERLAY"
        --target "$TARGET_ARCH"
        --pkg-name "bomtree-os-base"
        --pkg-version "0.1.0"
        --initrd "$INITRD_IMG"
        --root-param "LABEL=BOMTREE_ROOT"
        --extra-kargs "$KARGS"
        --boot-timeout "$BOOT_TIMEOUT"
    )
    if [ -n "$KERNEL_PATH" ]; then
        cp "$KERNEL_PATH" "${OUT_DIR}/vmlinuz"
        STAGE_ARGS+=(--kernel "${OUT_DIR}/vmlinuz")
    else
        STAGE_ARGS+=(--extract-kernel-out "${OUT_DIR}/vmlinuz")
    fi
    if [ -z "$SDBOOT_EFI" ]; then
        SDBOOT_EFI="${WORK}/${SDBOOT_NAME}"
        STAGE_ARGS+=(--extract-efi-out "$SDBOOT_EFI")
    fi
    if [ -n "$CACHE_URL" ]; then
        STAGE_ARGS+=(--cache "$CACHE_URL")
    fi
    if [ -n "$KEYS_FILE" ]; then
        STAGE_ARGS+=(--keys "$KEYS_FILE")
    fi
    if [ -n "$BUILD_STORE" ]; then
        STAGE_ARGS+=(--build-store "$BUILD_STORE")
    fi

    echo "[build-vm] Staging Bomtree Generation 1 (systemd closure, arch=${TARGET_ARCH})..."
    "$HOST_BOMTREE" "${STAGE_ARGS[@]}"

    if [ "$STAGE_GEN2" -eq 1 ]; then
        echo "[build-vm] Staging Bomtree Generation 2 (with /usr/share/bomtree/gen2-marker)..."
        mkdir -p "${USR_OVERLAY}/usr/share/bomtree"
        echo "gen-2" > "${USR_OVERLAY}/usr/share/bomtree/gen2-marker"
        STAGE2_ARGS=(
            image stage
            --store "${ROOTFS}/bomtree"
            --etc "${ROOTFS}/etc"
            --var-lib "${ROOTFS}/var/lib/bomtree"
            --boot "$ESP_STAGE"
            -f "${USR_OVERLAY}/usr/share/factory/etc/bomtree/system.bt"
            --overlay-usr "$USR_OVERLAY"
            --target "$TARGET_ARCH"
            --pkg-name "bomtree-os-base"
            --pkg-version "0.2.0"
            --initrd "$INITRD_IMG"
            --root-param "LABEL=BOMTREE_ROOT"
            --extra-kargs "$KARGS"
            --boot-timeout "$BOOT_TIMEOUT"
        )
        [ -n "$KERNEL_PATH" ] && STAGE2_ARGS+=(--kernel "${OUT_DIR}/vmlinuz")
        [ -n "$CACHE_URL" ] && STAGE2_ARGS+=(--cache "$CACHE_URL")
        [ -n "$KEYS_FILE" ] && STAGE2_ARGS+=(--keys "$KEYS_FILE")
        [ -n "$BUILD_STORE" ] && STAGE2_ARGS+=(--build-store "$BUILD_STORE")
        "$HOST_BOMTREE" "${STAGE2_ARGS[@]}"
        # Keep Generation 1 as the initial boot default so soft-reboot smoke tests boot Gen 1 -> Gen 2.
        "$HOST_BOMTREE" rollback --store "${ROOTFS}/bomtree" --etc "${ROOTFS}/etc" --var-lib "${ROOTFS}/var/lib/bomtree" --boot "$ESP_STAGE" 1
    fi

    # Copy materialized pinned repo tree(s) into /bomtree/repos so offline `bomtree apply`
    # and `bomtree run` work inside the VM without git or network access.
    for rtree in "${BUILD_STORE}/repos/"*/"${PKG_SHA}"; do
        [ -d "$rtree" ] || continue
        rid="$(basename "$(dirname "$rtree")")"
        mkdir -p "${ROOTFS}/bomtree/repos/${rid}"
        cp -a "$rtree" "${ROOTFS}/bomtree/repos/${rid}/${PKG_SHA}"
        echo "[build-vm] Staged offline repo tree ${rid}/${PKG_SHA}"
    done
fi

if [ ! -s "${OUT_DIR}/vmlinuz" ]; then
    echo "ERROR: vmlinuz was not produced at ${OUT_DIR}/vmlinuz" >&2
    exit 1
fi

# 4. Build FAT32 ESP image (128 MiB for systemd multi-generation kernels, 64 MiB for busybox).
if [ "$INIT_MODE" = "systemd" ]; then
    ESP_SIZE_MB=128
else
    ESP_SIZE_MB=64
fi
ESP_IMG="${WORK}/esp.img"
truncate -s "${ESP_SIZE_MB}M" "$ESP_IMG"
mkfs.vfat -F 32 -n BOMTREE_ESP "$ESP_IMG" >/dev/null
mmd -i "$ESP_IMG" ::/loader ::/loader/entries ::/bomtree ::/EFI ::/EFI/BOOT
mcopy -i "$ESP_IMG" "${ESP_STAGE}/loader/loader.conf" ::/loader/loader.conf
for entry in "${ESP_STAGE}"/loader/entries/*.conf; do
    [ -f "$entry" ] || continue
    mcopy -i "$ESP_IMG" "$entry" "::/loader/entries/$(basename "$entry")"
done
for gdir in "${ESP_STAGE}"/bomtree/gen-*; do
    [ -d "$gdir" ] || continue
    gname="$(basename "$gdir")"
    mmd -i "$ESP_IMG" "::/bomtree/${gname}"
    for f in "$gdir"/*; do
        [ -f "$f" ] || continue
        mcopy -i "$ESP_IMG" "$f" "::/bomtree/${gname}/$(basename "$f")"
    done
done

if [ -n "$SDBOOT_EFI" ] && [ -f "$SDBOOT_EFI" ]; then
    mcopy -i "$ESP_IMG" "$SDBOOT_EFI" "::/EFI/BOOT/${EFI_DST_NAME}"
    echo "[build-vm] Installed systemd-boot EFI binary (${EFI_DST_NAME}) from ${SDBOOT_EFI}"
else
    echo "[build-vm] WARNING: systemd-boot EFI binary not found; UEFI boot will not work" >&2
fi

# 5. Build ext4 root image (BOMTREE_ROOT).
ROOT_SIZE_MB=$((SIZE_MB - ESP_SIZE_MB - 4))
if [ "$ROOT_SIZE_MB" -lt 64 ]; then
    ROOT_SIZE_MB=64
fi
ROOT_IMG="${WORK}/root.img"
truncate -s "${ROOT_SIZE_MB}M" "$ROOT_IMG"
echo "[build-vm] Creating ext4 rootfs (${ROOT_SIZE_MB} MiB) with ${MKFS_EXT4}..."
if command -v unshare >/dev/null 2>&1 && unshare -r true 2>/dev/null; then
    unshare -r "$MKFS_EXT4" -q -L BOMTREE_ROOT -E root_owner=0:0 -d "$ROOTFS" "$ROOT_IMG"
else
    "$MKFS_EXT4" -q -L BOMTREE_ROOT -E root_owner=0:0 -d "$ROOTFS" "$ROOT_IMG"
fi

# 6. Assemble GPT disk image (1 MiB alignment + ESP + root ext4 + 1 MiB backup GPT).
DISK_IMG="${OUT_DIR}/bomtree-vm.img"
TOTAL_MB=$((1 + ESP_SIZE_MB + ROOT_SIZE_MB + 2))
truncate -s "${TOTAL_MB}M" "$DISK_IMG"
sfdisk --quiet "$DISK_IMG" <<EOF
label: gpt
start=2048, size=$((ESP_SIZE_MB * 2048)), type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="BOMTREE_ESP"
start=$(((1 + ESP_SIZE_MB) * 2048)), size=$((ROOT_SIZE_MB * 2048)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="BOMTREE_ROOT"
EOF
dd if="$ESP_IMG" of="$DISK_IMG" bs=1M seek=1 conv=notrunc status=none
dd if="$ROOT_IMG" of="$DISK_IMG" bs=1M seek=$((1 + ESP_SIZE_MB)) conv=notrunc status=none

echo "[build-vm] Done (init=${INIT_MODE}, arch=${TARGET_ARCH})!"
ls -lh "$DISK_IMG" "${OUT_DIR}/vmlinuz" "${OUT_DIR}/initrd.img"
