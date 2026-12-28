#!/usr/bin/env bash
set -euo pipefail

# Build a bootable Bomtree Linux VM disk image completely unprivileged (no sudo/loop mounts).
#
# Usage:
#   ./setup/build-vm-image.sh [--arch x86_64|aarch64] [--out DIR] [--kernel PATH]
#                             [--size-mb N] [--bomtree-bin PATH] [--bomtreed-bin PATH]
#                             [--busybox-bin PATH] [--systemd-boot-efi PATH]
#                             [--boot-timeout N] [--extra-kargs STR]
#
# Outputs in --out (default ./dist/vm):
#   bomtree-vm.img   GPT disk image (64 MiB FAT32 ESP + ext4 BOMTREE_ROOT)
#   vmlinuz          Kernel image (for direct QEMU boot)
#   initrd.img       Bomtree initramfs (for direct QEMU boot)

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
TARGET_ARCH="$HOST_ARCH"
OUT_DIR="${REPO_ROOT}/dist/vm"
KERNEL_PATH=""
SIZE_MB=256
BOMTREE_BIN=""
BOMTREED_BIN=""
BUSYBOX_BIN=""
SDBOOT_EFI=""
BOOT_TIMEOUT=3
EXTRA_KARGS=""

while [ $# -gt 0 ]; do
    case "$1" in
        --arch) TARGET_ARCH="$(normalize_arch "$2")"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        --kernel) KERNEL_PATH="$2"; shift 2 ;;
        --size-mb) SIZE_MB="$2"; shift 2 ;;
        --bomtree-bin) BOMTREE_BIN="$2"; shift 2 ;;
        --bomtreed-bin) BOMTREED_BIN="$2"; shift 2 ;;
        --busybox-bin) BUSYBOX_BIN="$2"; shift 2 ;;
        --systemd-boot-efi) SDBOOT_EFI="$2"; shift 2 ;;
        --boot-timeout) BOOT_TIMEOUT="$2"; shift 2 ;;
        --extra-kargs) EXTRA_KARGS="$2"; shift 2 ;;
        -h|--help)
            sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

TARGET_GOARCH="$(arch_to_goarch "$TARGET_ARCH")"
if [ "$TARGET_ARCH" = "aarch64" ]; then
    EFI_DST_NAME="BOOTAA64.EFI"
    DEFAULT_SDBOOT_EFI="/usr/lib/systemd/boot/efi/systemd-bootaa64.efi"
    CONSOLE_KARGS="console=tty0 console=ttyAMA0,115200"
else
    EFI_DST_NAME="BOOTX64.EFI"
    DEFAULT_SDBOOT_EFI="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    CONSOLE_KARGS="console=tty0 console=ttyS0,115200"
fi
if [ -z "$SDBOOT_EFI" ]; then
    SDBOOT_EFI="$DEFAULT_SDBOOT_EFI"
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

# Auto-detect readable kernel in /boot if not specified (native builds only).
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
KVER="$(basename "$KERNEL_PATH" | sed 's/^vmlinuz-//')"
echo "[build-vm] Arch: ${TARGET_ARCH} (host=${HOST_ARCH}) | Kernel: ${KERNEL_PATH} (version=${KVER})"

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"
WORK="$(mktemp -d -t bomtree-vm-build-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# 1. Build host-native bomtree (for `image stage`) and static target bomtree/bomtreed.
HOST_BOMTREE_BIN="${WORK}/bomtree-host"
if [ -n "$BOMTREE_BIN" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
    HOST_BOMTREE_BIN="$BOMTREE_BIN"
    TARGET_BOMTREE_BIN="$BOMTREE_BIN"
else
    echo "[build-vm] Building host-native bomtree binary..."
    (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$HOST_BOMTREE_BIN" ./cmd/bomtree)
    if [ -n "$BOMTREE_BIN" ]; then
        TARGET_BOMTREE_BIN="$BOMTREE_BIN"
    elif [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
        TARGET_BOMTREE_BIN="$HOST_BOMTREE_BIN"
    else
        TARGET_BOMTREE_BIN="${WORK}/bomtree-${TARGET_ARCH}"
        echo "[build-vm] Cross-building static bomtree (${TARGET_GOARCH})..."
        (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" go build -trimpath -o "$TARGET_BOMTREE_BIN" ./cmd/bomtree)
    fi
fi

if [ -n "$BOMTREED_BIN" ]; then
    TARGET_BOMTREED_BIN="$BOMTREED_BIN"
else
    TARGET_BOMTREED_BIN="${WORK}/bomtreed-${TARGET_ARCH}"
    echo "[build-vm] Building static bomtreed (${TARGET_GOARCH})..."
    (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" go build -trimpath -o "$TARGET_BOMTREED_BIN" ./cmd/bomtreed)
fi

APPLETS=(
    sh ash mount umount switch_root poweroff reboot
    ls cat cp mv rm mkdir ln touch grep sed awk head tail find
    uname hostname findfs losetup insmod modprobe sleep sync
    df free ps ip vi id chmod readlink dirname basename cut tr
    wc sort uniq dmesg clear env echo test "[" true false seq
    setsid cttyhack udhcpc ping nslookup which xargs tar gzip gunzip less stat sha256sum
    date pwd whoami kill pgrep tee diff printf expr
)

# 2. Stage /usr payload (including /usr/share/factory/etc defaults).
USR_SRC="${WORK}/usr-src"
mkdir -p \
    "${USR_SRC}/usr/bin" \
    "${USR_SRC}/usr/sbin" \
    "${USR_SRC}/usr/lib" \
    "${USR_SRC}/usr/lib64" \
    "${USR_SRC}/usr/share/factory/etc/bomtree"

cp "$TARGET_BOMTREE_BIN" "${USR_SRC}/usr/bin/bomtree"
chmod 0755 "${USR_SRC}/usr/bin/bomtree"

cp "$TARGET_BOMTREED_BIN" "${USR_SRC}/usr/bin/bomtreed"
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
LABEL=BOMTREE_ESP   /boot  vfat  defaults,rw  0  2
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
cat > "${USR_SRC}/usr/share/factory/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
EOF
cat > "${USR_SRC}/usr/share/factory/etc/group" <<'EOF'
root:x:0:
bomtree:x:990:root
EOF
cat > "${USR_SRC}/usr/share/factory/etc/nsswitch.conf" <<'EOF'
passwd: files
group:  files
hosts:  files dns
EOF
cat > "${USR_SRC}/usr/share/factory/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF
ln -sf /run/bomtree/resolv.conf "${USR_SRC}/usr/share/factory/etc/resolv.conf"
cat > "${USR_SRC}/usr/share/factory/etc/bomtree/system.bt" <<'EOF'
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "main"),
}

system(
    profile = "vm",
    packages = [],
)
EOF

# 3. Initialize target rootfs layout (merged-/usr symlinks + empty mountpoints).
ROOTFS="${WORK}/rootfs"
mkdir -p \
    "${ROOTFS}/usr" \
    "${ROOTFS}/etc" \
    "${ROOTFS}/var/lib/bomtree" \
    "${ROOTFS}/var/log" \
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
ln -s usr/bin "${ROOTFS}/bin"
ln -s usr/sbin "${ROOTFS}/sbin"
ln -s usr/lib "${ROOTFS}/lib"
ln -s usr/lib64 "${ROOTFS}/lib64"

# 4. Build initramfs with static busybox + initramfs-init.sh + optional modules.
echo "[build-vm] Building initramfs..."
INITRD_ROOT="${WORK}/initrd-root"
mkdir -p "${INITRD_ROOT}/bin" "${INITRD_ROOT}/sbin" "${INITRD_ROOT}/proc" "${INITRD_ROOT}/sys" \
         "${INITRD_ROOT}/dev" "${INITRD_ROOT}/run" "${INITRD_ROOT}/sysroot" "${INITRD_ROOT}/lib/modules"
cp "$BUSYBOX_BIN" "${INITRD_ROOT}/bin/busybox"
chmod 0755 "${INITRD_ROOT}/bin/busybox"
for app in sh ash mount umount switch_root poweroff sleep findfs losetup insmod cat sed grep head basename readlink mkdir ln ls; do
    ln -sf busybox "${INITRD_ROOT}/bin/${app}"
done
cp "${SCRIPT_DIR}/initramfs-init.sh" "${INITRD_ROOT}/init"
chmod 0755 "${INITRD_ROOT}/init"

MOD_DIR="/lib/modules/${KVER}"
if [ "$TARGET_ARCH" = "$HOST_ARCH" ] && [ -d "$MOD_DIR" ]; then
    WANT_MODS=(
        virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk
        crc16 mbcache jbd2 ext4
        loop crc32c_generic libcrc32c lz4_decompress erofs overlay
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

INITRD_IMG="${OUT_DIR}/initrd.img"
(cd "$INITRD_ROOT" && find . | sort | cpio -o -H newc --quiet | gzip -1) > "$INITRD_IMG"
cp "$KERNEL_PATH" "${OUT_DIR}/vmlinuz"

# 5. Stage Generation 1 genuinely using `bomtree image stage`.
echo "[build-vm] Staging Bomtree Generation 1..."
ESP_STAGE="${WORK}/esp-stage"
mkdir -p "$ESP_STAGE"
KARGS="$CONSOLE_KARGS"
if [ -n "$EXTRA_KARGS" ]; then
    KARGS="${KARGS} ${EXTRA_KARGS}"
fi
"$HOST_BOMTREE_BIN" image stage \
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

# 6. Build FAT32 ESP image (64 MiB) copying all staged loader entries and gen-* trees.
ESP_SIZE_MB=64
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

if [ -f "$SDBOOT_EFI" ]; then
    mcopy -i "$ESP_IMG" "$SDBOOT_EFI" "::/EFI/BOOT/${EFI_DST_NAME}"
    echo "[build-vm] Installed systemd-boot EFI binary (${EFI_DST_NAME}) from ${SDBOOT_EFI}"
else
    echo "[build-vm] WARNING: systemd-boot EFI binary not found at ${SDBOOT_EFI}" >&2
fi

# 7. Build ext4 root image (BOMTREE_ROOT).
ROOT_SIZE_MB=$((SIZE_MB - ESP_SIZE_MB - 4))
if [ "$ROOT_SIZE_MB" -lt 64 ]; then
    ROOT_SIZE_MB=64
fi
ROOT_IMG="${WORK}/root.img"
truncate -s "${ROOT_SIZE_MB}M" "$ROOT_IMG"
echo "[build-vm] Creating ext4 rootfs (${ROOT_SIZE_MB} MiB) with ${MKFS_EXT4}..."
"$MKFS_EXT4" -q -L BOMTREE_ROOT -d "$ROOTFS" "$ROOT_IMG"

# 8. Assemble GPT disk image (1 MiB alignment + 64 MiB ESP + root ext4 + 1 MiB backup GPT).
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

echo "[build-vm] Done!"
ls -lh "$DISK_IMG" "${OUT_DIR}/vmlinuz" "${OUT_DIR}/initrd.img"
