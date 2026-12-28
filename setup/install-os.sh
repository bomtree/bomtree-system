#!/usr/bin/env bash
set -euo pipefail

# Bomtree Linux bare-metal / VM disk installer.
# Partitions a target disk with GPT (ESP + BOMTREE_ROOT), copies /bomtree,
# initializes merged-/usr symlinks and /etc from factory defaults, and installs systemd-boot.
#
# Usage:
#   sudo ./setup/install-os.sh --disk /dev/sdX [--store /bomtree] [--esp-size-mb 512] [--dry-run] [--yes]

DISK=""
STORE_DIR="/bomtree"
ESP_SIZE_MB=512
DRY_RUN=0
ASSUME_YES=0

while [ $# -gt 0 ]; do
    case "$1" in
        --disk) DISK="$2"; shift 2 ;;
        --store) STORE_DIR="$2"; shift 2 ;;
        --esp-size-mb) ESP_SIZE_MB="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help)
            sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

if [ -z "$DISK" ]; then
    echo "ERROR: --disk /dev/sdX is required" >&2
    exit 2
fi

if [ "$DRY_RUN" -eq 0 ]; then
    if [ "$(id -u)" -ne 0 ]; then
        echo "ERROR: install-os.sh must run as root (or pass --dry-run)" >&2
        exit 1
    fi
    if [ ! -b "$DISK" ]; then
        echo "ERROR: ${DISK} is not a block device" >&2
        exit 1
    fi
    if [ "$ASSUME_YES" -ne 1 ]; then
        printf "WARNING: This will ERASE ALL DATA on %s. Type 'YES' to continue: " "$DISK"
        read -r answer
        if [ "$answer" != "YES" ]; then
            echo "Aborted."
            exit 1
        fi
    fi
fi

run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] $*"
    else
        "$@"
    fi
}

PART_PREFIX="$DISK"
case "$DISK" in
    *nvme*|*mmcblk*|*loop*) PART_PREFIX="${DISK}p" ;;
esac
ESP_PART="${PART_PREFIX}1"
ROOT_PART="${PART_PREFIX}2"

echo "[install-os] Partitioning ${DISK} (ESP=${ESP_SIZE_MB} MiB, BOMTREE_ROOT=rest)..."
if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] sfdisk ${DISK} <<GPT (ESP + BOMTREE_ROOT)"
else
    sfdisk "$DISK" <<EOF
label: gpt
size=${ESP_SIZE_MB}M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="BOMTREE_ESP"
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="BOMTREE_ROOT"
EOF
    partprobe "$DISK" 2>/dev/null || sleep 1
fi

run mkfs.vfat -F 32 -n BOMTREE_ESP "$ESP_PART"
run /usr/sbin/mkfs.ext4 -L BOMTREE_ROOT "$ROOT_PART"

MNT="$(mktemp -d -t bomtree-install-XXXXXX)"
cleanup() {
    if [ "$DRY_RUN" -eq 0 ]; then
        umount "${MNT}/boot" 2>/dev/null || true
        umount "$MNT" 2>/dev/null || true
    fi
    rmdir "$MNT" 2>/dev/null || true
}
trap cleanup EXIT

run mount "$ROOT_PART" "$MNT"
run mkdir -p "${MNT}/boot" "${MNT}/usr" "${MNT}/etc" "${MNT}/var/lib/bomtree" \
    "${MNT}/var/lib/systemd" "${MNT}/var/log/journal" \
    "${MNT}/proc" "${MNT}/sys" "${MNT}/dev" "${MNT}/run" "${MNT}/tmp" "${MNT}/home" "${MNT}/root"
if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] touch ${MNT}/etc/machine-id && chmod 0444 ${MNT}/etc/machine-id"
else
    : > "${MNT}/etc/machine-id"
    chmod 0444 "${MNT}/etc/machine-id"
fi
run mount "$ESP_PART" "${MNT}/boot"

for pair in bin:usr/bin sbin:usr/sbin lib:usr/lib lib64:usr/lib64; do
    link="${pair%%:*}"
    tgt="${pair##*:}"
    run ln -sfn "$tgt" "${MNT}/${link}"
done

if [ -d "$STORE_DIR" ]; then
    echo "[install-os] Copying Bomtree store ${STORE_DIR} -> ${MNT}/bomtree..."
    run cp -a "$STORE_DIR" "${MNT}/bomtree"
fi

if command -v bootctl >/dev/null 2>&1; then
    echo "[install-os] Installing systemd-boot to ${MNT}/boot..."
    run bootctl --esp-path="${MNT}/boot" install
fi

echo "[install-os] Complete! Next steps:"
echo "  1. Ensure /etc/bomtree/system.bt is populated on ${ROOT_PART}."
echo "  2. Run 'bomtree apply --store ${MNT}/bomtree --etc ${MNT}/etc --var-lib ${MNT}/var/lib/bomtree --boot ${MNT}/boot'."
echo "  3. Reboot and select Bomtree Linux in systemd-boot."
