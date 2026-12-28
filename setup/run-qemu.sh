#!/usr/bin/env bash
set -euo pipefail

# Simple QEMU runner for testing a Bomtree Linux VM image.
#
# Usage:
#   ./setup/run-qemu.sh [options] [vm-dir-or-img]
#
# Options:
#   --arch ARCH         Guest arch: x86_64 or aarch64 (default: host arch)
#   --uefi              Boot via UEFI (OVMF/AAVMF) + systemd-boot instead of direct kernel/initrd
#   --smoke-test        Boot with bomtree.smoke=1 and exit 0 iff BOMTREE_SMOKE_PASS is printed
#   --memory MB         Guest RAM in MiB (default: 1024)
#   --cpus N            Guest vCPU count (default: 2)
#   --timeout SEC       Timeout for --smoke-test in seconds (default: 120)
#   --ssh-port PORT     Forward host localhost:PORT -> guest:22
#   --no-net            Disable default user-mode virtio-net NIC
#   --extra-kargs STR   Extra kernel command-line arguments (direct boot mode)

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
    amd64) HOST_ARCH="x86_64" ;;
    arm64) HOST_ARCH="aarch64" ;;
esac

ARCH="$HOST_ARCH"
UEFI=0
SMOKE_TEST=0
MEMORY_MB=1024
CPUS=2
TIMEOUT_SEC=120
SSH_PORT=""
NO_NET=0
EXTRA_KARGS=""
TARGET="./dist/vm"

while [ $# -gt 0 ]; do
    case "$1" in
        --arch) ARCH="$2"; shift 2 ;;
        --uefi) UEFI=1; shift ;;
        --smoke-test) SMOKE_TEST=1; shift ;;
        --memory) MEMORY_MB="$2"; shift 2 ;;
        --cpus) CPUS="$2"; shift 2 ;;
        --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
        --ssh-port) SSH_PORT="$2"; shift 2 ;;
        --no-net) NO_NET=1; shift ;;
        --extra-kargs) EXTRA_KARGS="$2"; shift 2 ;;
        -h|--help)
            sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        -*)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
        *)
            TARGET="$1"
            shift
            ;;
    esac
done

case "$ARCH" in
    x86_64)
        QEMU_BIN="qemu-system-x86_64"
        CONSOLE_ARG="console=ttyS0,115200"
        ;;
    aarch64)
        QEMU_BIN="qemu-system-aarch64"
        CONSOLE_ARG="console=ttyAMA0,115200"
        ;;
    *)
        echo "ERROR: unsupported --arch '$ARCH' (expected x86_64 or aarch64)" >&2
        exit 2
        ;;
esac

if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
    echo "ERROR: ${QEMU_BIN} not found" >&2
    exit 1
fi

if [ -d "$TARGET" ]; then
    VM_DIR="$TARGET"
    DISK_IMG="${VM_DIR}/bomtree-vm.img"
else
    DISK_IMG="$TARGET"
    VM_DIR="$(dirname "$TARGET")"
fi

if [ ! -f "$DISK_IMG" ]; then
    echo "ERROR: VM disk image not found: $DISK_IMG" >&2
    echo "Build one first with: ./setup/build-vm-image.sh --out ${VM_DIR}" >&2
    exit 1
fi

QEMU_ARGS=(
    -m "$MEMORY_MB"
    -smp "$CPUS"
    -nographic
    -no-reboot
    -drive "file=${DISK_IMG},format=raw,if=virtio"
)

if [ "$ARCH" = "aarch64" ]; then
    QEMU_ARGS+=(-M virt)
fi

if [ "$ARCH" = "$HOST_ARCH" ] && [ -w /dev/kvm ] 2>/dev/null; then
    QEMU_ARGS+=(-enable-kvm -cpu host)
else
    QEMU_ARGS+=(-accel tcg -cpu max)
fi

if [ "$NO_NET" -eq 0 ]; then
    NETDEV="user,id=net0"
    if [ -n "$SSH_PORT" ]; then
        NETDEV="${NETDEV},hostfwd=tcp::${SSH_PORT}-:22"
    fi
    QEMU_ARGS+=(-netdev "$NETDEV" -device virtio-net-pci,netdev=net0)
fi

if [ "$SMOKE_TEST" -eq 1 ]; then
    QEMU_ARGS+=(-serial stdio -monitor none)
else
    QEMU_ARGS+=(-serial mon:stdio)
fi

OVMF_VARS_TMP=""
cleanup() {
    if [ -n "$OVMF_VARS_TMP" ] && [ -f "$OVMF_VARS_TMP" ]; then
        rm -f "$OVMF_VARS_TMP"
    fi
}
trap cleanup EXIT

if [ "$UEFI" -eq 1 ]; then
    OVMF_CODE=""
    OVMF_VARS=""
    if [ "$ARCH" = "aarch64" ]; then
        CANDIDATES=(
            "/usr/share/AAVMF/AAVMF_CODE.fd:/usr/share/AAVMF/AAVMF_VARS.fd"
            "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd:/usr/share/AAVMF/AAVMF_VARS.fd"
        )
    else
        CANDIDATES=(
            "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
            "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"
        )
    fi
    for pair in "${CANDIDATES[@]}"; do
        c="${pair%%:*}"
        v="${pair##*:}"
        if [ -f "$c" ] && [ -f "$v" ]; then
            OVMF_CODE="$c"
            OVMF_VARS="$v"
            break
        fi
    done
    if [ -z "$OVMF_CODE" ]; then
        echo "ERROR: UEFI firmware not found for ${ARCH} (install ovmf or qemu-efi-aarch64)" >&2
        exit 1
    fi
    OVMF_VARS_TMP="$(mktemp -t bomtree-ovmf-vars-XXXXXX.fd)"
    cp "$OVMF_VARS" "$OVMF_VARS_TMP"
    QEMU_ARGS+=(
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
        -drive "if=pflash,format=raw,file=${OVMF_VARS_TMP}"
    )
else
    KERNEL="${VM_DIR}/vmlinuz"
    INITRD="${VM_DIR}/initrd.img"
    if [ ! -f "$KERNEL" ] || [ ! -f "$INITRD" ]; then
        echo "ERROR: vmlinuz/initrd.img not found in ${VM_DIR} (pass --uefi or rebuild image)" >&2
        exit 1
    fi
    APPEND="root=LABEL=BOMTREE_ROOT ro ${CONSOLE_ARG} panic=1"
    if [ "$SMOKE_TEST" -eq 1 ]; then
        APPEND="${APPEND} bomtree.smoke=1"
    fi
    if [ -n "$EXTRA_KARGS" ]; then
        APPEND="${APPEND} ${EXTRA_KARGS}"
    fi
    QEMU_ARGS+=(-kernel "$KERNEL" -initrd "$INITRD" -append "$APPEND")
fi

if [ "$SMOKE_TEST" -eq 1 ]; then
    LOG="$(mktemp -t bomtree-qemu-smoke-XXXXXX.log)"
    trap 'cleanup; rm -f "$LOG"' EXIT
    echo "[run-qemu] Running smoke test (arch=${ARCH}, uefi=${UEFI}, timeout=${TIMEOUT_SEC}s)..."
    set +e
    timeout "${TIMEOUT_SEC}" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null 2>&1 | tee "$LOG"
    RC=${PIPESTATUS[0]}
    set -e
    if grep -q 'BOMTREE_SMOKE_PASS' "$LOG"; then
        echo "[run-qemu] Smoke test PASSED!"
        exit 0
    fi
    echo "[run-qemu] Smoke test FAILED (qemu exit=${RC})" >&2
    exit 1
fi

exec "$QEMU_BIN" "${QEMU_ARGS[@]}"
