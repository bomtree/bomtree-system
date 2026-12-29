#!/usr/bin/env bash
set -euo pipefail

# Simple QEMU runner for testing a Bomtree Linux VM or demo disk image.
#
# Usage:
#   ./setup/run-qemu.sh [options] [vm-dir-or-img]
#
# Options:
#   --arch ARCH         Target arch: x86_64 or aarch64 (default: host arch)
#   --uefi              Boot via UEFI (OVMF/AAVMF) + systemd-boot instead of direct kernel/initrd
#   --smoke-test        Run smoke assertions (via -snapshot + serial in UEFI mode, or bomtree.smoke=1 in direct mode)
#   --memory MB         Guest RAM in MiB (default: 1024)
#   --cpus N            Guest vCPU count (default: 2)
#   --timeout SEC       Timeout for --smoke-test in seconds (default: 120)
#   --ssh-port PORT     Forward host localhost:PORT -> guest:22
#   --no-net            Disable default user-mode virtio-net NIC
#   --extra-kargs STR   Extra kernel command-line arguments (direct boot mode)

normalize_arch() {
    case "$1" in
        x86_64|amd64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "ERROR: unsupported architecture '$1' (expected x86_64 or aarch64)" >&2; exit 2 ;;
    esac
}

HOST_ARCH="$(normalize_arch "$(uname -m)")"
TARGET_ARCH="$HOST_ARCH"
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
        --arch) TARGET_ARCH="$(normalize_arch "$2")"; shift 2 ;;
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

if [ "$TARGET_ARCH" = "aarch64" ]; then
    QEMU_BIN="qemu-system-aarch64"
    QEMU_PKG="qemu-system-arm"
    CONSOLE_KARG="console=ttyAMA0,115200"
else
    QEMU_BIN="qemu-system-x86_64"
    QEMU_PKG="qemu-system-x86"
    CONSOLE_KARG="console=ttyS0,115200"
fi

if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
    echo "ERROR: ${QEMU_BIN} not found (install ${QEMU_PKG})" >&2
    exit 1
fi

if [ -d "$TARGET" ]; then
    VM_DIR="$TARGET"
    if [ -f "${VM_DIR}/bomtree-vm.img" ]; then
        DISK_IMG="${VM_DIR}/bomtree-vm.img"
    else
        qcow_matches=( "${VM_DIR}"/bomtree-os-*.qcow2 )
        if [ "${#qcow_matches[@]}" -eq 1 ] && [ -f "${qcow_matches[0]}" ]; then
            DISK_IMG="${qcow_matches[0]}"
        else
            DISK_IMG="${VM_DIR}/bomtree-vm.img"
        fi
    fi
else
    DISK_IMG="$TARGET"
    VM_DIR="$(dirname "$TARGET")"
fi

if [ ! -f "$DISK_IMG" ]; then
    echo "ERROR: VM disk image not found: $DISK_IMG" >&2
    echo "Build one first with: ./setup/build-vm-image.sh --arch ${TARGET_ARCH} --out ${VM_DIR}" >&2
    exit 1
fi

DISK_FMT="raw"
case "$DISK_IMG" in
    *.qcow2) DISK_FMT="qcow2" ;;
    *)
        if command -v qemu-img >/dev/null 2>&1; then
            detected="$(qemu-img info "$DISK_IMG" 2>/dev/null | sed -n 's/^file format: //p' | head -n 1 || true)"
            if [ "$detected" = "qcow2" ]; then
                DISK_FMT="qcow2"
            fi
        fi
        ;;
esac

QEMU_ARGS=(
    -m "$MEMORY_MB"
    -smp "$CPUS"
    -nographic
    -no-reboot
    -drive "file=${DISK_IMG},format=${DISK_FMT},if=virtio"
)

if [ "$TARGET_ARCH" = "aarch64" ]; then
    QEMU_ARGS+=(-M virt)
fi

if [ "$TARGET_ARCH" = "$HOST_ARCH" ] && [ -w /dev/kvm ] 2>/dev/null; then
    QEMU_ARGS+=(-enable-kvm -cpu host)
else
    QEMU_ARGS+=(-accel tcg -cpu max)
fi

if [ "$NO_NET" -eq 0 ]; then
    NETDEV="user,id=net0"
    if [ -n "$SSH_PORT" ]; then
        NETDEV="${NETDEV},hostfwd=tcp::${SSH_PORT}-:22"
    fi
    QEMU_ARGS+=(-netdev "$NETDEV" -device virtio-net-pci,netdev=net0,romfile=)
fi

if [ "$SMOKE_TEST" -eq 1 ]; then
    QEMU_ARGS+=(-snapshot -serial stdio -monitor none)
else
    QEMU_ARGS+=(-serial mon:stdio)
fi

TMP_FILES=()
cleanup() {
    for f in "${TMP_FILES[@]:-}"; do
        [ -n "$f" ] && rm -f "$f"
    done
}
trap cleanup EXIT

if [ "$UEFI" -eq 1 ]; then
    if [ "$TARGET_ARCH" = "aarch64" ]; then
        FW_CODE=""
        FW_VARS=""
        for pair in \
            "/usr/share/AAVMF/AAVMF_CODE.fd:/usr/share/AAVMF/AAVMF_VARS.fd" \
            "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd:/usr/share/AAVMF/AAVMF_VARS.fd" \
            "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd:" \
            "/usr/share/edk2/aarch64/QEMU_EFI.fd:"; do
            c="${pair%%:*}"
            v="${pair##*:}"
            if [ -f "$c" ] && { [ -z "$v" ] || [ -f "$v" ]; }; then
                FW_CODE="$c"
                FW_VARS="$v"
                break
            fi
        done
        if [ -z "$FW_CODE" ]; then
            echo "ERROR: AAVMF/QEMU_EFI firmware not found (install qemu-efi-aarch64)" >&2
            exit 1
        fi
        if [ -n "$FW_VARS" ]; then
            VARS_TMP="$(mktemp -t bomtree-aavmf-vars-XXXXXX.fd)"
            TMP_FILES+=("$VARS_TMP")
            cp "$FW_VARS" "$VARS_TMP"
            QEMU_ARGS+=(
                -drive "if=pflash,format=raw,readonly=on,file=${FW_CODE}"
                -drive "if=pflash,format=raw,file=${VARS_TMP}"
            )
        else
            CODE_TMP="$(mktemp -t bomtree-aavmf-code-XXXXXX.fd)"
            VARS_TMP="$(mktemp -t bomtree-aavmf-vars-XXXXXX.fd)"
            TMP_FILES+=("$CODE_TMP" "$VARS_TMP")
            cp "$FW_CODE" "$CODE_TMP"
            truncate -s 64M "$CODE_TMP"
            truncate -s 64M "$VARS_TMP"
            QEMU_ARGS+=(
                -drive "if=pflash,format=raw,readonly=on,file=${CODE_TMP}"
                -drive "if=pflash,format=raw,file=${VARS_TMP}"
            )
        fi
    else
        OVMF_CODE=""
        OVMF_VARS=""
        for pair in \
            "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
            "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd" \
            "/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"; do
            c="${pair%%:*}"
            v="${pair##*:}"
            if [ -f "$c" ] && [ -f "$v" ]; then
                OVMF_CODE="$c"
                OVMF_VARS="$v"
                break
            fi
        done
        if [ -z "$OVMF_CODE" ]; then
            echo "ERROR: OVMF firmware not found (install ovmf)" >&2
            exit 1
        fi
        OVMF_VARS_TMP="$(mktemp -t bomtree-ovmf-vars-XXXXXX.fd)"
        TMP_FILES+=("$OVMF_VARS_TMP")
        cp "$OVMF_VARS" "$OVMF_VARS_TMP"
        QEMU_ARGS+=(
            -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
            -drive "if=pflash,format=raw,file=${OVMF_VARS_TMP}"
        )
    fi
else
    KERNEL="${VM_DIR}/vmlinuz"
    INITRD="${VM_DIR}/initrd.img"
    if [ ! -f "$KERNEL" ] || [ ! -f "$INITRD" ]; then
        echo "ERROR: vmlinuz/initrd.img not found in ${VM_DIR} (pass --uefi or rebuild image)" >&2
        exit 1
    fi
    APPEND="root=LABEL=BOMTREE_ROOT ro ${CONSOLE_KARG} panic=1"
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
    TMP_FILES+=("$LOG")
    echo "[run-qemu] Running ${TARGET_ARCH} smoke test (uefi=${UEFI}, format=${DISK_FMT}, timeout=${TIMEOUT_SEC}s)..."
    set +e
    if [ "$UEFI" -eq 1 ]; then
        # Drive interactive serial console non-destructively (QEMU runs with -snapshot)
        # so the exact production .qcow2 is verified without baking bomtree.smoke=1 into it.
        # Skip injection on systemd guests, which run bomtree-smoke.service automatically.
        FIFO="$(mktemp -u -t bomtree-qemu-in-XXXXXX.fifo)"
        mkfifo "$FIFO"
        TMP_FILES+=("$FIFO")
        (
            # Keep FIFO open for writing and inject smoke command only once a busybox/demo banner appears.
            exec 3>"$FIFO"
            sent=0
            elapsed=0
            max_ticks=$((TIMEOUT_SEC * 2))
            while [ "$elapsed" -lt "$max_ticks" ]; do
                if [ "$sent" -eq 0 ] && grep -qE 'BOMTREE_SMOKE_(PASS|FAIL)' "$LOG" 2>/dev/null; then
                    break
                fi
                if [ "$sent" -eq 0 ] && grep -qiE 'command line:.*bomtree\.smoke=1|vm-smoke-systemd' "$LOG" 2>/dev/null; then
                    sent=1
                elif [ "$sent" -eq 0 ] && grep -qE 'Welcome to Bomtree|bomtree-tour' "$LOG" 2>/dev/null; then
                    sleep 2
                    printf '/usr/sbin/bomtree-smoke; sync; systemctl poweroff 2>/dev/null || poweroff -f\n' >&3
                    sent=1
                fi
                if grep -qE 'BOMTREE_SMOKE_(PASS|FAIL)' "$LOG" 2>/dev/null; then
                    sleep 1
                    break
                fi
                sleep 0.5
                elapsed=$((elapsed + 1))
            done
            sleep 1
            exec 3>&-
        ) &
        FEEDER_PID=$!
        timeout "${TIMEOUT_SEC}" "$QEMU_BIN" "${QEMU_ARGS[@]}" <"$FIFO" 2>&1 | tee "$LOG"
        RC=${PIPESTATUS[0]}
        kill "$FEEDER_PID" 2>/dev/null || true
        wait "$FEEDER_PID" 2>/dev/null || true
    else
        timeout "${TIMEOUT_SEC}" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null 2>&1 | tee "$LOG"
        RC=${PIPESTATUS[0]}
    fi
    set -e
    if grep -q 'BOMTREE_SMOKE_PASS' "$LOG"; then
        echo "[run-qemu] Smoke test PASSED!"
        exit 0
    fi
    echo "[run-qemu] Smoke test FAILED (qemu exit=${RC})" >&2
    exit 1
fi

exec "$QEMU_BIN" "${QEMU_ARGS[@]}"
