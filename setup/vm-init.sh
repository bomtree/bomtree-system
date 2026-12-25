#!/bin/sh
# Bomtree Linux minimal VM PID 1 init (/usr/sbin/init)
# Runs inside the read-only /usr view mounted by initramfs-init.sh.

export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export HOME=/root
export BOMTREE_STORE=/bomtree

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mkdir -p /dev/pts /tmp /run/bomtree
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true

if [ -r /etc/hostname ]; then
    hostname "$(cat /etc/hostname)" 2>/dev/null || true
fi

OS_PRETTY="Bomtree Linux"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_PRETTY="${PRETTY_NAME:-$OS_PRETTY}"
fi

BOOT_MODE="unknown"
if [ -r /run/bomtree/boot-mode ]; then
    BOOT_MODE="$(cat /run/bomtree/boot-mode)"
fi

echo ""
echo "=================================================="
echo "  ${OS_PRETTY}"
echo "  Kernel: $(uname -r) ($(uname -m))"
echo "  /usr mode: ${BOOT_MODE} (read-only)"
echo "=================================================="
bomtree generations --store /bomtree 2>/dev/null || true
echo ""

if grep -q 'bomtree.smoke=1' /proc/cmdline 2>/dev/null; then
    FAIL=""
    check() {
        label="$1"
        shift
        if "$@"; then
            echo "[smoke] PASS: ${label}"
        else
            echo "[smoke] FAIL: ${label}"
            FAIL="${FAIL} ${label}"
        fi
    }

    check "os-release has ID=bomtree" grep -q '^ID=bomtree$' /etc/os-release
    check "/usr is read-only" sh -c '! touch /usr/.bomtree-ro-check 2>/dev/null'
    check "/etc is mutable" sh -c 'touch /etc/.bomtree-rw-check && rm -f /etc/.bomtree-rw-check'
    check "bomtree generations lists gen 1" sh -c 'bomtree generations --store /bomtree | grep -q "^\\* *1 "'
    check "bomtree etc diff succeeds" bomtree etc diff --etc /etc --var-lib /var/lib/bomtree
    check ".cfs image exists in /bomtree/env" sh -c 'ls /bomtree/env/*.cfs >/dev/null 2>&1'

    if [ -z "$FAIL" ]; then
        echo "BOMTREE_SMOKE_PASS"
    else
        echo "BOMTREE_SMOKE_FAIL:${FAIL}"
    fi
    sync
    poweroff -f
    exit 0
fi

# Interactive serial console shell
if [ -r /etc/motd ]; then
    cat /etc/motd
fi

while true; do
    setsid sh -l </dev/console >/dev/console 2>&1 || /bin/sh </dev/console >/dev/console 2>&1 || /bin/sh
    echo "[bomtree] Shell exited; type 'poweroff -f' to shut down or press Enter for a new shell."
    read -r _dummy || break
done
sync
poweroff -f
