#!/bin/sh
# Bomtree Linux minimal VM PID 1 init (/usr/sbin/init)
# Runs inside the read-only /usr view mounted by initramfs-init.sh.
# Also invokable as /usr/sbin/bomtree-smoke (or `init --smoke`) to run smoke assertions.

export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export HOME=/root
export BOMTREE_STORE=/bomtree

run_smoke() {
    FAIL=""
    BOOT_MODE="unknown"
    if [ -r /run/bomtree/boot-mode ]; then
        BOOT_MODE="$(cat /run/bomtree/boot-mode)"
    fi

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
    check "bomtree generations lists active gen" sh -c 'bomtree generations --store /bomtree | grep -q "^\* *[0-9][0-9]* "'
    check "bomtree etc diff succeeds" bomtree etc diff --etc /etc --var-lib /var/lib/bomtree
    check ".cfs image exists in /bomtree/env" sh -c 'ls /bomtree/env/*.cfs >/dev/null 2>&1'

    if grep -q 'bomtree.demo=1' /proc/cmdline 2>/dev/null || [ -x /usr/bin/bomtree-tour ]; then
        check "bomtreed socket exists" test -S /run/bomtree/bomtreed.sock
        check "/usr mounted via composefs" test "$BOOT_MODE" = "composefs"
        check "at least 2 generations exist" sh -c 'test "$(bomtree generations --store /bomtree | grep -cE "^(\*| ) *[0-9]+ ")" -ge 2'
        check "demo bomtree.bt and lock exist" sh -c 'test -r /root/demo/bomtree.bt && test -r /root/demo/bomtree.lock'
        check "offline bomtree eval --tree nginx" sh -c 'bomtree eval --store /bomtree -f /root/demo/bomtree.bt --tree bomtree#nginx >/dev/null'
        check "offline bomtree why openssl" sh -c 'bomtree why -l /root/demo/bomtree.lock bomtree#openssl | grep -q nginx'
        check "offline bomtree run jq" sh -c 'bomtree run --store /bomtree -f /root/demo/bomtree.bt bomtree#jq -- jq --version | grep -q "^jq-"'
        check "offline bomtree sbom spdx nginx" sh -c 'bomtree sbom --store /bomtree -f /root/demo/bomtree.bt --format spdx bomtree#nginx | grep -qi "spdx"'
        check "offline bomtree oci nginx" sh -c 'rm -f /tmp/smoke-nginx.tar && bomtree oci --store /bomtree -f /root/demo/bomtree.bt -o /tmp/smoke-nginx.tar --sbom spdx bomtree#nginx && tar -tf /tmp/smoke-nginx.tar | grep -q "oci-layout"'
        check "rollback to gen 1 and back to gen 2" sh -c '
            bomtree rollback --store /bomtree --etc /etc --var-lib /var/lib/bomtree --boot /boot --with-etc 1 &&
            (if [ -f /boot/loader/loader.conf ]; then
                grep -q "^default bomtree-gen-1\.conf$" /boot/loader/loader.conf &&
                grep -q "^timeout 5$" /boot/loader/loader.conf
            fi) &&
            test -r /etc/os-release &&
            bomtree rollback --store /bomtree --etc /etc --var-lib /var/lib/bomtree --boot /boot 2 &&
            (if [ -f /boot/loader/loader.conf ]; then
                grep -q "^default bomtree-gen-2\.conf$" /boot/loader/loader.conf &&
                grep -q "^timeout 5$" /boot/loader/loader.conf
            fi)
        '
    fi

    if [ -z "$FAIL" ]; then
        echo "BOMTREE_SMOKE_PASS"
        return 0
    fi
    echo "BOMTREE_SMOKE_FAIL:${FAIL}"
    return 1
}

if [ "$(basename "$0")" = "bomtree-smoke" ] || [ "${1:-}" = "--smoke" ]; then
    run_smoke
    exit $?
fi

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
if [ ! -e /dev/console ]; then
    mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
fi
mkdir -p /dev/pts /tmp /run/bomtree /boot /var/log
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true

# Mount ESP read-write at /boot when available so `bomtree rollback` updates loader.conf.
if command -v findfs >/dev/null 2>&1; then
    ESP_DEV="$(findfs LABEL=BOMTREE_ESP 2>/dev/null || true)"
else
    ESP_DEV=""
fi
if [ -z "$ESP_DEV" ] && [ -b /dev/vda1 ]; then
    ESP_DEV="/dev/vda1"
fi
if [ -n "$ESP_DEV" ] && [ -b "$ESP_DEV" ]; then
    mount -t vfat -o rw "$ESP_DEV" /boot 2>/dev/null || true
fi

if [ -r /etc/hostname ]; then
    hostname "$(cat /etc/hostname)" 2>/dev/null || true
fi

# Start bomtreed daemon when installed in this generation.
if [ -x /usr/bin/bomtreed ]; then
    /usr/bin/bomtreed --store /bomtree --run-dir /run/bomtree --socket /run/bomtree/bomtreed.sock >/var/log/bomtreed.log 2>&1 &
    i=0
    while [ "$i" -lt 30 ]; do
        [ -S /run/bomtree/bomtreed.sock ] && break
        sleep 0.1
        i=$((i + 1))
    done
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

print_banner() {
    echo ""
    echo "=================================================="
    echo "  ${OS_PRETTY}"
    echo "  Kernel: $(uname -r) ($(uname -m))"
    echo "  /usr mode: ${BOOT_MODE} (read-only)"
    if [ -S /run/bomtree/bomtreed.sock ]; then
        echo "  bomtreed: /run/bomtree/bomtreed.sock"
    fi
    echo "=================================================="
    bomtree generations --store /bomtree 2>/dev/null || true
    echo ""
}

print_banner

if grep -q 'bomtree.smoke=1' /proc/cmdline 2>/dev/null; then
    run_smoke || true
    sync
    poweroff -f
    exit 0
fi

# Suppress noisy KERN_INFO messages (erofs/loop/overlayfs) over the interactive prompt.
echo "3 4 1 7" > /proc/sys/kernel/printk 2>/dev/null || true

# Handle plain `reboot` (SIGTERM), Ctrl+Alt+Del (SIGINT), and `poweroff`/`halt` (SIGUSR2/SIGUSR1).
trap 'sync; reboot -f' TERM INT
trap 'sync; poweroff -f' USR1 USR2

# Bring up loopback and start lightweight DHCP (udhcpc) on eth* interfaces.
ip link set dev lo up 2>/dev/null || true
if [ ! -e /run/bomtree/resolv.conf ]; then
    : > /run/bomtree/resolv.conf 2>/dev/null || true
fi
if command -v udhcpc >/dev/null 2>&1 && [ -x /usr/sbin/udhcpc.script ]; then
    for iface_path in /sys/class/net/eth*; do
        [ -d "$iface_path" ] || continue
        iface="$(basename "$iface_path")"
        ip link set dev "$iface" up 2>/dev/null || true
        pidfile="/run/bomtree/udhcpc.${iface}.pid"
        udhcpc -i "$iface" -f -t 3 -T 2 -A 3 -O staticroutes -O mtu -O search \
            -p "$pidfile" -s /usr/sbin/udhcpc.script \
            >/var/log/udhcpc."${iface}".log 2>&1 &
        # Trigger immediate DHCP renewal on carrier 0 -> 1 transitions (e.g. Tailscale reconnect / link flap).
        (
            prev=""
            while true; do
                cur="$(cat "/sys/class/net/${iface}/carrier" 2>/dev/null || echo 0)"
                if [ "$prev" = "0" ] && [ "$cur" = "1" ] && [ -r "$pidfile" ]; then
                    kill -USR1 "$(cat "$pidfile")" 2>/dev/null || true
                fi
                prev="$cur"
                sleep 2
            done
        ) </dev/null >/dev/null 2>&1 &
    done
fi

PRIMARY_CONSOLE=""
if [ -r /sys/class/tty/console/active ]; then
    for c in $(cat /sys/class/tty/console/active); do
        PRIMARY_CONSOLE="$c"
    done
fi

HAVE_SETSID_C=0
if setsid --help 2>&1 | grep -q -- '-c'; then
    HAVE_SETSID_C=1
fi

run_tty_shell() {
    tty_dev="$1"
    term_name="$2"
    if [ "$tty_dev" = "/dev/console" ] && command -v cttyhack >/dev/null 2>&1; then
        TERM="$term_name" setsid cttyhack sh -l <"$tty_dev" >"$tty_dev" 2>&1
    elif [ "$HAVE_SETSID_C" -eq 1 ]; then
        TERM="$term_name" setsid -c sh -l <"$tty_dev" >"$tty_dev" 2>&1
    else
        TERM="$term_name" setsid sh -l <"$tty_dev" >"$tty_dev" 2>&1
    fi
}

# When the primary /dev/console is serial (e.g. ttyAMA0/ttyS0), also spawn a banner
# and respawning interactive login shell on /dev/tty1 so the framebuffer console works.
if [ -c /dev/tty1 ] && [ "$PRIMARY_CONSOLE" != "tty0" ] && [ "$PRIMARY_CONSOLE" != "tty1" ]; then
    (
        cd /root 2>/dev/null || true
        print_banner >/dev/tty1 2>&1
        if [ -r /etc/motd ]; then
            cat /etc/motd >/dev/tty1 2>&1
        fi
        while true; do
            run_tty_shell /dev/tty1 linux
            printf '\n[bomtree] Shell exited; press Enter for a new shell (or run reboot / poweroff).\n' >/dev/tty1 2>&1
            read -r _dummy </dev/tty1 || break
        done
    ) </dev/null >/dev/null 2>&1 &
fi

# Interactive serial/primary console shell
if [ -r /etc/motd ]; then
    cat /etc/motd
fi
cd /root 2>/dev/null || true

while true; do
    run_tty_shell /dev/console xterm &
    wait $! || true
    echo "[bomtree] Shell exited; type 'poweroff' to shut down or press Enter for a new shell."
    read -r _dummy </dev/console || break
done
sync
poweroff -f
