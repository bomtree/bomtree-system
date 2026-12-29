#!/usr/bin/env bash
set -uo pipefail

# Automated smoke test executed by bomtree-smoke.service when bomtree.smoke=1 is on /proc/cmdline.
# If bomtree.smoke.softreboot=1 is also set and Generation 2 is staged, performs a two-phase
# soft-reboot verification (boot_id preserved, /usr switched to Gen 2, stale cfs-* cleaned up).

export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export BOMTREE_STORE=/bomtree

STATE_FILE="/var/lib/bomtree/.smoke-soft-reboot-state"
FAIL=""
DO_POWEROFF=1
if [ "$(basename "$0")" = "bomtree-smoke" ] || [ "${1:-}" = "--no-poweroff" ]; then
    DO_POWEROFF=0
fi

check() {
    local label="$1"
    shift
    if "$@"; then
        echo "[smoke] PASS: ${label}"
    else
        echo "[smoke] FAIL: ${label}"
        FAIL="${FAIL} ${label}"
    fi
}

check_pid1() {
    [ -d /run/systemd/system ] && [ "$(cat /proc/1/comm 2>/dev/null)" = "systemd" ]
}

check_system_running() {
    local state
    state="$(systemctl is-system-running --wait 2>/dev/null || true)"
    echo "[smoke] systemd state: ${state}"
    if [ "$state" != "running" ]; then
        systemctl --failed --no-pager || true
        journalctl -p err -b --no-pager -n 40 || true
        return 1
    fi
    return 0
}

check_usr_ro_composefs() {
    local info
    info="$(findmnt -n -o FSTYPE,OPTIONS /usr 2>/dev/null || true)"
    echo "[smoke] /usr mount: ${info}"
    echo "$info" | grep -q 'overlay' && echo "$info" | grep -qE '(^|[[:space:],])ro(,|$)' && ! touch /usr/.bomtree-ro-check 2>/dev/null
}

check_rw_dir() {
    local d="$1"
    touch "${d}/.bomtree-rw-check" 2>/dev/null && rm -f "${d}/.bomtree-rw-check"
}

check_machine_id() {
    local mid
    mid="$(cat /etc/machine-id 2>/dev/null || true)"
    echo "$mid" | grep -qE '^[0-9a-f]{32}$'
}

check_sudo_setuid() {
    local mode
    mode="$(stat -c '%a' /usr/bin/sudo 2>/dev/null || true)"
    echo "[smoke] /usr/bin/sudo mode: ${mode}"
    [ "$mode" = "4755" ] && sudo -n true
}

check_unit_active() {
    local u="$1"
    if ! systemctl is-active --quiet "$u"; then
        echo "[smoke] unit ${u} not active:"
        systemctl status --no-pager -n 20 "$u" || true
        return 1
    fi
    return 0
}

check_os_release() {
    grep -q '^ID=bomtree$' /etc/os-release
}

check_generations() {
    local out
    out="$(bomtree generations --store /bomtree)" || return 1
    printf '%s\n' "$out" | grep -qE '^\* *[0-9]+ '
}

check_etc_diff() {
    bomtree etc diff --etc /etc --var-lib /var/lib/bomtree
}

check_cfs_exists() {
    ls /bomtree/env/*.cfs >/dev/null 2>&1
}

check_single_cfs_mount() {
    local cnt stale
    cnt="$(findmnt -rn -t erofs | grep -c '/run/bomtree/cfs-' || true)"
    echo "[smoke] active erofs cfs mounts: ${cnt}"
    stale="$(findmnt -rn -t erofs -o TARGET | grep '/run/bomtree/cfs-' | grep -v "$(cat /run/bomtree/cfs-mount 2>/dev/null || echo __none__)" || true)"
    if [ -n "$stale" ]; then
        echo "[smoke] stale erofs cfs mounts: ${stale}"
        return 1
    fi
    [ "$cnt" -le 1 ]
}

check "PID 1 is systemd" check_pid1
check "os-release has ID=bomtree" check_os_release
check "systemctl is-system-running == running" check_system_running
check "/usr is read-only composefs" check_usr_ro_composefs
check "/etc is writable" check_rw_dir /etc
check "/var is writable" check_rw_dir /var
check "/boot is writable" check_rw_dir /boot
check "/etc/machine-id committed (32 hex)" check_machine_id

for svc in systemd-journald systemd-udevd dbus systemd-networkd systemd-resolved systemd-logind sshd bomtreed; do
    check "unit active: ${svc}" check_unit_active "${svc}"
done

check "bomtreed socket exists" test -S /run/bomtree/bomtreed.sock
check "sudo is 04755 and runs" check_sudo_setuid
check "bomtree generations lists active gen" check_generations
check "bomtree etc diff succeeds" check_etc_diff
check ".cfs image exists in /bomtree/env" check_cfs_exists

# Demo showcase assertions when bomtree-tour is installed.
if [ -x /usr/bin/bomtree-tour ]; then
    check "at least 2 generations exist" sh -c 'test "$(bomtree generations --store /bomtree | grep -cE "^(\*| ) *[0-9]+ ")" -ge 2'
    check "demo bomtree.bt and lock exist" sh -c 'test -r /root/demo/bomtree.bt && test -r /root/demo/bomtree.lock'
    check "offline bomtree eval --tree nginx" sh -c 'bomtree eval --store /bomtree -f /root/demo/bomtree.bt --tree bomtree#nginx >/dev/null'
    check "offline bomtree why openssl" sh -c 'bomtree why -l /root/demo/bomtree.lock bomtree#openssl | grep -q nginx'
    check "offline bomtree run jq" sh -c 'bomtree run --store /bomtree -f /root/demo/bomtree.bt bomtree#jq -- jq --version | grep -q "^jq-"'
    check "offline bomtree sbom spdx nginx" sh -c 'bomtree sbom --store /bomtree -f /root/demo/bomtree.bt --format spdx bomtree#nginx | grep -qi "spdx"'
    check "offline bomtree oci nginx" sh -c 'rm -f /tmp/smoke-nginx.tar && bomtree oci --store /bomtree -f /root/demo/bomtree.bt -o /tmp/smoke-nginx.tar --sbom spdx bomtree#nginx && tar -tf /tmp/smoke-nginx.tar | grep -q "oci-layout"'
    check "Gen 1 /etc snapshot exists" test -r /var/lib/bomtree/etc-snapshots/1/files/hostname
    check "rollback to gen 1 and back to gen 2" sh -c '
        bomtree rollback --store /bomtree --etc /etc --var-lib /var/lib/bomtree --boot /boot 1 &&
        (if [ -f /boot/loader/loader.conf ]; then
            grep -q "^default bomtree-gen-1\.conf$" /boot/loader/loader.conf &&
            grep -q "^timeout 5$" /boot/loader/loader.conf
        fi) &&
        bomtree rollback --store /bomtree --etc /etc --var-lib /var/lib/bomtree --boot /boot 2 &&
        (if [ -f /boot/loader/loader.conf ]; then
            grep -q "^default bomtree-gen-2\.conf$" /boot/loader/loader.conf &&
            grep -q "^timeout 5$" /boot/loader/loader.conf
        fi)
    '
fi

# Optional two-phase systemd-soft-reboot smoke verification.
if grep -q 'bomtree.smoke.softreboot=1' /proc/cmdline 2>/dev/null; then
    CUR_BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)"
    if [ ! -f "$STATE_FILE" ]; then
        if [ -z "$FAIL" ] && [ -d /bomtree/generations/2 ]; then
            echo "[smoke] Phase 1 passed; triggering systemctl soft-reboot -> generation 2 (boot_id=${CUR_BOOT_ID})..."
            echo "$CUR_BOOT_ID" > "$STATE_FILE"
            ln -sfn 2 /bomtree/generations/current
            sync
            systemctl soft-reboot
            exit 0
        else
            FAIL="${FAIL} soft-reboot-gen2-missing"
        fi
    else
        PREV_BOOT_ID="$(cat "$STATE_FILE")"
        rm -f "$STATE_FILE"
        check "soft-reboot preserved kernel boot_id" test "$CUR_BOOT_ID" = "$PREV_BOOT_ID"
        check "soft-reboot switched /usr to gen 2" test -f /usr/share/bomtree/gen2-marker
        check "stale /run/bomtree/cfs-* cleaned up" check_single_cfs_mount
    fi
fi

if [ -z "$FAIL" ]; then
    echo "BOMTREE_SMOKE_PASS"
    RC=0
else
    echo "BOMTREE_SMOKE_FAIL:${FAIL}"
    RC=1
fi
if [ "$DO_POWEROFF" -eq 1 ]; then
    sync
    systemctl poweroff
    exit 0
fi
exit "$RC"
