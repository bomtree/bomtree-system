#!/bin/sh
# Interactive guided tour of Bomtree Linux (Demo 1).
# Installed at /usr/bin/bomtree-tour in Generation 2.

set -eu

NON_INTERACTIVE=0
ONLY_STEP=""

while [ $# -gt 0 ]; do
    case "$1" in
        --non-interactive|--all|-y) NON_INTERACTIVE=1; shift ;;
        --step) ONLY_STEP="$2"; shift 2 ;;
        -h|--help)
            cat <<'EOF'
Usage: bomtree-tour [--step N] [--non-interactive]

Interactive 5-step tour of Bomtree Linux:
  1  Immutable /usr (composefs), mutable /etc
  2  Instant isolated dev shell & bomtree run
  3  Deterministic Starlark DAG & exact SPDX SBOM
  4  Daemonless OCI image build with embedded SBOM
  5  Editable /etc tracking & atomic OS generations
EOF
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

pause_step() {
    if [ "$NON_INTERACTIVE" -eq 1 ] || [ -n "$ONLY_STEP" ]; then
        echo ""
        return 0
    fi
    printf "\nPress Enter for the next step (or 'q' to quit): "
    read -r ans || return 1
    case "$ans" in
        q|Q) echo "Tour exited. Run 'bomtree-tour --step N' anytime to jump back in."; exit 0 ;;
    esac
    echo ""
}

run_cmd() {
    printf "$ %s\n" "$1"
    sh -c "$1" || true
    echo ""
}

header() {
    echo "============================================================"
    echo "  Step $1/5: $2"
    echo "============================================================"
    echo ""
}

step_1() {
    header 1 "Immutable /usr (composefs), Mutable /etc"
    echo "Bomtree mounts /usr read-only via kernel composefs (EROFS + overlayfs)"
    echo "over content-addressed blobs in /bomtree/objects, while /etc and /var"
    echo "stay writable."
    echo ""
    run_cmd "mount | grep ' /usr '"
    run_cmd "ls -lh /bomtree/env/*.cfs"
    run_cmd "touch /usr/hello"
    run_cmd "touch /etc/.tour-rw-test && rm -f /etc/.tour-rw-test && echo '/etc is writable!'"
}

step_2() {
    header 2 "Isolated Dev Shell & bomtree run"
    echo "All showcase packages are pre-populated offline in /bomtree and wired"
    echo "into /root/demo/bomtree.bt pointing at the local repo at /srv/bomtree-repo."
    echo ""
    run_cmd "cat /root/demo/bomtree.bt"
    run_cmd "command -v jq || echo 'jq is NOT installed in host /usr'"
    run_cmd "bomtree run -f /root/demo/bomtree.bt bomtree#jq -- jq --version"
    echo "Tip: run 'cd ~/demo && bomtree shell' to enter a merged-/usr dev shell."
    echo "     When you type 'exit', the host /usr remains completely untouched."
    echo ""
}

step_3() {
    header 3 "Deterministic DAG & Exact SPDX SBOM"
    echo "Every package dependency is evaluated from Starlark recipes and recorded"
    echo "with exact build-graph provenance for SPDX 3.0 SBOMs."
    echo ""
    run_cmd "bomtree eval -f /root/demo/bomtree.bt --tree bomtree#nginx"
    run_cmd "bomtree why -l /root/demo/bomtree.lock bomtree#openssl"
    run_cmd "bomtree sbom -f /root/demo/bomtree.bt --format spdx bomtree#nginx | head -n 40"
}

step_4() {
    header 4 "Daemonless OCI Image Build"
    echo "Bomtree builds valid OCI Image Layout archives directly from the store"
    echo "with an embedded SPDX SBOM — no Docker daemon or BuildKit required."
    echo ""
    run_cmd "bomtree oci -f /root/demo/bomtree.bt -o /tmp/nginx.tar --sbom spdx bomtree#nginx"
    run_cmd "ls -lh /tmp/nginx.tar && tar -tvf /tmp/nginx.tar"
}

step_5() {
    header 5 "Editable /etc & Atomic OS Generations"
    echo "Local edits under /etc are tracked against /usr/share/factory/etc,"
    echo "and two immutable OS generations (1 and 2) are staged offline."
    echo ""
    if ! grep -q '# bomtree-tour edit' /etc/motd 2>/dev/null; then
        echo "# bomtree-tour edit" >> /etc/motd
    fi
    run_cmd "bomtree etc diff"
    run_cmd "bomtree generations"
    echo "Try rolling back atomically and rebooting into the 5s systemd-boot menu:"
    echo "  bomtree rollback --with-etc 1"
    if [ -d /run/systemd/system ]; then
        echo "  systemctl soft-reboot   # fast userspace switch (no kernel reboot)"
    fi
    echo "  reboot"
    echo ""
    echo "When finished experimenting, switch back to Generation 2 with:"
    echo "  bomtree rollback 2"
    echo ""
}

if [ -n "$ONLY_STEP" ]; then
    case "$ONLY_STEP" in
        1) step_1 ;;
        2) step_2 ;;
        3) step_3 ;;
        4) step_4 ;;
        5) step_5 ;;
        *) echo "Invalid step '$ONLY_STEP' (choose 1-5)" >&2; exit 2 ;;
    esac
    exit 0
fi

echo ""
echo "Welcome to the Bomtree Linux interactive tour!"
echo "Everything runs 100% locally and offline inside this VM."
echo ""

step_1 && pause_step
step_2 && pause_step
step_3 && pause_step
step_4 && pause_step
step_5
echo "Tour complete! Enjoy exploring Bomtree Linux."
