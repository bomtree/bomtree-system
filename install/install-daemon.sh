#!/bin/sh
# Bomtree root daemon installer for existing Linux distributions (foreign-distro mode).
# Usage:
#   curl -fsSL https://bomtree.org/install.sh | sudo sh
#   sudo sh install/install-daemon.sh --from-dir ./dist
set -eu

VERSION="${BOMTREE_VERSION:-latest}"
FROM_DIR=""
PREFIX="/usr/local"
STORE_DIR="/bomtree"
RUN_DIR="/run/bomtree"
GROUP_NAME="bomtree"
REPO="bomtree/bomtree-system"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-dir)
      FROM_DIR="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --store)
      STORE_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install-daemon.sh [--from-dir DIR | --version VER] [--prefix DIR] [--store DIR]"
      exit 0
      ;;
    *)
      echo "install-daemon: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "install-daemon: please run as root (e.g. via sudo)" >&2
  exit 1
fi

if [ "$(uname -s)" != "Linux" ]; then
  echo "install-daemon: Bomtree requires Linux" >&2
  exit 1
fi

# Verify kernel >= 5.19 and required filesystems (erofs + overlay).
kver="$(uname -r | cut -d- -f1)"
kmaj="$(echo "$kver" | cut -d. -f1)"
kmin="$(echo "$kver" | cut -d. -f2)"
if [ "$kmaj" -lt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -lt 19 ]; }; then
  echo "install-daemon: warning: kernel $kver < 5.19; composefs EROFS support requires Linux >= 5.19" >&2
fi
for fs in erofs overlay; do
  if ! grep -qw "$fs" /proc/filesystems; then
    echo "install-daemon: warning: filesystem '$fs' not currently listed in /proc/filesystems" >&2
  fi
done

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) bin_arch="amd64" ;;
  aarch64|arm64) bin_arch="arm64" ;;
  *)
    echo "install-daemon: unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

if [ -n "$FROM_DIR" ]; then
  src_dir="$FROM_DIR"
else
  base_url="https://github.com/${REPO}/releases/${VERSION}/download"
  if [ "$VERSION" != "latest" ]; then
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  tarball="bomtree-linux-${bin_arch}.tar.gz"
  curl -fsSL "${base_url}/${tarball}" -o "${tmp_dir}/${tarball}"
  curl -fsSL "${base_url}/SHA256SUMS" -o "${tmp_dir}/SHA256SUMS"
  (cd "$tmp_dir" && grep " ${tarball}$" SHA256SUMS | sha256sum -c -)
  tar -xzf "${tmp_dir}/${tarball}" -C "$tmp_dir"
  src_dir="$tmp_dir"
fi

# Install static binaries.
install -d -m 0755 "${PREFIX}/bin"
install -m 0755 "${src_dir}/bomtree" "${PREFIX}/bin/bomtree"
install -m 0755 "${src_dir}/bomtreed" "${PREFIX}/bin/bomtreed"

# On Ubuntu 24.04+ where AppArmor restricts unprivileged user namespaces,
# install a scoped profile allowing userns for the bomtree binary.
if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] && \
   [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "1" ] && \
   command -v apparmor_parser >/dev/null 2>&1 && \
   [ -d /etc/apparmor.d ]; then
  cat > /etc/apparmor.d/bomtree <<EOF
abi <abi/4.0>,
include <tunables/global>

profile bomtree ${PREFIX}/bin/bomtree flags=(unconfined) {
  userns,
}
EOF
  apparmor_parser -r /etc/apparmor.d/bomtree
  echo "Installed AppArmor userns profile at /etc/apparmor.d/bomtree."
fi

# Create bomtree group for socket access.
if ! getent group "$GROUP_NAME" >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system "$GROUP_NAME"
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup -S "$GROUP_NAME"
  else
    echo "install-daemon: warning: could not create group '$GROUP_NAME'" >&2
  fi
fi

# Initialize /bomtree store layout and /run/bomtree.
for sub in objects repos src pkg realisations env generations gc-roots tmp; do
  install -d -m 0755 "${STORE_DIR}/${sub}"
done
install -d -m 0755 "$RUN_DIR"

# Install and enable systemd units when available.
script_dir="$(cd "$(dirname "$0")" && pwd)"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  unit_dir="/etc/systemd/system"
  if [ -d "${script_dir}/systemd" ]; then
    install -m 0644 "${script_dir}/systemd/bomtreed.service" "${unit_dir}/bomtreed.service"
    install -m 0644 "${script_dir}/systemd/bomtree-gc.service" "${unit_dir}/bomtree-gc.service"
    install -m 0644 "${script_dir}/systemd/bomtree-gc.timer" "${unit_dir}/bomtree-gc.timer"
  fi
  systemctl daemon-reload
  systemctl enable --now bomtreed.service bomtree-gc.timer
  echo "bomtreed enabled and started via systemd."
else
  echo "No active systemd detected. Run bomtreed via your init system (OpenRC/runit/s6):"
  echo "  ${PREFIX}/bin/bomtreed --store ${STORE_DIR} --run-dir ${RUN_DIR} --socket ${RUN_DIR}/bomtreed.sock --group ${GROUP_NAME}"
fi

echo "Installed bomtree and bomtreed to ${PREFIX}/bin (store: ${STORE_DIR})."
echo "Add your user to group '${GROUP_NAME}': sudo usermod -aG ${GROUP_NAME} \$USER"
