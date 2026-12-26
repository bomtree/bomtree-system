#!/bin/sh
# Bomtree unprivileged (rootless) installer for existing Linux distributions.
# Usage:
#   curl -fsSL https://bomtree.org/install-user.sh | sh
#   sh install/install-user.sh --from-dir ./dist
set -eu

VERSION="${BOMTREE_VERSION:-latest}"
VERSION_SET=0
FROM_SOURCE=0
FROM_DIR=""
BIN_DIR="${XDG_BIN_HOME:-${HOME}/.local/bin}"
STORE_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/bomtree"
REPO="bomtree/bomtree-system"

find_go() {
  if command -v go >/dev/null 2>&1; then
    command -v go
    return 0
  fi
  for candidate in /usr/local/go/bin/go /usr/bin/go /snap/bin/go "${HOME}/go/bin/go"; do
    if [ -x "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-dir)
      FROM_DIR="$2"
      shift 2
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --version)
      VERSION="$2"
      VERSION_SET=1
      shift 2
      ;;
    --bin-dir)
      BIN_DIR="$2"
      shift 2
      ;;
    --store)
      STORE_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install-user.sh [--from-source | --from-dir DIR | --version VER] [--bin-dir DIR] [--store DIR]"
      exit 0
      ;;
    *)
      echo "install-user: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$(uname -s)" != "Linux" ]; then
  echo "install-user: Bomtree requires Linux" >&2
  exit 1
fi

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) bin_arch="amd64" ;;
  aarch64|arm64) bin_arch="arm64" ;;
  *)
    echo "install-user: unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

script_dir=""
repo_root=""
if [ -f "$0" ]; then
  script_dir="$(cd "$(dirname "$0")" && pwd)"
  if [ -f "${script_dir}/../go.mod" ] && [ -d "${script_dir}/../cmd/bomtree" ]; then
    repo_root="$(cd "${script_dir}/.." && pwd)"
  fi
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

if [ -n "$FROM_DIR" ]; then
  src_dir="$FROM_DIR"
elif [ "$FROM_SOURCE" -eq 1 ] || { [ -n "$repo_root" ] && [ "$VERSION_SET" -eq 0 ] && [ -z "${BOMTREE_VERSION:-}" ]; }; then
  if [ -z "$repo_root" ]; then
    echo "install-user: --from-source must be run from inside a bomtree-system checkout" >&2
    exit 1
  fi
  GO_BIN="$(find_go || true)"
  if [ -z "$GO_BIN" ]; then
    echo "install-user: go is required to build from source (install Go or pass --from-dir DIR / --version VER)" >&2
    exit 1
  fi
  echo "Building bomtree from source (${repo_root})..."
  (cd "$repo_root" && CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "${tmp_dir}/bomtree" ./cmd/bomtree)
  src_dir="$tmp_dir"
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

# Install bomtree binary and initialize rootless store layout.
mkdir -p "$BIN_DIR"
install -m 0755 "${src_dir}/bomtree" "${BIN_DIR}/bomtree"
for sub in objects repos src pkg realisations env gc-roots tmp; do
  mkdir -p "${STORE_DIR}/${sub}"
done

# Check unprivileged user+mount namespaces and optional erofsfuse availability.
if command -v unshare >/dev/null 2>&1; then
  if ! unshare --user --map-root-user --mount true >/dev/null 2>&1; then
    echo "install-user: warning: unprivileged user namespaces appear restricted on this host" >&2
    if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] && \
       [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "1" ]; then
      cat >&2 <<EOF
install-user: AppArmor is blocking unprivileged user namespaces on this host.
To allow only ${BIN_DIR}/bomtree, run:
  sudo tee /etc/apparmor.d/bomtree >/dev/null <<'APPEOF'
abi <abi/4.0>,
include <tunables/global>

profile bomtree ${BIN_DIR}/bomtree flags=(unconfined) {
  userns,
}
APPEOF
  sudo apparmor_parser -r /etc/apparmor.d/bomtree
Or disable the restriction host-wide:
  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
EOF
    fi
  fi
fi
if command -v erofsfuse >/dev/null 2>&1; then
  echo "Detected erofsfuse for FUSE-backed .cfs mounting."
else
  echo "Note: erofsfuse not found; rootless shells will use the materialized symlink/hardlink /usr fallback."
fi

echo "Installed bomtree to ${BIN_DIR}/bomtree (store: ${STORE_DIR})."
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo "Add ${BIN_DIR} to your PATH:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
