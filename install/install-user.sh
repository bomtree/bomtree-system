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
BOOTSTRAP_STAGE=1
SKIP_BOOTSTRAP=0
BOOTSTRAP_REPO=""
BOOTSTRAP_REV="main"
DEFAULT_CACHE_URL="https://cache.bomtree.org"
CACHE_URL="${BOMTREE_CACHE:-}"
CACHE_EXPLICIT=0
NO_CACHE=0
KEYS_FILE="${BOMTREE_KEYS:-}"
CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/bomtree"
REPO="bomtree/bomtree-system"

escape_starlark() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

find_keys_file() {
  for candidate in "$KEYS_FILE" "${repo_root:+${repo_root}/keys.bt}" "${repo_root:+${repo_root}/install/keys.bt}" "${CONFIG_DIR}/keys.bt" "/etc/bomtree/keys.bt"; do
    if [ -n "$candidate" ] && [ -f "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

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
    --full-bootstrap)
      BOOTSTRAP_STAGE=3
      shift
      ;;
    --skip-bootstrap)
      SKIP_BOOTSTRAP=1
      shift
      ;;
    --bootstrap-repo)
      BOOTSTRAP_REPO="$2"
      shift 2
      ;;
    --bootstrap-rev)
      BOOTSTRAP_REV="$2"
      shift 2
      ;;
    --cache)
      CACHE_URL="$2"
      CACHE_EXPLICIT=1
      NO_CACHE=0
      shift 2
      ;;
    --no-cache)
      CACHE_URL=""
      CACHE_EXPLICIT=0
      NO_CACHE=1
      shift
      ;;
    --keys)
      KEYS_FILE="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install-user.sh [--from-source | --from-dir DIR | --version VER] [--bin-dir DIR] [--store DIR] [--full-bootstrap | --skip-bootstrap] [--bootstrap-repo URL] [--bootstrap-rev REV] [--cache URL | --no-cache] [--keys FILE]"
      exit 0
      ;;
    *)
      echo "install-user: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

host_os="$(uname -s)"
arch="$(uname -m)"
case "$host_os" in
  Linux)
    bin_os="linux"
    case "$arch" in
      x86_64|amd64) bin_arch="amd64"; boot_arch="x86_64" ;;
      aarch64|arm64) bin_arch="arm64"; boot_arch="aarch64" ;;
      *)
        echo "install-user: unsupported architecture: $arch" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    bin_os="darwin"
    case "$arch" in
      arm64|aarch64) bin_arch="arm64"; boot_arch="aarch64" ;;
      *)
        echo "install-user: unsupported macOS architecture: $arch (only arm64 Apple Silicon is supported currently)" >&2
        exit 1
        ;;
    esac
    if ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
      echo "install-user: Xcode Command Line Tools are required on macOS (run 'xcode-select --install' first)" >&2
      exit 1
    fi
    ;;
  *)
    echo "install-user: unsupported OS: $host_os (supported: Linux, Darwin arm64)" >&2
    exit 1
    ;;
esac

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c -
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c -
  else
    echo "install-user: neither sha256sum nor shasum found" >&2
    return 1
  fi
}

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
  tarball="bomtree-${bin_os}-${bin_arch}.tar.gz"
  curl -fsSL "${base_url}/${tarball}" -o "${tmp_dir}/${tarball}"
  curl -fsSL "${base_url}/SHA256SUMS" -o "${tmp_dir}/SHA256SUMS"
  (cd "$tmp_dir" && grep " ${tarball}$" SHA256SUMS | sha256_check)
  tar -xzf "${tmp_dir}/${tarball}" -C "$tmp_dir"
  src_dir="$tmp_dir"
fi

# Install bomtree binary and initialize rootless store layout.
mkdir -p "$BIN_DIR"
install -m 0755 "${src_dir}/bomtree" "${BIN_DIR}/bomtree"
for sub in objects repos src pkg realisations env gc-roots tmp bootstrap; do
  mkdir -p "${STORE_DIR}/${sub}"
done

# Check optional erofsfuse availability on Linux.
if [ "$bin_os" = "linux" ]; then
  if command -v erofsfuse >/dev/null 2>&1; then
    echo "Detected erofsfuse for FUSE-backed .cfs mounting."
  else
    echo "Note: erofsfuse not found; rootless shells will use the materialized symlink/hardlink /usr fallback."
  fi
fi

# Resolve cache mode:
#   - default: use DEFAULT_CACHE_URL (or BOMTREE_CACHE) during bootstrap only; no cache.bt written
#   - --cache URL: use URL during bootstrap AND persist cache.bt + keys.bt for future commands
#   - --no-cache: disable cache during bootstrap and after bootstrap
BOOTSTRAP_CACHE_URL=""
FOUND_KEYS=""
if [ "$NO_CACHE" -eq 0 ]; then
  if [ -n "$CACHE_URL" ]; then
    BOOTSTRAP_CACHE_URL="$CACHE_URL"
  else
    BOOTSTRAP_CACHE_URL="$DEFAULT_CACHE_URL"
  fi
  FOUND_KEYS="$(find_keys_file || true)"
  if [ -z "$FOUND_KEYS" ]; then
    if [ "$CACHE_EXPLICIT" -eq 1 ] || [ -n "$CACHE_URL" ]; then
      echo "install-user: --keys <keys.bt> (or BOMTREE_KEYS) is required when --cache is specified" >&2
      exit 1
    fi
    echo "install-user: no keys.bt found for default cache ${DEFAULT_CACHE_URL}; bootstrapping locally (pass --keys FILE or --no-cache)." >&2
    BOOTSTRAP_CACHE_URL=""
  fi
fi

# Run Stage 0 anchor check on macOS, or native Stage 0 -> Stage 1 (or 3 with --full-bootstrap)
# bootstrap on Linux unless skipped or already bootstrapped at the requested level.
if [ "$bin_os" = "darwin" ]; then
  base_meta="${STORE_DIR}/bootstrap/darwin-${boot_arch}/base.json"
  if [ "$SKIP_BOOTSTRAP" -eq 0 ]; then
    if [ -f "$base_meta" ]; then
      echo "macOS Stage 0 metadata already present at ${base_meta}; skipping."
    else
      echo "Recording macOS Xcode Command Line Tools Stage 0 anchor into ${STORE_DIR}..."
      "${BIN_DIR}/bomtree" bootstrap --run --store "$STORE_DIR"
    fi
  else
    echo "Skipped macOS Stage 0 check (--skip-bootstrap). Run 'bomtree bootstrap --run' later to record your Xcode CLT SDK."
  fi
else
  base_meta="${STORE_DIR}/bootstrap/${boot_arch}/base.json"
  if [ "$SKIP_BOOTSTRAP" -eq 0 ]; then
    already_done=0
    if [ -f "$base_meta" ]; then
      if [ "$BOOTSTRAP_STAGE" -eq 1 ] || grep -q '"verified":[[:space:]]*true' "$base_meta" || grep -q '"from_cache":[[:space:]]*true' "$base_meta"; then
        already_done=1
      fi
    fi
    if [ "$already_done" -eq 1 ]; then
      echo "Native bootstrap base already present at ${base_meta}; skipping bootstrap."
    else
      resolved_bin="$(readlink -f "${BIN_DIR}/bomtree" 2>/dev/null || echo "${BIN_DIR}/bomtree")"
      if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] && \
         [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "1" ]; then
        if [ ! -f /etc/apparmor.d/bomtree ] || ! grep -qF "$resolved_bin" /etc/apparmor.d/bomtree 2>/dev/null; then
          cat >&2 <<EOF
install-user: AppArmor is blocking unprivileged user namespaces on this host.
To allow only ${resolved_bin}, run:
  sudo tee /etc/apparmor.d/bomtree >/dev/null <<'APPEOF'
abi <abi/4.0>,
include <tunables/global>

profile bomtree ${resolved_bin} flags=(unconfined) {
  userns,
}
APPEOF
  sudo apparmor_parser -r /etc/apparmor.d/bomtree
EOF
          if [ -z "$BOOTSTRAP_CACHE_URL" ]; then
            echo "Then re-run ./install/install-user.sh (or pass --skip-bootstrap or --cache URL --keys FILE)." >&2
            exit 1
          fi
          echo "Note: proceeding with cache pull; apply the profile above before running 'bomtree shell'." >&2
        fi
      elif command -v unshare >/dev/null 2>&1; then
        if ! unshare --user --map-root-user --mount true >/dev/null 2>&1; then
          if [ -z "$BOOTSTRAP_CACHE_URL" ]; then
            echo "install-user: unprivileged user namespaces appear restricted on this host; enable them or pass --skip-bootstrap" >&2
            exit 1
          fi
          echo "install-user: warning: unprivileged user namespaces appear restricted; bomtree shell will need them later" >&2
        fi
      fi

      if ! command -v gcc >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1; then
        if [ -z "$BOOTSTRAP_CACHE_URL" ]; then
          echo "install-user: gcc and make are required for Stage 0 bootstrap (e.g. sudo apt-get install build-essential bison gawk m4 perl), or pass --skip-bootstrap" >&2
          exit 1
        fi
        echo "install-user: note: gcc/make not found; relying on remote binary cache (${BOOTSTRAP_CACHE_URL})." >&2
      fi

      if [ -n "$BOOTSTRAP_CACHE_URL" ]; then
        echo "Fetching signed bootstrap base (${boot_arch}) from ${BOOTSTRAP_CACHE_URL} into ${STORE_DIR}..."
      else
        echo "Running Stage 0 -> Stage ${BOOTSTRAP_STAGE} bootstrap (${boot_arch}) into ${STORE_DIR}..."
      fi
      (
        set -- "${BIN_DIR}/bomtree" bootstrap --run \
          --store "$STORE_DIR" \
          --arch "$boot_arch" \
          --stage "$BOOTSTRAP_STAGE" \
          --rev "$BOOTSTRAP_REV"
        if [ -n "$repo_root" ] && [ -f "${repo_root}/bootstrap/stages.bt" ]; then
          set -- "$@" --stages-file "${repo_root}/bootstrap/stages.bt"
        fi
        if [ -n "$BOOTSTRAP_REPO" ]; then
          set -- "$@" --repo "$BOOTSTRAP_REPO"
        fi
        if [ -n "$BOOTSTRAP_CACHE_URL" ]; then
          set -- "$@" --cache "$BOOTSTRAP_CACHE_URL" --keys "$FOUND_KEYS"
        fi
        "$@"
      )
    fi
  else
    echo "Skipped bootstrap (--skip-bootstrap). Run 'bomtree bootstrap --run --stage 1' later to enable pure hermetic builds."
  fi
fi

# Persist post-bootstrap cache configuration ONLY when --cache was explicitly passed.
if [ "$CACHE_EXPLICIT" -eq 1 ]; then
  mkdir -p "$CONFIG_DIR"
  dest_keys="${CONFIG_DIR}/keys.bt"
  src_keys_abs="$(readlink -f "$FOUND_KEYS" 2>/dev/null || echo "$FOUND_KEYS")"
  dest_keys_abs="$(readlink -f "$dest_keys" 2>/dev/null || echo "$dest_keys")"
  if [ "$src_keys_abs" != "$dest_keys_abs" ]; then
    install -m 0644 "$FOUND_KEYS" "$dest_keys"
  fi
  esc_url="$(escape_starlark "$CACHE_URL")"
  esc_keys="$(escape_starlark "$dest_keys")"
  cat > "${CONFIG_DIR}/cache.bt" <<EOF
cache(
    url = "${esc_url}",
    keys = "${esc_keys}",
)
EOF
  chmod 0644 "${CONFIG_DIR}/cache.bt"
  echo "Enabled post-bootstrap binary cache in ${CONFIG_DIR}/cache.bt (${CACHE_URL})."
fi

echo "Installed bomtree to ${BIN_DIR}/bomtree (store: ${STORE_DIR})."
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo "Add ${BIN_DIR} to your PATH:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
