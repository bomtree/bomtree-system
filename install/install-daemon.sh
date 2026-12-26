#!/bin/sh
# Bomtree root daemon installer for existing Linux distributions (foreign-distro mode).
# Usage:
#   curl -fsSL https://bomtree.org/install.sh | sudo sh
#   sudo sh install/install-daemon.sh --from-dir ./dist
set -eu

VERSION="${BOMTREE_VERSION:-latest}"
VERSION_SET=0
FROM_SOURCE=0
FROM_DIR=""
PREFIX="/usr/local"
STORE_DIR="/bomtree"
RUN_DIR="/run/bomtree"
GROUP_NAME="bomtree"
BOOTSTRAP_STAGE=1
SKIP_BOOTSTRAP=0
BOOTSTRAP_REPO=""
BOOTSTRAP_REV="daily"
DEFAULT_CACHE_URL="https://cache.bomtree.org"
DEFAULT_CACHE_KEY_ID="bootstrap-ci"
DEFAULT_CACHE_PUBKEY="ed25519+ml-dsa-65:MIp6lPnAiA5vmNUFks9k6YWduiy2yOnb7vBLts5J7go+COFiJEIBPhWi2M4GsPcdFs4-xS7bWOZZAkn_v-fF3ST6L0jFOZyJT1LA9RXtw0YMbwhEL4lnmf0WJtqBqz2WZUTg_2XI7vY03tPHuhdSLzMDNEnybiFCaWQEVpTjsSgC7XepNrF_fOxESk5ZGbytVrqQSHzfJnjW4FIp-rtnK2KdYldSLmMURT5Gv7kIVqwWGS33mC-nHurbRjLGqfix3ssHN28B6oyc2Osfp4O-wqD_yg6LEw1brizVKlaw83nDj0AxlsG8KK5-1oIYg6u5jusbnf1Yr6SXlwLN0BlXR7i-u4oKDoeqTrXAgFfC6W9OOko94L6CgMIotgxSpHqHeSHveirQJ4Y2fT-szt11S94Lcx2CO1aiTt-rm8JX2dktjbsRULa9jDIuNTpPsqQxLa1c_w9QSDEwTHdmP3CR6mSEg6mEv-8UgZrWNMsvsQc6fModwpYGW20oNfVZEfOAlLP49dX54UVN5ooFPq6NDwZx8j9PSDlKhXd4xd21uiGwo3kcl8YqQZ-4iiwhxsMQ-22ueaZiq7xmgDhTMv0EqxkvDsO2MTWPlIWtDA6zpXXJONeLRE82O0ILkx5fS9R_U_OhiewyKeUxekSQ4iZkv-gXKsnpUZ-H0HeZljs6nb10mD_Z_DQuTFhrgpl0_BK_hJVvfaTb1dhXbRr8eJI0LZmYYa_GmlM4zU004MQC70UcCkmeEc4VM0UqFBHW9NLJkPUJbZnrlnY7CBeotjS2f-J3ktSNvtcqclpCzSiyWDRtdLWonyciJu16vUjCOO_3fcrVWZt83abEhmJmb6rG8ShBDMvwW_7Nm19sHjcgVS1QFvD0kDmFjDhIp1QPnY25yGz7jiw4-Ig8v9vZOurq9X5mm_IrG1AMKP_5eDlwco7X4_XrQv8braLnoG4CvrvJj3jXWccX5gMius5GuufR3vP997wD5skghkyxOmxM459hNCKheQlYwSacqvHbcmYQq94tf44WtlUd_tzLy-GQ2hI8BZQG3Tyyk-4a4P-SA4GM0tPZf-7yTRQ52_Ba2TzuiO5T_8JtyEE3SL6TfZnT6cPT1B3F3OJbmzAlkkBy74AmkqPDnT3WjwlC5M2y_CCdSVcf3AM855dyGCNOEBCNlySp2236Auz4Y06FixiaZH4VM7RPEuRlN7Ngox98TYyyY0L9P1J5lG86PG3tYk3SNwZDwi78XCf5qw3EtdhlO4m3yAIUD9rqwKV0XRlX3PyBTX3Mqa1eKxaZNs7zuCkBhRftEvl09yH9b5YN5nVSchXAFZPVntiSxBk_3Wxum1kWN4w6XJQV_kTWyDmS1Rll8RoXVYqY2wV0wA0z3DVKdqJPwEJSrP1aFXUaMkejxWlew7cwPFRkbwutAeznoi3SWwQnrzx3QI1QyWDQC_svKqwx8prX2gwqhn6qVdAWdKamppuAfxSMvrok4kZnkVRUuXvDqEmdYldRPLd50FVJOw5lg_zwm4cRdFW0DkMGWCHBnsjn81Kl8TjfuotpPhiq1CQpAmhvd9TxOlCjsz2TnzGrEw5m2fBBRJtZodU75EAX6xdOTyHxqk2uSWyVSsaR8_jVHwE46mWC9Y3qdBfDRoavzWXQhnUtLW4WWb2c-thYlXk3IGbsYJI3T5UGiD_vSx_1j5nFDAmsYhxuCGEaIl9vwxyFOeq_gdSgXxBzVeZzo9cOdwRSnb2BgoDaddAQN1cP7_1k5QL5jn7Z4RaunVqAoMPuKXNDwkeU8Eh-fJ4K-9eS6e1wN-4UOKlhmtbnRyw_zqnhYxcHuTbMARlKpa6odIOFjYJ3rPlxutgAIzSJCgOWrGGRkH8D3C4iZ-hfDWCeflryei1dvICJmyfRDIjtjIYSwOua1hcj4B-pOuSchfouaolLJAAyaxAOhM5KWwfriKABeGZ69glKqd3nw3oJ_v2mmseW1_ud-3UbpU9QKEYv47fmakPIAxyYcxdnvpj4NsavrTQqAFlRJuUVtegJgvYQ1Ml25iXoXieXWQ1dU1ixcIDvJ7BGiYEg8CNfUczgKJv3FWBVvnf97kXX8EwiQhEARiN7N5WLGGKbWg88HNuLLVkhkep5ksVZSddYnDGxcs4EH3Co66Mwp1KFYs3_ditXVp87JflSz8yUmCeDcAH5aWmIKybjhZ8ft_MgnjfNgaoTI1KzWWpwgu8S-8o9OZoLHiKAIzNY2ssegmtidULMyLcg-cgg_hE7uKGWGBWizlBip18QPsf9-FHb1x8y8FbWUBqcdXlRHhd3CCuGPMnitQ4usy0jcvYQra97G4FbW_1lwxxws42dCYgnzYGo6HL-1ARJ3DeukmJ6DayRv1aVmgn3VphNJ5ek5qlx7OPMVpgeXx4M19Yy-0rkMYpOAj3Qk1DzatNif7BqJ9Q7pd8Cc0_69Rnj75QjkWBKewmUta_EzErECE4S4v3VvYmhkFGZcvW47eQ5wTodcWCg2SQIFVIxkez7g283w-4kV7kiTldF8MW-7BDhH5wMn9cSQWuPMbkEgDEO35BDi1L-8MxhoSNarvMCmqu-BlhEitU1KUhb-DkeNfEIsBtsgOAksxNZtKPpfIfQLgn6f1364N_S9dvoy-xOIl3ru1o5FKY"
CACHE_URL="${BOMTREE_CACHE:-}"
CACHE_EXPLICIT=0
NO_CACHE=0
KEYS_FILE="${BOMTREE_KEYS:-}"
CONFIG_DIR="/etc/bomtree"
REPO="bomtree/bomtree-system"

escape_starlark() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

write_default_keys_file() {
  cat > "$1" <<EOF
# Default Bomtree binary cache trust policy (${DEFAULT_CACHE_URL}).
trust_policy(
    keys = {
        "${DEFAULT_CACHE_KEY_ID}": "${DEFAULT_CACHE_PUBKEY}",
    },
    quorum = 1,
)
EOF
}

find_keys_file() {
  for candidate in "$KEYS_FILE" "${repo_root:+${repo_root}/keys.bt}" "${repo_root:+${repo_root}/install/keys.bt}" "${CONFIG_DIR}/keys.bt"; do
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
  sudo_home=""
  if [ -n "${SUDO_USER:-}" ] && command -v getent >/dev/null 2>&1; then
    sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
  fi
  for candidate in /usr/local/go/bin/go /usr/bin/go /snap/bin/go "${HOME}/go/bin/go" ${sudo_home:+"${sudo_home}/go/bin/go"}; do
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
    --prefix)
      PREFIX="$2"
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
      if [ "$#" -ge 2 ]; then
        case "$2" in
          -*)
            CACHE_URL="$DEFAULT_CACHE_URL"
            shift
            ;;
          *)
            CACHE_URL="$2"
            shift 2
            ;;
        esac
      else
        CACHE_URL="$DEFAULT_CACHE_URL"
        shift
      fi
      CACHE_EXPLICIT=1
      NO_CACHE=0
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
      echo "Usage: install-daemon.sh [--from-source | --from-dir DIR | --version VER] [--prefix DIR] [--store DIR] [--full-bootstrap | --skip-bootstrap] [--bootstrap-repo URL] [--bootstrap-rev REV] [--cache [URL] | --no-cache] [--keys FILE]"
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
  x86_64|amd64) bin_arch="amd64"; boot_arch="x86_64" ;;
  aarch64|arm64) bin_arch="arm64"; boot_arch="aarch64" ;;
  *)
    echo "install-daemon: unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

script_dir=""
repo_root=""
if [ -f "$0" ]; then
  script_dir="$(cd "$(dirname "$0")" && pwd)"
  if [ -f "${script_dir}/../go.mod" ] && [ -d "${script_dir}/../cmd/bomtree" ] && [ -d "${script_dir}/../cmd/bomtreed" ]; then
    repo_root="$(cd "${script_dir}/.." && pwd)"
  fi
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

if [ -n "$FROM_DIR" ]; then
  src_dir="$FROM_DIR"
elif [ "$FROM_SOURCE" -eq 1 ] || { [ -n "$repo_root" ] && [ "$VERSION_SET" -eq 0 ] && [ -z "${BOMTREE_VERSION:-}" ]; }; then
  if [ -z "$repo_root" ]; then
    echo "install-daemon: --from-source must be run from inside a bomtree-system checkout" >&2
    exit 1
  fi
  GO_BIN="$(find_go || true)"
  if [ -z "$GO_BIN" ]; then
    echo "install-daemon: go is required to build from source (install Go or pass --from-dir DIR / --version VER)" >&2
    exit 1
  fi
  echo "Building bomtree and bomtreed from source (${repo_root})..."
  mkdir -p "${tmp_dir}/build"
  if [ -n "${SUDO_USER:-}" ] && command -v sudo >/dev/null 2>&1; then
    chmod 0755 "$tmp_dir"
    chown "$SUDO_USER" "${tmp_dir}/build"
    (cd "$repo_root" && \
      sudo -u "$SUDO_USER" env CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "${tmp_dir}/build/bomtree" ./cmd/bomtree && \
      sudo -u "$SUDO_USER" env CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "${tmp_dir}/build/bomtreed" ./cmd/bomtreed)
  else
    (cd "$repo_root" && \
      CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "${tmp_dir}/build/bomtree" ./cmd/bomtree && \
      CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "${tmp_dir}/build/bomtreed" ./cmd/bomtreed)
  fi
  src_dir="${tmp_dir}/build"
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
install -d -m 0755 "$STORE_DIR" "${STORE_DIR}/generations" "$RUN_DIR"
if getent group "$GROUP_NAME" >/dev/null 2>&1; then
  install -d -m 2775 -g "$GROUP_NAME" "${RUN_DIR}/active-mounts"
  touch "${STORE_DIR}/gc.lock"
  chgrp "$GROUP_NAME" "${STORE_DIR}/gc.lock"
  chmod 0664 "${STORE_DIR}/gc.lock"
else
  install -d -m 0755 "${RUN_DIR}/active-mounts"
fi
for sub in objects repos src pkg realisations env gc-roots tmp bootstrap; do
  if getent group "$GROUP_NAME" >/dev/null 2>&1; then
    install -d -m 2775 -g "$GROUP_NAME" "${STORE_DIR}/${sub}"
  else
    install -d -m 0755 "${STORE_DIR}/${sub}"
  fi
done

# Resolve cache mode:
#   - default: use DEFAULT_CACHE_URL (or BOMTREE_CACHE) during bootstrap AND persist /etc/bomtree/cache.bt + keys.bt
#              (preserving an existing cache.bt unless --cache or BOMTREE_CACHE is set)
#   - --cache [URL]: use URL (or DEFAULT_CACHE_URL) during bootstrap AND persist/overwrite /etc/bomtree/cache.bt + keys.bt
#   - --no-cache: disable cache during bootstrap and do not write cache.bt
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
    norm_cache_url="${BOOTSTRAP_CACHE_URL%/}"
    if [ "$norm_cache_url" = "$DEFAULT_CACHE_URL" ]; then
      write_default_keys_file "${tmp_dir}/default-keys.bt"
      FOUND_KEYS="${tmp_dir}/default-keys.bt"
    else
      echo "install-daemon: --keys <keys.bt> (or BOMTREE_KEYS) is required when a custom cache URL is specified" >&2
      exit 1
    fi
  fi
fi

# Run native Stage 0 -> Stage 1 bootstrap (or full Stage 0 -> 3 with --full-bootstrap)
# unless skipped or already bootstrapped at the requested level.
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
    if ! command -v gcc >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1; then
      if [ -z "$BOOTSTRAP_CACHE_URL" ]; then
        echo "install-daemon: gcc and make are required for Stage 0 bootstrap (e.g. apt-get install build-essential bison gawk m4 perl), or pass --skip-bootstrap" >&2
        exit 1
      fi
      echo "install-daemon: note: gcc/make not found; relying on remote binary cache (${BOOTSTRAP_CACHE_URL})." >&2
    fi
    if [ -n "$BOOTSTRAP_CACHE_URL" ]; then
      echo "Fetching signed bootstrap base (${boot_arch}) from ${BOOTSTRAP_CACHE_URL} into ${STORE_DIR}..."
    else
      echo "Running Stage 0 -> Stage ${BOOTSTRAP_STAGE} bootstrap (${boot_arch}) into ${STORE_DIR}..."
    fi
    (
      umask 0002
      set -- "${PREFIX}/bin/bomtree" bootstrap --run \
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
    if getent group "$GROUP_NAME" >/dev/null 2>&1; then
      for sub in objects repos src pkg realisations env gc-roots tmp bootstrap; do
        chgrp -R "$GROUP_NAME" "${STORE_DIR}/${sub}" 2>/dev/null || true
        find "${STORE_DIR}/${sub}" -type d -exec chmod g+rws {} + 2>/dev/null || true
      done
      chmod -R g+rwX "${STORE_DIR}/repos" 2>/dev/null || true
      if [ -f "${STORE_DIR}/gc.lock" ]; then
        chgrp "$GROUP_NAME" "${STORE_DIR}/gc.lock" 2>/dev/null || true
        chmod 0664 "${STORE_DIR}/gc.lock" 2>/dev/null || true
      fi
    fi
  fi
else
  echo "Skipped bootstrap (--skip-bootstrap). Run 'sudo bomtree bootstrap --run --stage 1' later to enable pure hermetic builds."
fi

# Persist binary cache configuration unless --no-cache was passed.
# Preserve an existing cache.bt on re-installs unless --cache or BOMTREE_CACHE was set.
if [ "$NO_CACHE" -eq 0 ]; then
  if [ -f "${CONFIG_DIR}/cache.bt" ] && [ "$CACHE_EXPLICIT" -eq 0 ] && [ -z "${BOMTREE_CACHE:-}" ]; then
    echo "Keeping existing binary cache configuration in ${CONFIG_DIR}/cache.bt (pass --cache to overwrite)."
  else
    install -d -m 0755 "$CONFIG_DIR"
    dest_keys="${CONFIG_DIR}/keys.bt"
    src_keys_abs="$(readlink -f "$FOUND_KEYS" 2>/dev/null || echo "$FOUND_KEYS")"
    dest_keys_abs="$(readlink -f "$dest_keys" 2>/dev/null || echo "$dest_keys")"
    if [ "$src_keys_abs" != "$dest_keys_abs" ]; then
      install -m 0644 "$FOUND_KEYS" "$dest_keys"
    fi
    esc_url="$(escape_starlark "$BOOTSTRAP_CACHE_URL")"
    esc_keys="$(escape_starlark "$dest_keys")"
    cat > "${CONFIG_DIR}/cache.bt" <<EOF
cache(
    url = "${esc_url}",
    keys = "${esc_keys}",
)
EOF
    chmod 0644 "${CONFIG_DIR}/cache.bt"
    echo "Enabled binary cache in ${CONFIG_DIR}/cache.bt (${BOOTSTRAP_CACHE_URL})."
  fi
fi

# Install and enable systemd units when available.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  unit_dir="/etc/systemd/system"
  if [ -n "$script_dir" ] && [ -d "${script_dir}/systemd" ]; then
    install -m 0644 "${script_dir}/systemd/bomtreed.service" "${unit_dir}/bomtreed.service"
    install -m 0644 "${script_dir}/systemd/bomtree-gc.service" "${unit_dir}/bomtree-gc.service"
    install -m 0644 "${script_dir}/systemd/bomtree-gc.timer" "${unit_dir}/bomtree-gc.timer"
  elif [ -d "${src_dir}/systemd" ]; then
    install -m 0644 "${src_dir}/systemd/bomtreed.service" "${unit_dir}/bomtreed.service"
    install -m 0644 "${src_dir}/systemd/bomtree-gc.service" "${unit_dir}/bomtree-gc.service"
    install -m 0644 "${src_dir}/systemd/bomtree-gc.timer" "${unit_dir}/bomtree-gc.timer"
  fi
  systemctl daemon-reload
  systemctl enable bomtreed.service bomtree-gc.timer
  systemctl restart bomtreed.service
  systemctl start bomtree-gc.timer
  echo "bomtreed enabled and started via systemd."
else
  echo "No active systemd detected. Run bomtreed via your init system (OpenRC/runit/s6):"
  echo "  ${PREFIX}/bin/bomtreed --store ${STORE_DIR} --run-dir ${RUN_DIR} --socket ${RUN_DIR}/bomtreed.sock --group ${GROUP_NAME}"
fi

echo "Installed bomtree and bomtreed to ${PREFIX}/bin (store: ${STORE_DIR})."
echo "Add your user to group '${GROUP_NAME}': sudo usermod -aG ${GROUP_NAME} \$USER"
