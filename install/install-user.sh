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
BOOTSTRAP_REV="daily"
DEFAULT_CACHE_URL="https://cache.bomtree.org"
DEFAULT_CACHE_KEY_ID="bootstrap-ci"
DEFAULT_CACHE_PUBKEY="ed25519+ml-dsa-65:MIp6lPnAiA5vmNUFks9k6YWduiy2yOnb7vBLts5J7go+COFiJEIBPhWi2M4GsPcdFs4-xS7bWOZZAkn_v-fF3ST6L0jFOZyJT1LA9RXtw0YMbwhEL4lnmf0WJtqBqz2WZUTg_2XI7vY03tPHuhdSLzMDNEnybiFCaWQEVpTjsSgC7XepNrF_fOxESk5ZGbytVrqQSHzfJnjW4FIp-rtnK2KdYldSLmMURT5Gv7kIVqwWGS33mC-nHurbRjLGqfix3ssHN28B6oyc2Osfp4O-wqD_yg6LEw1brizVKlaw83nDj0AxlsG8KK5-1oIYg6u5jusbnf1Yr6SXlwLN0BlXR7i-u4oKDoeqTrXAgFfC6W9OOko94L6CgMIotgxSpHqHeSHveirQJ4Y2fT-szt11S94Lcx2CO1aiTt-rm8JX2dktjbsRULa9jDIuNTpPsqQxLa1c_w9QSDEwTHdmP3CR6mSEg6mEv-8UgZrWNMsvsQc6fModwpYGW20oNfVZEfOAlLP49dX54UVN5ooFPq6NDwZx8j9PSDlKhXd4xd21uiGwo3kcl8YqQZ-4iiwhxsMQ-22ueaZiq7xmgDhTMv0EqxkvDsO2MTWPlIWtDA6zpXXJONeLRE82O0ILkx5fS9R_U_OhiewyKeUxekSQ4iZkv-gXKsnpUZ-H0HeZljs6nb10mD_Z_DQuTFhrgpl0_BK_hJVvfaTb1dhXbRr8eJI0LZmYYa_GmlM4zU004MQC70UcCkmeEc4VM0UqFBHW9NLJkPUJbZnrlnY7CBeotjS2f-J3ktSNvtcqclpCzSiyWDRtdLWonyciJu16vUjCOO_3fcrVWZt83abEhmJmb6rG8ShBDMvwW_7Nm19sHjcgVS1QFvD0kDmFjDhIp1QPnY25yGz7jiw4-Ig8v9vZOurq9X5mm_IrG1AMKP_5eDlwco7X4_XrQv8braLnoG4CvrvJj3jXWccX5gMius5GuufR3vP997wD5skghkyxOmxM459hNCKheQlYwSacqvHbcmYQq94tf44WtlUd_tzLy-GQ2hI8BZQG3Tyyk-4a4P-SA4GM0tPZf-7yTRQ52_Ba2TzuiO5T_8JtyEE3SL6TfZnT6cPT1B3F3OJbmzAlkkBy74AmkqPDnT3WjwlC5M2y_CCdSVcf3AM855dyGCNOEBCNlySp2236Auz4Y06FixiaZH4VM7RPEuRlN7Ngox98TYyyY0L9P1J5lG86PG3tYk3SNwZDwi78XCf5qw3EtdhlO4m3yAIUD9rqwKV0XRlX3PyBTX3Mqa1eKxaZNs7zuCkBhRftEvl09yH9b5YN5nVSchXAFZPVntiSxBk_3Wxum1kWN4w6XJQV_kTWyDmS1Rll8RoXVYqY2wV0wA0z3DVKdqJPwEJSrP1aFXUaMkejxWlew7cwPFRkbwutAeznoi3SWwQnrzx3QI1QyWDQC_svKqwx8prX2gwqhn6qVdAWdKamppuAfxSMvrok4kZnkVRUuXvDqEmdYldRPLd50FVJOw5lg_zwm4cRdFW0DkMGWCHBnsjn81Kl8TjfuotpPhiq1CQpAmhvd9TxOlCjsz2TnzGrEw5m2fBBRJtZodU75EAX6xdOTyHxqk2uSWyVSsaR8_jVHwE46mWC9Y3qdBfDRoavzWXQhnUtLW4WWb2c-thYlXk3IGbsYJI3T5UGiD_vSx_1j5nFDAmsYhxuCGEaIl9vwxyFOeq_gdSgXxBzVeZzo9cOdwRSnb2BgoDaddAQN1cP7_1k5QL5jn7Z4RaunVqAoMPuKXNDwkeU8Eh-fJ4K-9eS6e1wN-4UOKlhmtbnRyw_zqnhYxcHuTbMARlKpa6odIOFjYJ3rPlxutgAIzSJCgOWrGGRkH8D3C4iZ-hfDWCeflryei1dvICJmyfRDIjtjIYSwOua1hcj4B-pOuSchfouaolLJAAyaxAOhM5KWwfriKABeGZ69glKqd3nw3oJ_v2mmseW1_ud-3UbpU9QKEYv47fmakPIAxyYcxdnvpj4NsavrTQqAFlRJuUVtegJgvYQ1Ml25iXoXieXWQ1dU1ixcIDvJ7BGiYEg8CNfUczgKJv3FWBVvnf97kXX8EwiQhEARiN7N5WLGGKbWg88HNuLLVkhkep5ksVZSddYnDGxcs4EH3Co66Mwp1KFYs3_ditXVp87JflSz8yUmCeDcAH5aWmIKybjhZ8ft_MgnjfNgaoTI1KzWWpwgu8S-8o9OZoLHiKAIzNY2ssegmtidULMyLcg-cgg_hE7uKGWGBWizlBip18QPsf9-FHb1x8y8FbWUBqcdXlRHhd3CCuGPMnitQ4usy0jcvYQra97G4FbW_1lwxxws42dCYgnzYGo6HL-1ARJ3DeukmJ6DayRv1aVmgn3VphNJ5ek5qlx7OPMVpgeXx4M19Yy-0rkMYpOAj3Qk1DzatNif7BqJ9Q7pd8Cc0_69Rnj75QjkWBKewmUta_EzErECE4S4v3VvYmhkFGZcvW47eQ5wTodcWCg2SQIFVIxkez7g283w-4kV7kiTldF8MW-7BDhH5wMn9cSQWuPMbkEgDEO35BDi1L-8MxhoSNarvMCmqu-BlhEitU1KUhb-DkeNfEIsBtsgOAksxNZtKPpfIfQLgn6f1364N_S9dvoy-xOIl3ru1o5FKY"
CACHE_URL="${BOMTREE_CACHE:-}"
CACHE_EXPLICIT=0
NO_CACHE=0
KEYS_FILE="${BOMTREE_KEYS:-}"
CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/bomtree"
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
      echo "Usage: install-user.sh [--from-source | --from-dir DIR | --version VER] [--bin-dir DIR] [--store DIR] [--full-bootstrap | --skip-bootstrap] [--bootstrap-repo URL] [--bootstrap-rev REV] [--cache [URL] | --no-cache] [--keys FILE]"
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
#   - default: use DEFAULT_CACHE_URL (or BOMTREE_CACHE) during bootstrap AND persist cache.bt + keys.bt
#              (preserving an existing cache.bt unless --cache or BOMTREE_CACHE is set)
#   - --cache [URL]: use URL (or DEFAULT_CACHE_URL) during bootstrap AND persist/overwrite cache.bt + keys.bt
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
      echo "install-user: --keys <keys.bt> (or BOMTREE_KEYS) is required when a custom cache URL is specified" >&2
      exit 1
    fi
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

# Persist binary cache configuration unless --no-cache was passed.
# Preserve an existing cache.bt on re-installs unless --cache or BOMTREE_CACHE was set.
if [ "$NO_CACHE" -eq 0 ]; then
  if [ -f "${CONFIG_DIR}/cache.bt" ] && [ "$CACHE_EXPLICIT" -eq 0 ] && [ -z "${BOMTREE_CACHE:-}" ]; then
    echo "Keeping existing binary cache configuration in ${CONFIG_DIR}/cache.bt (pass --cache to overwrite)."
  else
    mkdir -p "$CONFIG_DIR"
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

echo "Installed bomtree to ${BIN_DIR}/bomtree (store: ${STORE_DIR})."
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo "Add ${BIN_DIR} to your PATH:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
