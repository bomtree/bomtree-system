#!/usr/bin/env bash
set -euo pipefail

# Build the Bomtree Demo 1 (Pure Bomtree Linux OS) compressed qcow2 image unprivileged.
#
# Usage:
#   ./setup/build-demo-image.sh [options]
#
# Options:
#   --init busybox|systemd    Init variant (default: busybox)
#   --desktop none|labwc      Desktop variant (default: none; requires --init systemd)
#   --arch aarch64|x86_64     Target architecture (default: host arch)
#   --out DIR                 Output directory (default: ./dist/demo)
#   --version VER             Release version label (default: git tag or 0.1.0)
#   --bomtree-repo URL        bomtree/bomtree repo URL or local path (default: https://github.com/bomtree/bomtree.git)
#   --bomtree-rev REV         Revision/branch/tag/SHA to pin (default: main)
#   --cache URL               Binary cache URL (default: https://cache.bomtree.org)
#   --no-cache                Disable remote binary cache
#   --keys FILE               Trust policy keys.bt (default: ./install/keys.bt)
#   --build-store DIR         Reusable host build store (default: temp dir)
#   --kernel PATH             Prebuilt vmlinuz (otherwise builds/pulls bomtree#linux)
#   --systemd-boot-efi PATH   Prebuilt systemd-boot EFI binary (otherwise builds/pulls bomtree#systemd-boot)
#   --busybox-bin PATH        Static target-arch busybox binary (default: host busybox when native, or extracted from bomtree#busybox when cross-building)
#   --bomtree-bin PATH        Prebuilt target-arch static bomtree binary
#   --bomtreed-bin PATH       Prebuilt target-arch static bomtreed binary
#   --size-mb N               Virtual raw disk size in MiB (default: 768 busybox, 1536 systemd, 3072 desktop)
#   --boot-timeout N          systemd-boot picker timeout in seconds (default: 5)
#   --extra-kargs STR         Extra kernel command-line args
#
# Outputs in --out:
#   bomtree-os-<ver>-<sha8>.qcow2          (busybox) Compressed GPT UEFI disk image (96 MiB FAT32 ESP + ext4 BOMTREE_ROOT)
#   bomtree-os-systemd-<ver>-<sha8>.qcow2  (systemd) Compressed GPT UEFI disk image (128 MiB FAT32 ESP + ext4 BOMTREE_ROOT)
#   bomtree-os-desktop-<ver>-<sha8>.qcow2  (desktop) Compressed GPT UEFI disk image (128 MiB FAT32 ESP + ext4 BOMTREE_ROOT)
#   SHA256SUMS                             SHA-256 checksum for the .qcow2 image
#   manifest.json                          Build metadata (version, init, desktop, arch, sha256, size_bytes, virtual_bytes, packages, generations)
#   vmlinuz / initrd.img                   Copies for optional direct QEMU boot debugging

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

normalize_arch() {
    case "$1" in
        x86_64|amd64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "ERROR: unsupported architecture '$1' (expected x86_64 or aarch64)" >&2; exit 2 ;;
    esac
}

arch_to_goarch() {
    case "$1" in
        x86_64) echo "amd64" ;;
        aarch64) echo "arm64" ;;
    esac
}

HOST_ARCH="$(normalize_arch "$(uname -m)")"
INIT_MODE="busybox"
DESKTOP_MODE="none"
TARGET_ARCH="$HOST_ARCH"
OUT_DIR="${REPO_ROOT}/dist/demo"
VERSION=""
BOMTREE_REPO="https://github.com/bomtree/bomtree.git"
BOMTREE_REV="main"
CACHE_URL="https://cache.bomtree.org"
USE_CACHE=1
KEYS_FILE="${REPO_ROOT}/install/keys.bt"
BUILD_STORE=""
KERNEL_PATH=""
SDBOOT_EFI=""
BUSYBOX_BIN=""
BOMTREE_BIN=""
BOMTREED_BIN=""
SIZE_MB=""
BOOT_TIMEOUT=5
EXTRA_KARGS=""

SHOWCASE_PKGS=(
    bomtree#bash
    bomtree#coreutils
    bomtree#tmux
    bomtree#jq
    bomtree#curl
    bomtree#nginx
    bomtree#openssl
    bomtree#ca-certificates
    bomtree#busybox
)

SYSTEMD_OS_PKGS=(
    bomtree#glibc
    bomtree#systemd
    bomtree#dbus
    bomtree#openssh
    bomtree#sudo
    bomtree#git
    bomtree#bash
    bomtree#coreutils
    bomtree#util-linux
    bomtree#iproute2
    bomtree#kmod
    bomtree#e2fsprogs
    bomtree#dosfstools
    bomtree#procps
    bomtree#pam
    bomtree#ca-certificates
    bomtree#tzdata
    bomtree#grep
    bomtree#sed
    bomtree#findutils
    bomtree#tar
    bomtree#gzip
    bomtree#less
    bomtree#linux
    bomtree#systemd-boot
)

DESKTOP_EXTRA_PKGS=(
    bomtree#epiphany
    bomtree#glib-networking
)

while [ $# -gt 0 ]; do
    case "$1" in
        --init) INIT_MODE="$2"; shift 2 ;;
        --desktop) DESKTOP_MODE="$2"; shift 2 ;;
        --arch) TARGET_ARCH="$(normalize_arch "$2")"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --bomtree-repo) BOMTREE_REPO="$2"; shift 2 ;;
        --bomtree-rev) BOMTREE_REV="$2"; shift 2 ;;
        --cache) CACHE_URL="$2"; USE_CACHE=1; shift 2 ;;
        --no-cache) USE_CACHE=0; shift ;;
        --keys) KEYS_FILE="$2"; shift 2 ;;
        --build-store) BUILD_STORE="$2"; shift 2 ;;
        --kernel) KERNEL_PATH="$2"; shift 2 ;;
        --systemd-boot-efi) SDBOOT_EFI="$2"; shift 2 ;;
        --busybox-bin) BUSYBOX_BIN="$2"; shift 2 ;;
        --bomtree-bin) BOMTREE_BIN="$2"; shift 2 ;;
        --bomtreed-bin) BOMTREED_BIN="$2"; shift 2 ;;
        --size-mb) SIZE_MB="$2"; shift 2 ;;
        --boot-timeout) BOOT_TIMEOUT="$2"; shift 2 ;;
        --extra-kargs) EXTRA_KARGS="$2"; shift 2 ;;
        -h|--help)
            sed -n '3,36p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

case "$INIT_MODE" in
    busybox|systemd) ;;
    *) echo "ERROR: --init must be 'busybox' or 'systemd' (got '$INIT_MODE')" >&2; exit 2 ;;
esac

case "$DESKTOP_MODE" in
    none|labwc) ;;
    *) echo "ERROR: --desktop must be 'none' or 'labwc' (got '$DESKTOP_MODE')" >&2; exit 2 ;;
esac

if [ "$DESKTOP_MODE" != "none" ] && [ "$INIT_MODE" != "systemd" ]; then
    echo "ERROR: --desktop requires --init systemd" >&2
    exit 2
fi

if [ -z "$SIZE_MB" ]; then
    if [ "$DESKTOP_MODE" != "none" ]; then
        SIZE_MB=3072
    elif [ "$INIT_MODE" = "systemd" ]; then
        SIZE_MB=1536
    else
        SIZE_MB=768
    fi
fi

if [ -z "$VERSION" ]; then
    VERSION="$(git -C "$REPO_ROOT" describe --tags --always 2>/dev/null || echo "0.1.0")"
    VERSION="${VERSION#v}"
fi

TARGET_GOARCH="$(arch_to_goarch "$TARGET_ARCH")"
if [ "$TARGET_ARCH" = "aarch64" ]; then
    EFI_SRC_NAME="systemd-bootaa64.efi"
    EFI_DST_NAME="BOOTAA64.EFI"
    SERIAL_TTY="ttyAMA0"
    CONSOLE_KARGS="console=tty0 console=ttyAMA0,115200"
else
    EFI_SRC_NAME="systemd-bootx64.efi"
    EFI_DST_NAME="BOOTX64.EFI"
    SERIAL_TTY="ttyS0"
    CONSOLE_KARGS="console=tty0 console=ttyS0,115200"
fi

# Prefer /usr/sbin/mkfs.ext4 to avoid Android SDK's mke2fs on PATH.
MKFS_EXT4=""
for cand in /usr/sbin/mkfs.ext4 /sbin/mkfs.ext4 "$(command -v mkfs.ext4 2>/dev/null || true)"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
        MKFS_EXT4="$cand"
        break
    fi
done
if [ -z "$MKFS_EXT4" ]; then
    echo "ERROR: mkfs.ext4 not found (install e2fsprogs)" >&2
    exit 1
fi

for tool in mkfs.vfat sfdisk mmd mcopy cpio gzip qemu-img python3 git sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found" >&2
        exit 1
    fi
done

if [ -z "$BUSYBOX_BIN" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
    BUSYBOX_BIN="$(command -v busybox 2>/dev/null || true)"
    if [ -z "$BUSYBOX_BIN" ] || [ ! -x "$BUSYBOX_BIN" ]; then
        echo "ERROR: busybox not found (install busybox-static or pass --busybox-bin PATH)" >&2
        exit 1
    fi
elif [ -n "$BUSYBOX_BIN" ] && [ ! -x "$BUSYBOX_BIN" ]; then
    echo "ERROR: --busybox-bin is not executable: $BUSYBOX_BIN" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"
WORK="$(mktemp -d -t bomtree-demo-build-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if [ -z "$BUILD_STORE" ]; then
    BUILD_STORE="${WORK}/build-store"
fi
mkdir -p "$BUILD_STORE"
BUILD_STORE="$(CDPATH= cd -- "$BUILD_STORE" && pwd)"

CACHE_ARGS=()
RUNTIME_ONLY_ARGS=()
if [ "$USE_CACHE" -eq 1 ] && [ -n "$CACHE_URL" ]; then
    if [ ! -f "$KEYS_FILE" ]; then
        echo "ERROR: --keys file not found: $KEYS_FILE (use --no-cache to disable remote cache)" >&2
        exit 1
    fi
    CACHE_ARGS=(--cache "$CACHE_URL" --keys "$KEYS_FILE")
    RUNTIME_ONLY_ARGS=(--runtime-only)
fi

# 1. Build host-native bomtree + target-arch static bomtree & bomtreed.
HOST_BOMTREE_BIN="${WORK}/bomtree-host"
if [ -n "$BOMTREE_BIN" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
    HOST_BOMTREE_BIN="$BOMTREE_BIN"
    TARGET_BOMTREE_BIN="$BOMTREE_BIN"
else
    echo "[build-demo] Building host-native bomtree binary..."
    (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$HOST_BOMTREE_BIN" ./cmd/bomtree)
    if [ -n "$BOMTREE_BIN" ]; then
        TARGET_BOMTREE_BIN="$BOMTREE_BIN"
    elif [ "$TARGET_ARCH" = "$HOST_ARCH" ]; then
        TARGET_BOMTREE_BIN="$HOST_BOMTREE_BIN"
    else
        TARGET_BOMTREE_BIN="${WORK}/bomtree-${TARGET_ARCH}"
        echo "[build-demo] Cross-building static bomtree (${TARGET_GOARCH})..."
        (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" go build -trimpath -o "$TARGET_BOMTREE_BIN" ./cmd/bomtree)
    fi
fi

if [ -n "$BOMTREED_BIN" ]; then
    TARGET_BOMTREED_BIN="$BOMTREED_BIN"
else
    TARGET_BOMTREED_BIN="${WORK}/bomtreed-${TARGET_ARCH}"
    echo "[build-demo] Building static bomtreed (${TARGET_GOARCH})..."
    (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" go build -trimpath -o "$TARGET_BOMTREED_BIN" ./cmd/bomtreed)
fi

# 2. Fetch a shallow local checkout of bomtree/bomtree and resolve exact 40-char commit SHA.
LOCAL_REPO="${WORK}/bomtree-repo"
echo "[build-demo] Fetching bomtree recipes (${BOMTREE_REPO} @ ${BOMTREE_REV})..."
REPO_SRC="$BOMTREE_REPO"
if [ -d "$BOMTREE_REPO" ]; then
    REPO_SRC="file://$(CDPATH= cd -- "$BOMTREE_REPO" && pwd)"
    git init -q "$LOCAL_REPO"
    git -C "$LOCAL_REPO" remote add origin "$REPO_SRC"
    git -C "$LOCAL_REPO" fetch -q --depth 1 origin "$BOMTREE_REV"
    git -C "$LOCAL_REPO" checkout -q --detach FETCH_HEAD
elif [ "$BOMTREE_REV" = "main" ] || [ "$BOMTREE_REV" = "master" ]; then
    git clone -q --depth 1 --branch "$BOMTREE_REV" "$REPO_SRC" "$LOCAL_REPO"
else
    git init -q "$LOCAL_REPO"
    git -C "$LOCAL_REPO" remote add origin "$REPO_SRC"
    if git -C "$LOCAL_REPO" fetch -q --depth 1 origin "$BOMTREE_REV" 2>/dev/null; then
        git -C "$LOCAL_REPO" checkout -q --detach FETCH_HEAD
    else
        git -C "$LOCAL_REPO" fetch -q --depth 1 origin "refs/tags/${BOMTREE_REV}" 2>/dev/null || \
            git -C "$LOCAL_REPO" fetch -q origin "$BOMTREE_REV"
        git -C "$LOCAL_REPO" checkout -q --detach FETCH_HEAD
    fi
fi
BOMTREE_SHA="$(git -C "$LOCAL_REPO" rev-parse HEAD)"
echo "[build-demo] Pinned bomtree/bomtree commit: ${BOMTREE_SHA}"

HOST_WS="${WORK}/host-ws.bt"
cat > "$HOST_WS" <<EOF
repos = {
    "bomtree": repo(url = "file://${LOCAL_REPO}", rev = "${BOMTREE_SHA}"),
}
EOF

if [ ! -d "${BUILD_STORE}/bootstrap/${TARGET_ARCH}/usr" ] && [ "$TARGET_ARCH" = "$HOST_ARCH" ] && [ "$USE_CACHE" -eq 1 ] && [ -n "$CACHE_URL" ]; then
    echo "[build-demo] Bootstrapping Stage 1 base (${TARGET_ARCH}) into ${BUILD_STORE} from remote cache..."
    "$HOST_BOMTREE_BIN" bootstrap --run --stage 1 \
        --store "$BUILD_STORE" \
        --arch "$TARGET_ARCH" \
        --repo "file://${LOCAL_REPO}" \
        --rev "$BOMTREE_SHA" \
        "${CACHE_ARGS[@]}"
fi

# Helper to extract a single file from a built package's `out` manifest in BUILD_STORE.
extract_from_store() {
    local pkg_ref="$1"
    local rel_glob="$2"
    local dst_path="$3"
    local build_json="${WORK}/extract-build.json"
    "$HOST_BOMTREE_BIN" build --store "$BUILD_STORE" --target "$TARGET_ARCH" -f "$HOST_WS" "${CACHE_ARGS[@]}" "${RUNTIME_ONLY_ARGS[@]}" --no-test --json "$pkg_ref" > "$build_json"
    python3 - "$BUILD_STORE" "$build_json" "$rel_glob" "$dst_path" <<'PY'
import fnmatch, json, os, shutil, sys

store_root, build_json_path, pattern, dst = sys.argv[1:5]
with open(build_json_path) as f:
    bres = json.load(f)

order = bres["order"]
root_node = bres["nodes"][order[-1]]
out_hash = root_node["outputs"]["out"].removeprefix("sha256:")
pkg_dir = os.path.join(store_root, "pkg")
manifest_path = None
for name in os.listdir(pkg_dir):
    if name.startswith(out_hash + "-") and name.endswith("-out.manifest"):
        manifest_path = os.path.join(pkg_dir, name)
        break
if not manifest_path:
    raise SystemExit(f"manifest not found for {out_hash} in {pkg_dir}")

with open(manifest_path) as f:
    manifest = json.load(f)

matches = [e for e in manifest.get("entries", []) if e.get("type") == "reg" and fnmatch.fnmatch(e["path"], pattern)]
if not matches:
    raise SystemExit(f"no file matching {pattern!r} in {manifest_path}")

entry = matches[0]
digest = entry["sha256"].removeprefix("sha256:")
blob = os.path.join(store_root, "objects", digest[:2], digest)
if not os.path.exists(blob):
    raise SystemExit(f"object blob missing: {blob}")
shutil.copyfile(blob, dst)
print(f"[build-demo] Extracted {entry['path']} -> {dst} ({os.path.getsize(dst)} bytes)")
PY
}

# For cross-arch builds without --busybox-bin, extract static target-arch busybox from bomtree#busybox.
if [ -z "$BUSYBOX_BIN" ]; then
    echo "[build-demo] Extracting static busybox (${TARGET_ARCH}) from bomtree#busybox..."
    BUSYBOX_BIN="${WORK}/busybox-${TARGET_ARCH}"
    extract_from_store "bomtree#busybox" "usr/bin/busybox" "$BUSYBOX_BIN"
    chmod 0755 "$BUSYBOX_BIN"
fi

# 3. Build/pull kernel and systemd-boot EFI if not provided.
if [ -z "$KERNEL_PATH" ]; then
    echo "[build-demo] Building/fetching bomtree#linux (${TARGET_ARCH})..."
    KERNEL_PATH="${WORK}/vmlinuz"
    extract_from_store "bomtree#linux" "usr/lib/modules/*/vmlinuz" "$KERNEL_PATH"
fi
if [ ! -r "$KERNEL_PATH" ]; then
    echo "ERROR: kernel not readable: $KERNEL_PATH" >&2
    exit 1
fi
KVER="$(basename "$KERNEL_PATH" | sed 's/^vmlinuz-//')"
echo "[build-demo] Using kernel: ${KERNEL_PATH}"

if [ -z "$SDBOOT_EFI" ]; then
    echo "[build-demo] Building/fetching bomtree#systemd-boot (${TARGET_ARCH})..."
    SDBOOT_EFI="${WORK}/${EFI_SRC_NAME}"
    extract_from_store "bomtree#systemd-boot" "usr/lib/systemd/boot/efi/${EFI_SRC_NAME}" "$SDBOOT_EFI"
fi
if [ ! -r "$SDBOOT_EFI" ]; then
    echo "ERROR: systemd-boot EFI not readable: $SDBOOT_EFI" >&2
    exit 1
fi
echo "[build-demo] Using systemd-boot EFI: ${SDBOOT_EFI}"

# 4. Build/pull the compact showcase runtime closure into BUILD_STORE.
echo "[build-demo] Building/fetching showcase packages (${SHOWCASE_PKGS[*]})..."
SHOWCASE_BUILD_JSON="${WORK}/showcase-build.json"
"$HOST_BOMTREE_BIN" build \
    --store "$BUILD_STORE" \
    --target "$TARGET_ARCH" \
    -f "$HOST_WS" \
    "${CACHE_ARGS[@]}" \
    "${RUNTIME_ONLY_ARGS[@]}" \
    --no-test \
    --json \
    "${SHOWCASE_PKGS[@]}" > "$SHOWCASE_BUILD_JSON"

SHOWCASE_EVAL_JSON="${WORK}/showcase-eval.json"
"$HOST_BOMTREE_BIN" eval \
    --store "$BUILD_STORE" \
    --target "$TARGET_ARCH" \
    -f "$HOST_WS" \
    "${SHOWCASE_PKGS[@]}" > "$SHOWCASE_EVAL_JSON"

# 5. Initialize target rootfs layout (merged-/usr symlinks + mountpoints + demo directories).
ROOTFS="${WORK}/rootfs"
mkdir -p \
    "${ROOTFS}/usr" \
    "${ROOTFS}/etc" \
    "${ROOTFS}/var/lib/bomtree" \
    "${ROOTFS}/var/log" \
    "${ROOTFS}/var/tmp" \
    "${ROOTFS}/boot" \
    "${ROOTFS}/bomtree" \
    "${ROOTFS}/proc" \
    "${ROOTFS}/sys" \
    "${ROOTFS}/dev" \
    "${ROOTFS}/run" \
    "${ROOTFS}/tmp" \
    "${ROOTFS}/home" \
    "${ROOTFS}/root/demo" \
    "${ROOTFS}/srv/bomtree-repo"
if [ "$INIT_MODE" = "systemd" ]; then
    mkdir -p "${ROOTFS}/var/lib/systemd" "${ROOTFS}/var/log/journal"
    chmod 0700 "${ROOTFS}/root"
fi
chmod 1777 "${ROOTFS}/tmp" "${ROOTFS}/var/tmp"
ln -s usr/bin "${ROOTFS}/bin"
ln -s usr/sbin "${ROOTFS}/sbin"
ln -s usr/lib "${ROOTFS}/lib"
ln -s usr/lib64 "${ROOTFS}/lib64"

# 6. Export ONLY the runtime closure (realisations + pkg manifests + object blobs) into target /bomtree.
echo "[build-demo] Exporting offline runtime closure into target /bomtree..."
python3 - "$BUILD_STORE" "${ROOTFS}/bomtree" "$SHOWCASE_EVAL_JSON" "$SHOWCASE_BUILD_JSON" <<'PY'
import json, os, shutil, sys

src_store, dst_store, eval_json_path, build_json_path = sys.argv[1:5]
with open(eval_json_path) as f:
    graph = json.load(f)
with open(build_json_path) as f:
    bres = json.load(f)

nodes = graph["nodes"]
runtime_ids = set()
stack = list(graph["roots"])
while stack:
    nid = stack.pop()
    if nid in runtime_ids:
        continue
    n = nodes.get(nid)
    if not n or n.get("kind") == "source":
        continue
    runtime_ids.add(nid)
    for dep in n.get("runtime_deps") or []:
        if dep not in runtime_ids:
            stack.append(dep)

for sub in ("realisations", "pkg", "objects", "src", "tmp", "bootstrap"):
    os.makedirs(os.path.join(dst_store, sub), exist_ok=True)

pkg_index = {}
src_pkg_dir = os.path.join(src_store, "pkg")
for fname in os.listdir(src_pkg_dir):
    if fname.endswith(".manifest") and "-" in fname:
        digest = fname.split("-", 1)[0]
        pkg_index.setdefault(digest, []).append(fname)

copied_blobs = set()
copied_pkgs = []

def copy_blob(digest_hex):
    if digest_hex in copied_blobs:
        return
    rel = os.path.join(digest_hex[:2], digest_hex)
    src = os.path.join(src_store, "objects", rel)
    dst = os.path.join(dst_store, "objects", rel)
    if not os.path.exists(src):
        raise SystemExit(f"missing object blob {src}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    copied_blobs.add(digest_hex)

for nid in sorted(runtime_ids):
    n = nodes[nid]
    ih = n["input_hash"].removeprefix("sha256:")
    src_real = os.path.join(src_store, "realisations", ih + ".json")
    if not os.path.exists(src_real):
        raise SystemExit(f"missing realisation {src_real} for {nid}")
    dst_real = os.path.join(dst_store, "realisations", ih + ".json")
    shutil.copyfile(src_real, dst_real)
    with open(src_real) as f:
        real = json.load(f)

    # Also copy effective_input_hash realisation if present.
    eih = (real.get("effective_input_hash") or "").removeprefix("sha256:")
    if eih:
        se = os.path.join(src_store, "realisations", eih + ".json")
        if os.path.exists(se):
            shutil.copyfile(se, os.path.join(dst_store, "realisations", eih + ".json"))

    out_hash = (real.get("outputs") or {}).get("out", "").removeprefix("sha256:")
    if not out_hash:
        raise SystemExit(f"realisation {nid} missing 'out' output")
    matches = [f for f in pkg_index.get(out_hash, []) if f.endswith("-out.manifest")]
    if not matches:
        raise SystemExit(f"missing out manifest for {out_hash} ({nid})")
    mf_name = matches[0]
    src_mf = os.path.join(src_pkg_dir, mf_name)
    dst_mf = os.path.join(dst_store, "pkg", mf_name)
    shutil.copyfile(src_mf, dst_mf)
    with open(src_mf) as f:
        manifest = json.load(f)
    for entry in manifest.get("entries", []):
        if entry.get("type") == "reg" and entry.get("sha256"):
            copy_blob(entry["sha256"].removeprefix("sha256:"))
    copied_pkgs.append(f"{n['package']}:{n['version']}")

print(f"[build-demo] Exported {len(copied_pkgs)} runtime package(s) and {len(copied_blobs)} blob(s)")
PY

# 7. Populate /srv/bomtree-repo AND pre-materialize the pinned SHA tree inside /bomtree/repos/
#    so offline ResolveAndFetch works without invoking git inside the VM.
echo "[build-demo] Populating /srv/bomtree-repo and offline repo cache..."
cp -a "${LOCAL_REPO}/." "${ROOTFS}/srv/bomtree-repo/"
REPO_ID="$(python3 -c 'import hashlib; print(hashlib.sha256(b"file:///srv/bomtree-repo").hexdigest()[:16])')"
REPO_TREE_DST="${ROOTFS}/bomtree/repos/${REPO_ID}/${BOMTREE_SHA}"
mkdir -p "$REPO_TREE_DST"
git -C "$LOCAL_REPO" archive "$BOMTREE_SHA" | tar -x -C "$REPO_TREE_DST"

# 8. Write /root/demo/bomtree.bt and generate /root/demo/bomtree.lock offline.
cat > "${ROOTFS}/root/demo/bomtree.bt" <<EOF
repos = {
    "bomtree": repo(url = "file:///srv/bomtree-repo", rev = "${BOMTREE_SHA}"),
}

shell(
    name = "dev",
    packages = [
        "bomtree#bash",
        "bomtree#coreutils",
        "bomtree#tmux",
        "bomtree#jq",
        "bomtree#curl",
        "bomtree#ca-certificates",
    ],
)

shell(
    name = "web",
    packages = [
        "bomtree#nginx",
        "bomtree#openssl",
        "bomtree#ca-certificates",
    ],
)

image(
    name = "nginx",
    packages = ["bomtree#nginx"],
    entrypoint = ["/usr/sbin/nginx", "-g", "daemon off;"],
    exposed_ports = ["80/tcp"],
)
EOF

"$HOST_BOMTREE_BIN" lock \
    --store "${ROOTFS}/bomtree" \
    --target "$TARGET_ARCH" \
    -f "${ROOTFS}/root/demo/bomtree.bt" \
    -o "${ROOTFS}/root/demo/bomtree.lock"

# 9. Build initramfs (initramfs-init.sh + static busybox; no .ko modules needed for bomtree#linux).
echo "[build-demo] Building initramfs..."
INITRD_ROOT="${WORK}/initrd-root"
mkdir -p "${INITRD_ROOT}/bin" "${INITRD_ROOT}/sbin" "${INITRD_ROOT}/proc" "${INITRD_ROOT}/sys" \
         "${INITRD_ROOT}/dev" "${INITRD_ROOT}/run" "${INITRD_ROOT}/sysroot" "${INITRD_ROOT}/lib/modules"
cp "$BUSYBOX_BIN" "${INITRD_ROOT}/bin/busybox"
chmod 0755 "${INITRD_ROOT}/bin/busybox"
for app in sh ash mount umount switch_root poweroff sleep findfs losetup insmod cat sed grep head basename readlink mkdir ln ls; do
    ln -sf busybox "${INITRD_ROOT}/bin/${app}"
done
cp "${SCRIPT_DIR}/initramfs-init.sh" "${INITRD_ROOT}/init"
chmod 0755 "${INITRD_ROOT}/init"

INITRD_IMG="${OUT_DIR}/initrd.img"
(cd "$INITRD_ROOT" && find . | sort | cpio -o -H newc --quiet | gzip -1) > "$INITRD_IMG"
cp "$KERNEL_PATH" "${OUT_DIR}/vmlinuz"

ESP_STAGE="${WORK}/esp-stage"
mkdir -p "$ESP_STAGE"
KARGS="$CONSOLE_KARGS"
if [ -n "$EXTRA_KARGS" ]; then
    KARGS="${KARGS} ${EXTRA_KARGS}"
fi

if [ "$INIT_MODE" = "busybox" ]; then
    APPLETS=(
        sh ash mount umount switch_root poweroff reboot
        ls cat cp mv rm mkdir ln touch grep sed awk head tail find
        uname hostname findfs losetup insmod modprobe sleep sync
        df free ps ip vi id chmod readlink dirname basename cut tr
        wc sort uniq dmesg clear env echo test "[" true false seq
        setsid cttyhack udhcpc ping nslookup which xargs tar gzip gunzip less stat sha256sum
        date pwd whoami kill pgrep tee diff printf expr
    )

    prepare_base_usr() {
        local dst="$1"
        local pretty="$2"
        local motd_content="$3"
        mkdir -p \
            "${dst}/usr/bin" \
            "${dst}/usr/sbin" \
            "${dst}/usr/lib" \
            "${dst}/usr/lib64" \
            "${dst}/usr/share/factory/etc/bomtree"

        cp "$TARGET_BOMTREE_BIN" "${dst}/usr/bin/bomtree"
        chmod 0755 "${dst}/usr/bin/bomtree"
        cp "$TARGET_BOMTREED_BIN" "${dst}/usr/bin/bomtreed"
        chmod 0755 "${dst}/usr/bin/bomtreed"
        cp "$BUSYBOX_BIN" "${dst}/usr/bin/busybox"
        chmod 0755 "${dst}/usr/bin/busybox"
        for app in "${APPLETS[@]}"; do
            ln -sf busybox "${dst}/usr/bin/${app}"
        done
        cp "${SCRIPT_DIR}/vm-init.sh" "${dst}/usr/sbin/init"
        chmod 0755 "${dst}/usr/sbin/init"
        ln -sf init "${dst}/usr/sbin/bomtree-smoke"

        cp "${SCRIPT_DIR}/udhcpc.script" "${dst}/usr/sbin/udhcpc.script"
        chmod 0755 "${dst}/usr/sbin/udhcpc.script"

        cat > "${dst}/usr/share/factory/etc/os-release" <<EOF
NAME="Bomtree Linux"
PRETTY_NAME="${pretty}"
ID=bomtree
VERSION_ID="${VERSION}"
HOME_URL="https://bomtree.org"
EOF
        echo "bomtree-demo" > "${dst}/usr/share/factory/etc/hostname"
        cat > "${dst}/usr/share/factory/etc/fstab" <<'EOF'
LABEL=BOMTREE_ROOT  /      ext4  defaults,rw  0  1
LABEL=BOMTREE_ESP   /boot  vfat  defaults,rw  0  2
EOF
        cat > "${dst}/usr/share/factory/etc/profile" <<'EOF'
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export BOMTREE_STORE=/bomtree
export PS1='[\u@\h \W]# '
EOF
        printf '%s\n' "$motd_content" > "${dst}/usr/share/factory/etc/motd"
        cat > "${dst}/usr/share/factory/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
EOF
        cat > "${dst}/usr/share/factory/etc/group" <<'EOF'
root:x:0:
bomtree:x:990:root
EOF
        cat > "${dst}/usr/share/factory/etc/nsswitch.conf" <<'EOF'
passwd: files
group:  files
hosts:  files dns
EOF
        cat > "${dst}/usr/share/factory/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF
        ln -sf /run/bomtree/resolv.conf "${dst}/usr/share/factory/etc/resolv.conf"
        cat > "${dst}/usr/share/factory/etc/bomtree/system.bt" <<EOF
repos = {
    "bomtree": repo(url = "file:///srv/bomtree-repo", rev = "${BOMTREE_SHA}"),
}

system(
    profile = "demo",
    packages = [],
)
EOF
        if [ -f "$KEYS_FILE" ]; then
            cp "$KEYS_FILE" "${dst}/usr/share/factory/etc/bomtree/keys.bt"
        fi
    }

    # 10. Stage Generation 1 (minimal base system).
    echo "[build-demo] Staging Generation 1 (busybox minimal base)..."
    USR_GEN1="${WORK}/usr-gen1"
    prepare_base_usr "$USR_GEN1" \
        "Bomtree Linux ${VERSION} (Demo Gen 1 — Base)" \
        "Welcome to Bomtree Linux (Generation 1 — Minimal Base).
  - /usr is read-only composefs; /etc and /var are writable.
  - Switch back to the full demo with: bomtree rollback 2 && reboot"

    # Pre-seed /etc with Gen 1 factory defaults so Gen 1's /etc snapshot is non-empty and complete
    # (allowing `bomtree rollback --with-etc 1` to restore a working Gen 1 /etc).
    cp -a "${USR_GEN1}/usr/share/factory/etc/." "${ROOTFS}/etc/"

    # bomtree#linux always builds in EROFS + overlayfs, so composefs mounts /usr directly
    # without needing duplicate materialized .dir fallback trees in /bomtree/env.
    "$HOST_BOMTREE_BIN" image stage \
        --store "${ROOTFS}/bomtree" \
        --etc "${ROOTFS}/etc" \
        --var-lib "${ROOTFS}/var/lib/bomtree" \
        --boot "$ESP_STAGE" \
        --usr-src "$USR_GEN1" \
        --pkg-name "bomtree-demo-base" \
        --pkg-version "$VERSION" \
        --profile "demo" \
        --boot-timeout "$BOOT_TIMEOUT" \
        --kernel "${OUT_DIR}/vmlinuz" \
        --initrd "$INITRD_IMG" \
        --root-param "LABEL=BOMTREE_ROOT" \
        --extra-kargs "$KARGS" \
        --materialize-dir=false

    # 11. Stage Generation 2 (default: full showcase + bomtree-tour).
    echo "[build-demo] Staging Generation 2 (busybox full showcase + bomtree-tour)..."
    USR_GEN2="${WORK}/usr-gen2"
    prepare_base_usr "$USR_GEN2" \
        "Bomtree Linux ${VERSION} (Demo)" \
        "Welcome to Bomtree Linux!
  /usr is read-only composefs from /bomtree/objects; /etc and /var are mutable.
  Two OS generations are staged offline (Gen 1 minimal, Gen 2 active showcase).

  Run 'bomtree-tour' for a guided 5-step walkthrough, or jump right in:
    bomtree generations
    cd ~/demo && bomtree eval --tree bomtree#nginx
    bomtree run -f ~/demo/bomtree.bt bomtree#jq -- jq --version"

    cp "${SCRIPT_DIR}/bomtree-tour.sh" "${USR_GEN2}/usr/bin/bomtree-tour"
    chmod 0755 "${USR_GEN2}/usr/bin/bomtree-tour"

    "$HOST_BOMTREE_BIN" image stage \
        --store "${ROOTFS}/bomtree" \
        --etc "${ROOTFS}/etc" \
        --var-lib "${ROOTFS}/var/lib/bomtree" \
        --boot "$ESP_STAGE" \
        --usr-src "$USR_GEN2" \
        --pkg-name "bomtree-demo" \
        --pkg-version "$VERSION" \
        --profile "demo" \
        --boot-timeout "$BOOT_TIMEOUT" \
        --kernel "${OUT_DIR}/vmlinuz" \
        --initrd "$INITRD_IMG" \
        --root-param "LABEL=BOMTREE_ROOT" \
        --extra-kargs "$KARGS" \
        --materialize-dir=false

    ESP_SIZE_MB=96
    IMG_PREFIX="bomtree-os"
    MANIFEST_PKGS=("${SHOWCASE_PKGS[@]}")
else
    # systemd Demo OS closure.
    write_system_bt() {
        local out_path="$1"
        local repo_url="$2"
        local is_desktop="$3"
        {
            echo "repos = {"
            echo "    \"bomtree\": repo(url = \"${repo_url}\", rev = \"${BOMTREE_SHA}\"),"
            echo "}"
            echo ""
            # Desktop includes epiphany/webkitgtk, which depend on cached default mesa[llvm=true].
            echo "system("
            echo "    profile = \"demo\","
            if [ "$is_desktop" = "1" ]; then
                echo "    desktop = \"${DESKTOP_MODE}\","
                echo "    display_manager = \"greetd\","
            fi
            echo "    packages = ["
            for p in "${SYSTEMD_OS_PKGS[@]}"; do
                echo "        \"${p}\","
            done
            if [ "$is_desktop" = "1" ]; then
                for p in "${DESKTOP_EXTRA_PKGS[@]}"; do
                    echo "        \"${p}\","
                done
            fi
            echo "    ],"
            echo ")"
        } > "$out_path"
    }

    STAGE_SYSTEM_BT_GEN1="${WORK}/stage-system-gen1.bt"
    STAGE_SYSTEM_BT_GEN2="${WORK}/stage-system-gen2.bt"
    write_system_bt "$STAGE_SYSTEM_BT_GEN1" "file://${LOCAL_REPO}" 0
    if [ "$DESKTOP_MODE" != "none" ]; then
        write_system_bt "$STAGE_SYSTEM_BT_GEN2" "file://${LOCAL_REPO}" 1
    else
        cp "$STAGE_SYSTEM_BT_GEN1" "$STAGE_SYSTEM_BT_GEN2"
    fi

    prepare_systemd_overlay() {
        local dst="$1"
        local pretty="$2"
        local motd_content="$3"
        local is_desktop_gen="${4:-0}"
        mkdir -p \
            "${dst}/usr/bin" \
            "${dst}/usr/sbin" \
            "${dst}/usr/lib/bomtree" \
            "${dst}/usr/lib/environment.d" \
            "${dst}/usr/lib/systemd/system" \
            "${dst}/usr/lib/systemd/system-preset" \
            "${dst}/usr/lib/sysusers.d" \
            "${dst}/usr/lib/tmpfiles.d" \
            "${dst}/usr/share/factory/etc/bomtree" \
            "${dst}/usr/share/factory/etc/pam.d" \
            "${dst}/usr/share/factory/etc/sudoers.d" \
            "${dst}/usr/share/factory/etc/systemd/network" \
            "${dst}/usr/share/factory/etc/systemd/system/serial-getty@${SERIAL_TTY}.service.d" \
            "${dst}/usr/share/factory/etc/systemd/system/getty@tty1.service.d"

        cp "$TARGET_BOMTREE_BIN" "${dst}/usr/bin/bomtree"
        chmod 0755 "${dst}/usr/bin/bomtree"
        cp "$TARGET_BOMTREED_BIN" "${dst}/usr/bin/bomtreed"
        chmod 0755 "${dst}/usr/bin/bomtreed"
        # Provide /usr/bin/sh -> bash in the OS overlay (keeping bash + busybox conflict-free in bootstrap).
        ln -sf bash "${dst}/usr/bin/sh"
        # glibc installs ldconfig under /usr/sbin; systemd with -Dsplit-bin=false looks up /usr/bin.
        ln -sf ../sbin/ldconfig "${dst}/usr/bin/ldconfig"

        cp "${SCRIPT_DIR}/systemd/"*.service "${SCRIPT_DIR}/systemd/"*.timer "${dst}/usr/lib/systemd/system/"
        cp "${SCRIPT_DIR}/systemd/50-bomtree.preset" "${dst}/usr/lib/systemd/system-preset/"
        cp "${SCRIPT_DIR}/systemd/sysusers.d/bomtree.conf" "${dst}/usr/lib/sysusers.d/"
        cp "${SCRIPT_DIR}/systemd/tmpfiles.d/bomtree.conf" "${dst}/usr/lib/tmpfiles.d/"
        cat > "${dst}/usr/lib/environment.d/50-bomtree-glib.conf" <<'EOF'
GSETTINGS_SCHEMA_DIR=/run/bomtree/glib-schemas
EOF

        # Static enablement symlinks for core Bomtree OS plumbing.
        mkdir -p \
            "${dst}/usr/lib/systemd/system/soft-reboot.target.wants" \
            "${dst}/usr/lib/systemd/system/sysinit.target.wants" \
            "${dst}/usr/lib/systemd/system/multi-user.target.wants"
        ln -sf ../bomtree-soft-reboot-prepare.service "${dst}/usr/lib/systemd/system/soft-reboot.target.wants/bomtree-soft-reboot-prepare.service"
        ln -sf ../bomtree-generation-cleanup.service "${dst}/usr/lib/systemd/system/sysinit.target.wants/bomtree-generation-cleanup.service"
        ln -sf ../bomtree-glib-schemas.service "${dst}/usr/lib/systemd/system/sysinit.target.wants/bomtree-glib-schemas.service"
        ln -sf ../bomtree-smoke.service "${dst}/usr/lib/systemd/system/multi-user.target.wants/bomtree-smoke.service"

        # Factory default enablement symlinks in /etc/systemd/system (admin-disableable via systemctl disable).
        mkdir -p \
            "${dst}/usr/share/factory/etc/systemd/system/multi-user.target.wants" \
            "${dst}/usr/share/factory/etc/systemd/system/sockets.target.wants" \
            "${dst}/usr/share/factory/etc/systemd/system/timers.target.wants" \
            "${dst}/usr/share/factory/etc/systemd/system/getty.target.wants"
        for svc in bomtreed.service sshd.service systemd-networkd.service systemd-resolved.service systemd-timesyncd.service dbus.service; do
            ln -sf "/usr/lib/systemd/system/${svc}" "${dst}/usr/share/factory/etc/systemd/system/multi-user.target.wants/${svc}"
        done
        ln -sf /usr/lib/systemd/system/dbus.socket "${dst}/usr/share/factory/etc/systemd/system/sockets.target.wants/dbus.socket"
        ln -sf /usr/lib/systemd/system/bomtree-gc.timer "${dst}/usr/share/factory/etc/systemd/system/timers.target.wants/bomtree-gc.timer"
        ln -sf /usr/lib/systemd/system/getty@.service "${dst}/usr/share/factory/etc/systemd/system/getty.target.wants/getty@tty1.service"

        cat > "${dst}/usr/share/factory/etc/ld.so.conf" <<'EOF'
/usr/lib
/usr/lib64
EOF
        cat > "${dst}/usr/lib/os-release" <<EOF
NAME="Bomtree Linux"
PRETTY_NAME="${pretty}"
ID=bomtree
VERSION_ID="${VERSION}"
HOME_URL="https://bomtree.org"
EOF
        ln -sf ../usr/lib/os-release "${dst}/usr/share/factory/etc/os-release"
        echo "bomtree-demo" > "${dst}/usr/share/factory/etc/hostname"
        cat > "${dst}/usr/share/factory/etc/fstab" <<'EOF'
LABEL=BOMTREE_ROOT  /      ext4  defaults,rw             0  1
LABEL=BOMTREE_ESP   /boot  vfat  defaults,rw,umask=0077  0  2
EOF
        cat > "${dst}/usr/share/factory/etc/profile" <<'EOF'
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
export BOMTREE_STORE=/bomtree
if [ -s /run/bomtree/glib-schemas/gschemas.compiled ]; then
    export GSETTINGS_SCHEMA_DIR=/run/bomtree/glib-schemas
fi
export PS1='[\u@\h \W]# '
EOF
        printf '%s\n' "$motd_content" > "${dst}/usr/share/factory/etc/motd"
        cat > "${dst}/usr/share/factory/etc/shells" <<'EOF'
/bin/sh
/bin/bash
/usr/bin/sh
/usr/bin/bash
EOF
        if [ "$DESKTOP_MODE" != "none" ]; then
            cat > "${dst}/usr/share/factory/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
demo:x:1000:1000:Bomtree Demo:/home/demo:/bin/bash
EOF
            cat > "${dst}/usr/share/factory/etc/group" <<'EOF'
root:x:0:
wheel:x:10:root,demo
video:x:44:demo,greeter
input:x:104:demo
render:x:105:demo
bomtree:x:990:root,demo
demo:x:1000:
EOF
        else
            echo "root:x:0:0:root:/root:/bin/bash" > "${dst}/usr/share/factory/etc/passwd"
            cat > "${dst}/usr/share/factory/etc/group" <<'EOF'
root:x:0:
wheel:x:10:root
bomtree:x:990:root
EOF
        fi
        ln -sf ../run/systemd/resolve/stub-resolv.conf "${dst}/usr/share/factory/etc/resolv.conf"
        ln -sf ../proc/self/mounts "${dst}/usr/share/factory/etc/mtab"

        cat > "${dst}/usr/share/factory/etc/systemd/network/20-wired.network" <<'EOF'
[Match]
Name=en* eth*

[Network]
DHCP=yes

[DHCPv4]
UseRoutes=yes
UseMTU=yes
UseDNS=yes
EOF

        cat > "${dst}/usr/share/factory/etc/systemd/system/serial-getty@${SERIAL_TTY}.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/usr/bin/agetty -o '-p -f -- \\u' --keep-baud --autologin root 115200,57600,38400,9600 %I $TERM
EOF

        cat > "${dst}/usr/share/factory/etc/systemd/system/getty@tty1.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/usr/bin/agetty -o '-p -f -- \\u' --noclear --autologin root %I $TERM
EOF

        # systemd:263 ships factory defaults for nsswitch.conf, pam.d/system-auth, and pam.d/other.
        cat > "${dst}/usr/share/factory/etc/pam.d/login" <<'EOF'
auth      include   system-auth
account   include   system-auth
password  include   system-auth
session   include   system-auth
-session  optional  pam_systemd.so
EOF
        cat > "${dst}/usr/share/factory/etc/pam.d/systemd-user" <<'EOF'
account   include   system-auth
session   include   system-auth
-session  optional  pam_systemd.so
EOF
        cat > "${dst}/usr/share/factory/etc/pam.d/su" <<'EOF'
auth      sufficient pam_rootok.so
auth      include    system-auth
account   include    system-auth
password  include    system-auth
session   include    system-auth
EOF
        cat > "${dst}/usr/share/factory/etc/pam.d/sshd" <<'EOF'
auth      include   system-auth
account   include   system-auth
password  include   system-auth
session   include   system-auth
-session  optional  pam_systemd.so
EOF
        cat > "${dst}/usr/share/factory/etc/pam.d/sudo" <<'EOF'
auth      include   system-auth
account   include   system-auth
password  include   system-auth
session   include   system-auth
EOF

        echo "%wheel ALL=(ALL:ALL) ALL" > "${dst}/usr/share/factory/etc/sudoers.d/wheel"
        chmod 0440 "${dst}/usr/share/factory/etc/sudoers.d/wheel"
        if [ "$DESKTOP_MODE" != "none" ]; then
            echo "demo ALL=(ALL:ALL) NOPASSWD: ALL" > "${dst}/usr/share/factory/etc/sudoers.d/demo"
            chmod 0440 "${dst}/usr/share/factory/etc/sudoers.d/demo"
            echo "d /home/demo 0755 demo demo -" > "${dst}/usr/lib/tmpfiles.d/bomtree-demo-user.conf"
        fi

        write_system_bt "${dst}/usr/share/factory/etc/bomtree/system.bt" "file:///srv/bomtree-repo" "$is_desktop_gen"
        if [ -f "$KEYS_FILE" ]; then
            cp "$KEYS_FILE" "${dst}/usr/share/factory/etc/bomtree/keys.bt"
        fi
    }

    # Mutable /etc files that must NOT live in /usr/share/factory/etc/:
    # - empty /etc/machine-id triggers first-boot commit
    # - /etc/shadow & /etc/gshadow require strict 0600 permissions on ext4
    : > "${ROOTFS}/etc/machine-id"
    chmod 0444 "${ROOTFS}/etc/machine-id"
    if [ "$DESKTOP_MODE" != "none" ]; then
        printf "root::19000:0:99999:7:::\ndemo::19000:0:99999:7:::\n" > "${ROOTFS}/etc/shadow"
        printf "root:::\nwheel:::\nvideo:::\ninput:::\nrender:::\nbomtree:::\ndemo:::\n" > "${ROOTFS}/etc/gshadow"
    else
        echo "root::19000:0:99999:7:::" > "${ROOTFS}/etc/shadow"
        printf "root:::\nwheel:::\nbomtree:::\n" > "${ROOTFS}/etc/gshadow"
    fi
    chmod 0600 "${ROOTFS}/etc/shadow"
    chmod 0600 "${ROOTFS}/etc/gshadow"

    if [ "$DESKTOP_MODE" != "none" ]; then
        GEN1_PKG_NAME="bomtree-demo-desktop-base"
        GEN2_PKG_NAME="bomtree-demo-desktop"
        GEN1_PRETTY="Bomtree Linux ${VERSION} (Demo Gen 1 — Headless Base)"
        GEN2_PRETTY="Bomtree Linux ${VERSION} (Demo — Desktop)"
        GEN2_MOTD="Welcome to Bomtree Linux Desktop (${DESKTOP_MODE})!
  /usr is read-only composefs from /bomtree/objects; /etc and /var are mutable.
  Two OS generations are staged offline (Gen 1 headless base, Gen 2 active ${DESKTOP_MODE} desktop).
  GNOME Web (epiphany) is included (right-click -> Web Browser, Super+D -> Web, or run 'epiphany').
  desktop-sway is pre-cached offline in /bomtree for live switching:
    bomtree desktop disable --now
    bomtree desktop enable --now
    sudo bomtree desktop set sway && sudo systemctl soft-reboot
    sudo bomtree rollback 2 && sudo systemctl soft-reboot"
    else
        GEN1_PKG_NAME="bomtree-demo-systemd-base"
        GEN2_PKG_NAME="bomtree-demo-systemd"
        GEN1_PRETTY="Bomtree Linux ${VERSION} (Demo Gen 1 — systemd Base)"
        GEN2_PRETTY="Bomtree Linux ${VERSION} (Demo — systemd)"
        GEN2_MOTD="Welcome to Bomtree Linux (systemd)!
  /usr is read-only composefs from /bomtree/objects; /etc and /var are mutable.
  Two OS generations are staged offline (Gen 1 base, Gen 2 active showcase).

  Run 'bomtree-tour' for a guided 5-step walkthrough, or jump right in:
    systemctl status | bomtree generations
    cd ~/demo && bomtree eval --tree bomtree#nginx
    bomtree run -f ~/demo/bomtree.bt bomtree#jq -- jq --version"
    fi

    # 10. Stage Generation 1 (systemd base without bomtree-tour or desktop).
    echo "[build-demo] Staging Generation 1 (${GEN1_PKG_NAME}, arch=${TARGET_ARCH})..."
    USR_GEN1="${WORK}/usr-gen1"
    prepare_systemd_overlay "$USR_GEN1" \
        "$GEN1_PRETTY" \
        "Welcome to Bomtree Linux (Generation 1 — systemd Base).
  - /usr is read-only composefs; /etc and /var are writable.
  - Switch back to the full demo with: bomtree rollback 2 && systemctl soft-reboot" \
        0

    # bomtree#linux always builds in EROFS + overlayfs, so composefs mounts /usr directly
    # without needing duplicate materialized .dir fallback trees in /bomtree/env.
    "$HOST_BOMTREE_BIN" image stage \
        --store "${ROOTFS}/bomtree" \
        --etc "${ROOTFS}/etc" \
        --var-lib "${ROOTFS}/var/lib/bomtree" \
        --boot "$ESP_STAGE" \
        -f "$STAGE_SYSTEM_BT_GEN1" \
        --overlay-usr "$USR_GEN1" \
        --build-store "$BUILD_STORE" \
        --target "$TARGET_ARCH" \
        "${CACHE_ARGS[@]}" \
        --pkg-name "$GEN1_PKG_NAME" \
        --pkg-version "$VERSION" \
        --profile "demo" \
        --boot-timeout "$BOOT_TIMEOUT" \
        --kernel "${OUT_DIR}/vmlinuz" \
        --initrd "$INITRD_IMG" \
        --root-param "LABEL=BOMTREE_ROOT" \
        --extra-kargs "$KARGS" \
        --materialize-dir=false

    # Refresh Gen 1 /etc snapshot after initial factory sync so it holds the full Gen 1 /etc.
    rm -rf "${ROOTFS}/var/lib/bomtree/etc-snapshots/1/files"
    mkdir -p "${ROOTFS}/var/lib/bomtree/etc-snapshots/1/files"
    cp -a "${ROOTFS}/etc/." "${ROOTFS}/var/lib/bomtree/etc-snapshots/1/files/"

    # 11. Stage Generation 2 (default: full systemd showcase or desktop + bomtree-tour + bomtree-smoke).
    echo "[build-demo] Staging Generation 2 (${GEN2_PKG_NAME}, desktop=${DESKTOP_MODE}, arch=${TARGET_ARCH})..."
    USR_GEN2="${WORK}/usr-gen2"
    IS_DESKTOP_GEN2=0
    if [ "$DESKTOP_MODE" != "none" ]; then
        IS_DESKTOP_GEN2=1
    fi
    prepare_systemd_overlay "$USR_GEN2" \
        "$GEN2_PRETTY" \
        "$GEN2_MOTD" \
        "$IS_DESKTOP_GEN2"

    cp "${SCRIPT_DIR}/bomtree-tour.sh" "${USR_GEN2}/usr/bin/bomtree-tour"
    chmod 0755 "${USR_GEN2}/usr/bin/bomtree-tour"
    cp "${SCRIPT_DIR}/vm-smoke-systemd.sh" "${USR_GEN2}/usr/lib/bomtree/vm-smoke-systemd.sh"
    chmod 0755 "${USR_GEN2}/usr/lib/bomtree/vm-smoke-systemd.sh"
    ln -sf ../lib/bomtree/vm-smoke-systemd.sh "${USR_GEN2}/usr/sbin/bomtree-smoke"

    if [ "$DESKTOP_MODE" != "none" ]; then
        cat > "${USR_GEN2}/usr/bin/bomtree-session" <<'EOF'
#!/bin/sh
export LANG="${LANG:-C.UTF-8}"
if [ -s /run/bomtree/glib-schemas/gschemas.compiled ]; then
    export GSETTINGS_SCHEMA_DIR=/run/bomtree/glib-schemas
fi
export GDK_DISABLE="${GDK_DISABLE:-offload}"

run_wm() {
    if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] && command -v dbus-run-session >/dev/null 2>&1; then
        exec dbus-run-session -- "$@"
    fi
    exec "$@"
}

if command -v labwc >/dev/null 2>&1; then
    run_wm labwc
elif command -v sway >/dev/null 2>&1; then
    run_wm sway
else
    exec /bin/bash -l
fi
EOF
        chmod 0755 "${USR_GEN2}/usr/bin/bomtree-session"
    fi

    "$HOST_BOMTREE_BIN" image stage \
        --store "${ROOTFS}/bomtree" \
        --etc "${ROOTFS}/etc" \
        --var-lib "${ROOTFS}/var/lib/bomtree" \
        --boot "$ESP_STAGE" \
        -f "$STAGE_SYSTEM_BT_GEN2" \
        --overlay-usr "$USR_GEN2" \
        --build-store "$BUILD_STORE" \
        --target "$TARGET_ARCH" \
        "${CACHE_ARGS[@]}" \
        --pkg-name "$GEN2_PKG_NAME" \
        --pkg-version "$VERSION" \
        --profile "demo" \
        --boot-timeout "$BOOT_TIMEOUT" \
        --kernel "${OUT_DIR}/vmlinuz" \
        --initrd "$INITRD_IMG" \
        --root-param "LABEL=BOMTREE_ROOT" \
        --extra-kargs "$KARGS" \
        --materialize-dir=false

    if [ "$DESKTOP_MODE" != "none" ]; then
        # Place greetd autologin config in mutable /etc (never /usr/share/factory/etc/greetd/config.toml)
        # to avoid MergeManifests conflicts with bomtree#greetd.
        mkdir -p "${ROOTFS}/etc/greetd"
        cat > "${ROOTFS}/etc/greetd/config.toml" <<'EOF'
[terminal]
vt = 1

[initial_session]
command = "/usr/bin/bomtree-session"
user = "demo"

[default_session]
command = "tuigreet --time --remember --sessions /usr/share/wayland-sessions"
user = "greeter"
EOF
        if [ -d "${ROOTFS}/var/lib/bomtree/etc-snapshots/2/files" ]; then
            mkdir -p "${ROOTFS}/var/lib/bomtree/etc-snapshots/2/files/greetd"
            cp -a "${ROOTFS}/etc/greetd/config.toml" "${ROOTFS}/var/lib/bomtree/etc-snapshots/2/files/greetd/config.toml"
        fi

        mkdir -p "${ROOTFS}/etc/xdg/labwc"
        cat > "${ROOTFS}/etc/xdg/labwc/menu.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu>
  <menu id="root-menu">
    <item label="Terminal">
      <action name="Execute" command="foot" />
    </item>
    <item label="Web Browser">
      <action name="Execute" command="epiphany" />
    </item>
    <item label="Applications">
      <action name="Execute" command="fuzzel" />
    </item>
    <separator />
    <item label="Reconfigure">
      <action name="Reconfigure" />
    </item>
    <item label="Log Out">
      <action name="Exit" />
    </item>
  </menu>
</openbox_menu>
EOF
        if [ -d "${ROOTFS}/var/lib/bomtree/etc-snapshots/2/files" ]; then
            mkdir -p "${ROOTFS}/var/lib/bomtree/etc-snapshots/2/files/xdg/labwc"
            cp -a "${ROOTFS}/etc/xdg/labwc/menu.xml" "${ROOTFS}/var/lib/bomtree/etc-snapshots/2/files/xdg/labwc/menu.xml"
        fi

        # Pre-cache bomtree#desktop-sway offline inside /bomtree (sharing default mesa[llvm=true]).
        echo "[build-demo] Pre-caching bomtree#desktop-sway offline into target /bomtree..."
        SWAY_PRECACHE_BT="${WORK}/sway-precache.bt"
        cat > "$SWAY_PRECACHE_BT" <<EOF
repos = {
    "bomtree": repo(url = "file://${LOCAL_REPO}", rev = "${BOMTREE_SHA}"),
}
EOF
        SWAY_BUILD_JSON="${WORK}/sway-build.json"
        "$HOST_BOMTREE_BIN" build \
            --store "$BUILD_STORE" \
            --target "$TARGET_ARCH" \
            -f "$SWAY_PRECACHE_BT" \
            "${CACHE_ARGS[@]}" \
            "${RUNTIME_ONLY_ARGS[@]}" \
            --no-test \
            --json \
            bomtree#desktop-sway > "$SWAY_BUILD_JSON"
        SWAY_EVAL_JSON="${WORK}/sway-eval.json"
        "$HOST_BOMTREE_BIN" eval \
            --store "$BUILD_STORE" \
            --target "$TARGET_ARCH" \
            -f "$SWAY_PRECACHE_BT" \
            bomtree#desktop-sway > "$SWAY_EVAL_JSON"

        python3 - "$BUILD_STORE" "${ROOTFS}/bomtree" "$SWAY_EVAL_JSON" <<'PY'
import json, os, shutil, sys

src_store, dst_store, eval_json_path = sys.argv[1:4]
with open(eval_json_path) as f:
    graph = json.load(f)

nodes = graph["nodes"]
root_outputs = graph.get("root_outputs") or []

def runtime_outputs_for(node, output):
    out = output or "out"
    output_deps = node.get("output_deps") or {}
    if out in output_deps:
        return output_deps[out] or []
    rdeps = node.get("runtime_deps") or []
    rdep_outputs = node.get("runtime_dep_outputs") or {}
    refs = []
    for dep_id in rdeps:
        splits = rdep_outputs.get(dep_id) or ["out"]
        for sp in splits:
            refs.append({"node_id": dep_id, "output": sp})
    return refs

needed_splits = {}
visited = set()
stack = []
for idx, nid in enumerate(graph.get("roots") or []):
    split = root_outputs[idx] if idx < len(root_outputs) and root_outputs[idx] else "out"
    stack.append((nid, split))

while stack:
    nid, split = stack.pop()
    split = split or "out"
    if split in ("dev", "doc", "debug", "src"):
        continue
    key = (nid, split)
    if key in visited:
        continue
    n = nodes.get(nid)
    if not n or n.get("kind") == "source":
        continue
    visited.add(key)
    needed_splits.setdefault(nid, set()).add(split)
    for dep in runtime_outputs_for(n, split):
        dep_id = dep.get("node_id") or nid
        dep_split = dep.get("output") or "out"
        if (dep_id, dep_split) not in visited:
            stack.append((dep_id, dep_split))

pkg_index = {}
src_pkg_dir = os.path.join(src_store, "pkg")
for fname in os.listdir(src_pkg_dir):
    if fname.endswith(".manifest") and "-" in fname:
        digest = fname.split("-", 1)[0]
        pkg_index.setdefault(digest, []).append(fname)

copied_blobs = 0
copied_pkgs = 0

def copy_blob(digest_hex):
    global copied_blobs
    rel = os.path.join(digest_hex[:2], digest_hex)
    src = os.path.join(src_store, "objects", rel)
    dst = os.path.join(dst_store, "objects", rel)
    if os.path.exists(dst):
        return
    if not os.path.exists(src):
        raise SystemExit(f"missing object blob {src}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    copied_blobs += 1

for nid in sorted(needed_splits):
    n = nodes[nid]
    ih = n["input_hash"].removeprefix("sha256:")
    src_real = os.path.join(src_store, "realisations", ih + ".json")
    if not os.path.exists(src_real):
        raise SystemExit(f"missing realisation {src_real} for {nid}")
    dst_real = os.path.join(dst_store, "realisations", ih + ".json")
    if not os.path.exists(dst_real):
        shutil.copyfile(src_real, dst_real)
    with open(src_real) as f:
        real = json.load(f)

    eih = (real.get("effective_input_hash") or "").removeprefix("sha256:")
    if eih:
        se = os.path.join(src_store, "realisations", eih + ".json")
        de = os.path.join(dst_store, "realisations", eih + ".json")
        if os.path.exists(se) and not os.path.exists(de):
            shutil.copyfile(se, de)

    outputs = real.get("outputs") or {}
    for out_name in sorted(needed_splits[nid]):
        out_val = outputs.get(out_name)
        if not out_val:
            raise SystemExit(f"realisation {nid} missing required output {out_name!r}")
        out_hash = out_val.removeprefix("sha256:")
        matches = [f for f in pkg_index.get(out_hash, []) if f.endswith(f"-{out_name}.manifest")]
        if not matches:
            raise SystemExit(f"missing {out_name} manifest for {out_hash} ({nid})")
        mf_name = matches[0]
        src_mf = os.path.join(src_pkg_dir, mf_name)
        dst_mf = os.path.join(dst_store, "pkg", mf_name)
        if not os.path.exists(dst_mf):
            shutil.copyfile(src_mf, dst_mf)
        with open(src_mf) as f:
            manifest = json.load(f)
        for entry in manifest.get("entries", []):
            if entry.get("type") == "reg" and entry.get("sha256"):
                copy_blob(entry["sha256"].removeprefix("sha256:"))
    copied_pkgs += 1

print(f"[build-demo] Pre-cached {copied_pkgs} desktop-sway package(s) and {copied_blobs} new blob(s)")
PY

        ESP_SIZE_MB=128
        IMG_PREFIX="bomtree-os-desktop"
        MANIFEST_PKGS=("${SYSTEMD_OS_PKGS[@]}" "bomtree#desktop-${DESKTOP_MODE}" "bomtree#greetd" "${DESKTOP_EXTRA_PKGS[@]}" "bomtree#desktop-sway" "${SHOWCASE_PKGS[@]}")
    else
        ESP_SIZE_MB=128
        IMG_PREFIX="bomtree-os-systemd"
        MANIFEST_PKGS=("${SYSTEMD_OS_PKGS[@]}" "${SHOWCASE_PKGS[@]}")
    fi
fi

# Verify both generations and loader.conf timeout.
test -f "${ESP_STAGE}/loader/entries/bomtree-gen-1.conf"
test -f "${ESP_STAGE}/loader/entries/bomtree-gen-2.conf"
grep -q "^default bomtree-gen-2\.conf$" "${ESP_STAGE}/loader/loader.conf"
grep -q "^timeout ${BOOT_TIMEOUT}$" "${ESP_STAGE}/loader/loader.conf"

# 12. Build FAT32 ESP image.
ESP_IMG="${WORK}/esp.img"
truncate -s "${ESP_SIZE_MB}M" "$ESP_IMG"
mkfs.vfat -F 32 -n BOMTREE_ESP "$ESP_IMG" >/dev/null
mmd -i "$ESP_IMG" ::/loader ::/loader/entries ::/bomtree ::/EFI ::/EFI/BOOT
mcopy -i "$ESP_IMG" "${ESP_STAGE}/loader/loader.conf" ::/loader/loader.conf
for entry in "${ESP_STAGE}"/loader/entries/*.conf; do
    [ -f "$entry" ] || continue
    mcopy -i "$ESP_IMG" "$entry" "::/loader/entries/$(basename "$entry")"
done
for gdir in "${ESP_STAGE}"/bomtree/gen-*; do
    [ -d "$gdir" ] || continue
    gname="$(basename "$gdir")"
    mmd -i "$ESP_IMG" "::/bomtree/${gname}"
    for f in "$gdir"/*; do
        [ -f "$f" ] || continue
        mcopy -i "$ESP_IMG" "$f" "::/bomtree/${gname}/$(basename "$f")"
    done
done
mcopy -i "$ESP_IMG" "$SDBOOT_EFI" "::/EFI/BOOT/${EFI_DST_NAME}"

# 13. Build ext4 rootfs (BOMTREE_ROOT) with root:root ownership via unshare -r when available.
ROOT_SIZE_MB=$((SIZE_MB - ESP_SIZE_MB - 4))
if [ "$ROOT_SIZE_MB" -lt 256 ]; then
    ROOT_SIZE_MB=256
fi
ROOT_IMG="${WORK}/root.img"
truncate -s "${ROOT_SIZE_MB}M" "$ROOT_IMG"
echo "[build-demo] Creating ext4 rootfs (${ROOT_SIZE_MB} MiB) with ${MKFS_EXT4}..."
if command -v unshare >/dev/null 2>&1 && unshare -r true 2>/dev/null; then
    unshare -r "$MKFS_EXT4" -q -L BOMTREE_ROOT -E root_owner=0:0 -d "$ROOTFS" "$ROOT_IMG"
else
    "$MKFS_EXT4" -q -L BOMTREE_ROOT -E root_owner=0:0 -d "$ROOTFS" "$ROOT_IMG"
fi

# 14. Assemble GPT raw disk image and convert to compressed qcow2.
RAW_IMG="${WORK}/bomtree-demo-raw.img"
TOTAL_MB=$((1 + ESP_SIZE_MB + ROOT_SIZE_MB + 2))
VIRTUAL_BYTES=$((TOTAL_MB * 1024 * 1024))
truncate -s "${TOTAL_MB}M" "$RAW_IMG"
sfdisk --quiet "$RAW_IMG" <<EOF
label: gpt
start=2048, size=$((ESP_SIZE_MB * 2048)), type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="BOMTREE_ESP"
start=$(((1 + ESP_SIZE_MB) * 2048)), size=$((ROOT_SIZE_MB * 2048)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="BOMTREE_ROOT"
EOF
dd if="$ESP_IMG" of="$RAW_IMG" bs=1M seek=1 conv=notrunc status=none
dd if="$ROOT_IMG" of="$RAW_IMG" bs=1M seek=$((1 + ESP_SIZE_MB)) conv=notrunc status=none

TMP_QCOW2="${WORK}/bomtree-os.qcow2"
echo "[build-demo] Converting to compressed qcow2..."
qemu-img convert -f raw -O qcow2 -c "$RAW_IMG" "$TMP_QCOW2"

FULL_SHA="$(sha256sum "$TMP_QCOW2" | awk '{print $1}')"
SHA8="${FULL_SHA:0:8}"
FINAL_NAME="${IMG_PREFIX}-${VERSION}-${SHA8}.qcow2"
FINAL_PATH="${OUT_DIR}/${FINAL_NAME}"
mv "$TMP_QCOW2" "$FINAL_PATH"
FINAL_BYTES="$(stat -c '%s' "$FINAL_PATH")"

(cd "$OUT_DIR" && sha256sum "$FINAL_NAME" > SHA256SUMS)

python3 - "$OUT_DIR/manifest.json" "$FINAL_NAME" "$VERSION" "$INIT_MODE" "$DESKTOP_MODE" "$TARGET_ARCH" "$FULL_SHA" "$FINAL_BYTES" "$VIRTUAL_BYTES" "$BOMTREE_SHA" "$BOOT_TIMEOUT" "${MANIFEST_PKGS[@]}" <<'PY'
import datetime, json, sys

out_path, fname, ver, init_mode, desktop_mode, arch, sha256, size_bytes, virtual_bytes, repo_sha, boot_timeout = sys.argv[1:12]
pkgs = list(dict.fromkeys(sys.argv[12:]))
manifest = {
    "filename": fname,
    "version": ver,
    "init": init_mode,
    "arch": arch,
    "sha256": sha256,
    "size_bytes": int(size_bytes),
    "virtual_bytes": int(virtual_bytes),
    "bomtree_repo_sha": repo_sha,
    "boot_timeout_seconds": int(boot_timeout),
    "generations": 2,
    "default_generation": 2,
    "packages": pkgs,
    "built_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
if desktop_mode != "none":
    manifest["desktop"] = desktop_mode
with open(out_path, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY

echo "[build-demo] Done (init=${INIT_MODE}, arch=${TARGET_ARCH})!"
ls -lh "$FINAL_PATH" "${OUT_DIR}/SHA256SUMS" "${OUT_DIR}/manifest.json"
