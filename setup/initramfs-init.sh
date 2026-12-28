#!/bin/sh
# Bomtree Linux early-boot initramfs init
# Mounts the root filesystem, resolves the active generation, mounts /usr read-only
# via composefs (EROFS + overlayfs over /bomtree/objects) or read-only bind fallback,
# and switch_roots into /sbin/init.

set -eu

export PATH=/bin:/sbin:/usr/bin:/usr/sbin

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /run /sysroot
mount -t tmpfs -o mode=0755 tmpfs /run 2>/dev/null || true
mkdir -p /run/bomtree /run/bomtree/cfs /run/bomtree/ovl-work

echo "[bomtree-initrd] Loading kernel modules..."
if [ -d /lib/modules ]; then
    for mod in \
        virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk \
        crc16 mbcache jbd2 ext4 \
        loop crc32c_generic libcrc32c lz4_decompress erofs overlay; do
        if [ -f "/lib/modules/${mod}.ko" ]; then
            insmod "/lib/modules/${mod}.ko" 2>/dev/null || true
        fi
    done
fi

fail_boot() {
    msg="$1"
    echo "[bomtree-initrd] ERROR: ${msg}"
    if grep -q 'bomtree.smoke=1' /proc/cmdline 2>/dev/null; then
        echo "BOMTREE_SMOKE_FAIL: ${msg}"
        poweroff -f
    fi
    exec /bin/sh
}

ROOT_ARG=""
GEN_OVERRIDE=""
CFS_OVERRIDE=""
if [ -r /proc/cmdline ]; then
    for token in $(cat /proc/cmdline); do
        case "$token" in
            root=*) ROOT_ARG="${token#root=}" ;;
            bomtree.generation=*) GEN_OVERRIDE="${token#bomtree.generation=}" ;;
            bomtree.cfs=*) CFS_OVERRIDE="${token#bomtree.cfs=}" ;;
        esac
    done
fi

resolve_root_dev() {
    case "$ROOT_ARG" in
        LABEL=*|UUID=*)
            dev="$(findfs "$ROOT_ARG" 2>/dev/null || true)"
            if [ -n "$dev" ] && [ -b "$dev" ]; then
                echo "$dev"
                return 0
            fi
            ;;
        /dev/*)
            [ -b "$ROOT_ARG" ] && echo "$ROOT_ARG" && return 0 || true
            ;;
    esac
    for cand in /dev/vda2 /dev/vda /dev/sda2 /dev/sda; do
        if [ -b "$cand" ]; then
            echo "$cand"
            return 0
        fi
    done
}

ROOT_DEV=""
i=0
while [ "$i" -lt 40 ]; do
    ROOT_DEV="$(resolve_root_dev || true)"
    if [ -n "$ROOT_DEV" ] && [ -b "$ROOT_DEV" ]; then
        break
    fi
    sleep 0.25
    i=$((i + 1))
done

if [ -z "$ROOT_DEV" ] || [ ! -b "$ROOT_DEV" ]; then
    fail_boot "root device not found (root=${ROOT_ARG})"
fi

echo "[bomtree-initrd] Mounting root filesystem ${ROOT_DEV} (rw for mutable /etc and /var)..."
mount -t ext4 -o rw "$ROOT_DEV" /sysroot || mount -o rw "$ROOT_DEV" /sysroot

if [ -z "$GEN_OVERRIDE" ] && [ -L /sysroot/bomtree/generations/current ]; then
    GEN_ID="$(basename "$(readlink /sysroot/bomtree/generations/current)")"
else
    GEN_ID="${GEN_OVERRIDE:-1}"
fi

CLOSURE_HEX="$CFS_OVERRIDE"
GEN_JSON="/sysroot/bomtree/generations/${GEN_ID}/generation.json"
if [ -z "$CLOSURE_HEX" ] && [ -r "$GEN_JSON" ]; then
    CLOSURE_HEX="$(sed -n 's/.*"closure_hash"[[:space:]]*:[[:space:]]*"sha256:\([0-9a-f]*\)".*/\1/p' "$GEN_JSON" | head -n 1)"
fi
CLOSURE_HEX="${CLOSURE_HEX#sha256:}"

CFS_IMG="/sysroot/bomtree/env/${CLOSURE_HEX}.cfs"
DIR_FALLBACK="/sysroot/bomtree/env/${CLOSURE_HEX}.dir"
mkdir -p /sysroot/usr

echo "[bomtree-initrd] Generation=${GEN_ID} Closure=${CLOSURE_HEX}"
USR_MOUNTED=0

# Primary mode: composefs (EROFS metadata image stacked over /bomtree/objects).
if [ -f "$CFS_IMG" ] && grep -q '[[:space:]]erofs$' /proc/filesystems && grep -q '[[:space:]]overlay$' /proc/filesystems; then
    LOOP_DEV=""
    if mount -t erofs -o ro,loop "$CFS_IMG" /run/bomtree/cfs 2>/dev/null; then
        LOOP_OK=1
    else
        LOOP_DEV="$(losetup -f 2>/dev/null || true)"
        LOOP_OK=0
        if [ -n "$LOOP_DEV" ] && losetup -r "$LOOP_DEV" "$CFS_IMG" 2>/dev/null; then
            if mount -t erofs -o ro "$LOOP_DEV" /run/bomtree/cfs 2>/dev/null; then
                LOOP_OK=1
            fi
        fi
    fi

    if [ "$LOOP_OK" -eq 1 ]; then
        # Prefer Linux 6.6+ data-only lowerdir (::) so /bomtree/objects shards stay hidden from /usr.
        if mount -t overlay overlay \
            -o "ro,lowerdir=/run/bomtree/cfs::/sysroot/bomtree/objects,redirect_dir=on,metacopy=on" \
            /sysroot/usr 2>/dev/null; then
            if [ -x /sysroot/usr/sbin/init ] && head -c 4 /sysroot/usr/sbin/init >/dev/null 2>&1; then
                echo "composefs" > /run/bomtree/boot-mode
                USR_MOUNTED=1
            else
                umount /sysroot/usr 2>/dev/null || true
            fi
        fi
        if [ "$USR_MOUNTED" -eq 0 ] && mount -t overlay overlay \
            -o "ro,lowerdir=/run/bomtree/cfs:/sysroot/bomtree/objects,redirect_dir=on,metacopy=on" \
            /sysroot/usr 2>/dev/null; then
            if [ -x /sysroot/usr/sbin/init ] && head -c 4 /sysroot/usr/sbin/init >/dev/null 2>&1; then
                echo "composefs" > /run/bomtree/boot-mode
                USR_MOUNTED=1
            else
                umount /sysroot/usr 2>/dev/null || true
            fi
        fi
        if [ "$USR_MOUNTED" -eq 0 ]; then
            umount /run/bomtree/cfs 2>/dev/null || true
        fi
    fi
fi

# Fallback mode: read-only bind mount of materialized closure .dir tree.
if [ "$USR_MOUNTED" -eq 0 ] && [ -d "$DIR_FALLBACK" ]; then
    mount --bind "$DIR_FALLBACK" /sysroot/usr
    mount -o bind,remount,ro /sysroot/usr
    echo "ro-bind-fallback" > /run/bomtree/boot-mode
    USR_MOUNTED=1
fi

if [ "$USR_MOUNTED" -eq 0 ]; then
    fail_boot "failed to mount /usr for generation ${GEN_ID} (${CLOSURE_HEX})"
fi

echo "[bomtree-initrd] /usr mounted read-only via $(cat /run/bomtree/boot-mode)"
mount --move /dev /sysroot/dev 2>/dev/null || true
mount --move /run /sysroot/run 2>/dev/null || true
umount /proc 2>/dev/null || true
umount /sys 2>/dev/null || true

exec switch_root /sysroot /sbin/init
