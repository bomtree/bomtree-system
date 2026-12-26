#!/bin/sh
# Bomtree uninstaller for daemon and rootless installs.
set -eu

MODE=""
PURGE_STORE=0
PREFIX="/usr/local"
BIN_DIR="${XDG_BIN_HOME:-${HOME}/.local/bin}"
STORE_DIR=""
RUN_DIR="/run/bomtree"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --daemon) MODE="daemon"; shift ;;
    --user) MODE="user"; shift ;;
    --purge-store) PURGE_STORE=1; shift ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --store) STORE_DIR="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: uninstall.sh [--daemon | --user] [--purge-store] [--prefix DIR] [--bin-dir DIR] [--store DIR]"
      exit 0
      ;;
    *)
      echo "uninstall: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$MODE" ]; then
  if [ -e "${PREFIX}/bin/bomtreed" ] && [ "$(id -u)" -eq 0 ]; then
    MODE="daemon"
  else
    MODE="user"
  fi
fi

if [ "$MODE" = "daemon" ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "uninstall: --daemon requires root" >&2
    exit 1
  fi
  if [ -z "$STORE_DIR" ]; then
    STORE_DIR="/bomtree"
  fi
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now bomtree-gc.timer bomtreed.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/bomtreed.service /etc/systemd/system/bomtree-gc.service /etc/systemd/system/bomtree-gc.timer
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if [ -f /etc/apparmor.d/bomtree ]; then
    if command -v apparmor_parser >/dev/null 2>&1; then
      apparmor_parser -R /etc/apparmor.d/bomtree >/dev/null 2>&1 || true
    fi
    rm -f /etc/apparmor.d/bomtree
  fi
  rm -f "${PREFIX}/bin/bomtree" "${PREFIX}/bin/bomtreed" "${RUN_DIR}/bomtreed.sock"
  if [ "$PURGE_STORE" -eq 1 ]; then
    rm -rf "$STORE_DIR" "$RUN_DIR"
    echo "Removed daemon binaries, units, and purged ${STORE_DIR}."
  else
    echo "Removed daemon binaries and units (kept ${STORE_DIR}; pass --purge-store to delete)."
  fi
else
  if [ -z "$STORE_DIR" ]; then
    STORE_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/bomtree"
  fi
  rm -f "${BIN_DIR}/bomtree"
  if [ "$PURGE_STORE" -eq 1 ]; then
    rm -rf "$STORE_DIR"
    echo "Removed rootless binary and purged ${STORE_DIR}."
  else
    echo "Removed rootless binary (kept ${STORE_DIR}; pass --purge-store to delete)."
  fi
fi
