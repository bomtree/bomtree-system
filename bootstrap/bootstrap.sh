#!/usr/bin/env sh
set -eu

# Bomtree Linux Stage 0 -> Stage 3 Self-Hosting Bootstrap Wrapper
# Usage:
#   ./bootstrap/bootstrap.sh [--arch x86_64|aarch64] [--stage 0..3] [--mini]
#                            [--store DIR] [--sign-key FILE] [--builder-id ID]
#                            [--key-id ID] [--json]

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
BOMTREE_BIN="${BOMTREE_BIN:-}"

if [ -z "$BOMTREE_BIN" ]; then
    if command -v bomtree >/dev/null 2>&1; then
        BOMTREE_BIN="$(command -v bomtree)"
    else
        TMP_BIN="$(mktemp -t bomtree-boot-XXXXXX)"
        trap 'rm -f "$TMP_BIN"' EXIT
        (cd "$REPO_ROOT" && go build -o "$TMP_BIN" ./cmd/bomtree)
        BOMTREE_BIN="$TMP_BIN"
    fi
fi

exec "$BOMTREE_BIN" bootstrap --stages-file "$SCRIPT_DIR/stages.star" "$@"
