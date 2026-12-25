#!/usr/bin/env bash
# AI-OS v2.4 — Atomic Btrfs Copy-on-Write Checkpoint Helper (< 50 ms)
# Usage:
#   ai-os-checkpoint create <label> [--dry-run]
#   ai-os-checkpoint list [--dry-run]
#   ai-os-checkpoint rollback <snapshot-name> [--dry-run]
set -euo pipefail

SUBVOL="${AI_OS_STATE_DIR:-/var/lib/ai-os}"
SNAP_DIR="${AI_OS_SNAP_DIR:-/var/lib/.ai-os-snapshots}"
CMD="${1:-list}"
ARG="${2:-}"
DRY_RUN=0

for flag in "$@"; do
  if [[ "$flag" == "--dry-run" ]]; then
    DRY_RUN=1
  fi
done

sanitize_label() {
  local raw="$1"
  if [[ ! "$raw" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "[ERROR] Invalid checkpoint name: $raw" >&2
    exit 2
  fi
}

case "$CMD" in
  create)
    if [[ -z "$ARG" || "$ARG" == "--dry-run" ]]; then
      echo "usage: ai-os-checkpoint create <label> [--dry-run]" >&2
      exit 2
    fi
    sanitize_label "$ARG"
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    DEST="${SNAP_DIR}/${TS}-${ARG}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[DRY-RUN] btrfs subvolume snapshot -r ${SUBVOL} ${DEST}"
      exit 0
    fi
    sudo mkdir -p "$SNAP_DIR"
    sudo btrfs subvolume snapshot -r "$SUBVOL" "$DEST"
    echo "[OK] Created read-only Btrfs checkpoint: $DEST"
    ;;
  list)
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[DRY-RUN] ls -1 ${SNAP_DIR}"
      exit 0
    fi
    if [[ -d "$SNAP_DIR" ]]; then
      ls -1 "$SNAP_DIR"
    else
      echo "(no checkpoints yet)"
    fi
    ;;
  rollback)
    if [[ -z "$ARG" || "$ARG" == "--dry-run" ]]; then
      echo "usage: ai-os-checkpoint rollback <snapshot-name> [--dry-run]" >&2
      exit 2
    fi
    sanitize_label "$ARG"
    SRC="${SNAP_DIR}/${ARG}"
    BACKUP="${SNAP_DIR}/pre-rollback-$(date -u +%Y%m%dT%H%M%SZ)"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[DRY-RUN] mv ${SUBVOL} ${BACKUP} && btrfs subvolume snapshot ${SRC} ${SUBVOL}"
      exit 0
    fi
    if [[ ! -d "$SRC" ]]; then
      echo "[ERROR] Snapshot not found: $SRC" >&2
      exit 1
    fi
    sudo mv "$SUBVOL" "$BACKUP"
    sudo btrfs subvolume snapshot "$SRC" "$SUBVOL"
    echo "[OK] Rolled back ${SUBVOL} to ${ARG} (previous state preserved at ${BACKUP})"
    ;;
  *)
    echo "usage: ai-os-checkpoint {create <label>|list|rollback <snapshot-name>} [--dry-run]" >&2
    exit 2
    ;;
esac
