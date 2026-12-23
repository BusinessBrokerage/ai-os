#!/usr/bin/env bash
# AI-OS v2.4 Deterministic Model Fetcher with SHA256 verification and atomic rename.
set -euo pipefail

MANIFEST="${1:-/usr/share/ai-os/models.manifest.json}"
MODELS_DIR="${AI_OS_MODELS_DIR:-/var/lib/ai-os/models}"
BASE_URL="${AI_OS_MODEL_MIRROR:-}"

if [[ ! -f "$MANIFEST" ]]; then
  echo "manifest not found: $MANIFEST" >&2
  exit 1
fi

mkdir -p "$MODELS_DIR"

echo "Checking models listed in $MANIFEST against $MODELS_DIR"
jq -r '.scenarios[] | [.id, .model_file, .sha256] | @tsv' "$MANIFEST" | while IFS=$'\t' read -r id file expected_sha; do
  target="${MODELS_DIR}/${file}"
  if [[ "$expected_sha" == "PENDING_STAGE0_PIN" ]]; then
    echo "[WARN] ${id}: ${file} SHA256 not yet pinned (complete Stage 0 benchmark first)."
    continue
  fi
  if [[ -f "$target" ]]; then
    actual_sha="$(sha256sum "$target" | awk '{print $1}')"
    if [[ "$actual_sha" == "$expected_sha" ]]; then
      echo "[OK] ${id}: ${file} verified"
      continue
    fi
    echo "[ERROR] ${id}: ${file} SHA256 mismatch (expected ${expected_sha}, got ${actual_sha})" >&2
    exit 1
  fi
  if [[ -z "$BASE_URL" ]]; then
    echo "[MISSING] ${id}: ${target} (set AI_OS_MODEL_MIRROR to download automatically)"
    continue
  fi
  tmp="${target}.part"
  curl -fL --retry 3 -o "$tmp" "${BASE_URL}/${file}"
  actual_sha="$(sha256sum "$tmp" | awk '{print $1}')"
  if [[ "$actual_sha" != "$expected_sha" ]]; then
    rm -f "$tmp"
    echo "[ERROR] ${id}: downloaded ${file} failed SHA256 verification" >&2
    exit 1
  fi
  mv -f "$tmp" "$target"
  echo "[DOWNLOADED] ${id}: ${file} verified"
done
