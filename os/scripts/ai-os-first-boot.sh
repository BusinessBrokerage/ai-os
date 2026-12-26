#!/usr/bin/env bash
# AI-OS v2.4 — First Boot Initialization
# Runs once on first boot after OSTree deployment.
# Writes only to mutable state (/var/lib/ai-os, /etc, /run) — never to /usr or /opt.
# Idempotent: safe to re-run; no-op if marker file exists.
set -euo pipefail

MARKER_FILE="/var/lib/ai-os/.first-boot-complete"
STATE_DIR="/var/lib/ai-os"
MODELS_DIR="/var/lib/ai-os/models"
LORAS_DIR="/var/lib/ai-os/loras"
SKILLS_DIR="/var/lib/ai-os/skills"
CANDIDATES_DIR="/var/lib/ai-os/skills/candidates"
MEMORY_DIR="/var/lib/ai-os/memory"
KV_CACHE_DIR="/var/lib/ai-os/kv-cache"
SNAPSHOTS_DIR="/var/lib/ai-os/snapshots"
RUN_DIR="/run/ai-os"
HARDWARE_JSON="/run/ai-os/hardware.json"
PROJECT_REGISTRY="/var/lib/ai-os/projects/registry.json"

log() {
    printf '[first-boot] %s\n' "$*" >&2
}

err() {
    printf '[first-boot][ERROR] %s\n' "$*" >&2
}

# --- 1. Guard: already completed? ---
if [[ -f "$MARKER_FILE" ]]; then
    log "first boot already completed (marker exists)"
    exit 0
fi

# --- 2. Create mutable state directories with correct permissions ---
for dir in \
    "$STATE_DIR" \
    "$MODELS_DIR" \
    "$LORAS_DIR" \
    "$SKILLS_DIR" \
    "$CANDIDATES_DIR" \
    "$MEMORY_DIR" \
    "$KV_CACHE_DIR" \
    "$SNAPSHOTS_DIR" \
    "$RUN_DIR" \
    /var/lib/ai-os/projects; do
    if [[ ! -d "$dir" ]]; then
        install -d -m 0755 "$dir" 2>/dev/null || mkdir -p "$dir" 2>/dev/null || true
        log "created $dir"
    fi
done

# --- 3. Initialize hardware.json if absent (honest: leaves values as defaults) ---
if [[ ! -f "$HARDWARE_JSON" ]]; then
    cat > "$HARDWARE_JSON" <<'EOF'
{
  "vram_cap_mb": 5300,
  "vram_cap_mb_external": 4800,
  "vram_cap_mb_internal": 5300,
  "total_ram_mb": 16384,
  "uma_cap_mb": 7372,
  "ram_ceiling_mb": 13500,
  "physical_cores": 8,
  "cpu_router_cores": [0, 1, 2, 3],
  "voice_cores": [4, 5],
  "external_dgpu_display": false,
  "on_ac_power": true,
  "d3cold_eligible": false,
  "allow_30b_moe": false,
  "nvidia_smi_total_mb": 6144,
  "nvidia_smi_used_mb": 0,
  "kernel_lsm": "lockdown,yama,integrity,selinux,bpf",
  "psi_enabled": true,
  "intel_pstate": "passive"
}
EOF
    chmod 0644 "$HARDWARE_JSON"
    log "initialized $HARDWARE_JSON (defaults; ai-hw-probe will override on next run)"
fi

# --- 4. Initialize project registry if absent ---
if [[ ! -f "$PROJECT_REGISTRY" ]]; then
    install -d -m 0755 /var/lib/ai-os/projects 2>/dev/null || mkdir -p /var/lib/ai-os/projects 2>/dev/null || true
    cat > "$PROJECT_REGISTRY" <<'EOF'
{
  "version": 1,
  "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)",
  "projects": [],
  "source_of_truth": "/var/lib/ai-os/projects/registry.json"
}
EOF
    chmod 0644 "$PROJECT_REGISTRY"
    log "initialized $PROJECT_REGISTRY"
fi

# --- 5. Mark first boot complete ---
: > "$MARKER_FILE"
chmod 0644 "$MARKER_FILE"
log "first boot complete (marker written to $MARKER_FILE)"
exit 0
