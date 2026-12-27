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

# --- 1. Guard: already completed? ---
if [[ -f "$MARKER_FILE" ]]; then
    log "first boot already completed (marker exists)"
    exit 0
fi

# --- 2. Create mutable state directories with hardened permissions matching tmpfiles.d ---
create_dir() {
    local mode="$1"
    local dir="$2"
    if [[ ! -d "$dir" ]]; then
        if install -d -m "$mode" "$dir" 2>/dev/null || { mkdir -p "$dir" 2>/dev/null && chmod "$mode" "$dir" 2>/dev/null; }; then
            log "created $dir (mode $mode)"
        else
            log "warning: failed to create $dir (mode $mode)"
        fi
    fi
}

create_dir 0755 "$STATE_DIR"
create_dir 0755 "$MODELS_DIR"
create_dir 0755 "$LORAS_DIR"
create_dir 0755 "$SKILLS_DIR"
create_dir 0750 "$CANDIDATES_DIR"
create_dir 0700 "$MEMORY_DIR"
create_dir 0700 "$KV_CACHE_DIR"
create_dir 0750 "$SNAPSHOTS_DIR"
create_dir 0755 /var/lib/ai-os/projects
create_dir 0755 "$RUN_DIR"

# --- 3. Initialize hardware.json if absent (canonical ai-hw-probe schema fallback) ---
if [[ ! -f "$HARDWARE_JSON" ]]; then
    cat > "$HARDWARE_JSON" <<'EOF'
{
  "topology": "DISCRETE_VRAM",
  "total_ram_mb": 16384,
  "uma_carveout_mb": 0,
  "total_vram_mb": 6144,
  "vram_cap_mb": 5300,
  "ram_ceiling_mb": 13500,
  "physical_cores": 8,
  "cpu_router_cores": [1,2,3,4],
  "voice_cores": [5,6],
  "external_dgpu_display": false,
  "on_ac_power": true,
  "d3cold_eligible": false,
  "allow_30b_moe": false,
  "bar1_total_mb": null,
  "bar1_warning": false
}
EOF
    chmod 0644 "$HARDWARE_JSON"
    [[ -e "$RUN_DIR/gpu_router.enabled" ]] || : > "$RUN_DIR/gpu_router.enabled"
    [[ -e "$RUN_DIR/cpu_router.enabled" ]] || : > "$RUN_DIR/cpu_router.enabled"
    log "initialized $HARDWARE_JSON (canonical defaults; ai-hw-probe overrides on probe)"
fi

# --- 4. Initialize project registry if absent ---
if [[ ! -f "$PROJECT_REGISTRY" ]]; then
    create_dir 0755 /var/lib/ai-os/projects
    created_at="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
    printf '{\n  "version": 1,\n  "created_at": "%s",\n  "projects": [],\n  "source_of_truth": "/var/lib/ai-os/projects/registry.json"\n}\n' "$created_at" > "$PROJECT_REGISTRY"
    chmod 0644 "$PROJECT_REGISTRY"
    log "initialized $PROJECT_REGISTRY"
fi

# --- 5. Mark first boot complete ---
: > "$MARKER_FILE"
chmod 0644 "$MARKER_FILE"
log "first boot complete (marker written to $MARKER_FILE)"
exit 0
