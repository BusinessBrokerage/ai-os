"""Multi-profile OS repository layering engine and deterministic Containerfile compiler."""

from __future__ import annotations

import json
import pathlib
import re
import time
from dataclasses import asdict, dataclass
from typing import Any

_SAFE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_INCOMPATIBLE_KERNEL_TOKENS = ("cache_ext", "gpu_ext")


@dataclass
class LayerSpec:
    id: str
    name: str
    category: str
    repo_url: str
    ref: str
    enabled: bool = True
    build_cmd: str = ""
    compatibility_notes: str = ""
    risk_level: str = "production"  # production | lab_warning
    upstream_repo: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LayerSpec:
        repo_url = str(data.get("repo_url", "")).strip()
        upstream = str(data.get("upstream_repo", "")).strip()
        if not upstream and "github.com/" in repo_url:
            tail = repo_url.split("github.com/", 1)[1].rstrip("/")
            if tail.endswith(".git"):
                tail = tail[:-4]
            parts = tail.split("/")
            if len(parts) >= 2:
                upstream = f"{parts[0]}/{parts[1]}"
        return cls(
            id=str(data["id"]).strip(),
            name=str(data.get("name", data["id"])).strip(),
            category=str(data.get("category", "custom_repo")).strip(),
            repo_url=repo_url,
            ref=str(data.get("ref", "main")).strip() or "main",
            enabled=bool(data.get("enabled", True)),
            build_cmd=str(data.get("build_cmd", "")).strip(),
            compatibility_notes=str(data.get("compatibility_notes", "")).strip(),
            risk_level=str(data.get("risk_level", "production")).strip(),
            upstream_repo=upstream,
        )


def validate_profile_name(name: str) -> str:
    clean = name.strip().lower()
    if not _SAFE_NAME_RE.match(clean):
        raise ValueError(
            f"invalid profile name {name!r}: use lowercase letters, digits, '-' or '_' (max 48)"
        )
    return clean


def validate_layers(layers: list[LayerSpec]) -> list[dict[str, str]]:
    """Checks enabled layers for missing mandatory base/engine layers and kernel-fork conflicts."""
    findings: list[dict[str, str]] = []
    enabled = [l for l in layers if l.enabled]
    categories = {l.category for l in enabled}

    if "base_os" not in categories:
        findings.append(
            {
                "severity": "error",
                "layer_id": "base_os",
                "message": "No base_os layer enabled. Enable an immutable bootc base (e.g. base-bazzite).",
            }
        )
    if "engine" not in categories:
        findings.append(
            {
                "severity": "error",
                "layer_id": "engine",
                "message": "No engine layer enabled. Enable engine-ai-osd to build core control plane.",
            }
        )

    for layer in enabled:
        haystack = f"{layer.id} {layer.name} {layer.repo_url}".lower()
        if layer.risk_level == "lab_warning" or any(
            tok in haystack for tok in _INCOMPATIBLE_KERNEL_TOKENS
        ):
            findings.append(
                {
                    "severity": "warning",
                    "layer_id": layer.id,
                    "message": (
                        f"Layer '{layer.id}' uses an out-of-tree kernel/driver fork. "
                        "Keep disabled on v2.4 production track to preserve atomic bootc updates."
                    ),
                }
            )
    return findings


def render_containerfile(
    profile_name: str,
    layers: list[LayerSpec],
    vram_mb: int = 6144,
) -> str:
    """Deterministically renders a cache-ordered multi-stage bootc Containerfile (0 AI tokens)."""
    enabled = [l for l in layers if l.enabled]
    by_id = {l.id: l for l in enabled}
    llama_layer = by_id.get("inference-llamacpp")
    llama_ref = llama_layer.ref if llama_layer else "1d113fe07aaf9ab8cd2348b386df10c6df711374"
    cuda_arch = "86" if vram_mb <= 6144 else "86;89"

    packages = ["python3", "jq", "curl"]
    if any(l.id == "hud-hyprland" for l in enabled):
        packages.extend(["grim", "slurp", "wl-clipboard"])
    if any(l.id == "kernel-sched-ext" for l in enabled):
        packages.append("scx-scheds")
    if any(l.id == "base-bazzite" for l in enabled):
        packages.append("gamemode")
    # Deduplicate preserving order
    pkg_list = list(dict.fromkeys(packages))

    lines = [
        f"# AI-OS Studio Generated Containerfile — Profile: {profile_name}",
        "# Generated deterministically at 0 AI tokens by tools/ai_forge/layers.py",
        "",
        "# --- Stage 1: Pure-Rust AI-OS core engine ---",
        "FROM docker.io/library/rust:1.85-bookworm AS rust-builder",
        "WORKDIR /src",
        "COPY Cargo.toml Cargo.lock ./",
        "COPY crates ./crates",
        "RUN cargo build --release --workspace --locked --features ai-osd/linux-baremetal && \\",
        "    strip target/release/ai-osd target/release/ai-osd-pilot target/release/ai-hw-probe target/release/ai-ctl",
        "",
    ]

    if llama_layer:
        lines.extend(
            [
                "# --- Stage 2: Pinned llama.cpp bare-metal inference ---",
                "FROM docker.io/nvidia/cuda:12.8.0-devel-ubuntu24.04 AS llama-builder",
                f"ARG LLAMA_CPP_REF={llama_ref}",
                "RUN apt-get update && apt-get install -y --no-install-recommends git cmake ninja-build curl ca-certificates && rm -rf /var/lib/apt/lists/*",
                'RUN (git clone --depth 1 --branch "${LLAMA_CPP_REF}" https://github.com/ggml-org/llama.cpp.git /llama.cpp || \\',
                "     (git init /llama.cpp && git -C /llama.cpp remote add origin https://github.com/ggml-org/llama.cpp.git && \\",
                '      git -C /llama.cpp fetch --depth 1 origin "${LLAMA_CPP_REF}" && git -C /llama.cpp checkout FETCH_HEAD)) && \\',
                "    rm -rf /llama.cpp/.git && \\",
                "    cmake -S /llama.cpp -B /llama.cpp/build -G Ninja \\",
                "      -DCMAKE_BUILD_TYPE=Release \\",
                "      -DGGML_NATIVE=OFF \\",
                "      -DGGML_CUDA=ON \\",
                f'      -DCMAKE_CUDA_ARCHITECTURES="{cuda_arch}" \\',
                "      -DCMAKE_CUDA_RUNTIME_LIBRARY=Static \\",
                "      -DGGML_STATIC=ON \\",
                "      -DGGML_CUDA_NCCL=OFF \\",
                "      -DGGML_AVX512=ON \\",
                "      -DGGML_AVX512_VNNI=ON \\",
                "      -DGGML_FLASH_ATTN=ON \\",
                "      -DBUILD_SHARED_LIBS=OFF && \\",
                '    cmake --build /llama.cpp/build --target llama-server llama-bench -j"$(nproc)" && \\',
                "    strip /llama.cpp/build/bin/llama-server /llama.cpp/build/bin/llama-bench",
                "",
            ]
        )

    lines.extend(
        [
            "# --- Stage 3: Immutable bootc OS image (slowest layers first for cache hits) ---",
            "FROM ghcr.io/ublue-os/bazzite-nvidia-open:stable",
            "",
            "RUN dnf5 install -y --skip-unavailable \\",
        ]
    )
    for idx, pkg in enumerate(pkg_list):
        suffix = " && \\" if idx < len(pkg_list) - 1 else " \\"
        if idx == len(pkg_list) - 1:
            lines.append(f"      {pkg} && \\")
        else:
            lines.append(f"      {pkg}{suffix[:-4]} \\")
    lines.append("    dnf5 install -y greenboot qt6-qtshadertools && \\")
    lines.append("    dnf5 clean all && \\")
    lines.append("    rm -rf /var/cache/libdnf5 /tmp/*")
    lines.append("")

    lines.extend(
        [
            "COPY --from=rust-builder /src/target/release/ai-osd /usr/bin/ai-osd",
            "COPY --from=rust-builder /src/target/release/ai-osd-pilot /usr/bin/ai-osd-pilot",
            "COPY --from=rust-builder /src/target/release/ai-hw-probe /usr/bin/ai-hw-probe",
            "COPY --from=rust-builder /src/target/release/ai-ctl /usr/bin/ai-ctl",
        ]
    )
    if llama_layer:
        lines.extend(
            [
                "COPY --from=llama-builder /llama.cpp/build/bin/llama-server /usr/bin/llama-server",
                "COPY --from=llama-builder /llama.cpp/build/bin/llama-bench /usr/bin/llama-bench",
                "RUN set -eu; for bin in llama-server llama-bench; do ldd /usr/bin/$bin > /tmp/ai-os-llama-ldd; cat /tmp/ai-os-llama-ldd; if grep -Eq 'not found|libnccl' /tmp/ai-os-llama-ldd; then exit 1; fi; done; /usr/bin/llama-server --version",
            ]
        )

    lines.extend(
        [
            "",
            "# Enabled layered repos recorded in layers.lock.json:",
        ]
    )
    for layer in enabled:
        if layer.repo_url:
            lines.append(f"#   - {layer.id}: {layer.repo_url} @ {layer.ref}")
        else:
            lines.append(f"#   - {layer.id}: (local workspace) @ {layer.ref}")

    lines.extend(
        [
            "",
            "COPY os/bootc/20-ai-os-kargs.toml /usr/lib/bootc/kargs.d/20-ai-os.toml",
            "COPY os/systemd/*.slice os/systemd/*.service os/systemd/*.timer /usr/lib/systemd/system/",
            "COPY os/systemd/99-ai-os-zram.conf /usr/lib/systemd/zram-generator.conf.d/99-ai-os-zram.conf",
            "COPY os/sysctl/99-ai-os-vm.conf /usr/lib/sysctl.d/99-ai-os-vm.conf",
            "COPY os/udev/99-ai-os-hardware.rules /usr/lib/udev/rules.d/99-ai-os-hardware.rules",
            "COPY os/nftables/ai-os-airgap.nft /etc/nftables/ai-os-airgap.nft",
            "COPY os/scripts/gaming-vram-yield.sh /usr/bin/ai-os-gaming-yield",
            "COPY os/scripts/fetch_models.sh /usr/bin/ai-os-fetch-models",
            "COPY os/scripts/ai-os-checkpoint.sh /usr/bin/ai-os-checkpoint",
            "COPY os/scripts/ai-os-thermal-guard.sh /usr/bin/ai-os-thermal-guard",
            "COPY os/scripts/ai-os-boot-verify.sh /usr/bin/ai-os-boot-verify",
            "COPY os/scripts/ai-os-ebpf-check.sh /usr/bin/ai-os-ebpf-check",
            "COPY os/scripts/ai-os-lora-swap.sh /usr/bin/ai-os-lora-swap",
            "COPY os/scripts/ai-os-kv-slot.sh /usr/bin/ai-os-kv-slot",
            "COPY os/scripts/ai-os-voice-ctl.sh /usr/bin/ai-os-voice-ctl",
            "COPY os/scripts/ai-os-zram-check.sh /usr/bin/ai-os-zram-check",
            "COPY os/scripts/ai-os-gpu-yield-test.sh /usr/bin/ai-os-gpu-yield-test",
            "COPY os/scripts/ai-os-first-boot-check.sh /usr/bin/ai-os-first-boot-check",
            "COPY os/greenboot/20-ai-os-health.sh /usr/lib/greenboot/check/required.d/20-ai-os-health.sh",
            "COPY os/prompts/boot-system-prompt.txt /usr/share/ai-os/boot-system-prompt.txt",
            "COPY os/presets/goals.schema.json /usr/share/ai-os/goals.schema.json",
            "RUN chmod 0755 /usr/lib/greenboot/check/required.d/20-ai-os-health.sh && install -d /etc/greenboot/check/required.d && ln -sfn /usr/lib/greenboot/check/required.d/20-ai-os-health.sh /etc/greenboot/check/required.d/20-ai-os-health.sh",
            "COPY hud/ai-os-status.sh /usr/bin/ai-os-status",
            "COPY hud/ai-os-taint-badge.sh /usr/bin/ai-os-taint-badge",
            "COPY hud/ai-os-ghostpill.py /usr/bin/ai-os-ghostpill",
            "COPY hud/ai-os-ghostpill-action.sh /usr/bin/ai-os-ghostpill-action",
            "COPY hud/MorphogenicShell.qml /usr/share/ai-os/hud/MorphogenicShell.qml",
            "COPY hud/shaders/morphogenic_membrane.frag /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag",
            "COPY benchmarks/models.manifest.json /usr/share/ai-os/models.manifest.json",
            "COPY os/presets/cpu-cocktails.json /usr/share/ai-os/cpu-cocktails.json",
            "COPY os/lora/adapters.manifest.json /usr/share/ai-os/lora-adapters.manifest.json",
            "COPY hud/hyprland-ai-os.conf /etc/skel/.config/hypr/ai-os.conf",
            "COPY os/pipewire/ai-os-voice-duck.conf /etc/skel/.config/pipewire/pipewire.conf.d/90-ai-os-voice-duck.conf",
            "COPY os/scripts/ai-os-bake-shader.sh /usr/bin/ai-os-bake-shader",
            "RUN bash /usr/bin/ai-os-bake-shader /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag.qsb",
            "RUN chmod 0755 /usr/bin/ai-os-gaming-yield /usr/bin/ai-os-fetch-models /usr/bin/ai-os-checkpoint /usr/bin/ai-os-thermal-guard /usr/bin/ai-os-boot-verify /usr/bin/ai-os-status /usr/bin/ai-os-ebpf-check /usr/bin/ai-os-taint-badge /usr/bin/ai-os-ghostpill /usr/bin/ai-os-ghostpill-action /usr/bin/ai-os-lora-swap /usr/bin/ai-os-kv-slot /usr/bin/ai-os-voice-ctl /usr/bin/ai-os-zram-check /usr/bin/ai-os-gpu-yield-test /usr/bin/ai-os-first-boot-check",
            "",
            "# Mutable state directories on bootc (NEVER /opt/ai-os/)",
            'RUN printf "d /var/lib/ai-os 0755 root root -\\nd /var/lib/ai-os/models 0755 root root -\\nh /var/lib/ai-os/models - - - - +C\\nd /var/lib/ai-os/loras 0755 root root -\\nd /var/lib/ai-os/skills 0755 root root -\\nd /var/lib/ai-os/skills/candidates 0750 root root -\\nd /var/lib/ai-os/memory 0700 root root -\\nd /var/lib/ai-os/kv-cache 0755 root root -\\nd /var/lib/ai-os/snapshots 0750 root root -\\n" \\',
            "    > /usr/lib/tmpfiles.d/ai-os.conf",
            "",
            "RUN systemctl enable greenboot-healthcheck.service ai-os-airgap.service ai-hw-probe.service ai-osd.service ai-cpu-router.service ai-gpu-router.service ai-os-thermal-guard.timer",
            "",
            "# Validate bootc filesystem and container structure at build time",
            "RUN /usr/lib/greenboot/check/required.d/20-ai-os-health.sh --dry-run | jq -e '.ok == true and .dry_run == true'",
            "RUN bootc container lint",
            "",
        ]
    )
    return "\n".join(lines)


def render_lockfile(profile_name: str, layers: list[LayerSpec]) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "profile": profile_name,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "enabled_count": sum(1 for l in layers if l.enabled),
        "warnings": validate_layers(layers),
        "layers": [l.to_dict() for l in layers],
    }


class ProfileManager:
    def __init__(self, repo_root: pathlib.Path) -> None:
        self.repo_root = repo_root.resolve()
        self.projects_dir = self.repo_root / "projects"

    def _manifest_path(self, profile: str) -> pathlib.Path:
        clean = validate_profile_name(profile)
        return self.projects_dir / clean / "layers.manifest.json"

    def list_profiles(self) -> list[str]:
        if not self.projects_dir.exists():
            return ["default"]
        names = [
            p.name
            for p in sorted(self.projects_dir.iterdir())
            if p.is_dir() and (p / "layers.manifest.json").exists()
        ]
        return names or ["default"]

    def create_profile(self, name: str, base_profile: str = "default") -> pathlib.Path:
        clean = validate_profile_name(name)
        target_dir = self.projects_dir / clean
        if target_dir.exists():
            raise ValueError(f"profile already exists: {clean}")
        base_layers = self.load_layers(base_profile)
        self.save_layers(clean, base_layers)
        return target_dir

    def load_layers(self, profile: str = "default") -> list[LayerSpec]:
        path = self._manifest_path(profile)
        if not path.exists():
            raise KeyError(f"profile manifest not found: {profile}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        return [LayerSpec.from_dict(item) for item in raw.get("layers", [])]

    def save_layers(self, profile: str, layers: list[LayerSpec]) -> None:
        clean = validate_profile_name(profile)
        path = self._manifest_path(clean)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": "1.0",
            "profile": clean,
            "layers": [l.to_dict() for l in layers],
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)

    def toggle_layer(self, profile: str, layer_id: str, enabled: bool) -> list[LayerSpec]:
        layers = self.load_layers(profile)
        found = False
        for layer in layers:
            if layer.id == layer_id:
                layer.enabled = bool(enabled)
                found = True
                break
        if not found:
            raise KeyError(f"layer not found: {layer_id}")
        self.save_layers(profile, layers)
        return layers

    def update_ref(self, profile: str, layer_id: str, new_ref: str) -> list[LayerSpec]:
        clean_ref = new_ref.strip()
        if not clean_ref or any(c in clean_ref for c in (" ", ";", "&", "|", "\n")):
            raise ValueError(f"unsafe git ref: {new_ref!r}")
        if layer_id == "inference-llamacpp" and not re.fullmatch(r"[0-9a-f]{40}", clean_ref):
            raise ValueError("llama.cpp must use a reviewed immutable 40-character commit SHA; tag updates require candidate validation")
        layers = self.load_layers(profile)
        for layer in layers:
            if layer.id == layer_id:
                layer.ref = clean_ref
                self.save_layers(profile, layers)
                return layers
        raise KeyError(f"layer not found: {layer_id}")

    def add_layer(self, profile: str, spec: LayerSpec) -> list[LayerSpec]:
        validate_profile_name(spec.id)
        layers = self.load_layers(profile)
        if any(l.id == spec.id for l in layers):
            raise ValueError(f"duplicate layer id: {spec.id}")
        layers.append(spec)
        self.save_layers(profile, layers)
        return layers
