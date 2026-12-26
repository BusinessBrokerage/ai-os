"""Hardware-aware, resumable local-only GGUF model downloader & SHA256 verifier."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlparse


def default_models_dir(repo_root: pathlib.Path) -> pathlib.Path:
    if os.name == "nt":
        return repo_root / "models"
    return pathlib.Path("/var/lib/ai-os/models")


def classify_fit(
    scenario: dict[str, Any],
    vram_mb: int = 6144,
    ram_mb: int = 16384,
    external_monitor: bool = False,
) -> str:
    min_ram = int(scenario.get("min_host_ram_mb", 8192))
    # 16 GB laptops reserve ~200–500 MB for BIOS/iGPU (e.g. 16,021 MB usable).
    effective_min_ram = 15000 if min_ram == 16384 else min_ram
    if ram_mb < effective_min_ram:
        return "GATED_RAM"
    if str(scenario.get("device", "gpu")) == "cpu":
        return "FITS_CPU_ONLY"
    vram_cap = 4800 if (external_monitor and vram_mb <= 6144) else (5300 if vram_mb <= 6144 else max(0, vram_mb - 800))
    req_vram = int(
        scenario.get("max_vram_external_mb", 4800)
        if external_monitor
        else scenario.get("max_vram_internal_mb", 5300)
    )
    if req_vram <= vram_cap:
        return "FITS_EXTERNAL" if external_monitor else "FITS_INTERNAL"
    return "OVER_VRAM_CAP"


PENDING_SHA256 = "PENDING_STAGE0_PIN"


def is_pinned_sha256(value: object) -> bool:
    """Returns True only when the manifest carries a real 64-hex SHA256 pin."""
    text = str(value or "").strip()
    return len(text) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in text)


def _safe_filename(filename: str) -> str:
    clean = pathlib.Path(filename).name
    if not clean or clean in (".", "..") or clean != filename.strip():
        raise ValueError(f"unsafe model filename: {filename!r}")
    return clean


class ModelManager:
    def __init__(self, repo_root: pathlib.Path, models_dir: pathlib.Path | None = None) -> None:
        self.repo_root = repo_root.resolve()
        self.manifest_path = self.repo_root / "benchmarks" / "models.manifest.json"
        self.models_dir = (models_dir or default_models_dir(self.repo_root)).resolve()

    def _load_manifest(self) -> dict[str, Any]:
        if not self.manifest_path.exists():
            return {"scenarios": [], "auxiliary_models": []}
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def list_catalog(
        self,
        vram_mb: int = 6144,
        ram_mb: int = 16384,
        external_monitor: bool = False,
    ) -> list[dict[str, Any]]:
        manifest = self._load_manifest()
        items: list[dict[str, Any]] = []
        for s in manifest.get("scenarios", []):
            fname = str(s.get("model_file", ""))
            local_path = self.models_dir / fname if fname else None
            exists = bool(local_path and local_path.exists())
            raw_sha = str(s.get("sha256", PENDING_SHA256))
            items.append(
                {
                    "id": s.get("id", fname),
                    "name": s.get("name", fname),
                    "model_file": fname,
                    "device": s.get("device", "gpu"),
                    "min_host_ram_mb": int(s.get("min_host_ram_mb", 8192)),
                    "target_tok_s": float(s.get("target_tok_s", 0.0)),
                    "expected_sha256": raw_sha,
                    "sha256_pinned": is_pinned_sha256(raw_sha),
                    "fit": classify_fit(s, vram_mb=vram_mb, ram_mb=ram_mb, external_monitor=external_monitor),
                    "installed": exists,
                    "size_bytes": local_path.stat().st_size if (local_path and exists) else 0,
                    "models_dir": str(self.models_dir),
                }
            )
        for aux in manifest.get("auxiliary_models", []):
            fname = str(aux.get("model_file", ""))
            local_path = self.models_dir / fname if fname else None
            exists = bool(local_path and local_path.exists())
            raw_aux_sha = str(aux.get("sha256", PENDING_SHA256))
            items.append(
                {
                    "id": aux.get("id", fname),
                    "name": aux.get("id", fname),
                    "model_file": fname,
                    "device": aux.get("device", "cpu"),
                    "min_host_ram_mb": 8192,
                    "target_tok_s": 0.0,
                    "expected_sha256": raw_aux_sha,
                    "sha256_pinned": is_pinned_sha256(raw_aux_sha),
                    "fit": "FITS_CPU_ONLY",
                    "installed": exists,
                    "size_bytes": local_path.stat().st_size if (local_path and exists) else 0,
                    "models_dir": str(self.models_dir),
                }
            )
        return items

    def verify_local_file(self, filename: str, expected_sha256: str = "") -> dict[str, Any]:
        safe = _safe_filename(filename)
        path = self.models_dir / safe
        if not path.exists():
            return {"ok": False, "file": safe, "status": "MISSING", "sha256": ""}
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            while chunk := fh.read(1024 * 1024):
                digest.update(chunk)
        actual = digest.hexdigest()
        exp = expected_sha256.strip().lower()
        if not exp or exp == "pending_stage0_pin":
            return {"ok": True, "file": safe, "status": "UNPINNED", "sha256": actual}
        if actual == exp:
            return {"ok": True, "file": safe, "status": "VERIFIED", "sha256": actual}
        return {
            "ok": False,
            "file": safe,
            "status": "MISMATCH",
            "sha256": actual,
            "expected": exp,
        }

    def download_model(
        self,
        url: str,
        filename: str,
        expected_sha256: str = "",
        progress_cb: Callable[[int, int], None] | None = None,
        timeout_s: int = 60,
    ) -> dict[str, Any]:
        """Resumable HTTP download into `.part`, SHA256 verify, and atomic rename."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return {"ok": False, "error": f"unsupported URL scheme: {parsed.scheme!r}"}
        safe = _safe_filename(filename)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        target = self.models_dir / safe
        part = self.models_dir / f"{safe}.part"

        existing_bytes = part.stat().st_size if part.exists() else 0
        headers = {"User-Agent": "AI-OS-Studio/1.0"}
        if existing_bytes > 0:
            headers["Range"] = f"bytes={existing_bytes}-"

        is_loopback = (parsed.hostname or "").lower() in ("127.0.0.1", "localhost", "::1")
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if is_loopback
            else urllib.request.build_opener()
        )
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                status = resp.status
                mode = "ab" if (status == 206 and existing_bytes > 0) else "wb"
                written = existing_bytes if mode == "ab" else 0
                total_hdr = int(resp.headers.get("Content-Length", "0") or 0)
                total = written + total_hdr if total_hdr > 0 else 0
                with part.open(mode) as fh:
                    while chunk := resp.read(256 * 1024):
                        fh.write(chunk)
                        written += len(chunk)
                        if progress_cb:
                            progress_cb(written, total)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"ok": False, "error": str(exc), "partial_bytes": part.stat().st_size if part.exists() else 0}

        digest = hashlib.sha256()
        with part.open("rb") as fh:
            while chunk := fh.read(1024 * 1024):
                digest.update(chunk)
        actual = digest.hexdigest()
        exp = expected_sha256.strip().lower()
        if exp and exp != "pending_stage0_pin" and actual != exp:
            part.unlink(missing_ok=True)
            return {
                "ok": False,
                "status": "SHA256_MISMATCH",
                "error": f"expected {exp}, got {actual}",
            }

        part.replace(target)
        return {
            "ok": True,
            "status": "VERIFIED" if (exp and exp != "pending_stage0_pin") else "DOWNLOADED_UNPINNED",
            "file": safe,
            "path": str(target),
            "size_bytes": target.stat().st_size,
            "sha256": actual,
        }

    def recommend_upgrades(
        self,
        vram_mb: int = 6144,
        ram_mb: int = 16384,
        cpu_threads: int = 16,
        external_monitor: bool = False,
    ) -> list[dict[str, Any]]:
        """Returns hardware-fit GPU & CPU upgrade recommendations without auto-downloading weights."""
        manifest = self._load_manifest()
        sha_map: dict[str, str] = {}
        for item in manifest.get("scenarios", []) + manifest.get("auxiliary_models", []):
            mf = str(item.get("model_file", "")).strip()
            if mf:
                sha_map[mf] = str(item.get("sha256", "PENDING_STAGE0_PIN"))

        vram_cap = (
            4800
            if (external_monitor and vram_mb <= 6144)
            else (5300 if vram_mb <= 6144 else max(0, vram_mb - 800))
        )
        p_cores = max(1, min(4, cpu_threads // 2))
        specs: list[dict[str, Any]] = [
            {
                "id": "upgrade-gpu-daily-flow",
                "name": "Qwen3.5-4B (Q4_K_M)",
                "role": "daily_flow",
                "target_device": "gpu",
                "quantization": "Q4_K_M",
                "model_file": "Qwen3.5-4B-Q4_K_M.gguf",
                "sha256": "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4",
                "companion_file": None,
                "est_vram_mb": 4400,
                "est_ram_mb": 2800,
                "min_host_ram_mb": 16384,
                "expected_tok_s": "~95-108 tok/s",
                "hf_repo": "unsloth/Qwen3.5-4B-GGUF",
                "tagline": "Fast everyday coding & assistant brain tuned for 6 GB RTX 3060.",
                "best_for": "Daily coding, quick scripts, shell automation, fast chat",
                "capabilities": ["Fast Chat", "Daily Coding", "32K Context", "MTP Ready"],
            },
            {
                "id": "upgrade-gpu-external-architect",
                "name": "Qwen3.5-4B (Q8_0)",
                "role": "external_architect",
                "target_device": "gpu",
                "quantization": "Q8_0",
                "model_file": "Qwen3.5-4B-Q8_0.gguf",
                "sha256": "10cc391b403021dd11c614679d2fd92f611c3681d29e29651b717316965d61e1",
                "companion_file": None,
                "est_vram_mb": 4750,
                "est_ram_mb": 4300,
                "min_host_ram_mb": 16384,
                "expected_tok_s": "~75 tok/s",
                "hf_repo": "unsloth/Qwen3.5-4B-GGUF",
                "tagline": "Near-lossless 8-bit precision that still fits external-display 4.8 GB cap.",
                "best_for": "High-accuracy code edits on external HDMI/DP monitors",
                "capabilities": ["High Precision", "Ext. Display Safe", "Code Review"],
            },
            {
                "id": "upgrade-gpu-deep-architect",
                "name": "Qwen3.5-9B (UD-IQ3_XXS)",
                "role": "deep_architect",
                "target_device": "gpu",
                "quantization": "UD-IQ3_XXS",
                "model_file": "Qwen3.5-9B-UD-IQ3_XXS.gguf",
                "sha256": "40d0f32cd3030b04f0784139a589fb63e876cfbf8667d56311b79783c74fd149",
                "companion_file": None,
                "est_vram_mb": 4950,
                "est_ram_mb": 4200,
                "min_host_ram_mb": 16384,
                "expected_tok_s": "~45-49 tok/s",
                "hf_repo": "unsloth/Qwen3.5-9B-GGUF",
                "tagline": "Strongest single-GPU reasoning model inside the 5.3 GB internal cap.",
                "best_for": "Architecture design, complex debugging, multi-step planning",
                "capabilities": ["Deep Reasoning", "Architecture", "Code Review", "Internal Only"],
            },
            {
                "id": "upgrade-gpu-vision-copilot",
                "name": "Qwen3.5-4B Vision (Q4_K_M + mmproj F16)",
                "role": "vision_copilot",
                "target_device": "gpu",
                "quantization": "Q4_K_M+F16",
                "model_file": "Qwen3.5-4B-Q4_K_M.gguf",
                "sha256": "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4",
                "companion_file": "mmproj-F16.gguf",
                "est_vram_mb": 4550,
                "est_ram_mb": 4000,
                "min_host_ram_mb": 16384,
                "expected_tok_s": "~60-74 tok/s",
                "hf_repo": "unsloth/Qwen3.5-4B-GGUF",
                "tagline": "Reads screenshots, UI layouts, and diagrams locally alongside text.",
                "best_for": "Screen understanding, OCR, visual UI debugging",
                "capabilities": ["Screen Vision", "UI Grounding", "Multimodal"],
            },
            {
                "id": "upgrade-hybrid-moe-research",
                "name": "Qwen3-Coder-30B-A3B (UD-IQ3_XXS)",
                "role": "moe_research_gated",
                "target_device": "hybrid",
                "quantization": "UD-IQ3_XXS",
                "model_file": "Qwen3-Coder-30B-A3B-Instruct-UD-IQ3_XXS.gguf",
                "sha256": "d6b85d2b6633c55be3751848acc74fab40d28d93b27dabacd96ceabe10962057",
                "companion_file": None,
                "est_vram_mb": 4800,
                "est_ram_mb": 14500,
                "min_host_ram_mb": 24576,
                "expected_tok_s": "~19 tok/s",
                "hf_repo": "unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF",
                "tagline": "30B sparse coding specialist streamed across GPU + DDR4 (needs 24 GB+ RAM).",
                "best_for": "Heavy repo-wide coding & research after a RAM upgrade",
                "capabilities": ["30B Sparse MoE", "Heavy Research", "Needs 24 GB+ RAM"],
            },
            {
                "id": "upgrade-cpu-battery-fallback",
                "name": "LFM3-1.7B (Q4_K_M)",
                "role": "cpu_battery_fallback",
                "target_device": "cpu",
                "quantization": "Q4_K_M",
                "model_file": "LFM3-1.7B-Q4_K_M.gguf",
                "sha256": "3793e1e6e2266919d6e015287221b41100175a98eddaba92e111aed3b05c93c4",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 1480,
                "min_host_ram_mb": 8192,
                "expected_tok_s": "~25-30 tok/s",
                "hf_repo": "LiquidAI/LFM3-1.7B-GGUF",
                "tagline": "Ultra-light CPU assistant that runs while the RTX 3060 sleeps in D3cold.",
                "best_for": "Battery travel, gaming background helper, quick routing",
                "capabilities": ["0 MB GPU", "Battery Safe", "Fast Triage"],
            },
            {
                "id": "upgrade-cpu-watcher-scout",
                "name": "Qwen3.5-0.8B (Q8_0)",
                "role": "cpu_watcher_scout",
                "target_device": "cpu",
                "quantization": "Q8_0",
                "model_file": "Qwen3.5-0.8B-Q8_0.gguf",
                "sha256": "0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 1100,
                "min_host_ram_mb": 4096,
                "expected_tok_s": "~42 tok/s",
                "hf_repo": "unsloth/Qwen3.5-0.8B-GGUF",
                "tagline": "Always-on background scout for log watching and quick classification.",
                "best_for": "File watching, intent triage, short summaries",
                "capabilities": ["0 MB GPU", "Always-On Scout", "Low RAM"],
            },
            {
                "id": "upgrade-cpu-embed",
                "name": "nomic-embed-text-v1.5 (Q8_0)",
                "role": "cpu_embed",
                "target_device": "cpu",
                "quantization": "Q8_0",
                "model_file": "nomic-embed-text-v1.5.Q8_0.gguf",
                "sha256": "3e24342164b3d94991ba9692fdc0dd08e3fd7362e0aacc396a9a5c54a544c3b7",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 350,
                "min_host_ram_mb": 4096,
                "expected_tok_s": "embeddings",
                "hf_repo": "nomic-ai/nomic-embed-text-v1.5-GGUF",
                "tagline": "Powers instant local semantic search inside sqlite-vec + FTS5 memory.",
                "best_for": "Indexing files, notes, terminal history & hybrid recall",
                "capabilities": ["Semantic Search", "Local Memory", "0 MB GPU"],
            },
            {
                "id": "upgrade-gpu-qwen3-8b-iq4xs",
                "name": "Qwen3-8B (IQ4_XS)",
                "role": "gpu_coding_architect",
                "target_device": "gpu",
                "quantization": "IQ4_XS",
                "model_file": "Qwen3-8B-IQ4_XS.gguf",
                "sha256": "30a433372c4c986754e30cfaa05848ab78896d38d34b6b275b24c409857801cb",
                "companion_file": None,
                "est_vram_mb": 5050,
                "est_ram_mb": 4400,
                "min_host_ram_mb": 16384,
                "expected_tok_s": "~35-55 tok/s",
                "hf_repo": "unsloth/Qwen3-8B-GGUF",
                "tagline": "Cleaner 4-bit coding syntax than IQ3_XS; fits internal 5.3 GB cap solo with q4_0 8K KV (use enable_thinking=False for instant edits).",
                "best_for": "Solo internal-display coding, strict syntax, refactoring",
                "capabilities": ["4-bit Syntax", "Instant No-Think", "Internal Only"],
            },
            {
                "id": "upgrade-gpu-ui-tars-2b",
                "name": "UI-TARS-2B-SFT (Q4_K_M)",
                "role": "gui_grounding",
                "target_device": "gpu",
                "quantization": "Q4_K_M",
                "model_file": "UI-TARS-2B-SFT-Q4_K_M.gguf",
                "sha256": "6693ceb99282983a3f9d989626a80d99bf33f11244718bf366da3960ff0db676",
                "companion_file": None,
                "est_vram_mb": 1120,
                "est_ram_mb": 1500,
                "min_host_ram_mb": 8192,
                "expected_tok_s": "< 35 ms/step",
                "hf_repo": "lmstudio-community/UI-TARS-2B-SFT-GGUF",
                "tagline": "Tiny GUI-grounding VLM for ai-osd-pilot Tier 2; co-resides with 4B models inside 5,300 MB internal VRAM.",
                "best_for": "Clicking custom canvas/WebGL buttons when AT-SPI2 has < 3 nodes",
                "capabilities": ["GUI Grounding", "Co-Resident Ready", "1.12 GB VRAM"],
            },
            {
                "id": "upgrade-cpu-qwen3-1_7b",
                "name": "Qwen3-1.7B (Q4_K_M)",
                "role": "cpu_tool_brain",
                "target_device": "cpu",
                "quantization": "Q4_K_M",
                "model_file": "Qwen3-1.7B-Q4_K_M.gguf",
                "sha256": "b139949c5bd74937ad8ed8c8cf3d9ffb1e99c866c823204dc42c0d91fa181897",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 1250,
                "min_host_ram_mb": 8192,
                "expected_tok_s": "~40-60 tok/s",
                "hf_repo": "unsloth/Qwen3-1.7B-GGUF",
                "tagline": "Stronger JSON/tool-calling CPU brain running on AVX-512 VNNI P-cores with 0 MB GPU VRAM.",
                "best_for": "Battery travel, gaming background helper, strict JSON routing",
                "capabilities": ["0 MB GPU", "Tool Calling", "AVX-512 VNNI"],
            },
            {
                "id": "upgrade-cpu-embedding-gemma-300m",
                "name": "EmbeddingGemma-300M (Q8_0)",
                "role": "cpu_embed_lite",
                "target_device": "cpu",
                "quantization": "Q8_0",
                "model_file": "embeddinggemma-300M-Q8_0.gguf",
                "sha256": "a0f7b4e13c397a6e1b32c2de75b1f65a14c92ec524d5f674d94a4290a1c4969b",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 310,
                "min_host_ram_mb": 4096,
                "expected_tok_s": "< 3 ms/chunk",
                "hf_repo": "unsloth/embeddinggemma-300m-GGUF",
                "tagline": "Ultra-light L3-cache-friendly embeddings for sqlite-vec + FTS5 local recall.",
                "best_for": "Tight-RAM semantic indexing & instant background file recall",
                "capabilities": ["0 MB GPU", "L3-Cache Fast", "310 MB RAM"],
            },
            {
                "id": "upgrade-cpu-functiongemma-270m",
                "name": "FunctionGemma (270M)",
                "role": "cpu_intent_router",
                "target_device": "cpu",
                "quantization": "Q8_0",
                "model_file": "functiongemma-270m-it-Q8_0.gguf",
                "sha256": "8a17a4eda2b28eaf685a487129fd5295eeff3f722b9c6451dd3d98c18c23a98d",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 288,
                "min_host_ram_mb": 4096,
                "expected_tok_s": "120-250 tok/s",
                "hf_repo": "unsloth/functiongemma-270m-it-GGUF",
                "tagline": "Sub-15 ms cache-resident reflex router mapping speech/text straight to OS IntentVerb tool calls.",
                "best_for": "Ultra-fast local verb dispatch & tool-calling routing (0 MB GPU)",
                "capabilities": ["0 MB GPU", "< 15 ms Router", "Tool Calling"],
            },
            {
                "id": "upgrade-cpu-lfm2-1_2b",
                "name": "LFM2-1.2B (Q4_K_M)",
                "role": "cpu_ambient_triage",
                "target_device": "cpu",
                "quantization": "Q4_K_M",
                "model_file": "LFM2-1.2B-Q4_K_M.gguf",
                "sha256": "55175400e3f509a9616227afeffd58d87e80b9f628a5d3d54ada884d85221fed",
                "companion_file": None,
                "est_vram_mb": 0,
                "est_ram_mb": 1200,
                "min_host_ram_mb": 8192,
                "expected_tok_s": "50-110 tok/s",
                "hf_repo": "LiquidAI/LFM2-1.2B-GGUF",
                "tagline": "Hybrid conv+attention CPU engine bypassing transformer KV bottlenecks for rapid streaming & triage.",
                "best_for": "Ambient log watching, file-save summaries & streaming UI (0 MB GPU)",
                "capabilities": ["0 MB GPU", "Hybrid Conv", "50-110 tok/s"],
            },
        ]

        recommendations: list[dict[str, Any]] = []
        for s in specs:
            model_file = str(s["model_file"])
            companion_file = s["companion_file"]
            est_vram = int(s["est_vram_mb"])
            est_ram = int(s["est_ram_mb"])
            min_ram = int(s["min_host_ram_mb"])
            device = str(s["target_device"])

            scenario_like = {
                "device": device,
                "min_host_ram_mb": min_ram,
                "max_vram_internal_mb": est_vram,
                "max_vram_external_mb": est_vram,
            }
            effective_min_ram = 15000 if min_ram == 16384 else min_ram
            if device != "cpu" and (vram_mb <= 0 or vram_mb < est_vram):
                fit = "GATED_RAM" if ram_mb < effective_min_ram else "OVER_VRAM_CAP"
            else:
                fit = classify_fit(
                    scenario_like,
                    vram_mb=vram_mb,
                    ram_mb=ram_mb,
                    external_monitor=external_monitor,
                )

            if fit == "GATED_RAM":
                fit_reason = (
                    f"Requires >={min_ram} MB host RAM (detected {ram_mb} MB); "
                    "upgrade host RAM to >=24 GB before downloading to avoid swap/zram thrashing."
                )
            elif fit == "OVER_VRAM_CAP":
                fit_reason = (
                    f"Estimated {est_vram} MB VRAM exceeds active cap "
                    f"({'4,800 MB external dGPU display' if external_monitor else f'{vram_cap} MB'})."
                )
            elif fit == "FITS_CPU_ONLY":
                fit_reason = (
                    f"0 MB GPU VRAM; uses ~{est_ram} MB RAM across {p_cores} physical P-cores "
                    f"(of {cpu_threads} threads, AVX-512 VNNI)."
                )
            else:
                fit_reason = (
                    f"Fits single-resident {device.upper()} envelope (~{est_vram} MB / {vram_cap} MB cap, "
                    f"~{est_ram} MB RAM)."
                )

            hf_repo = str(s["hf_repo"])
            download_url = f"https://huggingface.co/{hf_repo}/resolve/main/{model_file}"
            download_command = (
                f"hf download {hf_repo} {model_file}"
                + (f" {companion_file}" if companion_file else "")
                + f" --local-dir {self.models_dir}"
            )

            model_exists = (self.models_dir / model_file).exists()
            companion_exists = (
                (self.models_dir / str(companion_file)).exists() if companion_file else True
            )

            raw_sha = sha_map.get(model_file, str(s.get("sha256", PENDING_SHA256)))
            recommendations.append(
                {
                    "id": s["id"],
                    "name": s["name"],
                    "role": s["role"],
                    "target_device": device,
                    "quantization": s["quantization"],
                    "model_file": model_file,
                    "companion_file": companion_file,
                    "est_vram_mb": est_vram,
                    "est_ram_mb": est_ram,
                    "expected_tok_s": s["expected_tok_s"],
                    "fit": fit,
                    "fit_reason": fit_reason,
                    "hf_repo": hf_repo,
                    "download_url": download_url,
                    "download_command": download_command,
                    "sha256_status": raw_sha,
                    "sha256_pinned": is_pinned_sha256(raw_sha),
                    "installed": bool(model_exists and companion_exists),
                    "auto_download": False,
                    "tagline": str(s.get("tagline", "")),
                    "best_for": str(s.get("best_for", "")),
                    "capabilities": list(s.get("capabilities", [])),
                }
            )
        return recommendations
