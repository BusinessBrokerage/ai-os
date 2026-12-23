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
    if ram_mb < min_ram:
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
            items.append(
                {
                    "id": s.get("id", fname),
                    "name": s.get("name", fname),
                    "model_file": fname,
                    "device": s.get("device", "gpu"),
                    "min_host_ram_mb": int(s.get("min_host_ram_mb", 8192)),
                    "target_tok_s": float(s.get("target_tok_s", 0.0)),
                    "expected_sha256": str(s.get("sha256", "PENDING_STAGE0_PIN")),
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
            items.append(
                {
                    "id": aux.get("id", fname),
                    "name": aux.get("id", fname),
                    "model_file": fname,
                    "device": aux.get("device", "cpu"),
                    "min_host_ram_mb": 8192,
                    "target_tok_s": 0.0,
                    "expected_sha256": str(aux.get("sha256", "PENDING_STAGE0_PIN")),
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
