"""Offline Virtual CTO bootstrap and checkpoint CLI."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from .checkpoint import MAX_NOTE_BYTES, VALID_TIERS, CheckpointManager
from .core import CTO, CTOError
from .review_pack import build_review_pack


def build_parser(default_root: pathlib.Path | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai-forge cto", description="Advisory project checkpoints")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in (
        "bootstrap",
        "brief",
        "checkpoint",
        "resume",
        "verify",
        "history",
        "metrics",
        "record-metric",
        "handoff",
        "export",
        "review-pack",
        "cloud-preflight",
    ):
        command = commands.add_parser(name)
        command.add_argument("--root", default=str(default_root or pathlib.Path.cwd()))
        if name == "cloud-preflight":
            command.add_argument("--route", choices=("openrouter", "opencode-oauth"), default="openrouter")
        if name == "brief":
            command.add_argument("objective")
            command.add_argument("--cache", action="store_true")
        if name == "checkpoint":
            command.add_argument("--note-file", type=pathlib.Path)
        if name == "history":
            command.add_argument("--limit", type=int, default=20)
        if name == "metrics":
            command.add_argument("--limit", type=int, default=50)
        if name == "record-metric":
            command.add_argument("--task", required=True)
            command.add_argument("--tier", required=True, choices=VALID_TIERS)
            command.add_argument("--input-tokens", required=True, type=int)
            command.add_argument("--output-tokens", required=True, type=int)
            command.add_argument("--cache-read-tokens", type=int, default=0)
            command.add_argument("--retries", type=int, default=0)
            command.add_argument("--verified", action="store_true")
        if name in ("bootstrap", "brief", "resume", "verify", "history", "handoff"):
            command.add_argument("--show-note", action="store_true")
        if name == "export":
            command.add_argument("--include-note", action="store_true")
            command.add_argument("--out", type=pathlib.Path)
        if name == "review-pack":
            command.add_argument("--base", required=True)
            command.add_argument("--head", default="HEAD")
            command.add_argument("--out", type=pathlib.Path)
    return parser


def _read_note(path: pathlib.Path | None) -> str | None:
    if path is None:
        return None
    with path.open("rb") as stream:
        raw = stream.read(MAX_NOTE_BYTES + 1)
    if len(raw) > MAX_NOTE_BYTES:
        raise CTOError("Checkpoint note exceeds 256 KiB")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CTOError("Checkpoint note must be UTF-8") from exc


def _read_cloud_preflight(root: pathlib.Path, *, route: str = "openrouter") -> dict[str, Any]:
    """Read only fixed route-specific observation files, never a collector."""
    import os
    import stat
    from datetime import datetime, timezone
    from ..provider_wire import present_cloud_registry, present_opencode_oauth_registry

    base = root.absolute() / "tools" / "ai_forge" / "state" / "model-comparison"

    def read(name: str, limit: int) -> bytes:
        path = base / name
        try:
            def ancestors():
                if os.name == "nt":
                    import ctypes
                    import re
                    if re.fullmatch(r"[A-Za-z]:\\", path.anchor) is None:
                        raise ValueError("unsupported observation root")
                    if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(path.anchor)) != 3:
                        raise ValueError("unsupported observation drive")
                if not path.is_absolute() or ".." in path.parts:
                    raise ValueError("unsupported path")
                ids = []
                for parent in reversed(path.parents):
                    info = parent.lstat()
                    if (not stat.S_ISDIR(info.st_mode) or info.st_ino <= 0 or
                            getattr(info, "st_file_attributes", 0) & 0x400):
                        raise ValueError("unsafe observation ancestor")
                    ids.append((info.st_dev, info.st_ino))
                return ids
            parents = ancestors()
            def pin(info):
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_ino <= 0 or
                        getattr(info, "st_file_attributes", 0) & 0x400 or not 0 < info.st_size <= limit):
                    raise ValueError("unsafe observation file")
                return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
            before = pin(path.lstat())
            with path.open("rb") as stream:
                if pin(os.fstat(stream.fileno())) != before:
                    return b""
                raw = stream.read(limit + 1)
                if pin(os.fstat(stream.fileno())) != before:
                    return b""
            # Best-effort identity check, never authenticated evidence.
            if ancestors() != parents or pin(path.lstat()) != before or len(raw) != before[2]:
                return b""
            return raw
        except (OSError, ValueError, RuntimeError):
            return b""

    if route == "opencode-oauth":
        return present_opencode_oauth_registry(
            catalog_view=read("opencode-oauth-catalog-observation.json", 16384),
            usage_view=read("opencode-oauth-usage-observation.json", 16384),
            percentage_view=read("opencode-oauth-plan-usage-observation.json", 8192),
            now=datetime.now(timezone.utc))
    if route != "openrouter":
        raise ValueError("unsupported cloud preflight route")
    return present_cloud_registry(catalog_view=read("provider-catalog-current.json", 2 * 1024 * 1024),
                                  endpoint_view=read("provider-endpoint-observation.json", 65536),
                                  account_views=read("provider-account-observations.json", 65536),
                                  now=datetime.now(timezone.utc))


def _run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    if args.command == "cloud-preflight":
        return _read_cloud_preflight(pathlib.Path(args.root), route=args.route), 0
    cto = CTO(args.root)
    manager = CheckpointManager(cto)
    if args.command == "brief" and args.cache:
        return manager.cached_brief(args.objective, show_note=args.show_note), 0
    if args.command in ("bootstrap", "brief"):
        state = cto.bootstrap()
        result = (
            state.as_dict()
            if args.command == "bootstrap"
            else cto.task_briefing(args.objective, state=state)
        )
        result["checkpoint"] = manager.verify(show_note=args.show_note, state=state)
        return result, 0
    if args.command == "checkpoint":
        return manager.create_from_state(_read_note(args.note_file)), 0
    if args.command == "history":
        return manager.history(limit=args.limit, show_note=args.show_note), 0
    if args.command == "metrics":
        return manager.metrics_summary(limit=args.limit), 0
    if args.command == "record-metric":
        return manager.record_metric(
            task=args.task,
            tier=args.tier,
            input_tokens=args.input_tokens,
            output_tokens=args.output_tokens,
            cache_read_tokens=args.cache_read_tokens,
            retries=args.retries,
            verified=args.verified,
        ), 0
    if args.command == "review-pack":
        pack = build_review_pack(cto, base=args.base, head=args.head)
        if args.out:
            with args.out.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(pack["markdown"])
            return {
                "exported_to": str(args.out),
                "base": pack["base"],
                "head": pack["head"],
                "files_changed": pack["files_changed"],
                "verified_lines": pack["verified_lines"],
                "estimated_tokens": pack["estimated_tokens"],
                "ci_status": pack["ci_status"],
                "approval_status": pack["approval_status"],
            }, 0
        return pack, 0
    if args.command in ("resume", "verify", "handoff"):
        report = manager.verify(show_note=args.show_note)
        return report, 0 if report["status"] == "CURRENT" else 1
    package = manager.export(include_note=args.include_note)
    if args.out:
        with args.out.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(package, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        return {"exported_to": str(args.out), "warning": package["warning"]}, 0
    return package, 0


def main(argv: list[str] | None = None, *, default_root: pathlib.Path | None = None) -> int:
    args = build_parser(default_root).parse_args(argv)
    try:
        result, code = _run(args)
    except (CTOError, OSError, TypeError, ValueError) as exc:
        print(f"cto: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
