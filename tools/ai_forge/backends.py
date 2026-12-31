"""Local OpenAI-compatible gateway backend and deterministic dry-run simulator."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import pathlib
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Self
from urllib.parse import urlparse

from .policy import (
    CPU_DEFAULT_ENDPOINT,
    CPU_MODEL_ID,
    GPU_DEFAULT_ENDPOINT,
    GPU_MODEL_ID,
    estimate_tokens,
    validate_endpoint,
)

_FENCE_RE = re.compile(r"```[a-zA-Z0-9_+-]*\r?\n(.*?)\r?\n```", re.DOTALL)
_OUTER_FENCE_RE = re.compile(r"^(`{3,}|~{3,})[^\n]*\n(.*)\n\1$", re.DOTALL)
_GPU_LEASE_LOCK = threading.Lock()
_GPU_LEASE_TTL_S = 300.0
_GPU_PORTS = (12349, 8080)
_LOCAL_CONTEXT = {("cpu", CPU_MODEL_ID): 4096, ("gpu", GPU_MODEL_ID): 8192}
_LOCAL_SYSTEM_PROMPT = (
    "You are a scoped local build worker. Return ONLY the complete updated "
    "target file inside a single fenced code block."
)
# Conservative UTF-8 byte budget plus framing margin, not tokenizer/runtime proof.
_LOCAL_FRAME_MARGIN = 128
_PROBE_CACHE_LOCK = threading.Lock()
_PROBE_CACHE: dict[
    tuple[object, ...], tuple[float, tuple[bool, str, str, bool, str]]
] = {}
_PROBE_CACHE_TTL_S = 30.0
# Shared HTTP opener across all LocalGatewayBackend instances for connection pooling
_SHARED_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# ---------------------------------------------------------------------------
# Gateway logging + benchmark
# Every LocalGatewayBackend.generate() call is appended to a JSONL log so that
# operators can see exactly what passed and what errored, per ticket, per port.
# ---------------------------------------------------------------------------

_DEFAULT_STATE_DIR = pathlib.Path(__file__).resolve().parent / "state"
_GATEWAY_LOG_NAME = "gateway.log"
_GATEWAY_LOG_LOCK = threading.Lock()
_GPU_FALLBACK_ENDPOINT = "http://127.0.0.1:8080/v1/chat/completions"


def state_dir() -> pathlib.Path:
    """Runtime state directory (repo tools/ai_forge/state unless AIOS_STATE_DIR is set)."""
    override = os.environ.get("AIOS_STATE_DIR", "").strip()
    if override:
        return pathlib.Path(override)
    return _DEFAULT_STATE_DIR


def gateway_log_path() -> pathlib.Path:
    """Path of the append-only gateway JSONL log (shared by logger and CLI)."""
    return state_dir() / _GATEWAY_LOG_NAME


def gateway_log(
    ticket_id: str | None,
    route: str,
    endpoint: str,
    model: str,
    *,
    ok: bool,
    latency_ms: float,
    prompt_tokens: int = 0,
    output_tokens: int = 0,
    finish_reason: str = "",
    error: str = "",
    error_kind: str = "",
) -> None:
    """Append one structured JSONL record to the gateway log (best-effort)."""
    record = {
        "ts": time.time(),
        "ticket_id": ticket_id,
        "route": route,
        "endpoint": endpoint,
        "model": model,
        "ok": ok,
        "latency_ms": round(latency_ms, 1),
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        "finish_reason": finish_reason,
        "error": error[:200],
        "error_kind": error_kind,
    }
    line = json.dumps(record, separators=(",", ":"))
    path = gateway_log_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _GATEWAY_LOG_LOCK:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except OSError:
        # Logging must never break an otherwise valid generation request.
        pass


def _benchmark_endpoint(
    role: str,
    endpoint: str,
    model: str,
    prompt: str,
    timeout_s: float,
) -> dict[str, Any]:
    """Probe one gateway endpoint; logs failures explicitly (generate logs success/failure)."""
    route = "cpu_router" if role == "cpu" else "gpu_gateway"
    t0 = time.monotonic()
    try:
        gw = LocalGatewayBackend(
            endpoint=endpoint, model=model, role=role, timeout_s=timeout_s
        )
        healthy, detail = gw.health_check(timeout_s=min(1.0, max(0.05, timeout_s)))
        if not healthy:
            latency_ms = (time.monotonic() - t0) * 1000
            gateway_log(
                None,
                route,
                endpoint,
                model,
                ok=False,
                latency_ms=latency_ms,
                error=detail,
                error_kind="backend_offline",
            )
            return {
                "ok": False,
                "role": role,
                "endpoint": endpoint,
                "model": model,
                "latency_ms": round(latency_ms, 1),
                "error": detail,
                "error_kind": "backend_offline",
            }

        res = gw.generate(prompt, max_tokens=64)
        latency_ms = (time.monotonic() - t0) * 1000
        return {
            "ok": res.ok,
            "role": role,
            "endpoint": endpoint,
            "model": model,
            "latency_ms": round(latency_ms, 1),
            "prompt_tokens": res.prompt_tokens,
            "output_tokens": res.output_tokens,
            "finish_reason": res.finish_reason,
            "error": res.error,
            "error_kind": "backend_error" if not res.ok else "",
        }
    except Exception as exc:  # noqa: BLE001
        latency_ms = (time.monotonic() - t0) * 1000
        gateway_log(
            None,
            route,
            endpoint,
            model,
            ok=False,
            latency_ms=latency_ms,
            error=str(exc),
            error_kind="exception",
        )
        return {
            "ok": False,
            "role": role,
            "endpoint": endpoint,
            "model": model,
            "latency_ms": round(latency_ms, 1),
            "error": str(exc),
            "error_kind": "exception",
        }


def gateway_benchmark(
    gpu_endpoint: str = "",
    gpu_model: str = GPU_MODEL_ID,
    cpu_endpoint: str = "",
    cpu_model: str = CPU_MODEL_ID,
    prompt: str = "Return ONLY the text: benchmark-ok",
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Probe local gateway ports in order (:12349 -> :8080 GPU, :8081 CPU).

    Records every pass/error in the gateway JSONL log. Returns per-role results
    for the best candidate (first healthy, else primary failure) and full attempt
    lists. Never touches :1234 (validated before probing).
    """
    gpu_candidates = (
        [gpu_endpoint]
        if gpu_endpoint
        else [GPU_DEFAULT_ENDPOINT, _GPU_FALLBACK_ENDPOINT]
    )
    cpu_candidates = [cpu_endpoint] if cpu_endpoint else [CPU_DEFAULT_ENDPOINT]
    # Fail fast on policy violations (:1234 or non-loopback) before any probe/log.
    for endpoint in gpu_candidates + cpu_candidates:
        validate_endpoint(endpoint)

    results: dict[str, Any] = {
        "ts": time.time(),
        "gpu": None,
        "cpu": None,
        "probe_order": [],
    }

    gpu_attempts: list[dict[str, Any]] = []
    for endpoint in gpu_candidates:
        results["probe_order"].append(endpoint)
        gpu_attempts.append(
            _benchmark_endpoint("gpu", endpoint, gpu_model, prompt, timeout_s)
        )
    results["gpu_attempts"] = gpu_attempts
    results["gpu"] = next(
        (a for a in gpu_attempts if a["ok"]), gpu_attempts[0] if gpu_attempts else None
    )

    cpu_attempts: list[dict[str, Any]] = []
    for endpoint in cpu_candidates:
        results["probe_order"].append(endpoint)
        cpu_attempts.append(
            _benchmark_endpoint("cpu", endpoint, cpu_model, prompt, timeout_s)
        )
    results["cpu_attempts"] = cpu_attempts
    results["cpu"] = next(
        (a for a in cpu_attempts if a["ok"]), cpu_attempts[0] if cpu_attempts else None
    )

    return results


def gpu_lease_path() -> pathlib.Path:
    """Path of the cross-process host-wide GPU lease lock file."""
    return state_dir() / "gpu_lease.lock"


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        process_query_limited_information = 0x1000
        still_active = 259
        handle = ctypes.windll.kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok) and exit_code.value == still_active
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _lease_file_is_stale(path: pathlib.Path, ttl_s: float = _GPU_LEASE_TTL_S) -> bool:
    try:
        raw = path.read_text(encoding="utf-8")
        stat_info = path.stat()
    except OSError:
        return False
    if not raw.strip():
        return (time.time() - stat_info.st_mtime) >= 5.0
    try:
        meta = json.loads(raw)
    except json.JSONDecodeError:
        return (time.time() - stat_info.st_mtime) >= 5.0
    if not isinstance(meta, dict):
        return True
    pid = meta.get("pid")
    # Age alone cannot prove a running generation has stopped. Unknown owners
    # remain locked rather than being reclaimed based on a timeout.
    return bool(isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and not _pid_is_alive(pid))


class HostGpuLease:
    """Cross-process + intra-process single-resident GPU lease broker."""

    def __init__(
        self,
        *,
        model: str = "",
        endpoint: str = "",
        ticket_id: str | None = None,
        timeout_s: float = 10.0,
        ttl_s: float = _GPU_LEASE_TTL_S,
        poll_interval_s: float = 0.02,
    ) -> None:
        self.model = model
        self.endpoint = endpoint
        self.ticket_id = ticket_id
        self.timeout_s = max(0.05, float(timeout_s))
        self.ttl_s = max(1.0, float(ttl_s))
        self.poll_interval_s = max(0.005, float(poll_interval_s))
        self._path = gpu_lease_path()
        self._token = f"{os.getpid()}-{id(self)}-{time.monotonic_ns()}"
        self._acquired_thread = False
        self._acquired_file = False

    def __enter__(self) -> Self:
        if not _GPU_LEASE_LOCK.acquire(timeout=self.timeout_s):
            raise TimeoutError("Timed out waiting for in-process GPU lease")
        self._acquired_thread = True
        self._path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout_s
        while True:
            try:
                fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if _lease_file_is_stale(self._path, ttl_s=self.ttl_s):
                    try:
                        self._path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    continue
                if time.monotonic() >= deadline:
                    self._acquired_thread = False
                    _GPU_LEASE_LOCK.release()
                    raise TimeoutError("Timed out waiting for host-wide GPU lease")
                time.sleep(self.poll_interval_s)
                continue
            meta = {
                "pid": os.getpid(),
                "token": self._token,
                "acquired_at": time.time(),
                "model": self.model,
                "endpoint": self.endpoint,
                "ticket_id": self.ticket_id,
            }
            try:
                os.write(fd, json.dumps(meta, separators=(",", ":")).encode("utf-8"))
            finally:
                os.close(fd)
            self._acquired_file = True
            return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        try:
            if self._acquired_file and self._path.exists():
                try:
                    meta = json.loads(self._path.read_text(encoding="utf-8"))
                    if isinstance(meta, dict) and meta.get("token") == self._token:
                        self._path.unlink(missing_ok=True)
                except (OSError, json.JSONDecodeError):
                    pass
        finally:
            self._acquired_file = False
            if self._acquired_thread:
                self._acquired_thread = False
                _GPU_LEASE_LOCK.release()


def is_gpu_lease_active() -> bool:
    """Returns True while a GPU generation request holds the thread or host-wide lease."""
    if _GPU_LEASE_LOCK.locked():
        return True
    path = gpu_lease_path()
    if not path.exists():
        return False
    if _lease_file_is_stale(path):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    return True


@dataclass
class WorkerResult:
    ok: bool
    content: str
    model: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    error: str = ""
    finish_reason: str = ""


def extract_file_content(raw_text: str) -> str | None:
    """Extracts the primary fenced code block from a local model response.

    A response that is one outer fenced block spanning the whole answer is unwrapped first,
    so Markdown files containing their own inner ``` code fences are not truncated.
    """
    if not raw_text or not raw_text.strip():
        return None
    stripped = raw_text.strip()
    outer = _OUTER_FENCE_RE.match(stripped)
    if outer and outer.group(2).strip():
        return outer.group(2)
    matches = _FENCE_RE.findall(stripped)
    if matches:
        best = max(matches, key=len)
        return best if best.strip() else None
    return None


class DryRunBackend:
    """Offline deterministic backend for verifying orchestration, rollback, and escalation."""

    name = "dry-run"

    def __init__(self, simulate_mode: str = "pass", replacement_text: str = "") -> None:
        if simulate_mode not in ("pass", "fail_verify", "bad_output", "offline"):
            raise ValueError(f"unsupported simulate_mode: {simulate_mode!r}")
        self.simulate_mode = simulate_mode
        self.replacement_text = replacement_text
        self.model = f"dry-run-{simulate_mode}"

    def health_check(self) -> tuple[bool, str]:
        if self.simulate_mode == "offline":
            return False, "simulated backend offline"
        return True, "dry-run ready"

    def generate(
        self,
        prompt: str,
        current_file_content: str | None = None,
        *,
        temperature: float = 0.15,
        min_p: float = 0.05,
        max_tokens: int | None = None,
    ) -> WorkerResult:
        del temperature, min_p, max_tokens
        p_tok = estimate_tokens(prompt)
        if self.simulate_mode == "offline":
            return WorkerResult(False, "", self.model, p_tok, 0, "simulated backend offline")
        if self.simulate_mode == "bad_output":
            raw = "I could not generate a code block for this task."
            return WorkerResult(True, raw, self.model, p_tok, estimate_tokens(raw))
        if self.simulate_mode == "fail_verify":
            body = self.replacement_text or "// broken edit simulated by dry-run fail_verify\n"
            raw = f"```text\n{body}\n```"
            return WorkerResult(True, raw, self.model, p_tok, estimate_tokens(raw))
        # simulate_mode == "pass": preserve exact file content or emit provided replacement.
        body = (
            self.replacement_text
            if self.replacement_text
            else (current_file_content if current_file_content is not None else "# dry-run created file\n")
        )
        raw = f"```text\n{body.rstrip()}\n```"
        return WorkerResult(True, raw, self.model, p_tok, estimate_tokens(raw))


class LocalGatewayBackend:
    """Single-lease client for an existing OpenAI-compatible local gateway (never starts a GPU server)."""

    name = "local-gateway"

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:12349/v1/chat/completions",
        model: str = GPU_MODEL_ID,
        timeout_s: int = 120,
        allow_remote: bool = False,
        role: str = "gpu",
        reasoning_effort: str = "none",
        max_tokens: int | None = None,
    ) -> None:
        if role not in ("gpu", "cpu"):
            raise ValueError(f"unsupported gateway role: {role!r}")
        if reasoning_effort not in ("", "none", "low", "medium", "high"):
            raise ValueError(f"unsupported reasoning_effort: {reasoning_effort!r}")
        if max_tokens is None:
            max_tokens = 2048 if role == "cpu" else 4096
        if type(max_tokens) is not int or max_tokens < 1:
            raise ValueError(f"max_tokens must be a positive integer, got {max_tokens}")
        validate_endpoint(endpoint, allow_remote=allow_remote)
        port = urlparse(endpoint).port
        if role == "cpu" and port in _GPU_PORTS:
            raise ValueError(
                f"role='cpu' cannot target GPU gateway port :{port}; use CPU router port (e.g. :8081)"
            )
        self.role = role
        self.endpoint = endpoint
        self.model = model
        self.timeout_s = timeout_s
        self.reasoning_effort = reasoning_effort
        self.max_tokens = max_tokens
        self._opener = _SHARED_OPENER

    def _base_url(self) -> str:
        parsed = urlparse(self.endpoint)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _health_url(self) -> str:
        return f"{self._base_url()}/health"

    def _models_url(self) -> str:
        return f"{self._base_url()}/v1/models"

    def health_check(self, timeout_s: float = 0.75) -> tuple[bool, str]:
        """Checks `/health` first (GameDevAI :12349), then falls back to `/v1/models` (llama-server).

        Lock-free so telemetry polling never stalls behind an active generation lease.
        Short-circuits immediately if the socket itself is unreachable (connection refused / timeout).
        """
        last_err = ""
        for url in (self._health_url(), self._models_url()):
            req = urllib.request.Request(url, method="GET")
            try:
                with self._opener.open(req, timeout=timeout_s) as resp:
                    if 200 <= resp.status < 300:
                        return True, f"gateway reachable ({url})"
                    last_err = f"{url} returned HTTP {resp.status}"
            except urllib.error.HTTPError as exc:
                last_err = f"{url} returned HTTP {exc.code}"
                continue
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                return False, f"local gateway unreachable ({url}): {exc}"
        return False, last_err

    def _post_chat(self, payload: dict[str, Any]) -> tuple[Any, str, int, str]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8")), "", 200, ""
        except urllib.error.HTTPError as exc:
            detail = f"HTTP {exc.code}"
            raw_err = ""
            try:
                raw_err = exc.read().decode("utf-8", errors="replace")
                parsed_err = json.loads(raw_err)
                err_obj = parsed_err.get("error")
                if isinstance(err_obj, dict):
                    err_type = err_obj.get("type", "")
                    err_msg = err_obj.get("message", "")
                    detail = f"HTTP {exc.code} {err_type}: {err_msg}".strip()
                elif raw_err.strip():
                    detail = f"HTTP {exc.code}: {raw_err.strip()}"
            except Exception:
                pass
            return None, detail, int(exc.code), raw_err
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return None, str(exc), 0, ""

    def _request_budget(self, prompt: str, cap: int) -> str:
        context = _LOCAL_CONTEXT.get((self.role, self.model))
        if context is None:
            return "unqualified local role/model context"
        if type(cap) is not int or cap < 1:
            return "invalid output token cap"
        try:
            bound = len(prompt.encode("utf-8")) + len(_LOCAL_SYSTEM_PROMPT.encode("utf-8")) + _LOCAL_FRAME_MARGIN
        except (AttributeError, UnicodeError):
            return "invalid prompt encoding"
        if bound + cap > context:
            return "local context budget exceeded; decompose task"
        return ""

    def _do_generate(
        self,
        prompt: str,
        *,
        temperature: float = 0.15,
        min_p: float = 0.05,
        max_tokens: int | None = None,
    ) -> WorkerResult:
        cap = self.max_tokens if max_tokens is None else max_tokens
        rejected = self._request_budget(prompt, cap)
        if rejected:
            return WorkerResult(False, "", self.model, 0, 0, rejected)
        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": float(temperature),
            "min_p": float(min_p),
            "max_tokens": cap,
            "messages": [
                {
                    "role": "system",
                    "content": _LOCAL_SYSTEM_PROMPT,
                },
                {"role": "user", "content": prompt},
            ],
        }
        # Qwen3.5/LFM thinking tokens are pure local overhead for scoped builder edits:
        # they multiply latency and can exhaust output length before any fenced file appears.
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        body, err, status, raw_err = self._post_chat(payload)
        if (
            body is None
            and status in (400, 422)
            and self.reasoning_effort
            and "reasoning_effort" in raw_err.lower()
        ):
            # Older llama-server builds reject the field; retry once without it.
            payload.pop("reasoning_effort", None)
            body, err, status, raw_err = self._post_chat(payload)
        if body is None:
            return WorkerResult(False, "", self.model, estimate_tokens(prompt), 0, err)

        if type(body) is not dict or body.get("model") != self.model:
            return WorkerResult(False, "", self.model, 0, 0, "missing or mismatched response model identity")
        choices = body.get("choices")
        if type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict:
            return WorkerResult(False, "", self.model, 0, 0, "invalid response choice")
        msg = choices[0].get("message")
        if type(msg) is not dict or type(msg.get("content")) is not str:
            return WorkerResult(False, "", self.model, 0, 0, "invalid response content")
        usage = body.get("usage")
        p_tok = usage.get("prompt_tokens") if type(usage) is dict else None
        o_tok = usage.get("completion_tokens") if type(usage) is dict else None
        context = _LOCAL_CONTEXT[(self.role, self.model)]
        if (type(p_tok) is not int or type(o_tok) is not int or
                p_tok < 1 or not 0 <= o_tok <= cap or p_tok + cap > context):
            return WorkerResult(False, "", self.model, 0, 0, "invalid response token usage or context overflow")
        finish_reason = choices[0].get("finish_reason", "")
        if type(finish_reason) is not str:
            return WorkerResult(False, "", self.model, 0, 0, "invalid response finish reason")
        return WorkerResult(True, msg["content"], self.model, p_tok, o_tok, "", finish_reason)

    def generate(
        self,
        prompt: str,
        current_file_content: str | None = None,
        *,
        temperature: float = 0.15,
        min_p: float = 0.05,
        max_tokens: int | None = None,
        ticket_id: str | None = None,
    ) -> WorkerResult:
        del current_file_content  # prompt already carries bounded file context
        if max_tokens is not None and (type(max_tokens) is not int or max_tokens < 1):
            raise ValueError(f"max_tokens must be a positive integer, got {max_tokens}")
        cap = self.max_tokens if max_tokens is None else max_tokens
        rejected = self._request_budget(prompt, cap)
        if rejected:
            return WorkerResult(False, "", self.model, 0, 0, rejected)
        port = urlparse(self.endpoint).port
        route = "gpu_gateway" if port in _GPU_PORTS or self.role == "gpu" else "cpu_router"
        if self.role != "cpu" or port in _GPU_PORTS:
            with HostGpuLease(
                model=self.model,
                endpoint=self.endpoint,
                ticket_id=ticket_id,
                timeout_s=float(self.timeout_s),
            ):
                t0 = time.monotonic()
                res = self._do_generate(
                    prompt, temperature=temperature, min_p=min_p, max_tokens=max_tokens
                )
                latency_ms = (time.monotonic() - t0) * 1000
                gateway_log(
                    ticket_id,
                    route,
                    self.endpoint,
                    self.model,
                    ok=res.ok,
                    latency_ms=latency_ms,
                    prompt_tokens=res.prompt_tokens,
                    output_tokens=res.output_tokens,
                    finish_reason=res.finish_reason,
                    error=res.error,
                    error_kind="backend_error" if not res.ok else "",
                )
                return res
        t0 = time.monotonic()
        res = self._do_generate(prompt, temperature=temperature, min_p=min_p, max_tokens=max_tokens)
        latency_ms = (time.monotonic() - t0) * 1000
        gateway_log(
            ticket_id,
            route,
            self.endpoint,
            self.model,
            ok=res.ok,
            latency_ms=latency_ms,
            prompt_tokens=res.prompt_tokens,
            output_tokens=res.output_tokens,
            finish_reason=res.finish_reason,
            error=res.error,
            error_kind="backend_error" if not res.ok else "",
        )
        return res


def probe_gateway_pair(
    gpu_endpoint: str = GPU_DEFAULT_ENDPOINT,
    gpu_model: str = GPU_MODEL_ID,
    cpu_endpoint: str = CPU_DEFAULT_ENDPOINT,
    cpu_model: str = CPU_MODEL_ID,
    timeout_s: float = 0.3,
    *,
    timeout: float | None = None,
    cache_ttl_s: float = _PROBE_CACHE_TTL_S,
    force: bool = False,
) -> dict[str, Any]:
    """Probes GPU (:12349/:8080) and CPU (:8081) concurrently without ever touching :1234.

    Results are cached briefly so `--route auto` and batches do not pay the offline CPU
    timeout on every ticket. Pass `force=True` after a backend failure to invalidate.
    """
    eff_timeout = timeout if timeout is not None else timeout_s
    key = (
        gpu_endpoint,
        gpu_model,
        cpu_endpoint,
        cpu_model,
        round(float(eff_timeout), 3),
    )
    now = time.monotonic()
    if not force and cache_ttl_s > 0:
        with _PROBE_CACHE_LOCK:
            cached = _PROBE_CACHE.get(key)
            if cached is not None and (now - cached[0]) < cache_ttl_s:
                used_gpu, gpu_ok, gpu_detail, cpu_ok, cpu_detail = cached[1]
                return _probe_result(
                    used_gpu, gpu_model, cpu_endpoint, cpu_model,
                    gpu_ok, gpu_detail, cpu_ok, cpu_detail,
                )

    def _probe(endpoint: str, model: str, role: str) -> tuple[bool, str]:
        try:
            gw = LocalGatewayBackend(endpoint=endpoint, model=model, role=role)
            return gw.health_check(timeout_s=eff_timeout)
        except ValueError as exc:
            return False, str(exc)

    # Default GPU probe follows the approved order: leased gateway :12349,
    # then Linux llama-server Router Mode :8080. Explicit endpoints are probed
    # as-is (used by tests and custom local gateways).
    gpu_candidates = (
        [gpu_endpoint, _GPU_FALLBACK_ENDPOINT]
        if gpu_endpoint == GPU_DEFAULT_ENDPOINT
        else [gpu_endpoint]
    )

    def _probe_gpu() -> tuple[bool, str, str]:
        used = gpu_candidates[0]
        detail = ""
        for candidate in gpu_candidates:
            used = candidate
            ok, detail = _probe(candidate, gpu_model, "gpu")
            if ok:
                return True, detail, used
        return False, detail, used

    # Offline CPU timeouts must not add serial latency to every --route auto call.
    with ThreadPoolExecutor(max_workers=2) as pool:
        gpu_future = pool.submit(_probe_gpu)
        cpu_future = pool.submit(_probe, cpu_endpoint, cpu_model, "cpu")
        gpu_ok, gpu_detail, used_gpu = gpu_future.result()
        cpu_ok, cpu_detail = cpu_future.result()

    if cache_ttl_s > 0:
        with _PROBE_CACHE_LOCK:
            _PROBE_CACHE[key] = (
                time.monotonic(),
                (used_gpu, gpu_ok, gpu_detail, cpu_ok, cpu_detail),
            )
    return _probe_result(
        used_gpu, gpu_model, cpu_endpoint, cpu_model,
        gpu_ok, gpu_detail, cpu_ok, cpu_detail,
    )


def _probe_result(
    gpu_endpoint: str,
    gpu_model: str,
    cpu_endpoint: str,
    cpu_model: str,
    gpu_ok: bool,
    gpu_detail: str,
    cpu_ok: bool,
    cpu_detail: str,
) -> dict[str, Any]:
    return {
        "gpu": {
            "healthy": gpu_ok,
            "detail": gpu_detail,
            "endpoint": gpu_endpoint,
            "model": gpu_model,
            "resident_max": 1,
            "busy": is_gpu_lease_active(),
        },
        "cpu": {
            "healthy": cpu_ok,
            "detail": cpu_detail,
            "endpoint": cpu_endpoint,
            "model": cpu_model,
            "vram_mb": 0,
        },
    }
