"""Local OpenAI-compatible gateway backend and deterministic dry-run simulator."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from .policy import estimate_tokens, validate_endpoint

_FENCE_RE = re.compile(r"```[a-zA-Z0-9_+-]*\r?\n(.*?)\r?\n```", re.DOTALL)


@dataclass
class WorkerResult:
    ok: bool
    content: str
    model: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    error: str = ""


def extract_file_content(raw_text: str) -> str | None:
    """Extracts the primary fenced code block from a local model response."""
    if not raw_text or not raw_text.strip():
        return None
    matches = _FENCE_RE.findall(raw_text)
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

    def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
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
        model: str = "qwen3.5-4b-mtp@q4_k_m",
        timeout_s: int = 120,
        allow_remote: bool = False,
    ) -> None:
        validate_endpoint(endpoint, allow_remote=allow_remote)
        self.endpoint = endpoint
        self.model = model
        self.timeout_s = timeout_s
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _base_url(self) -> str:
        parsed = urlparse(self.endpoint)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _health_url(self) -> str:
        return f"{self._base_url()}/health"

    def _models_url(self) -> str:
        return f"{self._base_url()}/v1/models"

    def health_check(self) -> tuple[bool, str]:
        """Checks `/health` first (GameDevAI :12349), then falls back to `/v1/models` (llama-server).

        Short-circuits immediately if the socket itself is unreachable (connection refused / timeout).
        """
        last_err = ""
        for url in (self._health_url(), self._models_url()):
            req = urllib.request.Request(url, method="GET")
            try:
                with self._opener.open(req, timeout=0.75) as resp:
                    if 200 <= resp.status < 300:
                        return True, f"gateway reachable ({url})"
                    last_err = f"{url} returned HTTP {resp.status}"
            except urllib.error.HTTPError as exc:
                last_err = f"{url} returned HTTP {exc.code}"
                continue
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                return False, f"local gateway unreachable ({url}): {exc}"
        return False, last_err

    def generate(self, prompt: str, current_file_content: str | None = None) -> WorkerResult:
        del current_file_content  # prompt already carries bounded file context
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a scoped local build worker. Return ONLY the complete updated "
                        "target file inside a single fenced code block."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = f"HTTP {exc.code}"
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
            return WorkerResult(False, "", self.model, estimate_tokens(prompt), 0, detail)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return WorkerResult(False, "", self.model, estimate_tokens(prompt), 0, str(exc))

        choices = body.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content", ""))

        usage = body.get("usage") or {}
        p_tok = int(usage.get("prompt_tokens") or estimate_tokens(prompt))
        o_tok = int(usage.get("completion_tokens") or estimate_tokens(content))
        return WorkerResult(True, content, self.model, p_tok, o_tok)
