"""Passive Windows TCP observations and endpoint hints. Never contact an endpoint."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time

from .governor import _number
from .governor_inventory import SOURCES
from .governor_telemetry import live_processes
from .policy import CPU_DEFAULT_ENDPOINT, GPU_DEFAULT_ENDPOINT

_PORTS = (12349, 8080, 8081, 1234, 11434)
_RUNTIMES = {"lm studio": "lm-studio", "lms": "lm-studio", "ollama": "ollama",
             "ollama app": "ollama", "ollama_llama_server": "ollama", "llama-server": "other-runtime"}
_CLIENTS = {"cline": "cline", "opencode": "opencode", "ai-forge": "forge"}
_ROUTES = {f"http://127.0.0.1:{port}{suffix}": port for port in _PORTS
           for suffix in ("/v1", "/v1/chat/completions")}
_ROUTES["http://127.0.0.1:11434"] = 11434


def _read_config(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if type(data) is dict else {}
    except (OSError, ValueError, RecursionError):
        return {}


def endpoint_hints(root, env):
    """Local defaults/overrides only. Never read IDE profiles or emit raw URLs."""
    saved = _read_config(root / "tools/ai_forge/state/settings.json")
    template = _read_config(root / "workstation/opencode/opencode.json").get("baseURLs")
    gpu, cpu = env.get("AI_OS_LLM_ENDPOINT"), env.get("AI_OS_CPU_ENDPOINT")
    return {
        "forge": (gpu or env.get("AI_FORGE_ENDPOINT") or saved.get("endpoint") or GPU_DEFAULT_ENDPOINT,
                  cpu or saved.get("cpu_endpoint") or CPU_DEFAULT_ENDPOINT),
        "studio": (gpu or "http://127.0.0.1:8080/v1/chat/completions", cpu or CPU_DEFAULT_ENDPOINT),
        "opencode": tuple(template) if type(template) is list else (),
        "cline": (),  # no authenticated IDE collector
        "lm-studio": (),
        "ollama": (env["OLLAMA_HOST"],) if env.get("OLLAMA_HOST") else (),
    }


def _windows_tcp():
    if os.name != "nt":
        return None
    # Fixed local query. No command lines, remote addresses or profile scripts.
    script = r"""
$ErrorActionPreference = 'Stop'
$names = @{}
Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName.ToLowerInvariant() }
$tcp = @(Get-NetTCPConnection -State Listen,Established)
$ports = @(12349,8080,8081,1234,11434)
$tcp | Where-Object { $_.State -eq 'Listen' -and
    $names[[int]$_.OwningProcess] -in 'lm studio','lms','ollama','ollama app','ollama_llama_server','llama-server'
} | ForEach-Object { $ports += $_.LocalPort }
$rows = @($tcp | ForEach-Object {
    $listen = $_.State -eq 'Listen'
    $port = if ($listen) { $_.LocalPort } else { $_.RemotePort }
    $address = if ($listen) { $_.LocalAddress } else { $_.RemoteAddress }
    $name = $names[[int]$_.OwningProcess]
    if ($port -in $ports) {
        [pscustomobject]@{listen=$listen;port=[int]$port;loopback=($address -eq '127.0.0.1');
                          pid=[int]$_.OwningProcess;name=$name}
    }
} | Select-Object -First 1025)
ConvertTo-Json -InputObject $rows -Compress
"""
    try:
        exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", script],
                                capture_output=True, check=True, timeout=5)
        return json.loads(result.stdout)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, RecursionError):
        return None



# Only recognizable executable names are route hints. Python and Node cannot
# distinguish Forge/Studio (or an IDE extension) from unrelated workloads.
_SOURCE_HINTS = {**{k: v for k, v in _RUNTIMES.items() if v in SOURCES}, **_CLIENTS}
_SOURCE_GAPS = {
    "forge": "running Forge authenticated report and owned job bindings",
    "studio": "running Studio authenticated report and owned job bindings",
    "cline": "live IDE extension authenticated report and actual worker bindings",
    "opencode": "live runtime authenticated report, provider route and worker bindings",
    "lm-studio": "running service authenticated report, resident model and worker bindings",
    "ollama": "running service authenticated report, resident model and worker bindings",
}


def _candidate_map(census):
    if (type(census) is not dict or census.get("scope") != "windows_candidate_observation"
            or census.get("scan_ok") is not True or census.get("candidate_stable") is not True
            or census.get("jobs_complete") is not False
            or census.get("inventory_verified") is not False
            or type(census.get("processes")) is not list or len(census["processes"]) > 8192):
        return None
    result = {}
    for item in census["processes"]:
        if (type(item) is not dict or type(item.get("pid")) is not int
                or not 0 < item["pid"] < 2**32 or item["pid"] in result
                or type(item.get("name")) is not str or not item["name"].strip()
                or item.get("platform") != "windows" or item.get("epoch") != "windows-filetime-v1"
                or type(item.get("birth")) is not str
                or not re.fullmatch(r"[1-9][0-9]{0,19}", item["birth"])
                or int(item["birth"]) >= 2**64):
            return None
        name = item["name"].lower().removesuffix(".exe")
        result[item["pid"]] = (name, item["birth"])
    return result


def _source_coverage(routes, sockets, before, after, *, fresh):
    """Bracket passive socket observations with candidate name/birth snapshots.

    This is correlation, not an authenticated source, socket birth, executable
    attestation, complete process inventory, or exclusive routing proof.
    """
    first, second = _candidate_map(before), _candidate_map(after)
    stable = fresh and first is not None and second is not None and first == second
    result = {}
    for source in SOURCES:
        linked = set()
        candidates = set()
        source_sockets = {(pid, name, port, listen) for pid, name, port, listen in sockets
                          if _SOURCE_HINTS.get(name) == source}
        if stable:
            candidates = {pid for pid, (name, _birth) in first.items()
                          if _SOURCE_HINTS.get(name) == source}
            for pid, name, port, listen in sockets:
                if pid in candidates and first[pid][0] == name:
                    linked.add((pid, name, port, listen))
        result[source] = {
            "status": "INCOMPLETE", "live_source_verified": False,
            "route_hint_ports": routes[source],
            "stable_name_candidate_count": len(candidates) if stable else None,
            "correlated_socket_count": len(linked) if stable else None,
            "uncorrelated_source_socket_count": len(source_sockets - linked) if stable else None,
            "candidate_correlation": "sampled_name_and_birth_only" if stable else "unavailable",
            "missing_evidence": [_SOURCE_GAPS[source], "complete independent host inventory",
                                 "protected reservation and fresh trusted telemetry",
                                 "exclusive gateway and request enforcement"],
        }
    return result


def coverage(hints, rows, *, captured_at, census_before=None, census_after=None, round_elapsed=None):
    """Classify potential routes, never infer exclusivity from port or process name."""
    issues = set()
    routes = {}
    listeners, connections, sockets = [], [], []
    if type(hints) is not dict or set(hints) != set(SOURCES):
        issues.add("source_set_incomplete")
        hints = {}
    for source in SOURCES:
        endpoints = hints.get(source)
        ports = set()
        if type(endpoints) is not tuple or not 1 <= len(endpoints) <= 16:
            issues.add(f"{source}:missing_route")
        else:
            for url in endpoints:
                port = _ROUTES.get(url) if type(url) is str and len(url) <= 256 else None
                if port is None:
                    issues.add(f"{source}:unknown_endpoint")
                else:
                    ports.add(port)
                    if port != 12349:
                        issues.add(f"{source}:alternate_route")
            if len(ports) > 1:
                issues.add(f"{source}:multiple_routes")
        routes[source] = sorted(ports)

    if (not _number(captured_at) or not 0 <= time.time() - captured_at <= 5
            or (round_elapsed is not None and
                (not _number(round_elapsed) or round_elapsed > 5))):
        issues.add("stale_scan")
    if type(rows) is not list or len(rows) > 1024:
        issues.add("tcp_scan_unavailable")
        rows = []
    for row in rows:
        if (type(row) is not dict or type(row.get("listen")) is not bool
                or type(row.get("loopback")) is not bool or type(row.get("port")) is not int
                or not 1 <= row["port"] <= 65535 or type(row.get("pid")) is not int
                or not 0 < row["pid"] <= 0xffffffff or type(row.get("name")) is not str
                or not row["name"].strip()):
            issues.add("unknown_socket_owner")
            continue
        port = row["port"]
        sockets.append((row["pid"], row["name"].lower().removesuffix(".exe"), port, row["listen"]))
        runtime = _RUNTIMES.get(row["name"].lower())
        item = {"port": port, "loopback": row["loopback"], "runtime_hint": runtime}
        if not row["loopback"]:
            issues.add("noncanonical_address")
        if row["listen"]:
            listeners.append(item)
            if port not in _PORTS:
                issues.add("unclassified_runtime_listener")
            elif port != 12349:
                issues.add("alternate_listener")
            elif runtime:
                issues.add("runtime_on_gateway_port")
        else:
            item["client_hint"] = _CLIENTS.get(row["name"].lower())
            connections.append(item)
            if port not in _PORTS:
                issues.add("unclassified_runtime_connection")
            elif port != 12349:
                issues.add("alternate_connection")
        if port == 1234:
            issues.add("direct_lm_port_listener" if row["listen"] else "direct_lm_port_connection")
        if port == 11434:
            issues.add("direct_ollama_port_listener" if row["listen"] else "direct_ollama_port_connection")
    gateways = [item for item in listeners if item["port"] == 12349]
    if not gateways:
        issues.add("gateway_missing")
    if len(gateways) > 1:
        issues.add("gateway_conflict")
    sources = _source_coverage(routes, sockets, census_before, census_after,
                               fresh="stale_scan" not in issues
                               and "tcp_scan_unavailable" not in issues
                               and "unknown_socket_owner" not in issues)
    return {"mode": "passive_gateway_observation", "route_hint_ports": routes,
            "source_coverage": sources,
            "listeners": listeners, "connections": connections, "findings": sorted(issues),
            "unverified_sources": list(SOURCES), "exclusive_gateway_verified": False,
            "inventory_verified": False, "decision": "HOLD", "authorizes_dispatch": False}


def observe_gateway():
    started = time.time()
    monotonic_start = time.monotonic()
    hints = endpoint_hints(Path(__file__).resolve().parents[2], os.environ)
    before = live_processes()
    rows = _windows_tcp()
    after = live_processes()
    return coverage(hints, rows, captured_at=started, census_before=before, census_after=after,
                    round_elapsed=time.monotonic() - monotonic_start)


if __name__ == "__main__":
    print(json.dumps(observe_gateway(), indent=2))
