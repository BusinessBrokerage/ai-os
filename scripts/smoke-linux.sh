#!/usr/bin/env bash
# Run inside the built bootc image, with sdk/python/libaios.py mounted read-only.
set -euo pipefail

echo "=== Release binaries ==="
/usr/bin/ai-osd --demo-taint-audit
/usr/bin/ai-osd-pilot --demo-pilot | jq -e . >/dev/null
/usr/bin/ai-ctl status | jq -e . >/dev/null
/usr/bin/ai-ctl psi | jq -e . >/dev/null
/usr/bin/ai-ctl thermal --cpu 85 --gpu 60 | grep THROTTLE_BACKGROUND >/dev/null
/usr/bin/ai-ctl thermal --battery | grep SUSPEND_GPU_TO_D3COLD >/dev/null
/usr/bin/ai-ctl plan-inference --difficulty architectural --context rust | grep rust-systems >/dev/null
/usr/bin/ai-ctl plan-inference --difficulty long --context bash --external-monitor | grep long-context >/dev/null
/usr/bin/ai-hw-probe --simulate-rtx3060 >/dev/null
test -x /usr/bin/llama-server
test -x /usr/bin/llama-bench
test -r /usr/libexec/ai-os/gaming_yield.py
[[ $(< /proc/1/comm) != systemd ]]

echo "=== Live AF_UNIX daemon and Python SDK ==="
/usr/bin/ai-osd --serve --socket /tmp/ai-osd.sock --runtime-dir /tmp/probe-fixture &
AIOSD_PID=$!
trap 'kill "$AIOSD_PID" 2>/dev/null || true' EXIT
for _ in {1..30}; do
    if [[ -S /tmp/ai-osd.sock ]]; then break; fi
    sleep 0.1
done
test -S /tmp/ai-osd.sock
python3 -B - <<'PY'
import importlib.util
spec = importlib.util.spec_from_file_location("libaios", "/tmp/libaios.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cli = mod.AiosClient("/tmp/ai-osd.sock")
st = cli.get_status()
assert st["ok"] and st["result"]["status"] == "serving", st
hw = cli.probe_hardware()
assert hw["ok"] and hw["result"]["vram_cap_mb"] == 5300 and hw["result"]["simulated"] is True, hw
exfil = cli.evaluate_intent("network_connect", "evil.example:443", tainted=True, secret_read=True)
assert exfil["ok"] and exfil["result"]["decision"] == "DENY_SECRET_EXFILTRATION", exfil
yld = cli.yield_vram_for_game()
# This isolated pre-boot process has neither a running router nor systemd.
assert yld["ok"] is False and yld["result"]["yielded"] is False, yld
assert yld["result"]["ai_vram_mb"] is None and yld["result"]["exit_code"] != 0, yld
print("PASS: missing router fails closed; no live GPU measurement")
plan = cli.select_inference_plan(difficulty="architectural", context="crates/ai-osd/src/main.rs")
assert plan["ok"] and plan["result"]["preset"] == "deep-architect" and plan["result"]["lora_name"] == "rust-systems", plan
print("PASS: live AF_UNIX libaios SDK roundtrip")
PY

echo "=== Installed yield helper: simulated router and GPU fixture ==="
python3 -B - <<'PY'
import importlib.util
import json
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("gaming_yield", "/usr/libexec/ai-os/gaming_yield.py")
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)
with patch.object(hook.http.client, "HTTPConnection") as connect, \
     patch.object(hook.subprocess, "check_output") as smi, \
     patch.object(hook.subprocess, "call") as service:
    conn = connect.return_value
    conn.getresponse.return_value.status = 200
    conn.getresponse.return_value.read.return_value = b'{"data":[{"id":"fixture","status":{"value":"loaded"}}]}'
    smi.return_value = "game, 2000\nllama-server, 0\n"
    assert hook.main("unload") == 0
    service.assert_not_called()
    request = conn.request.call_args.args
    assert request[:2] == ("POST", "/models/unload") and json.loads(request[2]) == {"model":"fixture"}
    smi.assert_called_once()
print("PASS: fixture verified per-model POST and zero AI memory")
PY

echo "=== Shell scripts, Greenboot and assets ==="
for s in ai-os-boot-verify ai-os-ebpf-check ai-os-thermal-guard ai-os-checkpoint \
    ai-os-status ai-os-taint-badge ai-os-gaming-yield ai-os-fetch-models ai-os-lora-swap \
    ai-os-kv-slot ai-os-voice-ctl ai-os-zram-check ai-os-gpu-yield-test ai-os-first-boot-check \
    ai-os-first-boot ai-os-ghostpill-action; do
    test -x "/usr/bin/$s"
    bash -n "/usr/bin/$s"
done
/usr/bin/ai-os-lora-swap --dry-run swap 0 1.0 | jq -e . >/dev/null
/usr/bin/ai-os-kv-slot --dry-run clone base.bin session.bin | jq -e . >/dev/null
/usr/bin/ai-os-voice-ctl --dry-run status | jq -e . >/dev/null
/usr/bin/ai-os-zram-check --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
/usr/bin/ai-os-gpu-yield-test --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
/usr/bin/ai-os-first-boot-check --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
test -x /usr/lib/greenboot/check/required.d/20-ai-os-health.sh
test -x /etc/greenboot/check/required.d/20-ai-os-health.sh
bash -n /usr/lib/greenboot/check/required.d/20-ai-os-health.sh
/usr/lib/greenboot/check/required.d/20-ai-os-health.sh --dry-run | jq -e '.ok == true and .dry_run == true' >/dev/null
test -f /usr/share/ai-os/boot-system-prompt.txt
jq -e '.additionalProperties == false' /usr/share/ai-os/goals.schema.json >/dev/null
rpm -q greenboot
systemctl is-enabled greenboot-healthcheck.service
systemctl is-enabled ai-os-first-boot.service
grep -q "/var/lib/ai-os/skills/candidates" /usr/lib/tmpfiles.d/ai-os.conf
test -x /usr/bin/ai-os-ghostpill
/usr/bin/ai-os-ghostpill --demo | jq -e . >/dev/null
/usr/bin/ai-os-ghostpill-action --dry-run approve req-1 | jq -e . >/dev/null
for s in ai-os-boot-verify ai-os-ebpf-check ai-os-status ai-os-taint-badge ai-os-thermal-guard; do
    out=$("/usr/bin/$s")
    echo "$s: $out"
    jq -e . <<< "$out" >/dev/null
done

echo "=== Systemd units, nftables, PipeWire and tmpfiles ==="
for u in ai-core.slice ai-hw-probe.service ai-osd.service ai-cpu-router.service ai-gpu-router.service \
    ai-os-first-boot.service ai-os-airgap.service ai-os-thermal-guard.service \
    ai-os-thermal-guard.timer ai-os-ghostpill.service; do
    test -f "/usr/lib/systemd/system/$u"
done
# The voice unit references a binary that is not shipped in this profile.
test ! -e /usr/lib/systemd/system/ai-voice.service
test -f /etc/nftables/ai-os-airgap.nft
test -f /usr/share/ai-os/lora-adapters.manifest.json
test -f /etc/skel/.config/pipewire/pipewire.conf.d/90-ai-os-voice-duck.conf
test -f /usr/lib/bootc/kargs.d/20-ai-os.toml
test -f /usr/lib/sysctl.d/99-ai-os-vm.conf
test -f /usr/lib/systemd/zram-generator.conf.d/99-ai-os-zram.conf
test -f /usr/share/ai-os/cpu-cocktails.json
test -f /usr/share/ai-os/hud/MorphogenicShell.qml
test -f /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag
test -s /usr/share/ai-os/hud/shaders/morphogenic_membrane.frag.qsb
grep -q "kv-cache" /usr/lib/tmpfiles.d/ai-os.conf
grep -q "loras" /usr/lib/tmpfiles.d/ai-os.conf
grep -q "snapshots" /usr/lib/tmpfiles.d/ai-os.conf
echo "ALL PRE-BOOT LINUX SMOKE CHECKS PASSED"
