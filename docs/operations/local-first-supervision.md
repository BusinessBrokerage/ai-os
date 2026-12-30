# Local-First Supervision Runbook (L-117)

## Hardware & Model
- **GPU**: RTX 3060 6 GB resident model only.
- **Model**: `qwen3.5-4b-mtp@q4_k_m`.
- **Startup**: `lms server start --gpu max -c 12288 --parallel 1` (load model immediately).

## Endpoint Protocol
- **Gateway**: Always use `http://127.0.0.1:12349/v1/chat/completions`.
- **Forbidden**: Never call `:1234` directly.
- **Resolution Order**: CLI args → Env (`AI_OS_LLM_ENDPOINT`, `AI_FORGE_ENDPOINT`) → `tools/ai_forge/state/settings.json` → `GPU_DEFAULT_ENDPOINT`.

## Backend Logic (LocalGatewayBackend)
- Sends `reasoning_effort: none` to suppress thinking tokens.
- Retries once without reasoning on HTTP 400/422 responses.

## Local Worker Parity (`scripts/local_worker.py`, offline-tested only)
- Scout (`lfm3-1.7b@q4_k_m`, 4096 ctx) and builder (`qwen3.5-4b-mtp@q4_k_m`, 8192 ctx) mirror `tools/ai_forge/profiles/*-single.json`.
- Sends `reasoning_effort: none`; retries once without it only when HTTP 400/422 mentions `reasoning_effort`.
- Rejects `input + output` tokens above the role context or unknown roles before any POST.
- Verify offline: `python -B scripts/local_worker.py --self-test` and `python -B -m unittest scripts.test_local_worker -v`. Loopback fixtures only; live local inference remains subject to trusted admission.

## Supervision Ladder
1. **Tier 0 Audit**: Deterministic, 0-token checks for safety.
2. **Tier 2 Builder**: Local gateway execution with `verify_cmd`.
   - Automatic rollback on failed verification.
   - No-op edit rejection.
   - Max 2 local attempts allowed.
3. **Escalation**: If Tier 2 fails, emit a compact ≤1,500-token escalation pack to `tools/ai_forge/escalations/`.

## Operations Commands
```bash
python tools/ai-forge.py health
python tools/ai-forge.py list
python tools/ai-forge.py run L-117 --backend local --route auto
python tools/ai-forge.py report
```
