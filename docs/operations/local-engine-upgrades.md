# Local Engine Supervision and Retry Governor (L-118)

## Generation Defaults
The `LocalGatewayBackend` enforces strict reasoning limits by default, setting `reasoning_effort none`. Scoped generation allocates proportional `max_tokens`, ranging from 512 to 4096 tokens (defaulting to 2048 for new files). The system rejects outputs where the `finish_reason length` exceeds bounds, marking them as `bad_output`.

## Retry Governor
The retry logic follows a strict progression:
- **Attempt 1**: Executes one generation at temperature 0.15.
- **Bad Output Handling**: If marked `bad_output`, the system performs at most one additional retry using standard parameters.
- **Oracle Verification**: For `verify_failed` cases, the engine attempts oracle temperatures of 0.25, 0.55, and 0.80 sequentially.
- **Termination Conditions**: A `backend_error` stops execution immediately without further retries.

## Resource Budgets & Feedback
Per-ticket budgets are capped at 12,000 local tokens and a strict timeout of 90,000 ms (90 seconds). Failed verification feedback is compacted to exactly 600 characters to reduce log noise.

## Quality Gate Rules
The quality gate enforces the following rejections:
- Presence of U+FFFD replacement character.
- Control characters in output streams.
- Empty or truncated output.
- Missing code fences in generated blocks.
- Local file content remaining unchanged after generation.

Upon failure, verification rolls back the target file state before attempting a retry to ensure data integrity.

## Gateway Health & Routing
The gateway auto-probe runs concurrently and caches health checks for 30 seconds. The `--route auto` flag reuses this cached health status to avoid redundant probes.

## Ledger Reporting
Reports aggregate `recent_route_stats` over the last 20 signals, tracking:
- `wasted_local_tokens`
- `productive_local_tokens`
- `local_token_waste_pct`
- `net_saved_tokens_estimate`

Significant degradation triggers a shift in routing to a healthy fallback node.

## Operations Commands
```bash
python tools/ai-forge.py health
python tools/ai-forge.py run L-118 --backend local --route auto
python tools/ai-forge.py report
```
