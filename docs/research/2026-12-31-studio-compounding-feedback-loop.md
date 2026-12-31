# Studio: compounding engineering feedback loop (attachment evaluation)

Source: owner-supplied ai_os_compounding_feedback_loop_analysis.md, 2026-12-31.
Reviewed independently and primary sources checked. Scope Product B (Studio);
transfer candidates only to [RT-15](2026-12-31-runtime-compounding-intelligence.md).
No new dependency, service, authority, runtime dispatch or release permission.

## Evidence and correction

- [Every compound engineering](https://every.to/guides/compound-engineering):
  plan/work/review/learning capture; 80/20 is practitioner guidance rather than
  experimentally proven staffing allocation. Plugin counts not verified.
- [Rahul Garg feedback flywheel](https://www.martinfowler.com/articles/reduce-friction-ai/feedback-flywheel.html):
  context, instruction, workflow and failure signals feed maintained artifacts.
  Proposals require review before shared context changes.
- [OpenAI agent improvement loop](https://developers.openai.com/cookbook/examples/agents_sdk/agent_improvement/guides/agent_improvement_loop/readme):
  trace, feedback, eval, HALO diagnosis and Codex handoff; demonstrative tutorial,
  not proof that extra dependencies are needed in Studio.
- [Anthropic eval guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents):
  20-50 real failure tasks can be a starting set. Separate capability and
  regression suites; distinguish pass@k (at least one) and pass^k (all trials);
  fixed k, sample size, identical independent grader.
- [Airbnb AITL EMNLP 2025](https://aclanthology.org/2025.emnlp-industry.135/):
  40 human support agents, over 5,000 cases; authors report +11.7% recall@75,
  +14.8% precision@8, +8.4% helpfulness and +4.5% adoption. The 20 percentage
  point decay statement is from separate news-QA research, not this pilot.
- [GEPA](https://arxiv.org/abs/2507.19457): paper reports average +6% vs GRPO
  (up to 20%) with up to 35x fewer rollouts and >10% vs MIPROv2; not a measured
  local wall-clock improvement.
- [vLLM APC](https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/):
  repeated exact prefixes accelerate prefill, not decode; 95% is not established.
  Current laptop has an Intel UHD integrated GPU and an RTX 3060 Laptop 6 GB
  dedicated GPU, plus i7-11800H CPU. Physical topology is heterogeneous; current
  one-resident-GPU-model policy is an admission restriction, not a hardware
  description. No new vLLM deployment. See the [heterogeneous compute research](2026-12-30-device-portability-and-scale.md#reference-laptop-heterogeneous-compute).

## Lean integration (after immediate OpenCode/cloud/local qualification)

1. Reuse ERROR_LEDGER, knowledge/lessons.jsonl, existing test runners,
   metacognitive register, CTO evidence and PIR. Trace existing failure IDs
   to fix revision, independent regression test and reproducible verification.
   No duplicate eval store or scheduler.
2. Select 20-30 sanitized historical cases; freeze independent grading,
   preserve failure outcomes and include unseen variants. Offline deterministic
   replay first. Use existing test inventory; skip no mandatory final gates.
3. Propose learning artifacts at verified checkpoint (context -> map,
   instruction -> reviewed rule proposal, workflow -> reviewed skill or script,
   error -> minimal counterexample and regression). No raw secret-bearing
   transcript retention or automatic edits to policy files.
4. Benchmark stable prefix ordering with existing model backends, exact model
   and context identities, warm/cold runs, input tokens, TTFT, total time,
   peak RAM/VRAM, success, and rework. Do not equate cache hit to success.
5. After admission, bounded candidate optimization and held-out comparisons;
   record all experiment costs, stop on diminishing returns, reject regressions,
   no automatic change to protected instructions/admission/release gates.

Verdict: practical learning-loop pattern, LAB/design candidate. No production
claims or target hardware results. Immediate priority remains OpenCode lifecycle,
cloud controlled worker, then local CPU/GPU qualification. Existing limits,
protected controls, separation of Studio and final AI-OS remain binding.
