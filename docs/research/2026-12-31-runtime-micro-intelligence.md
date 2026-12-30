# RT-11: Adaptive information efficiency and transferable micro-intelligence

Date: 2026-12-31 (Cyprus). Baseline: 5379f81c9a547a257ff998c87229f7033a9b7a6b.
Status: LAB ONLY / research backlog; all external material is TAINTED_EXTERNAL.
Target-hardware evidence: UNMEASURED. No download, installation, training, model
dispatch, new dependency or change to runtime contracts. This packet preserves
previous source research (retrieved 2026-12-30/31); upstream versions/commit pins,
maintenance checks and license/data eligibility need separate verification before
experiments. Refer to [RT-06](2026-12-30-runtime-semantic-communication.md) for
semantics and [device portability](2026-12-30-device-portability-and-scale.md)
for hardware profiles.

## Product division and priority

Product A (final AI-OS): deterministic reflexes first; micro-models for bounded
classification, intent and tool proposals; 0.5–4B specialists for bounded
cognition; larger qualified inference only when required. Reuse a pinned base,
select a specialist skill when applicable, and abstain/escalate otherwise.
No model result, adapter or learned representation confers permissions.
Product B (Studio): research, approved training data curation, offline candidate
training, regression/retention evaluation and artifact provenance. No shipping
dependency on Studio/Forge or its PIR registry. Do not delay current Studio
admission work to pursue this research.

## Source and claim register

| ID | Candidate / reported finding | Primary evidence | Verdict |
|---|---|---|---|
| RT-11-C01 | Compact typed context, exact retrieval and references; eliminate repetitive representation, not semantics. Claimed 20–45% prompt savings is not a measured result. | [RT-06](2026-12-30-runtime-semantic-communication.md), [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) | P1: matched benchmark |
| RT-11-C02 | Q8/Q4 KV cache: possible memory reduction versus FP16, geometry/backend dependent; quantization overhead and semantic regression possible. | [llama.cpp server](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md) | P1: pinned compatible runtime test |
| RT-11-C03 | TurboQuant-style rotated low-bit KV cache, potential additional savings with variable speed/quality. Community fork is not a qualified upstream dependency. | [implementation benchmarks](https://github.com/AmesianX/TurboQuant), [research](https://arxiv.org/abs/2504.19874) | P3 research; pin and verify before use |
| RT-11-C04 | SuperBPE cross-whitespace merges: 8B study standard 4.46 bytes/token, mean score 39.8%; max compression 6.63/42.9%; accuracy-oriented 6.09/43.8%; authors report ~27% less inference compute in their setting. HumanEval pass@10 15.9→13.4, MBPP 27.5→28.3; compression is not universally better coding. | [paper](https://arxiv.org/abs/2503.13423), [project](https://superbpe.github.io/), [models](https://huggingface.co/collections/UW/superbpe), [multilingual tradeoffs](https://aclanthology.org/2026.mellm-1.27/) | P2 CPU tokenizer-only tests; new tokenizer needs compatible trained weights |
| RT-11-C05 | Byte Latent Transformer: variable entropy-driven byte patches, up to 50% inference FLOP savings reported for particular comparisons, not a drop-in tokenizer or hardware speed prediction. | [BLT paper](https://arxiv.org/html/2412.09871v1) | P3 architecture research |
| RT-11-C06 | DeepSeek CSA2/FP4 reported ~890 bytes/token global KV cache, not total memory; model architecture differs and frontier weights do not fit target laptop. | [technical report](https://arxiv.org/html/2609.19969v1) | P3 reference only |
| RT-11-C07 | Token ID packing: 17–18 bits for 128k–200k IDs vs 32 bits; potential 43.75–46.875% payload saving before framing. Zstd is a storage/IPC experiment, not attention-cache compression. No universal <1 byte/token guarantee. | arithmetic; [Zstandard specification](https://www.rfc-editor.org/rfc/rfc8878.html) | P3 only if profiling identifies I/O bottleneck |
| RT-11-C08 | Byteification of pretrained backbones: initial frozen-backbone local encoder/decoder learning then joint adaptation; full conversion reported 49.1B training tokens, beyond target budget. H100 prefill crossover at ~6.6 bytes/patch is hardware-specific. | [Nature full text](https://pmc.ncbi.nlm.nih.gov/articles/PMC13686933/), [official implementation](https://github.com/allenai/bolmo-core) | P3 reference |
| RT-11-C09 | Preliminary Qwen3 0.6B byteification: baseline mean 56.67, stage 1 52.79, teacher-assisted 55.92 per authors' repo; not production model or local speed proof. | [official experiment](https://github.com/allenai/bolmo-core/blob/main/QWEN3_06B_RESULTS.md) | P3 tiny-model lab |
| RT-11-C10 | Compatible task arithmetic transfers an instruction-tuning delta from Olmo3 into Bolmo 7B while keeping byte modules unchanged; comparable IFEval without additional training for this transfer. Not general cross-family weight transfer. | [Nature task arithmetic](https://pmc.ncbi.nlm.nih.gov/articles/PMC13686933/#Sec13), [task arithmetic](https://arxiv.org/abs/2212.04089) | P2 same-base adapter/delta comparison first |
| RT-11-C11 | LoRA routing stores small independent skills against one base; per-request adapter identity matters for batching and KV cache; verify installed support. | [PEFT](https://huggingface.co/docs/peft/main/developer_guides/model_merging), [QLoRA](https://arxiv.org/abs/2305.14314), [llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md), [S-LoRA](https://arxiv.org/abs/2311.03285) | P1 first skill experiment |
| RT-11-C12 | TIES trims/aligns updates, DARE sparsifies/rescales; [MergeBench](https://arxiv.org/abs/2505.10833) evaluates 2–9B and finds stronger bases generally merge better. A [systematic study](https://arxiv.org/html/2511.21437v1) finds task arithmetic more consistently useful than complex merging in its tested heterogeneous setups. No evidence of universal gain below 1B. | [TIES](https://arxiv.org/abs/2306.01708), [DARE](https://arxiv.org/abs/2311.03099), [MergeKit](https://github.com/arcee-ai/mergekit) | P2 controlled candidate, never auto-promote |
| RT-11-C13 | READ constrains newer LoRA skills to read earlier adapter computations without writing them; authors report >20 SuperGLUE points and >7 domain points in tested comparisons, foldable updates. No security or general retention guarantee. | [READ](https://arxiv.org/abs/2609.31600) | P3 experimental |
| RT-11-C14 | Byte-level/cross-tokenizer distillation may transfer teacher knowledge using shared byte interface, not arbitrary weight arithmetic; probability-level distillation requires suitable logits, not ordinary API responses. | [tiny byte-level distillation](https://arxiv.org/abs/2609.12303), [cross-tokenizer distillation](https://arxiv.org/abs/2604.07466), [ByT5](https://arxiv.org/abs/2105.13626) | P3 lab |
| RT-11-C15 | Continual learning via adapter composition/merge, including few-example mixing and routing; results dependent on tasks, training and base. Merging can degrade safety and prior skills. | [Merge to Learn](https://arxiv.org/html/2410.12937v1), [LoRAHub](https://arxiv.org/abs/2307.13269), [TaDA](https://arxiv.org/abs/2606.05016), [safety regression](https://arxiv.org/abs/2406.14563), [merge safety](https://arxiv.org/abs/2604.00627) | P2/P3 evaluate retained skills and refusal separately |

Byteification reported Qwen3 8B vs Bwen 8B: overall 70.3/69.8, character
understanding 66.2/78.9, code single attempt 45.8/39.6, code 16 attempts
60.7/69.0, math 68.2/60.2. These paper-specific numbers are not transferable
without reproduction and matching metrics. Bolmo 1B reported about 1.5B actual
parameters and 5.88 GB stored FP32 weights (FP16 weight-only estimate ~2.94 GB);
custom Transformers/xLSTM runtime, no confirmed LM Studio/llama.cpp support.
[Model](https://huggingface.co/allenai/Bolmo-1B), [dataset](https://huggingface.co/datasets/allenai/bolmo_mix).
Never infer runtime peak from weight-only size.

## Micro-model candidate inventory (RT-11-C16)

Unqualified candidates; published size/role and file sizes are observations,
not capability guarantees, readiness, or ongoing provider availability.

| Candidate | Size | Example bounded role | Primary source |
|---|---:|---|---|
| FunctionGemma | 270M | Typed intent/tool proposal; reported 58→85% mobile-action evaluation after specialization | [model](https://huggingface.co/google/functiongemma-270m-it) |
| LittleLamb ToolCalling | 300M | Tool selection | [model](https://huggingface.co/MultiverseComputingCAI/LittleLamb-ToolCalling) |
| LFM2.5 | 350M | Classification/extraction; reported Q4_K_M GGUF ~219 MB | [model](https://huggingface.co/LiquidAI/LFM2.5-350M-GGUF) |
| Qwen2.5-Coder | 0.5B | FIM baseline and separate instruct bounded repair | [base](https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B), [instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct) |
| Qwen3.5 | 0.8B | Short triage; qualify modality/runtime independently | [model](https://huggingface.co/Qwen/Qwen3.5-0.8B) |
| MobileLLM-R1 | 950M | Experimental reasoning | [repo](https://github.com/facebookresearch/MobileLLM-R1) |
| LFM2.5 Thinking | 1.2B | Short complex planning | [model](https://huggingface.co/LiquidAI/LFM2.5-1.2B-Thinking) |
| BitNet | 2B | CPU native low-bit inference reference | [repo](https://github.com/microsoft/BitNet) |
| ByT5 Small / Bolmo | separate families | Byte extraction / Unicode benchmark | [ByT5](https://arxiv.org/abs/2105.13626), [Bolmo](https://huggingface.co/allenai/Bolmo-1B) |

First comparison: deterministic script vs available conventional tiny model
vs candidate FunctionGemma/LittleLamb/LFM, CPU only if admitted. Do not download
these simply to populate a list; first check existing model inventory and
known-good profiles, then exact weights/hash/license/template/runtime.

## Skill package experiment (RT-11-C10–15)

A compatible delta is specialist weights minus the exact originating base
weights; candidate = compatible backbone plus alpha times the delta. Match
architecture, layer names/shapes, base revision, tokenizer, dtype and applicable
training history. For LoRA store rank, target modules, matrix shape, scaling,
adapter version/hash, base and prompt-template hash. Compare routed individual
adapter, compatible merged adapter and no-adapter baseline. For Qwen2.5-Coder
0.5B rank-8 FP16 using published [geometry](https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct/raw/main/config.json),
calculated weight-only estimates ~1.03 MiB for Q/V, ~8.39 MiB for attention+MLP;
ten ~10–84 MiB. Verify exact module sizes before budgeting; optimizer,
activations, KV, workspace, cache reload, quantization and runtime memory extra.
Merge in compatible floating point then verify separately after quantization;
retain unchanged baseline. Distillation uses approved provenance-tagged
examples, including negatives and correct abstentions. No proprietary model
weights or permission to train on hosted outputs implied: verify terms, data
rights and privacy first. No uncontrolled self-training or learned policy.

## 5-point gate and experiment queue

1. Upstream: paper evidence vs code release/commit separate; check actual
   licensing, maintenance and supported architecture/backend per candidate.
2. Physics: all RSS/VRAM/watts/latency/rollback timings UNMEASURED. Target i7-11800H,
   16 GiB-class RAM, RTX 3060 6 GiB; hard combined RAM 13,500 MiB, internal
   VRAM 5,300 MiB / external 4,800 MiB, one resident GPU model. Fresh required
   telemetry and authoritative active-job inventory plus independent admission;
   missing required data HOLD. Never increase ceilings by learning.
3. Fast first: CPU-only tokenizer/format comparison on pinned code, English,
   Greek, Unicode, logs and typed messages; preserve code indentation,
   all constraints and provenance. Exact schema/semantic check. Test CPU
   micro-specialists with short prompts. GPU Qwen 4B KV FP16/Q8/Q4 at 2K/4K/8K
   only after trusted admission; actual backend support must be established.
4. Hold-out quality: frozen >=20 representative tasks and >=2 trials each,
   rotate order, same artifacts/task/verifier, separate cold/warm states.
   Measure exact accepted tool arguments, semantic correctness, refusal,
   abstention, previous-skill retention, failures, retries, rebuild cost,
   bytes/sec for cross-tokenizer comparisons, TTFT, wall time, peak resources,
   energy if available, verified results/hour. Compare storage/IPC separately.
   Zero accepted invalid authority/identity, no correctness or safety regression;
   provisional target >=10% verified throughput gain or justified error
   reduction, no cost/resource regression. No fabricated zero metrics.
5. Failure and rollback: misrouting, incompatible adapter/quantization,
   stale cache, multilingual regressions, lost skill, unsafe answer or
   over-budget work all reject candidate or abstain. Keep pinned prior artifact,
   exact revision and independent verifier receipts. Never replace the known
   good model or permit native execution through research. Rollback time unknown.

Further primary-source research queue: tiny model task-specific benchmarks
and licensing; cross-tokenizer teacher/student transfer; LoRA interference
and continual learning; quantized adapter/KV compatibility; evidence-aware
routing with calibration; CPU/vector instruction coverage and cross-device
energy; exact typed input/output integrity. Keep failed experiments, not just
winners. Record Studio PIR model load, queue, generation, verify and host
operations using the existing registry; names/coverage to be matched to actual
catalog, not new metrics inferred from this packet. Runtime implementation
mapping is deferred to a reviewed ADR: existing model manifest, shared inference
plan, typed intent and skill-manifest interfaces; no replacement ABI, new
scheduler or automatic promotion. Read current contracts before any change.

Verdict: LAB ONLY; prioritized practical candidates with source-backed
hypotheses and explicit negative evidence. Release HOLD, approval AWAITING_HUMAN,
readiness 38/100 remain unchanged.
