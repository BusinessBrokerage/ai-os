// Read-only display adapter. Local JSON receipts are observations, never authority.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const MAX_BYTES = 64 * 1024;
const sha = v => typeof v === 'string' && /^[a-f0-9]{40}$/.test(v);
const count = v => Number.isSafeInteger(v) && v >= 0;
const positive = v => typeof v === 'number' && Number.isFinite(v) && v > 0;
const median = values => {
  const a = [...values].sort((x, y) => x - y);
  const i = Math.floor(a.length / 2);
  return a.length % 2 ? a[i] : (a[i - 1] + a[i]) / 2;
};
const unavailable = () => ({ status: 'UNAVAILABLE_OR_INVALID' });

// Exact filenames only; no filename/path parameters, directory scans or raw receipt output.
function readReceipt(root, name, digest = null) {
  const dir = path.join(fs.realpathSync(root), 'tools', 'ai_forge', 'state');
  const file = path.join(dir, name);
  if (fs.realpathSync(file) !== file || !fs.lstatSync(file).isFile()) throw Error('not regular local receipt');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_BYTES) throw Error('receipt limit');
    const buf = Buffer.alloc(MAX_BYTES + 1);
    let len = 0;
    while (len < buf.length) {
      const n = fs.readSync(fd, buf, len, buf.length - len, null);
      if (!n) break;
      len += n;
    }
    if (len !== stat.size || len > MAX_BYTES || fs.fstatSync(fd).mtimeMs !== stat.mtimeMs) throw Error('changed receipt');
    const raw = buf.subarray(0, len);
    if (digest !== null && createHash('sha256').update(raw).digest('hex') !== digest) throw Error('receipt digest mismatch');
    return JSON.parse(raw.toString('utf8'));
  } finally { fs.closeSync(fd); }
}

function retrieval(r) {
  if (!sha(r.revision) || r.scope !== 'offline pinned retrieval only'
      || r.identical_outputs !== true || r.verified_model_quality !== null || r.release_evidence !== false
      || !Array.isArray(r.cases) || r.cases.length !== 6
      || new Set(r.cases).size !== 6 || !r.cases.every(v => /^L-[0-9]+$/.test(v))
      || !Array.isArray(r.trials) || r.trials.length < 2 || r.trials.length > 10) return unavailable();
  for (const [i, t] of r.trials.entries()) {
    const order = i % 2 ? ['cached', 'uncached'] : ['uncached', 'cached'];
    if (t.trial !== i + 1 || JSON.stringify(t.order) !== JSON.stringify(order)
        || ![t.cached, t.uncached].every(x => x && positive(x.seconds) && count(x.git_calls))) return unavailable();
  }
  const before = median(r.trials.map(t => t.uncached.seconds));
  const after = median(r.trials.map(t => t.cached.seconds));
  if (!Number.isFinite(before / after) || !Number.isFinite(after / before)) return unavailable();
  return { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: r.revision, cases: r.cases.length,
    paired_trials: r.trials.length, median_uncached_s: before, median_cached_s: after,
    median_reduction: 1 - after / before, speedup: before / after,
    median_uncached_git_calls: median(r.trials.map(t => t.uncached.git_calls)),
    median_cached_git_calls: median(r.trials.map(t => t.cached.git_calls)),
    identical_outputs_reported: true };
}

function profile(r) {
  const policies = ['AGENTS.md', 'llms.txt'];
  // Exact identity fields must be present on BOTH sides. Missing values
  // comparing equal are not a stable source or policy observation. The local
  // receipt is still self-reported, not independently authenticated CI proof.
  const identity = s => s !== null && typeof s === 'object' && !Array.isArray(s)
    && sha(s.commit) && s.working_tree_clean === true && hex64(s.worktree_fingerprint)
    && hex64(s.pinned_tree_manifest_sha256) && count(s.pinned_tree_entry_count) && s.pinned_tree_entry_count > 0
    && exactFields(s.policy_hashes, policies) && policies.every(k => hex64(s.policy_hashes[k]));
  if (r.status !== 'PASSED' || r.stable_snapshot !== true || !identity(r.before) || !identity(r.after)
      || r.before.commit !== r.after.commit
      || r.before.worktree_fingerprint !== r.after.worktree_fingerprint
      || r.before.pinned_tree_manifest_sha256 !== r.after.pinned_tree_manifest_sha256
      || r.before.pinned_tree_entry_count !== r.after.pinned_tree_entry_count
      || policies.some(k => r.before.policy_hashes[k] !== r.after.policy_hashes[k])
      || ![r.tests_run, r.skipped, r.subprocess_spawns_in_test_process].every(count)
      || r.tests_run <= r.skipped || r.failures !== 0 || r.errors !== 0
      || r.unexpected_successes !== 0 || !positive(r.wall_seconds)) return unavailable();
  return { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: r.before.commit,
    identity_fields_present: true, source_verified: false,
    tests_run: r.tests_run, skipped: r.skipped, wall_seconds: r.wall_seconds,
    subprocess_spawns_in_test_process: r.subprocess_spawns_in_test_process };
}

function replay(r) {
  if (!sha(r.revision) || typeof r.source_worktree_clean !== 'boolean' || r.scope !== 'offline R4 replay readiness only'
      || !['HOLD', 'PLAN_ONLY'].includes(r.status)
      || !['LEDGER_UNAVAILABLE', 'MANIFEST_UNAVAILABLE', 'INSUFFICIENT_EPISODES', 'FIXTURE_GRID_ONLY', 'SNAPSHOT_CHANGED'].includes(r.reason_code)
      || ![r.available_episodes, r.eligible_episodes].every(v => v === null || count(v))
      || !count(r.expected_total_runs) || r.actual_runs !== 0 || r.dispatch_authorized !== false
      || (r.available_episodes !== null && r.eligible_episodes !== null && r.eligible_episodes > r.available_episodes)
      || (r.status === 'HOLD' && (r.expected_total_runs !== 0 || r.reason_code === 'FIXTURE_GRID_ONLY'))
      || (r.status === 'PLAN_ONLY' && (r.eligible_episodes < 20 || r.expected_total_runs !== r.eligible_episodes * 6
          || r.reason_code !== 'FIXTURE_GRID_ONLY'))) return unavailable();
  return { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: r.revision,
    source_worktree_clean: r.source_worktree_clean, planner_status: r.status, reason_code: r.reason_code, available_episodes: r.available_episodes,
    eligible_episodes: r.eligible_episodes, expected_total_runs: r.expected_total_runs, actual_runs: 0 };
}

// Pin exactly the reviewed corrected lifecycle receipt, not the earlier one-off
// run or failed/diagnostic attempts. Hash continuity is not attestation.
const GOVERNOR_RECEIPT = 'pir-governor-corrected-linux-c9a6b15.json';
const GOVERNOR_DIGEST = 'bf2c84db095e97173ea2f6f9ab489fcb4ac45908a13f8716912a3c5bb0ece6fd';
const GOVERNOR_REVISION = 'f0e7dfe59346c8607d4c9a229315f04455c81aa1';
const GOVERNOR_EVIDENCE_COMMIT = 'c9a6b15b0c390b82203f2053b8a89d44546014e8';
const bounded = (v, max) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max;

// Pure shape validation is deliberately separate from the byte pin; calling
// this helper is not proof of receipt authenticity or native execution.
export function projectGovernorLifecycle(r) {
  const v = r?.verification, o = r?.observations;
  if (r?.schema_version !== 1 || r.source_revision !== GOVERNOR_REVISION
      || r.commit !== GOVERNOR_EVIDENCE_COMMIT || r.fixture?.commit !== GOVERNOR_REVISION
      || r.scope !== 'single authorized corrected exact tracked offline Linux synthetic CPU lifecycle fixture'
      || r.corrected_fixture_linux_status !== 'PASS' || r.guest_exit !== 0 || r.qemu_exit !== 0
      || r.owned_exit_confirmed !== true || r.lifecycle_workload_executed !== true
      || r.actual_model_invocations !== 0 || r.dispatch_authorized !== false || r.release_evidence !== false
      || !Array.isArray(r.operation_ids)
      || JSON.stringify(r.operation_ids) !== '["verify.command","verify.sandbox","host.ram","host.vram"]'
      || v?.linux_guest_tests !== 12 || v.linux_guest_passed !== 12
      || !positive(v.linux_guest_seconds) || !bounded(r.duration_s, 3600)
      || r.duration_s < v.linux_guest_seconds
      || !count(r.host_sample_count) || r.host_sample_count < 1 || r.host_sample_count > 10000
      || !bounded(r.sampled_peak_ram_mib, 13500) || !bounded(r.sampled_peak_vram_mib, 4800)
      || o?.live?.active_jobs_known !== false || o.live.vram_used_mib !== null || o.live.display !== null
      || o.ipc?.decision !== 'HOLD' || o.ipc.authorizes_dispatch !== false || o.ipc.releases_resources !== false
      || o.recovery?.state !== 'UNCERTAIN' || o.recovery.release !== false || o.recovery.dispatch !== false
      || o.recovery.retained_mib !== 64 || o.cleanup?.reservation_retained !== true
      || o.cleanup.populated !== 0) return unavailable();
  return { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: GOVERNOR_REVISION,
    source: GOVERNOR_RECEIPT, evidence_commit: GOVERNOR_EVIDENCE_COMMIT,
    workload_scope: 'ISOLATED_LINUX_SYNTHETIC_CPU', guest_tests: 12, guest_passed: 12,
    guest_test_seconds: v.linux_guest_seconds, vm_wall_seconds: r.duration_s,
    host_sample_count: r.host_sample_count, sampled_peak_ram_mib: r.sampled_peak_ram_mib,
    sampled_peak_vram_mib: r.sampled_peak_vram_mib, host_display: 'external',
    active_jobs_known: false, native_execution_verified: false, gpu_execution_verified: false,
    reservation_state: 'UNCERTAIN', actual_model_invocations: 0,
    dispatch_authorized: false, release_evidence: false };
}

// Exactly one matched pair; never scan for or accept arbitrary model receipts.
const CPU_PILOTS = [
  { source: 'pir-governor-offline-cpu-34f2de1.json', digest: '8667b738f97d6f80629b63fa190f20c19ff5f7363a22f339050a53eea35fbce4',
    revision: '34f2de1765f730523fb6ba7e541abcd42487f389', model: 'LiquidAI/LFM3-1.7B-GGUF',
    modelHash: '3793e1e6e2266919d6e015287221b41100175a98eddaba92e111aed3b05c93c4', pass: 0 },
  { source: 'pir-governor-offline-qwen-fc94e80.json', digest: '715801b2fbf5f8a1458e965be5e5f38b657553e81eaae4f92a954e255fa5a74e',
    revision: 'fc94e80bfc286cc6efc6f65714928e95fa2ce76a', model: 'Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF',
    modelHash: 'cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046', pass: 1 },
];

// Pure shape projection for regression fixtures. The filesystem path must
// additionally verify both byte pins; neither path attests model quality.
function cpuPilot(r, pin) {
  const m = r?.model, o = r?.observations, q = r?.quality;
  const scope = `one manually authorized ${pin.pass ? 'matched ' : ''}isolated offline CPU-model synthetic code candidate; not Studio dispatch`;
  if (r?.schema_version !== 1 || r.scope !== scope || r.source_revision !== pin.revision
      || (pin.pass === 1 && r.comparison_receipt !== CPU_PILOTS[0].source)
      || r.authorizes_dispatch !== false || r.release_authorized !== false
      || r.readiness !== 38 || r.decision !== 'HOLD' || r.approval !== 'AWAITING_HUMAN'
      || m?.id !== pin.model || m.sha256 !== pin.modelHash || m.quantization !== 'Q4_K_M'
      || m.runtime !== 'llama.cpp b11960' || m.runtime_sha256 !== '31cc3a6bc638ac6c48dc4b1b74888f1eaadf3d14227c1e5f67daf9a49541d97a'
      || m.context_tokens !== 512 || m.cpu_threads !== 2 || m.max_generated_tokens !== 24
      || o?.inference_invocations !== 1 || o.runtime_exit !== 0 || o.guest_guard_pass !== true
      || o.guest_exit !== 1 - pin.pass || o.qemu_exit !== 0 || o.owned_qemu_exit_confirmed !== true
      || o.host_listener_pids_unchanged !== true || o.hosted_inference_calls !== 0 || o.hosted_inference_cost !== 0
      || q?.first_pass !== pin.pass || q.verified_pass !== pin.pass || q.recovered_pass !== 0
      || q.failure_tag !== (pin.pass ? null : 'wrong_expression')
      || !positive(o.service_elapsed_seconds) || !bounded(o.service_elapsed_seconds, 105)
      || !positive(o.reported_model_load_ms) || !bounded(o.reported_model_load_ms, 105000)
      || !positive(o.reported_eval_ms) || !bounded(o.reported_eval_ms, o.service_elapsed_seconds * 1000)
      || !positive(o.reported_eval_tokens_per_second) || !bounded(o.reported_eval_tokens_per_second, 100000)
      || !count(o.reported_prompt_eval_tokens) || o.reported_prompt_eval_tokens < 1 || o.reported_prompt_eval_tokens > 512
      || !count(o.reported_eval_runs) || o.reported_eval_runs < 1 || o.reported_eval_runs > 24
      || o.reported_total_eval_tokens !== o.reported_prompt_eval_tokens + o.reported_eval_runs
      || o.exact_generated_token_count !== null || o.display !== 'external'
      || !bounded(o.host_ram_sampled_peak_mib, 13500) || !bounded(o.host_vram_sampled_peak_mib, 4800)
      || !count(o.host_samples) || o.host_samples < 1 || o.host_samples > 10000
      || !positive(o.vm_wall_seconds) || !bounded(o.vm_wall_seconds, 340)
      || o.vm_wall_seconds < o.service_elapsed_seconds) return null;
  return { source: pin.source, revision: pin.revision, model: pin.model, quantization: 'Q4_K_M',
    model_sha256: pin.modelHash, receipt_sha256: pin.digest,
    samples: 1, first_pass: pin.pass, verified_pass: pin.pass, runtime_exit: 0,
    load_ms: o.reported_model_load_ms, wrapper_ms: o.service_elapsed_seconds * 1000,
    decode_ms: o.reported_eval_ms, decode_tokens_per_second: o.reported_eval_tokens_per_second,
    prompt_eval_tokens: o.reported_prompt_eval_tokens, reported_eval_runs: o.reported_eval_runs,
    exact_generated_tokens: null, hosted_inference_calls: 0, hosted_inference_cost: 0,
    sampled_peak_ram_mib: o.host_ram_sampled_peak_mib, sampled_peak_vram_mib: o.host_vram_sampled_peak_mib,
    host_samples: o.host_samples, sample_window_s: o.vm_wall_seconds, host_display: 'external' };
}

// Defensive boundary for the registry's pure projection API. Keep the
// exact identity pins in one module, and bound every field it may echo.
export function validCpuPilotProjection(pair) {
  return pair?.status === 'HISTORICAL_LOCAL_OBSERVATION'
    && pair.workload_scope === 'ONE_MATCHED_SYNTHETIC_CPU_PAIR'
    && pair.runtime === 'llama.cpp b11960' && pair.context_tokens === 512 && pair.cpu_threads === 2
    && pair.dispatch_authorized === false && pair.release_evidence === false
    && pair.active_jobs_known === false && pair.model_quality === null
    && pair.optimization_rank === null && pair.native_execution_verified === false
    && pair.gpu_execution_verified === false && Array.isArray(pair.rows) && pair.rows.length === 2
    && pair.rows.every((row, i) => {
      const pin = CPU_PILOTS[i];
      return row?.source === pin.source && row.revision === pin.revision && row.model === pin.model
        && row.model_sha256 === pin.modelHash && row.receipt_sha256 === pin.digest && row.quantization === 'Q4_K_M'
        && row.samples === 1 && row.first_pass === pin.pass && row.verified_pass === pin.pass && row.runtime_exit === 0
        && row.exact_generated_tokens === null && row.hosted_inference_calls === 0
        && row.hosted_inference_cost === 0 && row.host_display === 'external'
        && positive(row.load_ms) && bounded(row.load_ms, 105000)
        && positive(row.wrapper_ms) && bounded(row.wrapper_ms, 105000)
        && positive(row.decode_ms) && bounded(row.decode_ms, row.wrapper_ms)
        && positive(row.decode_tokens_per_second) && bounded(row.decode_tokens_per_second, 100000)
        && count(row.prompt_eval_tokens) && row.prompt_eval_tokens >= 1 && row.prompt_eval_tokens <= 512
        && count(row.reported_eval_runs) && row.reported_eval_runs >= 1 && row.reported_eval_runs <= 24
        && count(row.host_samples) && row.host_samples >= 1 && row.host_samples <= 10000
        && positive(row.sample_window_s) && bounded(row.sample_window_s, 340)
        && row.sample_window_s >= row.wrapper_ms / 1000
        && bounded(row.sampled_peak_ram_mib, 13500) && bounded(row.sampled_peak_vram_mib, 4800);
    });
}

export function projectCpuPilots(lfm, qwen) {
  const rows = [cpuPilot(lfm, CPU_PILOTS[0]), cpuPilot(qwen, CPU_PILOTS[1])];
  if (rows.some(row => row === null)) return unavailable();
  return { status: 'HISTORICAL_LOCAL_OBSERVATION', workload_scope: 'ONE_MATCHED_SYNTHETIC_CPU_PAIR',
    runtime: 'llama.cpp b11960', context_tokens: 512, cpu_threads: 2, rows,
    model_quality: null, optimization_rank: null, active_jobs_known: false,
    native_execution_verified: false, gpu_execution_verified: false,
    dispatch_authorized: false, release_evidence: false };
}

// One normalized manual handoff record. No source/log is opened from its content;
// the SHA fields are links, NOT authenticated evidence of the asserted facts.
const PROPOSAL = 'pir-cloud-proposal-v1.json';
const exactFields = (value, fields) => value !== null && typeof value === 'object'
  && !Array.isArray(value) && Object.keys(value).length === fields.length
  && fields.every(k => Object.hasOwn(value, k));
const hex64 = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v) && !/^0+$/.test(v);
const proposalId = v => typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(v);
const safeDuration = v => v === null || (count(v) && v <= 86400000);
const safeTokens = v => v === null || (count(v) && v <= 10000000);
const targetSet = v => Array.isArray(v) && v.length > 0 && v.length <= 8
  && v.every(p => typeof p === 'string' && p.length <= 240 && /^[A-Za-z0-9_./-]+$/.test(p)
    && p.split('/').every(part => part && part !== '.' && part !== '..' && !part.endsWith('.')))
  && new Set(v.map(p => p.toLowerCase())).size === v.length;

// Keep all reported quantities nullable and separate. No aggregate speed, savings,
// quality, dispatch, or acceptance claim; this is one proposal/verification link.
export function projectCloudProposal(r) {
  const fields = ['schema_version', 'source_kind', 'task_id', 'attempt_id', 'base_revision',
    'candidate_revision', 'proposal_sha256', 'allowed_paths', 'changed_paths', 'actual_model',
    'model_identity_source_sha256', 'input_tokens', 'output_tokens', 'usage_source_sha256',
    'proposal_wall_ms', 'verification', 'outcome', 'dispatch_authorized', 'release_evidence'];
  if (!exactFields(r, fields) || r.schema_version !== 1 || r.source_kind !== 'manual_handoff'
      || !proposalId(r.task_id) || !proposalId(r.attempt_id) || !sha(r.base_revision)
      || !sha(r.candidate_revision) || /^0+$/.test(r.base_revision) || /^0+$/.test(r.candidate_revision)
      || r.base_revision === r.candidate_revision || !hex64(r.proposal_sha256)
      || !targetSet(r.allowed_paths) || !targetSet(r.changed_paths)
      || !r.changed_paths.every(p => r.allowed_paths.includes(p))
      || !(r.actual_model === null || (typeof r.actual_model === 'string'
        && /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$/.test(r.actual_model) && hex64(r.model_identity_source_sha256)))
      || (r.actual_model === null && r.model_identity_source_sha256 !== null)
      || !safeTokens(r.input_tokens) || !safeTokens(r.output_tokens)
      || ((r.input_tokens !== null || r.output_tokens !== null) && (r.actual_model === null || !hex64(r.usage_source_sha256)))
      || (r.input_tokens === null && r.output_tokens === null && r.usage_source_sha256 !== null)
      || !safeDuration(r.proposal_wall_ms) || !['accepted', 'rejected', 'blocked'].includes(r.outcome)
      || r.dispatch_authorized !== false || r.release_evidence !== false) return unavailable();
  const v = r.verification;
  if (v !== null && (!exactFields(v, ['candidate_revision', 'log_sha256', 'exit_code', 'wall_ms', 'kind'])
      || v.candidate_revision !== r.candidate_revision || !hex64(v.log_sha256)
      || !Number.isSafeInteger(v.exit_code) || v.exit_code < 0 || v.exit_code > 255
      || !safeDuration(v.wall_ms) || !['targeted_ci', 'full_ci'].includes(v.kind))) return unavailable();
  if (r.outcome === 'accepted' && (v === null || v.exit_code !== 0)) return unavailable();
  return { status: 'REPORTED_LOCAL_HANDOFF', source: PROPOSAL, source_verified: false,
    task_id: r.task_id, attempt_id: r.attempt_id, base_revision: r.base_revision,
    candidate_revision: r.candidate_revision, proposal_sha256: r.proposal_sha256,
    allowed_path_count: r.allowed_paths.length, changed_path_count: r.changed_paths.length,
    actual_model: r.actual_model, model_identity_source_sha256: r.model_identity_source_sha256,
    input_tokens: r.input_tokens, output_tokens: r.output_tokens, usage_source_sha256: r.usage_source_sha256,
    cost: null, proposal_wall_ms: r.proposal_wall_ms,
    verification: v === null ? null : { kind: v.kind, candidate_revision: v.candidate_revision,
      log_sha256: v.log_sha256, exit_code: v.exit_code, wall_ms: v.wall_ms },
    reported_outcome: r.outcome, matched_baseline: null, dispatch_authorized: false, release_evidence: false };
}

export function readEaaEvidence(root) {
  const read = (name, validate, digest = null) => {
    try { return validate(readReceipt(root, name, digest)); } catch { return unavailable(); }
  };
  return {
    trust: 'LOCAL_RECEIPT_UNVERIFIED', scope: 'Historical offline observations; not live benchmark, CI or release evidence.',
    routing: 'HOLD', release_evidence: false, dispatch_authorized: false, model_quality: null,
    retrieval: read('eaa08-retrieval-paired-ee12981.json', retrieval),
    profile: read('eaa03-profile-3b0c371.json', profile),
    replay: read('eaa10-replay-readiness.json', replay),
    cloud_proposal: read(PROPOSAL, projectCloudProposal),
    governor: read(GOVERNOR_RECEIPT, projectGovernorLifecycle, GOVERNOR_DIGEST),
    cpu_pilots: (() => {
      try {
        return projectCpuPilots(...CPU_PILOTS.map(pin => readReceipt(root, pin.source, pin.digest)));
      } catch { return unavailable(); }
    })(),
  };
}
