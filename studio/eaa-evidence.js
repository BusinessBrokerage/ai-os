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
  if (r.status !== 'PASSED' || r.stable_snapshot !== true || !sha(r.before?.commit)
      || r.before.commit !== r.after?.commit
      || r.before.working_tree_clean !== true || r.after.working_tree_clean !== true
      || r.before.worktree_fingerprint !== r.after.worktree_fingerprint
      || JSON.stringify(r.before.policy_hashes) !== JSON.stringify(r.after.policy_hashes)
      || ![r.tests_run, r.skipped, r.subprocess_spawns_in_test_process].every(count)
      || r.tests_run <= r.skipped || r.failures !== 0 || r.errors !== 0
      || r.unexpected_successes !== 0 || !positive(r.wall_seconds)) return unavailable();
  return { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: r.before.commit,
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
    governor: read(GOVERNOR_RECEIPT, projectGovernorLifecycle, GOVERNOR_DIGEST),
  };
}
