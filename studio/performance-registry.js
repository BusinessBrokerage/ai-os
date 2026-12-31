// Performance registry v1: a fixed catalog and historical receipt projection.
// This module does not collect, persist, dispatch, or authorize anything.
import { validCpuPilotProjection } from './eaa-evidence.js';
const catalog = [
  ['ui.startup', 'ui', 'ms', 'browser navigation and first usable render'],
  ['ui.render', 'ui', 'ms', 'browser panel rendering'],
  ['ui.interaction', 'ui', 'ms', 'user action to visible response'],
  ['api.request', 'api', 'ms', 'Studio HTTP request duration by route template'],
  ['api.state', 'api', 'ms', 'state snapshot assembly'],
  ['task.queue', 'task', 'ms', 'eligible task waiting before execution'],
  ['task.plan', 'task', 'ms', 'policy and planning'],
  ['task.route', 'task', 'ms', 'route selection and health checks'],
  ['task.end_to_end', 'task', 'ms', 'intake to verified outcome'],
  ['retrieval.index', 'knowledge', 'ms', 'index build and update'],
  ['retrieval.query', 'knowledge', 'ms', 'retrieval query by method'],
  ['retrieval.exact_batch', 'knowledge', 'ms', 'pinned six-task retrieval microbenchmark'],
  ['retrieval.context', 'knowledge', 'ms', 'context construction and token budget'],
  ['cache.lookup', 'knowledge', 'ms', 'cache lookup and validation'],
  ['model.load', 'model', 'ms', 'model load or swap'],
  ['model.queue', 'model', 'ms', 'model request wait'],
  ['model.ttft', 'model', 'ms', 'request to first generated token'],
  ['model.generation', 'model', 'ms', 'generation duration'],
  ['model.throughput', 'model', 'tokens/s', 'generation tokens per second'],
  ['model.tokens', 'model', 'tokens', 'input, output and cached token accounting'],
  ['model.cost', 'model', 'currency', 'actual billed cost with currency and price provenance'],
  ['agent.execution', 'agent', 'ms', 'actual agent request or tool execution'],
  ['agent.handoff', 'agent', 'ms', 'context handoff and review coordination'],
  ['agent.rework', 'agent', 'ms', 'failed attempts and retries'],
  ['verify.command', 'verification', 'ms', 'isolated deterministic verification'],
  ['verify.forge_suite', 'verification', 'ms', 'whole Forge unit-test suite'],
  ['verify.compile', 'verification', 'ms', 'compile and lint stages'],
  ['verify.sandbox', 'verification', 'ms', 'sandbox startup and teardown'],
  ['build.queue', 'build', 'ms', 'CI queue time'],
  ['build.stage', 'build', 'ms', 'build and test stage duration'],
  ['build.artifact', 'build', 'ms', 'artifact creation and transfer'],
  ['build.cache', 'build', 'ms', 'build cache restore and save'],
  ['host.ram', 'host', 'MiB', 'physical RAM and peak over measured window'],
  ['host.vram', 'host', 'MiB', 'GPU memory and peak over measured window'],
  ['host.cpu', 'host', 'percent', 'CPU utilization over measured window'],
  ['host.gpu', 'host', 'percent', 'GPU utilization over measured window'],
  ['host.io', 'host', 'bytes/s', 'disk throughput over measured window'],
  ['host.pressure', 'host', 'ms', 'resource contention and wait'],
  ['human.active', 'human', 'ms', 'explicit active effort, not surveillance'],
  ['human.wait', 'human', 'ms', 'approval and dependency wait'],
];

// Only already-validated EAA projections may populate historical fields. The
// source is local and unverified, not a current measurement or trusted trace.
const finiteMs = seconds => typeof seconds === 'number' && Number.isFinite(seconds * 1000) && seconds > 0;

export function performanceRegistry(eaa) {
  const observations = new Map();
  const r = eaa?.retrieval;
  if (r?.status === 'HISTORICAL_LOCAL_OBSERVATION'
      && finiteMs(r.median_uncached_s) && finiteMs(r.median_cached_s)) {
    observations.set('retrieval.exact_batch', {
      revision: r.revision, samples: r.paired_trials, statistic: 'paired_trial_medians',
      baseline: r.median_uncached_s * 1000, observed: r.median_cached_s * 1000,
      workload_count: r.cases, source: 'eaa08-retrieval-paired-ee12981.json',
    });
  }
  const p = eaa?.profile;
  if (p?.status === 'HISTORICAL_LOCAL_OBSERVATION' && finiteMs(p.wall_seconds)) {
    observations.set('verify.forge_suite', {
      revision: p.revision, samples: 1, statistic: 'single_suite_wall_time',
      baseline: null, observed: p.wall_seconds * 1000,
      workload_count: p.tests_run, skipped: p.skipped, source: 'eaa03-profile-3b0c371.json',
    });
  }
  const g = eaa?.governor;
  // A single guest test suite and sampled host maxima, not a paired speed
  // benchmark. VM wall time includes boot/workload/shutdown, so it is NOT a
  // measurement of verify.sandbox (startup/teardown alone).
  if (g?.status === 'HISTORICAL_LOCAL_OBSERVATION'
      && g.workload_scope === 'ISOLATED_LINUX_SYNTHETIC_CPU'
      && g.revision === 'f0e7dfe59346c8607d4c9a229315f04455c81aa1'
      && g.source === 'pir-governor-corrected-linux-c9a6b15.json'
      && g.evidence_commit === 'c9a6b15b0c390b82203f2053b8a89d44546014e8'
      && g.native_execution_verified === false && g.gpu_execution_verified === false
      && g.active_jobs_known === false && g.dispatch_authorized === false && g.release_evidence === false
      && g.reservation_state === 'UNCERTAIN'
      && g.actual_model_invocations === 0 && g.guest_tests === 12 && g.guest_passed === 12
      && finiteMs(g.guest_test_seconds) && finiteMs(g.vm_wall_seconds)
      && g.vm_wall_seconds >= g.guest_test_seconds && g.vm_wall_seconds <= 3600
      && Number.isSafeInteger(g.host_sample_count) && g.host_sample_count > 0
      && g.host_sample_count <= 10000 && g.host_display === 'external'
      && Number.isFinite(g.sampled_peak_ram_mib) && g.sampled_peak_ram_mib >= 0 && g.sampled_peak_ram_mib <= 13500
      && Number.isFinite(g.sampled_peak_vram_mib) && g.sampled_peak_vram_mib >= 0 && g.sampled_peak_vram_mib <= 4800) {
    const common = { revision: g.revision, samples: 1, baseline: null,
      source: g.source, workload_scope: g.workload_scope, native_execution_verified: false,
      active_jobs_known: false, dispatch_authorized: false, release_evidence: false };
    observations.set('verify.command', { ...common, statistic: 'single_guest_test_suite_wall_time',
      observed: g.guest_test_seconds * 1000, workload_count: g.guest_tests });
    const host = { ...common, statistic: 'sampled_host_maximum',
      sensor_samples: g.host_sample_count, sample_window_s: g.vm_wall_seconds, host_display: g.host_display };
    observations.set('host.ram', { ...host, observed: g.sampled_peak_ram_mib });
    observations.set('host.vram', { ...host, observed: g.sampled_peak_vram_mib });
  }
  const pair = eaa?.cpu_pilots;
  // Preserve the lifecycle host observation; attach two disjoint model-run
  // observations rather than replacing it or inventing an aggregate/baseline.
  if (validCpuPilotProjection(pair)) {
    const fields = [
      ['model.load', 'load_ms', 'runtime_reported_load_ms'],
      ['model.generation', 'decode_ms', 'runtime_reported_decode_ms'],
      ['model.throughput', 'decode_tokens_per_second', 'runtime_reported_decode_rate'],
      ['model.tokens', 'prompt_eval_tokens', 'runtime_reported_prompt_eval_tokens_only'],
      ['host.ram', 'sampled_peak_ram_mib', 'sampled_host_maximum'],
      ['host.vram', 'sampled_peak_vram_mib', 'sampled_host_maximum'],
    ];
    for (const [id, field, statistic] of fields) {
      const measurements = pair.rows.map(row => ({ source: row.source, revision: row.revision,
        model: row.model, quantization: row.quantization, model_sha256: row.model_sha256, samples: 1, statistic,
        observed: row[field], first_pass: row.first_pass, verified_pass: row.verified_pass,
        ...(id.startsWith('host.') ? { sensor_samples: row.host_samples, sample_window_s: row.sample_window_s, host_display: row.host_display } : {}),
        ...(id === 'model.generation' ? { wrapper_ms: row.wrapper_ms } : {}),
        ...(id === 'model.tokens' ? { exact_generated_tokens: null, reported_eval_runs: row.reported_eval_runs } : {}) }));
      const existing = observations.get(id);
      observations.set(id, { ...(existing ?? { baseline: null, observed: null, samples: null,
        statistic: 'disjoint_single_run_observations' }), cpu_pilot_measurements: measurements,
        cpu_pilot_scope: pair.workload_scope });
    }
  }
  const operations = catalog.map(([id, domain, unit, scope]) => {
    const observation = observations.get(id);
    return { id, domain, unit, scope,
      status: observation ? 'HISTORICAL_LOCAL_OBSERVATION' : 'UNMEASURED',
      observation: observation ? { ...observation, p95: null, current_frequency: null,
        host_profile: null, trace_id: null, trust: 'LOCAL_RECEIPT_UNVERIFIED' } : null };
  });
  return { schema_version: 1, mode: 'READ_ONLY_SHADOW', live_instrumentation: false,
    dispatch_authorized: false, release_evidence: false, optimization_rank: null,
    proposal_handoff_status: eaa?.cloud_proposal?.status === 'REPORTED_LOCAL_HANDOFF' ? 'REPORTED_LOCAL_HANDOFF' : 'UNAVAILABLE_OR_INVALID',
    coverage: { registered: operations.length, historical: observations.size,
      live: 0, unmeasured: operations.length - observations.size }, operations };
}

// Compact agent-facing projection: one overview, then exact-ID lookup.
export function performanceNavigation(registry, operationId = null) {
  const base = { schema_version: 1, mode: 'READ_ONLY_SHADOW',
    dispatch_authorized: false, release_evidence: false };
  if (operationId !== null) {
    const operation = registry.operations.find(o => o.id === operationId);
    return operation ? { ...base, operation } : null;
  }
  const domains = {};
  for (const operation of registry.operations) {
    (domains[operation.domain] ??= []).push(operation.id);
  }
  return { ...base, coverage: registry.coverage, domains,
    historical_ids: registry.operations.filter(o => o.observation !== null).map(o => o.id),
    detail_tool: 'studio_performance', contract: 'docs/operations/performance-registry.md' };
}
