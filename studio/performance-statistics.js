// Pure, advisory statistics for already comparable successful trials.
// No I/O, ranking, admission or dispatch. Inputs are ordinary JSON-like rows.
function validatedTrials(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return null;
  const byId = new Map();
  for (const row of rows) {
    if (!row || typeof row.id !== 'string' || row.id.length === 0
        || row.ok !== true || !Number.isFinite(row.ms) || row.ms < 0
        || byId.has(row.id)) return null;
    byId.set(row.id, row.ms === 0 ? 0 : row.ms);
  }
  return byId;
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2) return sorted[mid];
  // Preserve subnormal midpoint rounding; split only on overflow.
  const low = sorted[mid - 1], high = sorted[mid];
  const sum = low + high;
  return Number.isFinite(sum) ? sum / 2 : low / 2 + high / 2;
}

// Null is explicit insufficient evidence; caller must separately establish
// comparable revision, model configuration, workload and verifier provenance.
export function pairedLatency(baseline, candidate) {
  const b = validatedTrials(baseline), c = validatedTrials(candidate);
  if (!b || !c || b.size !== c.size) return null;
  for (const id of b.keys()) if (!c.has(id)) return null;
  const baselineMedianMs = median(b.values());
  const candidateMedianMs = median(c.values());
  return { baselineMedianMs, candidateMedianMs,
    deltaMs: candidateMedianMs - baselineMedianMs };
}

// Matched whole-window task throughput, including terminal failures. Receipt
// fields are caller assertions; this is arithmetic, not authentication.
const hexPin = (x, length = 64) => typeof x === 'string'
  && x.length === length && /^[0-9a-f]+$/.test(x) && !/^0+$/.test(x);
const positiveMs = x => Number.isSafeInteger(x) && x > 0;
const boundedMs = (x, limit) => Number.isSafeInteger(x) && x >= 0 && x <= limit;
const terminal = new Set(['passed', 'failed', 'blocked', 'cancelled', 'abandoned']);

function taskBatch(batch) {
  if (!batch || !hexPin(batch.receipt_sha256) || !hexPin(batch.context_sha256)
      || !positiveMs(batch.wall_ms) || !Array.isArray(batch.tasks)
      || batch.tasks.length < 1 || batch.tasks.length > 512) return null;
  const byId = new Map(), receipts = new Set([batch.receipt_sha256]);
  for (const t of batch.tasks) {
    if (!t || typeof t.id !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(t.id)
        || byId.has(t.id) || !hexPin(t.input_sha256) || !hexPin(t.verifier_sha256)
        || !hexPin(t.terminal_receipt_sha256) || receipts.has(t.terminal_receipt_sha256)
        || !terminal.has(t.outcome) || !boundedMs(t.lead_ms, batch.wall_ms)
        || (t.outcome === 'passed'
          ? t.verified !== true || !hexPin(t.verification_receipt_sha256)
          : t.verified !== false || t.verification_receipt_sha256 !== null)
        || (t.waste_ms === null ? t.waste_receipt_sha256 !== null
          : !boundedMs(t.waste_ms, t.lead_ms) || !hexPin(t.waste_receipt_sha256))) return null;
    receipts.add(t.terminal_receipt_sha256);
    if (t.verified) {
      if (receipts.has(t.verification_receipt_sha256)) return null;
      receipts.add(t.verification_receipt_sha256);
    }
    byId.set(t.id, t);
  }
  return { byId, receipts };
}

function batchMetrics(batch, parsed) {
  const tasks = [...parsed.byId.values()];
  const verified = tasks.filter(t => t.verified).length;
  const waste = tasks.every(t => t.waste_ms !== null)
    ? tasks.reduce((sum, t) => sum + t.waste_ms, 0) : null;
  if (waste !== null && !Number.isSafeInteger(waste)) return null;
  return { wall_ms: batch.wall_ms, tasks: tasks.length, verified,
    unverified: tasks.length - verified, verified_tasks_per_hour: verified * 3600000 / batch.wall_ms,
    median_task_lead_ms: median(tasks.map(t => t.lead_ms)),
    measured_waste_task_ms: waste };
}

// Costs are measured time (ms), not money. External overhead is only the
// portion outside the candidate wall window; never subtract it twice.
function payback(baseline, candidate, bm, cm, identicalVerified, investment) {
  if (investment === null || !identicalVerified || bm.verified === 0) return null;
  if (!investment || !hexPin(investment.cost_receipt_sha256)) return null;
  const {implementation_ms, external_maintenance_ms, external_telemetry_ms} = investment;
  if (![implementation_ms, external_maintenance_ms, external_telemetry_ms]
      .every(n => Number.isSafeInteger(n) && n >= 0)) return null;
  const outside = external_maintenance_ms + external_telemetry_ms;
  if (!Number.isSafeInteger(outside)) return null;
  const gross = baseline.wall_ms - candidate.wall_ms;
  const net = gross - outside;
  if (!Number.isSafeInteger(net) || !Number.isSafeInteger(net - implementation_ms)) return null;
  return {implementation_ms, external_maintenance_ms, external_telemetry_ms,
    gross_wall_savings_ms: gross, net_savings_ms_per_batch: net,
    single_batch_time_return_fraction: implementation_ms === 0 ? null
      : (net - implementation_ms) / implementation_ms,
    projected_break_even_batches: net > 0 ? Math.ceil(implementation_ms / net) : null,
    cost_receipt_sha256: investment.cost_receipt_sha256};
}

export function pairedTaskThroughput(baseline, candidate, minGainFraction, investment = null) {
  const b = taskBatch(baseline), c = taskBatch(candidate);
  if (!b || !c || !Number.isFinite(minGainFraction) || minGainFraction < 0
      || baseline.context_sha256 !== candidate.context_sha256 || b.byId.size !== c.byId.size
      || [...c.receipts].some(pin => b.receipts.has(pin))) return null;
  let pairedRegressions = 0, identicalVerified = true;
  for (const [id, first] of b.byId) {
    const next = c.byId.get(id);
    if (!next || first.input_sha256 !== next.input_sha256 || first.verifier_sha256 !== next.verifier_sha256) return null;
    if (first.verified && !next.verified) pairedRegressions++;
    if (first.verified !== next.verified) identicalVerified = false;
  }
  const bm = batchMetrics(baseline, b), cm = batchMetrics(candidate, c);
  if (!bm || !cm) return null;
  const gain = bm.verified === 0 ? null
    : cm.verified_tasks_per_hour / bm.verified_tasks_per_hour - 1;
  const moneyFreePayback = payback(baseline, candidate, bm, cm, identicalVerified, investment);
  return {
    baseline: bm, candidate: cm, target_min_gain_fraction: minGainFraction,
    paired_regressions: pairedRegressions, throughput_gain_fraction: gain,
    time_payback: moneyFreePayback,
    optimization_assessment: moneyFreePayback === null ? 'NET_BENEFIT_UNKNOWN'
      : moneyFreePayback.net_savings_ms_per_batch <= 0 ? 'NO_POSITIVE_NET_GAIN'
      : 'POSITIVE_NET_GAIN_SUPPLIED_ONLY',
    acceptance: gain === null ? 'NO_VERIFIED_BASELINE'
      : pairedRegressions === 0 && gain >= minGainFraction ? 'TARGET_MET_SUPPLIED_ONLY' : 'TARGET_NOT_MET',
    evidence_maturity: 'CALLER_ASSERTED_CONTRACT_ONLY',
    qualified: false, dispatch_allowed: false, release_evidence: false,
  };
}
