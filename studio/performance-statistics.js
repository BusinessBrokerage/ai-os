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
