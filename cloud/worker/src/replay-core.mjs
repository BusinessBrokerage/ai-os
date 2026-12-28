export const MAX_TRACKED_NONCES = 10000;

/**
 * Atomically applies one-time consent replay prevention and per-subject quota
 * accounting to an in-memory state snapshot. The Durable Object serializes
 * access through storage transactions; tests can use this same pure function.
 */
export function applyConsentConsumption(state, entry) {
  const { jti, exp, subject, nowSec, windowSec, limit } = entry || {};
  if (
    typeof jti !== 'string' || jti.length === 0 ||
    typeof subject !== 'string' || subject.length === 0 ||
    !Number.isInteger(exp) || !Number.isInteger(nowSec) ||
    !Number.isInteger(windowSec) || windowSec <= 0 ||
    !Number.isInteger(limit) || limit <= 0
  ) {
    return { ok: false, error: 'invalid_replay_entry' };
  }

  const windowStart = Math.floor(nowSec / windowSec) * windowSec;
  const nonces = {};
  const priorNonces = state?.nonces && typeof state.nonces === 'object' ? state.nonces : {};
  for (const [key, expiry] of Object.entries(priorNonces)) {
    if (typeof key === 'string' && Number.isInteger(expiry) && expiry > nowSec) {
      nonces[key] = expiry;
    }
  }

  if (Object.prototype.hasOwnProperty.call(nonces, jti)) {
    return { ok: false, error: 'consent_replayed' };
  }

  const priorQuota = state?.quota;
  const quota = priorQuota &&
    priorQuota.subject === subject &&
    priorQuota.windowStart === windowStart
    ? { subject, windowStart, count: Number(priorQuota.count) || 0 }
    : { subject, windowStart, count: 0 };
  if (quota.count >= limit) {
    return { ok: false, error: 'quota_exceeded' };
  }

  quota.count += 1;
  nonces[jti] = exp;
  if (Object.keys(nonces).length > MAX_TRACKED_NONCES) {
    return { ok: false, error: 'replay_store_full' };
  }

  return {
    ok: true,
    remaining: limit - quota.count,
    state: { nonces, quota },
  };
}
