/**
 * AI-OS ADR-006 Phase 2 — Opt-In Cloud Overflow & PostHog Telemetry Boundary (Product B).
 *
 * Security & privacy invariants:
 * - Both AIOS_CLOUD_OVERFLOW_OPT_IN and AIOS_TELEMETRY_OPT_IN default to 0 (OFF).
 * - Fail closed before ANY outbound HTTP call when airgap is active or TAINT_SECRET_READ is set.
 * - Telemetry strictly scrubs prompts, completions, absolute paths, emails, secrets, and unknown keys.
 */

export const TAINT_SECRET_READ_BIT = 2;

const ALLOWED_PROVIDERS = new Set(['groq', 'azure']);
const ALLOWED_TELEMETRY_KEYS = new Set([
  'oom_event',
  'vram_yield_ms',
  'prompt_tokens',
  'completion_tokens',
  'latency_ms',
  'error_code',
  'feature_flag',
  'provider',
  'model',
  'status',
  'byok',
]);
const SENSITIVE_VALUE_RE = /(?:\/home\/|\/root\/|\/etc\/|[A-Za-z]:\\|\\\\|\bsk-[A-Za-z0-9]{12,}|\bghp_[A-Za-z0-9]{16,}|\bnvapi-[A-Za-z0-9_-]{12,}|\bAIza[0-9A-Za-z_-]{16,}|\bAQ\.[A-Za-z0-9_-]{16,}|[^\s@]+@[^\s@]+\.[^\s@]+)/i;

function isLoopbackOrHttps(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    if (parsed.protocol === 'https:') return true;
    return parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  } catch {
    return false;
  }
}

export function getEdgeConfig(env = process.env) {
  const providerRaw = String(env.AIOS_OVERFLOW_PROVIDER || 'groq').trim().toLowerCase();
  const provider = ALLOWED_PROVIDERS.has(providerRaw) ? providerRaw : 'groq';
  return {
    overflow_opt_in: String(env.AIOS_CLOUD_OVERFLOW_OPT_IN || '0') === '1',
    telemetry_opt_in: String(env.AIOS_TELEMETRY_OPT_IN || '0') === '1',
    airgap_active: String(env.AIOS_AIRGAP_ACTIVE || '0') === '1',
    provider,
    overflow_url: String(env.AIOS_OVERFLOW_URL || '').trim(),
    posthog_host: String(env.AIOS_POSTHOG_HOST || 'https://us.i.posthog.com').replace(/\/+$/, ''),
    posthog_configured: Boolean(String(env.AIOS_POSTHOG_KEY || '').trim()),
  };
}

export function sanitizeTelemetryPayload(eventName, rawProps = {}) {
  const safeEvent = String(eventName || 'aios_event').replace(/[^a-zA-Z0-9_$-]/g, '').slice(0, 64) || 'aios_event';
  const properties = {};
  if (rawProps && typeof rawProps === 'object' && !Array.isArray(rawProps)) {
    for (const [key, value] of Object.entries(rawProps)) {
      if (!ALLOWED_TELEMETRY_KEYS.has(key)) continue;
      if (typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) {
        properties[key] = value;
      } else if (typeof value === 'string') {
        const cleaned = value.trim().slice(0, 128);
        if (cleaned && !SENSITIVE_VALUE_RE.test(cleaned)) {
          properties[key] = cleaned;
        }
      }
    }
  }
  return { event: safeEvent, properties };
}

export async function dispatchCloudOverflow(
  request = {},
  { env = process.env, fetchImpl = (...args) => fetch(...args) } = {},
) {
  const cfg = getEdgeConfig(env);
  if (!cfg.overflow_opt_in) {
    return { ok: false, status: 403, error: 'overflow_disabled' };
  }
  if (cfg.airgap_active || request.airgap_active === true) {
    return { ok: false, status: 403, error: 'airgap_blocked' };
  }
  const taintMask = Number(request.taint_mask || 0);
  if (request.taint_secret_read === true || (Number.isInteger(taintMask) && (taintMask & TAINT_SECRET_READ_BIT) !== 0)) {
    return { ok: false, status: 403, error: 'taint_secret_read_blocked' };
  }
  if (!cfg.overflow_url || !isLoopbackOrHttps(cfg.overflow_url)) {
    return { ok: false, status: 400, error: 'invalid_overflow_url' };
  }
  if (!Array.isArray(request.messages) || request.messages.length === 0) {
    return { ok: false, status: 400, error: 'messages_required' };
  }

  const headers = {
    'Content-Type': 'application/json',
    'X-AIOS-Provider': request.provider && ALLOWED_PROVIDERS.has(String(request.provider).toLowerCase())
      ? String(request.provider).toLowerCase()
      : cfg.provider,
    'X-AIOS-Telemetry-Opt-In': cfg.telemetry_opt_in ? '1' : '0',
  };
  if (request.byok_key && typeof request.byok_key === 'string' && request.byok_key.trim()) {
    headers['X-AIOS-BYOK-Key'] = request.byok_key.trim();
  }

  const body = JSON.stringify({
    provider: headers['X-AIOS-Provider'],
    model: request.model || undefined,
    messages: request.messages,
  });
  const resp = await fetchImpl(cfg.overflow_url, { method: 'POST', headers, body });
  const text = await resp.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text.slice(0, 2000) };
  }
  return { ok: resp.ok, status: resp.status, data };
}

export async function emitPosthogTelemetry(
  eventName,
  rawProps = {},
  { env = process.env, fetchImpl = (...args) => fetch(...args) } = {},
) {
  const cfg = getEdgeConfig(env);
  if (!cfg.telemetry_opt_in) {
    return { ok: false, sent: false, reason: 'telemetry_disabled' };
  }
  if (cfg.airgap_active) {
    return { ok: false, sent: false, reason: 'airgap_blocked' };
  }
  const apiKey = String(env.AIOS_POSTHOG_KEY || '').trim();
  if (!apiKey) {
    return { ok: false, sent: false, reason: 'posthog_unconfigured' };
  }
  if (!isLoopbackOrHttps(cfg.posthog_host)) {
    return { ok: false, sent: false, reason: 'invalid_posthog_host' };
  }

  const scrubbed = sanitizeTelemetryPayload(eventName, rawProps);
  const payload = {
    api_key: apiKey,
    event: scrubbed.event,
    distinct_id: 'aios-studio-anon',
    properties: scrubbed.properties,
  };
  const resp = await fetchImpl(`${cfg.posthog_host}/capture/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return { ok: resp.ok, sent: resp.ok, status: resp.status, properties: scrubbed.properties };
}
