/**
 * AI-OS ADR-006 Phase 2 — Opt-In Cloud Overflow & PostHog Telemetry Boundary (Product B).
 *
 * Security & privacy invariants:
 * - Both AIOS_CLOUD_OVERFLOW_OPT_IN and AIOS_TELEMETRY_OPT_IN default to 0 (OFF).
 * - Require fresh, clean, purpose-specific daemon consent before outbound HTTP.
 * - Telemetry strictly scrubs prompts, completions, absolute paths, emails, secrets, and unknown keys.
 */

import { authorizeEgress, freshEgressContext } from './egress-policy.js';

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
    if (parsed.username || parsed.password || parsed.hash || parsed.port === '1234') return false;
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
    discovery_opt_in: String(env.AIOS_STUDIO_DISCOVERY_OPT_IN || '0') === '1',
    airgap_active: String(env.AIOS_AIRGAP_ACTIVE || '0') === '1',
    provider,
    overflow_url: String(env.AIOS_OVERFLOW_URL || '').trim(),
    posthog_host: String(env.AIOS_POSTHOG_HOST || 'https://us.i.posthog.com').replace(/\/+$/, ''),
    posthog_configured: Boolean(String(env.AIOS_POSTHOG_KEY || '').trim()),
  };
}

export async function getEdgeStatus(env = process.env) {
  const cfg = getEdgeConfig(env);
  const context = await freshEgressContext();
  const airgap_active = cfg.airgap_active || !context || context.airgap_active;
  const permitted = !airgap_active && context.taint_mask === 0;
  return {
    ...cfg,
    airgap_active,
    overflow_opt_in: permitted && cfg.overflow_opt_in && context.overflow_opt_in,
    telemetry_opt_in: permitted && cfg.telemetry_opt_in && context.telemetry_opt_in,
    discovery_opt_in: permitted && cfg.discovery_opt_in && context.discovery_opt_in,
    huggingface_opt_in: permitted && context.huggingface_opt_in,
  };
}

const DISCOVERY_ENDPOINTS = Object.freeze({
  crates: 'https://crates.io/api/v1/crates',
  github: 'https://api.github.com/search/repositories',
});

function safeDiscoveryUrl(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  try {
    const parsed = new URL(text);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    return parsed.toString();
  } catch {
    return '';
  }
}

/**
 * Opt-in discovery egress boundary. Default OFF and blocked under airgap.
 * Callers cannot supply a destination URL or bypass policy via request fields.
 */
export async function discoverExternal(
  query,
  source = 'github',
  { env = process.env, fetchImpl = fetch, contextProvider, hints } = {},
) {
  const cfg = getEdgeConfig(env);
  if (cfg.airgap_active) {
    return { ok: false, status: 403, error: 'airgap_blocked', items: [] };
  }
  if (!cfg.discovery_opt_in) {
    return { ok: false, status: 403, error: 'discovery_disabled', items: [] };
  }
  const q = String(query || '').trim();
  if (!q) return { ok: true, items: [] };
  const src = String(source || 'github');
  if (src !== 'crates' && src !== 'github') {
    return { ok: false, status: 400, error: 'unsupported_source', items: [] };
  }
  const endpoint = DISCOVERY_ENDPOINTS[src];
  const url = src === 'crates'
    ? `${endpoint}?q=${encodeURIComponent(q)}&per_page=5`
    : `${endpoint}?q=${encodeURIComponent(q)}&sort=stars&order=desc&per_page=6`;
  const { error } = await authorizeEgress('discovery', { contextProvider, hints });
  if (error) return { ok: false, status: 403, error, items: [] };
  const resp = await fetchImpl(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'AI-OS-Studio/2.4' },
    signal: AbortSignal.timeout(6000),
    redirect: 'error',
  });
  if (!resp.ok) throw new Error(`${src === 'crates' ? 'Crates.io' : 'GitHub'} HTTP ${resp.status}`);
  const data = await resp.json();
  const items = src === 'crates'
    ? (data.crates || []).map((item) => ({
        id: String(item.name || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 40),
        name: item.name,
        repo_url: safeDiscoveryUrl(item.repository || ''),
        description: item.description || '',
        stars: Number(item.downloads || 0),
        language: 'Rust',
        default_branch: 'main',
        risk_level: /cache_ext|gpu_ext/i.test(`${item.name} ${item.description}`) ? 'lab_warning' : 'production',
        source: 'crates',
      }))
    : (data.items || []).map((item) => ({
        id: String(item.full_name || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 40),
        name: item.full_name,
        repo_url: safeDiscoveryUrl(item.clone_url || item.html_url || ''),
        description: item.description || '',
        stars: Number(item.stargazers_count || 0),
        language: item.language || 'unknown',
        default_branch: item.default_branch || 'main',
        risk_level: /cache_ext|gpu_ext/i.test(`${item.full_name} ${item.description}`) ? 'lab_warning' : 'production',
        source: 'github',
      }));
  return { ok: true, items };
}

export async function fetchHuggingFaceModels(
  query,
  { env = process.env, fetchImpl = fetch, contextProvider, hints } = {},
) {
  if (getEdgeConfig(env).airgap_active) return { ok: false, status: 403, error: 'airgap_blocked' };
  const url = `https://huggingface.co/api/models?search=${encodeURIComponent(query)}&filter=gguf&sort=downloads&direction=-1&limit=8`;
  const { error } = await authorizeEgress('huggingface', { contextProvider, hints });
  if (error) return { ok: false, status: 403, error };
  const resp = await fetchImpl(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'AI-OS-Studio/2.4' },
    signal: AbortSignal.timeout(7000),
    redirect: 'error',
  });
  if (!resp.ok) return { ok: false, error: `Hugging Face returned HTTP ${resp.status}.` };
  const raw = await resp.json();
  return { ok: true, models: Array.isArray(raw) ? raw : [] };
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
  { env = process.env, fetchImpl = fetch, contextProvider, consentToken } = {},
) {
  const cfg = getEdgeConfig(env);
  if (!cfg.overflow_opt_in) {
    return { ok: false, status: 403, error: 'overflow_disabled' };
  }
  if (cfg.airgap_active || request.airgap_active === true) {
    return { ok: false, status: 403, error: 'airgap_blocked' };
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
  };
  if (request.byok_key && typeof request.byok_key === 'string' && request.byok_key.trim()) {
    headers['X-AIOS-BYOK-Key'] = request.byok_key.trim();
  }

  const body = JSON.stringify({
    provider: headers['X-AIOS-Provider'],
    model: request.model || undefined,
    messages: request.messages,
  });
  const { error, context } = await authorizeEgress('overflow', { contextProvider, hints: request });
  if (error) return { ok: false, status: 403, error };
  // The receiving Worker authenticates and consumes this opaque credential.
  if (typeof consentToken !== 'string' || consentToken.length > 4096 ||
      !/^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u.test(consentToken)) {
    return { ok: false, status: 401, error: 'consent_required' };
  }
  headers['X-AIOS-Consent'] = consentToken;
  headers['X-AIOS-Telemetry-Opt-In'] = cfg.telemetry_opt_in && context.telemetry_opt_in ? '1' : '0';
  const resp = await fetchImpl(cfg.overflow_url, {
    method: 'POST', headers, body, redirect: 'error', signal: AbortSignal.timeout(16000),
  });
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
  { env = process.env, fetchImpl = fetch, contextProvider, hints } = {},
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
  const { error } = await authorizeEgress('telemetry', { contextProvider, hints });
  if (error) return { ok: false, sent: false, reason: error };
  const resp = await fetchImpl(`${cfg.posthog_host}/capture/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    redirect: 'error',
    signal: AbortSignal.timeout(6000),
  });
  return { ok: resp.ok, sent: resp.ok, status: resp.status, properties: scrubbed.properties };
}
