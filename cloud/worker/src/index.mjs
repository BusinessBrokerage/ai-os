/**
 * AI-OS ADR-006 Phase 2 — Optional Edge Control Plane (Cloudflare Worker + R2).
 *
 * Excluded from immutable bootc OS images via .dockerignore/.containerignore.
 * - GET  /v1/manifests/models.json        (zero-egress R2 manifest distribution)
 * - POST /v1/overflow/chat/completions    (opt-in Groq / Azure Foundry / BYOK overflow)
 *
 * Security & privacy invariants:
 * - Fail closed (403) before any upstream fetch when x-aios-airgap: 1 or x-aios-taint-secret-read: 1.
 * - Never log or emit prompts, completions, file paths, BYOK keys, or PII to PostHog.
 * - PostHog telemetry fires only when POSTHOG_API_KEY is configured AND x-aios-telemetry-opt-in: 1.
 */

const MAX_BODY_BYTES = 256 * 1024;
const GROQ_CHAT_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_ALLOWED_MODELS = new Set([
  'openai/gpt-oss-120b',
  'qwen/qwen3.8-27b',
]);
const DEFAULT_GROQ_MODEL = 'openai/gpt-oss-120b';
const MAX_RETRY_AFTER_MS = 2000;
const MAX_429_RETRIES = 2;

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRetryAfterMs(headerVal, attempt) {
  const numeric = Number.parseFloat(String(headerVal ?? ''));
  if (Number.isFinite(numeric) && numeric >= 0) {
    return Math.min(MAX_RETRY_AFTER_MS, Math.round(numeric * 1000));
  }
  return Math.min(MAX_RETRY_AFTER_MS, 250 * (2 ** attempt));
}

function isAllowedUpstreamUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

async function emitPosthogEvent({ env, request, fetchImpl, meta }) {
  if (request.headers.get('x-aios-telemetry-opt-in') !== '1') return;
  if (!env?.POSTHOG_API_KEY) return;
  const host = String(env.POSTHOG_HOST || 'https://us.i.posthog.com').replace(/\/+$/, '');
  if (!isAllowedUpstreamUrl(host)) return;

  // Strict allowlist: coarse operational metrics ONLY (zero prompts, messages, paths, or keys).
  const eventPayload = {
    api_key: env.POSTHOG_API_KEY,
    event: '$ai_generation',
    distinct_id: 'aios-edge-anon',
    properties: {
      provider: meta.provider,
      model: meta.model,
      status: meta.status,
      latency_ms: Math.max(0, Math.round(meta.latency_ms)),
      prompt_tokens: Math.max(0, Number(meta.prompt_tokens || 0)),
      completion_tokens: Math.max(0, Number(meta.completion_tokens || 0)),
      byok: Boolean(meta.byok),
    },
  };

  try {
    await fetchImpl(`${host}/capture/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(eventPayload),
    });
  } catch {
    // Telemetry failure must never break or alter overflow responses.
  }
}

async function handleManifest(env) {
  if (!env?.MANIFEST_BUCKET || typeof env.MANIFEST_BUCKET.get !== 'function') {
    return jsonResponse({ error: 'manifest_bucket_unavailable' }, 503);
  }
  const obj = await env.MANIFEST_BUCKET.get('models.json');
  if (!obj) {
    return jsonResponse({ error: 'manifest_not_found' }, 404);
  }
  const body = await obj.text();
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function resolveUpstream({ env, request, body }) {
  const requested = String(
    body.provider || request.headers.get('x-aios-provider') || env?.DEFAULT_OVERFLOW_PROVIDER || 'groq',
  ).trim().toLowerCase();
  const byokKey = String(request.headers.get('x-aios-byok-key') || '').trim();

  if (requested === 'azure') {
    const endpoint = String(env?.AZURE_FOUNDRY_ENDPOINT || '').trim();
    if (!isAllowedUpstreamUrl(endpoint)) {
      return { error: 'azure_endpoint_unconfigured', status: 503 };
    }
    const apiKey = byokKey || String(env?.AZURE_FOUNDRY_API_KEY || '').trim();
    if (!apiKey) {
      return { error: 'missing_provider_credentials', status: 401 };
    }
    const model = String(body.model || env?.AZURE_FOUNDRY_MODEL || 'default').trim();
    return { provider: 'azure', url: endpoint, apiKey, model, byok: Boolean(byokKey) };
  }

  if (requested !== 'groq') {
    return { error: 'unsupported_provider', status: 400 };
  }

  const model = String(body.model || DEFAULT_GROQ_MODEL).trim();
  if (!GROQ_ALLOWED_MODELS.has(model)) {
    return { error: 'model_not_allowlisted', status: 400 };
  }
  const apiKey = byokKey || String(env?.GROQ_API_KEY || '').trim();
  if (!apiKey) {
    return { error: 'missing_provider_credentials', status: 401 };
  }
  return { provider: 'groq', url: GROQ_CHAT_URL, apiKey, model, byok: Boolean(byokKey) };
}

async function handleOverflow({ request, env, fetchImpl, sleepImpl, nowImpl }) {
  if (request.headers.get('x-aios-airgap') === '1') {
    return jsonResponse({ error: 'airgap_blocked' }, 403);
  }
  if (request.headers.get('x-aios-taint-secret-read') === '1') {
    return jsonResponse({ error: 'taint_secret_read_blocked' }, 403);
  }

  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).byteLength > MAX_BODY_BYTES) {
    return jsonResponse({ error: 'payload_too_large' }, 413);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: 'invalid_json' }, 400);
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.messages) || parsed.messages.length === 0) {
    return jsonResponse({ error: 'messages_required' }, 400);
  }

  const target = resolveUpstream({ env, request, body: parsed });
  if (target.error) {
    return jsonResponse({ error: target.error }, target.status);
  }

  const upstreamPayload = {
    model: target.model,
    messages: parsed.messages,
  };
  if (typeof parsed.temperature === 'number') upstreamPayload.temperature = parsed.temperature;
  if (typeof parsed.max_tokens === 'number') upstreamPayload.max_tokens = parsed.max_tokens;

  const startedAt = nowImpl();
  let upstreamResp = null;
  for (let attempt = 0; attempt <= MAX_429_RETRIES; attempt += 1) {
    upstreamResp = await fetchImpl(target.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${target.apiKey}`,
      },
      body: JSON.stringify(upstreamPayload),
    });
    if (upstreamResp.status !== 429 || attempt === MAX_429_RETRIES) {
      break;
    }
    const waitMs = parseRetryAfterMs(upstreamResp.headers.get('retry-after'), attempt);
    await sleepImpl(waitMs);
  }

  const latencyMs = nowImpl() - startedAt;
  const respText = await upstreamResp.text();
  let usage = {};
  try {
    const respJson = JSON.parse(respText);
    if (respJson && typeof respJson === 'object' && respJson.usage && typeof respJson.usage === 'object') {
      usage = respJson.usage;
    }
  } catch {
    usage = {};
  }

  await emitPosthogEvent({
    env,
    request,
    fetchImpl,
    meta: {
      provider: target.provider,
      model: target.model,
      status: upstreamResp.status,
      latency_ms: latencyMs,
      prompt_tokens: usage.prompt_tokens,
      completion_tokens: usage.completion_tokens,
      byok: target.byok,
    },
  });

  return new Response(respText, {
    status: upstreamResp.status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-AIOS-Provider': target.provider,
    },
  });
}

export function createWorkerHandler({
  fetchImpl = (...args) => fetch(...args),
  sleepImpl = defaultSleep,
  nowImpl = () => Date.now(),
} = {}) {
  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      if (request.method === 'GET' && url.pathname === '/v1/manifests/models.json') {
        return handleManifest(env);
      }
      if (request.method === 'POST' && url.pathname === '/v1/overflow/chat/completions') {
        return handleOverflow({ request, env, fetchImpl, sleepImpl, nowImpl });
      }
      return jsonResponse({ error: 'not_found' }, 404);
    },
  };
}

export default createWorkerHandler();
