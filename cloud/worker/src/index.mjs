/**
 * AI-OS ADR-006 Phase 2 — Optional Edge Control Plane (Cloudflare Worker + R2).
 *
 * Excluded from immutable bootc OS images via .dockerignore/.containerignore.
 * - GET  /v1/manifests/models.json        (zero-egress R2 manifest distribution)
 * - POST /v1/overflow/chat/completions    (opt-in Groq / Azure Foundry / BYOK overflow)
 *
 * Security & privacy invariants:
 * - Overflow is default OFF (OVERFLOW_ENABLED must be "1") and requires an
 *   HMAC-authenticated, short-lived, provider/model-scoped single-use consent token.
 * - Fail closed before any upstream fetch when explicit airgap / taint flags are set,
 *   when the signed policy claims are unsafe, or when replay/quota storage is unavailable.
 * - Request bodies, response bodies, retries and total request duration are bounded.
 * - Upstream and telemetry redirects are rejected; fetch never follows redirects.
 * - PostHog telemetry fires only when configured AND the signed consent permits it.
 * - Never log or emit prompts, completions, file paths, BYOK keys, or PII to PostHog.
 */

const MAX_BODY_BYTES = 256 * 1024;
const MAX_RESPONSE_BYTES = 512 * 1024;
const DEFAULT_DEADLINE_MS = 15000;
const MIN_DEADLINE_MS = 20;
const MAX_DEADLINE_MS = 30000;
const DEFAULT_SUBJECT_QUOTA = 20;
const MAX_SUBJECT_QUOTA = 1000;
const QUOTA_WINDOW_SEC = 60;
const CONSENT_SCOPE = 'overflow:chat';
const CONSENT_ISSUER = 'ai-osd';
const CONSENT_AUDIENCE = 'aios-edge-overflow';
const MAX_CONSENT_TTL_SEC = 900;
const CLOCK_SKEW_SEC = 30;
const MIN_HMAC_SECRET_LEN = 32;
const MAX_CONSENT_TOKEN_LENGTH = 4096;

const GROQ_CHAT_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_ALLOWED_MODELS = new Set([
  'openai/gpt-oss-120b',
  'qwen/qwen3.8-27b',
]);
const DEFAULT_GROQ_MODEL = 'openai/gpt-oss-120b';
const MAX_RETRY_AFTER_MS = 2000;
const MAX_429_RETRIES = 2;
const SUBJECT_RE = /^[A-Za-z0-9._:@/-]{1,128}$/;
const NONCE_RE = /^[A-Za-z0-9._~-]{16,128}$/;

class DeadlineExceededError extends Error {}
class PayloadTooLargeError extends Error {}
class ResponseTooLargeError extends Error {}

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

function clampInt(raw, min, max, fallback) {
  const value = Number.parseInt(String(raw ?? ''), 10);
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, value));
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

function isAllowedUpstreamUrl(rawUrl, { allowedHostSuffix = '' } = {}) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    if (allowedHostSuffix && !parsed.hostname.endsWith(allowedHostSuffix)) return false;
    return true;
  } catch {
    return false;
  }
}

function utf8Bytes(text) {
  return new TextEncoder().encode(text);
}

function utf8Text(bytes) {
  return new TextDecoder().decode(bytes);
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) {
    throw new Error('invalid base64url');
  }
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function hmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    utf8Bytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

/**
 * Test/control-plane helper for minting a signed scoped consent token.
 * Production tokens should be minted by the trusted authority, never the Worker.
 */
export async function mintOverflowConsent(claims, secret) {
  const payload = {
    v: 1,
    iss: CONSENT_ISSUER,
    aud: CONSENT_AUDIENCE,
    scope: CONSENT_SCOPE,
    ...claims,
  };
  const payloadPart = bytesToBase64Url(utf8Bytes(JSON.stringify(payload)));
  const signingInput = `v1.${payloadPart}`;
  const key = await hmacKey(secret);
  const signature = await crypto.subtle.sign('HMAC', key, utf8Bytes(signingInput));
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

async function verifyConsentToken(rawToken, { secret, nowMs }) {
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    return { ok: false, status: 401, error: 'consent_required' };
  }
  if (rawToken.length > MAX_CONSENT_TOKEN_LENGTH) {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    return { ok: false, status: 503, error: 'consent_verifier_unavailable' };
  }

  const parts = rawToken.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }
  const signingInput = `v1.${parts[1]}`;
  let payloadBytes;
  let signatureBytes;
  try {
    signatureBytes = base64UrlToBytes(parts[2]);
    payloadBytes = base64UrlToBytes(parts[1]);
  } catch {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }

  const key = await hmacKey(secret);
  const valid = await crypto.subtle.verify(
    'HMAC',
    key,
    signatureBytes,
    utf8Bytes(signingInput),
  );
  if (!valid) {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }

  let claims;
  try {
    claims = JSON.parse(utf8Text(payloadBytes));
  } catch {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }
  if (claims.v !== 1 || claims.iss !== CONSENT_ISSUER || claims.aud !== CONSENT_AUDIENCE) {
    return { ok: false, status: 403, error: 'consent_scope_mismatch' };
  }
  if (claims.scope !== CONSENT_SCOPE) {
    return { ok: false, status: 403, error: 'consent_scope_mismatch' };
  }
  if (
    typeof claims.sub !== 'string' || !SUBJECT_RE.test(claims.sub) ||
    typeof claims.jti !== 'string' || !NONCE_RE.test(claims.jti) ||
    typeof claims.provider !== 'string' || claims.provider.length === 0 || claims.provider.length > 32 ||
    typeof claims.model !== 'string' || claims.model.length === 0 || claims.model.length > 128 ||
    typeof claims.telemetry_opt_in !== 'boolean' ||
    !Number.isInteger(claims.quota) || claims.quota < 1 || claims.quota > MAX_SUBJECT_QUOTA ||
    !Number.isInteger(claims.iat) || !Number.isInteger(claims.exp)
  ) {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (claims.exp <= nowSec) {
    return { ok: false, status: 401, error: 'consent_expired' };
  }
  if (claims.iat > nowSec + CLOCK_SKEW_SEC) {
    return { ok: false, status: 401, error: 'consent_not_yet_valid' };
  }
  if (claims.exp - claims.iat > MAX_CONSENT_TTL_SEC) {
    return { ok: false, status: 401, error: 'consent_ttl_exceeded' };
  }

  if (typeof claims.airgap !== 'boolean' || !Number.isInteger(claims.taint_mask) || claims.taint_mask < 0) {
    return { ok: false, status: 401, error: 'consent_invalid' };
  }
  if (claims.airgap) {
    return { ok: false, status: 403, error: 'airgap_blocked' };
  }
  if ((claims.taint_mask & 2) !== 0) {
    return { ok: false, status: 403, error: 'taint_secret_read_blocked' };
  }

  return { ok: true, claims };
}

function requestedTarget({ env, request, body }) {
  const rawProvider = body.provider || request.headers.get('x-aios-provider') || env?.DEFAULT_OVERFLOW_PROVIDER || 'groq';
  const provider = String(rawProvider).trim().toLowerCase();
  const rawModel = body.model !== undefined && body.model !== null && String(body.model).trim() !== ''
    ? body.model
    : (provider === 'groq' ? DEFAULT_GROQ_MODEL : env?.AZURE_FOUNDRY_MODEL || 'default');
  return { provider, model: String(rawModel).trim() };
}

async function readBoundedBytes(body, maxBytes, signal) {
  if (!body) return new Uint8Array(0);
  if (typeof body.getReader !== 'function') {
    const buffer = new Uint8Array(await raceWithSignal(body.arrayBuffer(), signal));
    if (buffer.byteLength > maxBytes) throw new PayloadTooLargeError();
    return buffer;
  }
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await raceWithSignal(reader.read(), signal);
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      total += chunk.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        throw new PayloadTooLargeError();
      }
      chunks.push(chunk);
    }
  } finally {
    try { reader.releaseLock(); } catch { /* already released */ }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function readBoundedResponseBytes(response, maxBytes, signal) {
  if (!response) throw new ResponseTooLargeError();
  if (typeof response.body?.getReader !== 'function') {
    let bytes;
    if (typeof response.arrayBuffer === 'function') {
      bytes = new Uint8Array(await raceWithSignal(response.arrayBuffer(), signal));
    } else if (typeof response.text === 'function') {
      bytes = utf8Bytes(await raceWithSignal(response.text(), signal));
    } else {
      return new Uint8Array(0);
    }
    if (bytes.byteLength > maxBytes) throw new ResponseTooLargeError();
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await raceWithSignal(reader.read(), signal);
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      total += chunk.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        throw new ResponseTooLargeError();
      }
      chunks.push(chunk);
    }
  } finally {
    try { reader.releaseLock(); } catch { /* already released */ }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

function raceWithSignal(promise, signal) {
  if (!signal) return Promise.resolve(promise);
  if (signal.aborted) return Promise.reject(new DeadlineExceededError());
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(new DeadlineExceededError());
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(promise).then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function waitWithSignal(ms, sleepImpl, signal) {
  if (signal.aborted) return Promise.reject(new DeadlineExceededError());
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(new DeadlineExceededError());
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(sleepImpl(ms)).then(
      () => {
        signal.removeEventListener('abort', onAbort);
        resolve();
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function createDeadline(ms) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  if (timer && typeof timer.unref === 'function') timer.unref();
  return {
    signal: controller.signal,
    clear: () => clearTimeout(timer),
  };
}

async function consumeReplayAndQuota({ env, claims, nowMs, signal }) {
  const guard = env?.CONSENT_REPLAY;
  if (!guard || typeof guard.consume !== 'function') {
    return { ok: false, status: 503, error: 'replay_guard_unavailable' };
  }
  const envLimit = clampInt(env.OVERFLOW_SUBJECT_QUOTA_PER_MINUTE, 1, MAX_SUBJECT_QUOTA, DEFAULT_SUBJECT_QUOTA);
  const limit = Math.min(claims.quota, envLimit);
  let decision;
  try {
    decision = await raceWithSignal(Promise.resolve(guard.consume({
      jti: claims.jti,
      exp: claims.exp,
      subject: claims.sub,
      nowSec: Math.floor(nowMs / 1000),
      windowSec: QUOTA_WINDOW_SEC,
      limit,
    })), signal);
  } catch (err) {
    if (err instanceof DeadlineExceededError) throw err;
    return { ok: false, status: 503, error: 'replay_guard_unavailable' };
  }
  if (!decision || decision.ok !== true) {
    if (decision?.error === 'quota_exceeded') {
      return { ok: false, status: 429, error: 'quota_exceeded' };
    }
    if (decision?.error === 'consent_replayed') {
      return { ok: false, status: 403, error: 'consent_replayed' };
    }
    return { ok: false, status: 503, error: 'replay_guard_unavailable' };
  }
  return { ok: true };
}

async function emitPosthogEvent({ env, fetchImpl, meta, consent, signal }) {
  if (consent?.telemetry_opt_in !== true) return;
  if (!env?.POSTHOG_API_KEY) return;
  if (signal?.aborted) return;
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
    const resp = await raceWithSignal(fetchImpl(`${host}/capture/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(eventPayload),
      redirect: 'error',
      signal,
    }), signal);
    if (resp?.body && typeof resp.body.cancel === 'function') {
      try { await resp.body.cancel(); } catch { /* already consumed */ }
    }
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
  const { provider: requested, model } = requestedTarget({ env, request, body });
  const byokKey = String(request.headers.get('x-aios-byok-key') || '').trim();

  if (requested === 'azure') {
    const endpoint = String(env?.AZURE_FOUNDRY_ENDPOINT || '').trim();
    if (!isAllowedUpstreamUrl(endpoint, { allowedHostSuffix: '.services.ai.azure.com' })) {
      return { error: 'azure_endpoint_unconfigured', status: 503 };
    }
    const apiKey = byokKey || String(env?.AZURE_FOUNDRY_API_KEY || '').trim();
    if (!apiKey) {
      return { error: 'missing_provider_credentials', status: 401 };
    }
    return { provider: 'azure', url: endpoint, apiKey, model, byok: Boolean(byokKey) };
  }

  if (requested !== 'groq') {
    return { error: 'unsupported_provider', status: 400 };
  }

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
  if (String(env?.OVERFLOW_ENABLED || '0') !== '1') {
    return jsonResponse({ error: 'overflow_disabled' }, 403);
  }
  if (request.headers.get('x-aios-airgap') === '1') {
    return jsonResponse({ error: 'airgap_blocked' }, 403);
  }
  if (request.headers.get('x-aios-taint-secret-read') === '1') {
    return jsonResponse({ error: 'taint_secret_read_blocked' }, 403);
  }

  const secret = String(env?.CONSENT_HMAC_SECRET || '');
  if (secret.length < MIN_HMAC_SECRET_LEN) {
    return jsonResponse({ error: 'consent_verifier_unavailable' }, 503);
  }

  const deadlineMs = clampInt(env.OVERFLOW_DEADLINE_MS, MIN_DEADLINE_MS, MAX_DEADLINE_MS, DEFAULT_DEADLINE_MS);
  const maxBodyBytes = clampInt(env.OVERFLOW_MAX_BODY_BYTES, 1, MAX_BODY_BYTES, MAX_BODY_BYTES);
  const maxResponseBytes = clampInt(env.OVERFLOW_MAX_RESPONSE_BYTES, 1, MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES);
  const deadline = createDeadline(deadlineMs);

  try {
    const nowMs = nowImpl();
    const consent = await verifyConsentToken(request.headers.get('x-aios-consent'), { secret, nowMs });
    if (!consent.ok) {
      return jsonResponse({ error: consent.error }, consent.status);
    }
    const claims = consent.claims;

    let rawBodyBytes;
    try {
      rawBodyBytes = await readBoundedBytes(request.body, maxBodyBytes, deadline.signal);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return jsonResponse({ error: 'payload_too_large' }, 413);
      }
      throw err;
    }

    let parsed;
    try {
      parsed = JSON.parse(utf8Text(rawBodyBytes));
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
        !Array.isArray(parsed.messages) || parsed.messages.length === 0) {
      return jsonResponse({ error: 'messages_required' }, 400);
    }

    const requested = requestedTarget({ env, request, body: parsed });
    if (claims.provider !== requested.provider || claims.model !== requested.model) {
      return jsonResponse({ error: 'consent_scope_mismatch' }, 403);
    }

    const replay = await consumeReplayAndQuota({ env, claims, nowMs, signal: deadline.signal });
    if (!replay.ok) {
      return jsonResponse({ error: replay.error }, replay.status);
    }

    const target = resolveUpstream({ env, request, body: parsed });
    if (target.error) {
      return jsonResponse({ error: target.error }, target.status);
    }
    if (target.provider !== claims.provider || target.model !== claims.model) {
      return jsonResponse({ error: 'consent_scope_mismatch' }, 403);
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
      if (deadline.signal.aborted) throw new DeadlineExceededError();
      upstreamResp = await raceWithSignal(fetchImpl(target.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${target.apiKey}`,
        },
        body: JSON.stringify(upstreamPayload),
        redirect: 'error',
        signal: deadline.signal,
      }), deadline.signal);
      if (!upstreamResp) throw new Error('missing upstream response');
      if (upstreamResp.redirected || (upstreamResp.status >= 300 && upstreamResp.status < 400)) {
        if (upstreamResp.body && typeof upstreamResp.body.cancel === 'function') {
          try { await upstreamResp.body.cancel(); } catch { /* already consumed */ }
        }
        return jsonResponse({ error: 'upstream_redirect_blocked' }, 502);
      }
      if (upstreamResp.status !== 429 || attempt === MAX_429_RETRIES) {
        break;
      }
      if (upstreamResp.body && typeof upstreamResp.body.cancel === 'function') {
        try { await upstreamResp.body.cancel(); } catch { /* already consumed */ }
      }
      const waitMs = parseRetryAfterMs(upstreamResp.headers.get('retry-after'), attempt);
      await waitWithSignal(waitMs, sleepImpl, deadline.signal);
    }

    const latencyMs = nowImpl() - startedAt;
    let respBytes;
    try {
      respBytes = await readBoundedResponseBytes(upstreamResp, maxResponseBytes, deadline.signal);
    } catch (err) {
      if (err instanceof ResponseTooLargeError) {
        return jsonResponse({ error: 'upstream_response_too_large' }, 502);
      }
      throw err;
    }
    const respText = utf8Text(respBytes);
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
      fetchImpl,
      consent: request.headers.get('x-aios-telemetry-opt-in') === '0' ? null : claims,
      signal: deadline.signal,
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

    if (deadline.signal.aborted) throw new DeadlineExceededError();
    return new Response(respText, {
      status: upstreamResp.status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'X-AIOS-Provider': target.provider,
      },
    });
  } catch (err) {
    if (err instanceof DeadlineExceededError || deadline.signal.aborted) {
      return jsonResponse({ error: 'deadline_exceeded' }, 504);
    }
    return jsonResponse({ error: 'upstream_unavailable' }, 502);
  } finally {
    deadline.clear();
  }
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
