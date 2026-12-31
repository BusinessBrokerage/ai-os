import test from 'node:test';
import assert from 'node:assert/strict';
import { createWorkerHandler, mintOverflowConsent } from '../src/index.mjs';
import { applyConsentConsumption } from '../src/replay-core.mjs';

const SECRET = 'test-secret-with-at-least-32-characters!!';
const BASE_MS = 1_700_000_000_000;
const BASE_SEC = Math.floor(BASE_MS / 1000);
let nonceSeq = 0;

function nextNonce() {
  nonceSeq += 1;
  return `nonce-${String(nonceSeq).padStart(4, '0')}-abcdef`;
}

function makeReplayGuard() {
  let state = null;
  return {
    async consume(entry) {
      const outcome = applyConsentConsumption(state, entry);
      if (outcome.ok) state = outcome.state;
      return outcome.ok
        ? { ok: true, remaining: outcome.remaining }
        : { ok: false, error: outcome.error };
    },
  };
}

async function makeToken(overrides = {}) {
  const { __secret, ...claims } = overrides;
  return mintOverflowConsent({
    sub: 'operator-1',
    jti: nextNonce(),
    provider: 'groq',
    model: 'openai/gpt-oss-120b',
    iat: BASE_SEC,
    exp: BASE_SEC + 300,
    quota: 20,
    airgap: false,
    taint_mask: 0,
    telemetry_opt_in: false,
    ...claims,
  }, __secret || SECRET);
}

function enabledEnv(extra = {}) {
  return {
    OVERFLOW_ENABLED: '1',
    CONSENT_HMAC_SECRET: SECRET,
    CONSENT_REPLAY: makeReplayGuard(),
    GROQ_API_KEY: 'test-key',
    ...extra,
  };
}

function makeWorker({ fetchImpl, sleepImpl, nowImpl = () => BASE_MS } = {}) {
  return createWorkerHandler({
    fetchImpl: fetchImpl || (async () => new Response('{}', { status: 200 })),
    ...(sleepImpl ? { sleepImpl } : {}),
    nowImpl,
  });
}

function overflowRequest(body, headers = {}) {
  return new Request('https://edge.example/v1/overflow/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

function makeR2(objects) {
  return {
    async get(key) {
      if (!(key in objects)) return null;
      return {
        async text() {
          return objects[key];
        },
      };
    },
  };
}

test('GET /v1/manifests/models.json serves R2 object and fails closed when missing', async () => {
  const worker = createWorkerHandler();
  const okResp = await worker.fetch(
    new Request('https://edge.example/v1/manifests/models.json'),
    { MANIFEST_BUCKET: makeR2({ 'models.json': '{"version":1}' }) },
  );
  assert.equal(okResp.status, 200);
  assert.equal(okResp.headers.get('cache-control'), 'public, max-age=300');
  assert.equal(await okResp.text(), '{"version":1}');

  const missingResp = await worker.fetch(
    new Request('https://edge.example/v1/manifests/models.json'),
    { MANIFEST_BUCKET: makeR2({}) },
  );
  assert.equal(missingResp.status, 404);

  const unboundResp = await worker.fetch(
    new Request('https://edge.example/v1/manifests/models.json'),
    {},
  );
  assert.equal(unboundResp.status, 503);
});

test('POST /v1/overflow/chat/completions blocks default-off, airgap, and TAINT_SECRET_READ before fetch', async () => {
  let called = 0;
  const worker = makeWorker({
    fetchImpl: async () => {
      called += 1;
      return new Response('{}', { status: 200 });
    },
  });

  const disabled = await worker.fetch(
    overflowRequest({ model: 'openai/gpt-oss-120b', messages: [{ role: 'user', content: 'hi' }] }),
    {},
  );
  assert.equal(disabled.status, 403);
  assert.equal((await disabled.json()).error, 'overflow_disabled');

  const env = enabledEnv();
  for (const [headerName, expectedErr] of [
    ['x-aios-airgap', 'airgap_blocked'],
    ['x-aios-taint-secret-read', 'taint_secret_read_blocked'],
  ]) {
    const resp = await worker.fetch(
      overflowRequest(
        { model: 'openai/gpt-oss-120b', messages: [{ role: 'user', content: 'hi' }] },
        { [headerName]: '1' },
      ),
      env,
    );
    assert.equal(resp.status, 403);
    assert.equal((await resp.json()).error, expectedErr);
  }
  assert.equal(called, 0);
});

test('overflow consent verification fails closed before provider calls', async () => {
  let called = 0;
  const worker = makeWorker({
    fetchImpl: async () => {
      called += 1;
      return new Response('{}', { status: 200 });
    },
  });
  const messages = [{ role: 'user', content: 'hi' }];

  // Missing verifier secret / missing durable replay guard fail closed.
  const noSecret = await worker.fetch(
    overflowRequest({ model: 'openai/gpt-oss-120b', messages }),
    { OVERFLOW_ENABLED: '1', CONSENT_REPLAY: makeReplayGuard(), GROQ_API_KEY: 'test-key' },
  );
  assert.equal(noSecret.status, 503);
  assert.equal((await noSecret.json()).error, 'consent_verifier_unavailable');

  const noGuard = await worker.fetch(
    overflowRequest(
      { model: 'openai/gpt-oss-120b', messages },
      { 'x-aios-consent': await makeToken() },
    ),
    { OVERFLOW_ENABLED: '1', CONSENT_HMAC_SECRET: SECRET, GROQ_API_KEY: 'test-key' },
  );
  assert.equal(noGuard.status, 503);
  assert.equal((await noGuard.json()).error, 'replay_guard_unavailable');

  const env = enabledEnv();
  const missing = await worker.fetch(overflowRequest({ model: 'openai/gpt-oss-120b', messages }), env);
  assert.equal(missing.status, 401);
  assert.equal((await missing.json()).error, 'consent_required');

  const malformed = await worker.fetch(
    overflowRequest({ model: 'openai/gpt-oss-120b', messages }, { 'x-aios-consent': 'v1.not-a-token' }),
    env,
  );
  assert.equal(malformed.status, 401);
  assert.equal((await malformed.json()).error, 'consent_invalid');

  const validToken = await makeToken();
  const tokenParts = validToken.split('.');
  tokenParts[1] = `${tokenParts[1].startsWith('A') ? 'B' : 'A'}${tokenParts[1].slice(1)}`;
  const tampered = tokenParts.join('.');
  const badSig = await worker.fetch(
    overflowRequest({ model: 'openai/gpt-oss-120b', messages }, { 'x-aios-consent': tampered }),
    env,
  );
  assert.equal(badSig.status, 401);
  assert.equal((await badSig.json()).error, 'consent_invalid');

  const wrongSecret = await makeToken({ __secret: 'different-secret-with-at-least-32-characters' });
  const badKey = await worker.fetch(
    overflowRequest({ model: 'openai/gpt-oss-120b', messages }, { 'x-aios-consent': wrongSecret }),
    env,
  );
  assert.equal(badKey.status, 401);
  assert.equal((await badKey.json()).error, 'consent_invalid');

  const denialCases = [
    [{ iat: BASE_SEC - 400, exp: BASE_SEC - 1 }, 401, 'consent_expired'],
    [{ iat: BASE_SEC + 3600, exp: BASE_SEC + 3900 }, 401, 'consent_not_yet_valid'],
    [{ iat: BASE_SEC, exp: BASE_SEC + 901 }, 401, 'consent_ttl_exceeded'],
    [{ scope: 'overflow:admin' }, 403, 'consent_scope_mismatch'],
    [{ provider: 'azure', model: 'gpt-4o-mini' }, 403, 'consent_scope_mismatch'],
    [{ model: 'qwen/qwen3.8-27b' }, 403, 'consent_scope_mismatch'],
    [{ airgap: true }, 403, 'airgap_blocked'],
    [{ taint_mask: 2 }, 403, 'taint_secret_read_blocked'],
    [{ quota: 0 }, 401, 'consent_invalid'],
  ];
  for (const [claims, expectedStatus, expectedErr] of denialCases) {
    const token = await makeToken(claims);
    const resp = await worker.fetch(
      overflowRequest({ model: 'openai/gpt-4o-mini', messages }, { 'x-aios-consent': token }),
      env,
    );
    assert.equal(resp.status, expectedStatus, `${expectedErr}: ${await resp.clone().text()}`);
    assert.equal((await resp.json()).error, expectedErr);
  }
  assert.equal(called, 0);
});

test('replay prevention and per-subject quotas block before any repeat provider call', async () => {
  let called = 0;
  const worker = makeWorker({
    fetchImpl: async () => {
      called += 1;
      return new Response(JSON.stringify({ choices: [] }), { status: 200 });
    },
  });
  const env = enabledEnv();
  const body = { model: 'openai/gpt-oss-120b', messages: [{ role: 'user', content: 'hi' }] };
  const token = await makeToken({ jti: nextNonce() });

  const first = await worker.fetch(
    overflowRequest(body, { 'x-aios-consent': token }),
    env,
  );
  assert.equal(first.status, 200);
  assert.equal(called, 1);

  const replay = await worker.fetch(
    overflowRequest(body, { 'x-aios-consent': token }),
    env,
  );
  assert.equal(replay.status, 403);
  assert.equal((await replay.json()).error, 'consent_replayed');
  assert.equal(called, 1);

  // Fresh one-use tokens still hit the per-subject quota limit.
  const quotaEnv = enabledEnv({ OVERFLOW_SUBJECT_QUOTA_PER_MINUTE: '2' });
  const quotaBody = body;
  const t1 = await makeToken({ sub: 'quota-user', quota: 10 });
  const t2 = await makeToken({ sub: 'quota-user', quota: 10 });
  const t3 = await makeToken({ sub: 'quota-user', quota: 10 });
  for (const tok of [t1, t2]) {
    const ok = await worker.fetch(
      overflowRequest(quotaBody, { 'x-aios-consent': tok }),
      quotaEnv,
    );
    assert.equal(ok.status, 200);
  }
  const overQuota = await worker.fetch(
    overflowRequest(quotaBody, { 'x-aios-consent': t3 }),
    quotaEnv,
  );
  assert.equal(overQuota.status, 429);
  assert.equal((await overQuota.json()).error, 'quota_exceeded');
  assert.equal(called, 3);
});

test('request/response size caps, redirects, and deadlines are enforced', async () => {
  let called = 0;
  const body = { model: 'openai/gpt-oss-120b', messages: [{ role: 'user', content: 'hi' }] };

  const smallBodyWorker = makeWorker({
    fetchImpl: async () => {
      called += 1;
      return new Response('{}', { status: 200 });
    },
  });
  const bodyEnv = enabledEnv({ OVERFLOW_MAX_BODY_BYTES: '32' });
  const tooLargeReq = await smallBodyWorker.fetch(
    overflowRequest(body, { 'x-aios-consent': await makeToken() }),
    bodyEnv,
  );
  assert.equal(tooLargeReq.status, 413);
  assert.equal((await tooLargeReq.json()).error, 'payload_too_large');
  assert.equal(called, 0);

  const largeBody = 'x'.repeat(512);
  const largeRespWorker = makeWorker({
    fetchImpl: async () => {
      called += 1;
      return new Response(JSON.stringify({ data: largeBody }), { status: 200 });
    },
  });
  const respEnv = enabledEnv({ OVERFLOW_MAX_RESPONSE_BYTES: '64' });
  const tooLargeResp = await largeRespWorker.fetch(
    overflowRequest(body, { 'x-aios-consent': await makeToken() }),
    respEnv,
  );
  assert.equal(tooLargeResp.status, 502);
  assert.equal((await tooLargeResp.json()).error, 'upstream_response_too_large');
  assert.equal(called, 1);

  let redirectInit = null;
  const redirectWorker = makeWorker({
    fetchImpl: async (_url, init) => {
      called += 1;
      redirectInit = init;
      return new Response(null, { status: 302, headers: { location: 'https://evil.example/' } });
    },
  });
  const redirected = await redirectWorker.fetch(
    overflowRequest(body, { 'x-aios-consent': await makeToken() }),
    enabledEnv(),
  );
  assert.equal(redirected.status, 502);
  assert.equal((await redirected.json()).error, 'upstream_redirect_blocked');
  assert.equal(redirectInit.redirect, 'error');
  assert.equal(called, 2);

  let deadlineCalled = 0;
  const deadlineWorker = makeWorker({
    fetchImpl: async (_url, init) => {
      deadlineCalled += 1;
      return new Promise((_resolve, reject) => {
        // A real hung upstream holds a ref'd socket; the production deadline
        // timer is unref'd, so simulate that ref'd handle until abort (L157).
        const keepAlive = setInterval(() => {}, 1000);
        init.signal.addEventListener('abort', () => {
          clearInterval(keepAlive);
          reject(new Error('aborted'));
        });
      });
    },
  });
  const deadlineEnv = enabledEnv({ OVERFLOW_DEADLINE_MS: '25' });
  const timedOut = await deadlineWorker.fetch(
    overflowRequest(body, { 'x-aios-consent': await makeToken() }),
    deadlineEnv,
  );
  assert.equal(timedOut.status, 504);
  assert.equal((await timedOut.json()).error, 'deadline_exceeded');
  assert.equal(deadlineCalled, 1);
});

test('Groq allowlist, BYOK passthrough, 429 backoff retry, and scrubbed PostHog signed consent telemetry', async () => {
  const fetchCalls = [];
  const sleeps = [];
  let groqAttempts = 0;
  let t = BASE_MS;
  const worker = makeWorker({
    sleepImpl: async (ms) => {
      sleeps.push(ms);
    },
    nowImpl: () => (t += 150),
    fetchImpl: async (url, init) => {
      fetchCalls.push({ url, init });
      if (url.includes('posthog.com')) {
        return new Response('{"status":1}', { status: 200 });
      }
      groqAttempts += 1;
      if (groqAttempts === 1) {
        return new Response('{"error":"rate_limit"}', { status: 429, headers: { 'retry-after': '0.5' } });
      }
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: 'ok' } }],
          usage: { prompt_tokens: 12, completion_tokens: 4 },
        }),
        { status: 200 },
      );
    },
  });
  const env = enabledEnv({ POSTHOG_API_KEY: 'phc_test', POSTHOG_HOST: 'https://us.i.posthog.com' });

  // Unlisted model rejected after authenticated consent but before upstream fetch.
  const badToken = await makeToken({ jti: nextNonce(), model: 'unlisted/model' });
  const badModel = await worker.fetch(
    overflowRequest(
      { model: 'unlisted/model', messages: [{ role: 'user', content: 'TOP_SECRET_PROMPT' }] },
      { 'x-aios-byok-key': 'byok-secret-123', 'x-aios-consent': badToken },
    ),
    env,
  );
  assert.equal(badModel.status, 400);
  assert.equal(fetchCalls.length, 0);

  // Valid Groq BYOK call retries 429 once and emits scrubbed PostHog metrics only when consent grants it.
  const token = await makeToken({
    jti: nextNonce(),
    telemetry_opt_in: true,
  });
  const resp = await worker.fetch(
    overflowRequest(
      {
        model: 'openai/gpt-oss-120b',
        messages: [{ role: 'user', content: 'TOP_SECRET_PROMPT' }],
      },
      {
        'x-aios-byok-key': 'byok-secret-123',
        'x-aios-telemetry-opt-in': '1',
        'x-aios-consent': token,
      },
    ),
    env,
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('x-aios-provider'), 'groq');
  assert.deepEqual(sleeps, [500]);
  assert.equal(fetchCalls[0].url, 'https://api.groq.com/openai/v1/chat/completions');
  assert.equal(fetchCalls[0].init.headers.Authorization, 'Bearer byok-secret-123');
  assert.ok(fetchCalls.every((call) => call.init.redirect === 'error'));
  const posthogCall = fetchCalls.find((c) => c.url.includes('posthog.com'));
  assert.ok(posthogCall, 'Expected consented PostHog capture');
  assert.equal(posthogCall.init.redirect, 'error');
  assert.equal(posthogCall.init.body.includes('TOP_SECRET_PROMPT'), false);
  assert.equal(posthogCall.init.body.includes('byok-secret-123'), false);
  const phBody = JSON.parse(posthogCall.init.body);
  assert.deepEqual(phBody.properties, {
    provider: 'groq',
    model: 'openai/gpt-oss-120b',
    status: 200,
    latency_ms: 150,
    prompt_tokens: 12,
    completion_tokens: 4,
    byok: true,
  });

  const priorCalls = fetchCalls.length;
  const optedOut = await worker.fetch(overflowRequest(
    { model: 'openai/gpt-oss-120b', messages: [{ role: 'user', content: 'hello' }] },
    {
      'x-aios-consent': await makeToken({ jti: nextNonce(), telemetry_opt_in: true }),
      'x-aios-telemetry-opt-in': '0',
    },
  ), env);
  assert.equal(optedOut.status, 200);
  assert.deepEqual(fetchCalls.slice(priorCalls).map(({ url }) => url), [
    'https://api.groq.com/openai/v1/chat/completions',
  ]);
});

test('Azure Foundry provider routing works and unsigned telemetry header is ignored', async () => {
  const seenUrls = [];
  const worker = makeWorker({
    fetchImpl: async (url) => {
      seenUrls.push(url);
      return new Response(JSON.stringify({ usage: { prompt_tokens: 5, completion_tokens: 2 } }), { status: 200 });
    },
  });

  const token = await makeToken({
    jti: nextNonce(),
    provider: 'azure',
    model: 'gpt-4o-mini',
    telemetry_opt_in: false,
  });
  const resp = await worker.fetch(
    overflowRequest(
      {
        provider: 'azure',
        model: 'gpt-4o-mini',
        messages: [{ role: 'user', content: 'hello' }],
      },
      { 'x-aios-consent': token, 'x-aios-telemetry-opt-in': '1' },
    ),
    enabledEnv({
      AZURE_FOUNDRY_ENDPOINT: 'https://my-resource.services.ai.azure.com/models/chat/completions',
      AZURE_FOUNDRY_API_KEY: 'azure-key',
      POSTHOG_API_KEY: 'phc_test',
    }),
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('x-aios-provider'), 'azure');
  assert.equal(seenUrls.length, 1);
  assert.ok(seenUrls[0].startsWith('https://my-resource.services.ai.azure.com/'));
});
