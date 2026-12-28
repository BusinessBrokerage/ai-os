import test from 'node:test';
import assert from 'node:assert/strict';
import { createWorkerHandler } from '../src/index.mjs';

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

test('POST /v1/overflow/chat/completions blocks airgap and TAINT_SECRET_READ before fetch', async () => {
  let called = 0;
  const worker = createWorkerHandler({
    fetchImpl: async () => {
      called += 1;
      return new Response('{}', { status: 200 });
    },
  });

  for (const [headerName, expectedErr] of [
    ['x-aios-airgap', 'airgap_blocked'],
    ['x-aios-taint-secret-read', 'taint_secret_read_blocked'],
  ]) {
    const resp = await worker.fetch(
      new Request('https://edge.example/v1/overflow/chat/completions', {
        method: 'POST',
        headers: { 'content-type': 'application/json', [headerName]: '1' },
        body: JSON.stringify({ model: 'openai/gpt-oss-120b', messages: [{ role: 'user', content: 'hi' }] }),
      }),
      { GROQ_API_KEY: 'test-key' },
    );
    assert.equal(resp.status, 403);
    assert.equal((await resp.json()).error, expectedErr);
  }
  assert.equal(called, 0);
});

test('Groq allowlist, BYOK passthrough, 429 backoff retry, and scrubbed PostHog opt-in telemetry', async () => {
  const fetchCalls = [];
  const sleeps = [];
  let groqAttempts = 0;
  const worker = createWorkerHandler({
    sleepImpl: async (ms) => {
      sleeps.push(ms);
    },
    nowImpl: (() => {
      let t = 1000;
      return () => (t += 150);
    })(),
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

  // Unlisted model rejected before upstream fetch.
  const badModel = await worker.fetch(
    new Request('https://edge.example/v1/overflow/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-aios-byok-key': 'byok-secret-123' },
      body: JSON.stringify({ model: 'unlisted/model', messages: [{ role: 'user', content: 'TOP_SECRET_PROMPT' }] }),
    }),
    { POSTHOG_API_KEY: 'phc_test' },
  );
  assert.equal(badModel.status, 400);
  assert.equal(fetchCalls.length, 0);

  // Valid Groq BYOK call retries 429 once and emits scrubbed PostHog metrics only when opted in.
  const resp = await worker.fetch(
    new Request('https://edge.example/v1/overflow/chat/completions', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-aios-byok-key': 'byok-secret-123',
        'x-aios-telemetry-opt-in': '1',
      },
      body: JSON.stringify({
        model: 'openai/gpt-oss-120b',
        messages: [{ role: 'user', content: 'TOP_SECRET_PROMPT' }],
      }),
    }),
    { POSTHOG_API_KEY: 'phc_test', POSTHOG_HOST: 'https://us.i.posthog.com' },
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('x-aios-provider'), 'groq');
  assert.deepEqual(sleeps, [500]);
  assert.equal(fetchCalls[0].init.headers.Authorization, 'Bearer byok-secret-123');
  const posthogCall = fetchCalls.find((c) => c.url.includes('posthog.com'));
  assert.ok(posthogCall, 'Expected opted-in PostHog capture');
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
});

test('Azure Foundry provider routing works and omits PostHog when not opted in', async () => {
  const seenUrls = [];
  const worker = createWorkerHandler({
    fetchImpl: async (url) => {
      seenUrls.push(url);
      return new Response(JSON.stringify({ usage: { prompt_tokens: 5, completion_tokens: 2 } }), { status: 200 });
    },
  });

  const resp = await worker.fetch(
    new Request('https://edge.example/v1/overflow/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        provider: 'azure',
        model: 'gpt-4o-mini',
        messages: [{ role: 'user', content: 'hello' }],
      }),
    }),
    {
      AZURE_FOUNDRY_ENDPOINT: 'https://my-resource.services.ai.azure.com/models/chat/completions',
      AZURE_FOUNDRY_API_KEY: 'azure-key',
      POSTHOG_API_KEY: 'phc_test',
    },
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('x-aios-provider'), 'azure');
  assert.equal(seenUrls.length, 1);
  assert.ok(seenUrls[0].startsWith('https://my-resource.services.ai.azure.com/'));
});
