import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildOsReadiness } from '../os-readiness.js';
import express from 'express';
import { once } from 'node:events';
import { registerGithubOAuthRoutes, createOAuthState, consumeOAuthState } from '../github-oauth.js';
import { createGithubControl } from '../github-control.js';
import { localAssistanceHandler } from '../local-assistance.js';
import { studioFrame } from '../collector.js';
import { projectMcpStatus, serializeMcpStatus, MAX_MCP_STATUS_BYTES } from '../mcp-status.js';

test('compact MCP status matches existing public fields without full state or private data', () => {
  const tickets = [{status: 'passed', goal: 'private'}, {status: 'pending', token: 'private'}, {status: 'pending'}];
  const gpu = {healthy: false, detail: 'standby', endpoint: 'private'};
  const sprint = {running: false, stage: 'idle', summary: 'ready', current_ticket_id: '', completed_count: 1, total_count: 3, events: ['private']};
  const before = JSON.stringify({tickets, gpu, sprint});
  assert.deepEqual(projectMcpStatus('model', gpu, tickets, sprint), {
    schema_version: 1, dispatch_authorized: false, model: 'model', health: {healthy: false, detail: 'standby'},
    counts: {passed: 1, pending: 2}, sprint: {running: false, stage: 'idle', summary: 'ready', current_ticket_id: '', completed_count: 1, total_count: 3},
  });
  assert.equal(JSON.stringify({tickets, gpu, sprint}), before);
  assert.deepEqual(projectMcpStatus('model', gpu, [{status: '__proto__'}], sprint).counts, Object.fromEntries([['__proto__', 1]]));
  assert.throws(() => projectMcpStatus('model', gpu, [{}], sprint), /Invalid ticket status/);
});

test('compact MCP serialization fails closed at exact UTF-8 byte budget and bounded counts', () => {
  const gpu = {healthy: false, detail: 'standby'};
  const sprint = {running: false, stage: 'idle', summary: 'ready', current_ticket_id: '', completed_count: 0, total_count: 1};
  const tickets = [{status: 'pending'}];
  const base = serializeMcpStatus('', gpu, tickets, sprint);
  assert.notEqual(base, null);
  const padding = MAX_MCP_STATUS_BYTES - Buffer.byteLength(base, 'utf8');
  const exact = serializeMcpStatus('x'.repeat(padding), gpu, tickets, sprint);
  assert.equal(Buffer.byteLength(exact, 'utf8'), MAX_MCP_STATUS_BYTES);
  assert.equal(serializeMcpStatus('x'.repeat(padding + 1), gpu, tickets, sprint), null);
  assert.equal(serializeMcpStatus('é'.repeat(padding), gpu, tickets, sprint), null);
  assert.equal(serializeMcpStatus('model', gpu, [{status: 'é'.repeat(65)}], sprint), null);
  assert.equal(serializeMcpStatus('model', gpu, Array.from({length: 65}, (_, n) => ({status: 'unique-' + n})), sprint), null);
  assert.equal(serializeMcpStatus('model', gpu, Array(100001), sprint), null);
  assert.equal(serializeMcpStatus({secret: 'do-not-serialize'}, gpu, tickets, sprint), null);
  assert.equal(serializeMcpStatus('model', gpu, tickets, {...sprint, summary: {secret: 'do-not-serialize'}}), null);
  assert.equal(serializeMcpStatus('model', gpu, tickets, {...sprint, completed_count: -1}), null);
});

test('canonical compact MCP status route is fixed read-only and no-store', async () => {
  const { app } = await import('../server.js');
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const root = base + '/api/mcp/status';
    const response = await fetch(root);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.match(response.headers.get('content-type'), /application\/json/);
    const raw = await response.text();
    assert.ok(Buffer.byteLength(raw, 'utf8') <= MAX_MCP_STATUS_BYTES);
    const status = JSON.parse(raw);
    assert.deepEqual(Object.keys(status).sort(), ['counts', 'dispatch_authorized', 'health', 'model', 'schema_version', 'sprint']);
    assert.equal(status.dispatch_authorized, false);
    // Test only: compare prior public response fields against actual compact route.
    const stateResponse = await fetch(base + '/api/state');
    const liveResponse = await fetch(base + '/api/sprint/live');
    assert.equal(stateResponse.status, 200);
    assert.equal(liveResponse.status, 200);
    const state = await stateResponse.json();
    const live = await liveResponse.json();
    const counts = new Map();
    for (const ticket of state.tickets) counts.set(ticket.status, (counts.get(ticket.status) ?? 0) + 1);
    const keys = ['running', 'stage', 'summary', 'current_ticket_id', 'completed_count', 'total_count'];
    assert.deepEqual(status, {schema_version: 1, dispatch_authorized: false, model: state.model ?? null,
      health: state.health, counts: Object.fromEntries(counts), sprint: Object.fromEntries(keys.map(key => [key, live[key] ?? null]))});
    const rejected = await fetch(root + '?path=../AGENTS.md');
    assert.equal(rejected.status, 400);
    await rejected.text();
    const post = await fetch(root, {method: 'POST'});
    assert.equal(post.status, 501);
    await post.text();
  } finally { server.close(); }
});

test('native Studio requires exact worker attribution and excludes unknown activity', () => {
  const owner = { platform: 'windows', epoch: 'windows-filetime-v1', pid: process.pid, birth: '123' };
  const worker = { ...owner, pid: process.pid + 1, birth: '134429816707768138' };
  const request = { process: owner, challenge: 'a'.repeat(32), generation: 'b'.repeat(32),
    key: 'c'.repeat(64), bindings: [{ job_id: 'job-1', worker, gpu: false }] };
  const job = { id: 'job-1', status: 'running', workerPid: worker.pid, workerBirth: worker.birth, gpu: false };
  const state = { jobs: new Map([[job.id, job]]), executions: 0, sprint: false, scheduled: false, untracked: 0 };
  const read = (req, current) => JSON.parse(studioFrame(req, current).subarray(32));
  const report = read(request, state);
  assert.equal(report.complete, true);
  assert.deepEqual(report.jobs, [{ job_id: job.id, owner, worker, gpu: false }]);
  assert.throws(() => studioFrame({ ...request, process: worker }, state));
  assert.throws(() => studioFrame({ ...request, key: '' }, state));
  for (const change of [{ workerPid: undefined }, { workerBirth: '124' }, { gpu: true }, { status: 'unknown' }]) {
    const invalid = read(request, { ...state, jobs: new Map([[job.id, { ...job, ...change }]]) });
    assert.equal(invalid.complete, false);
    assert.deepEqual(invalid.jobs, []);
  }
  for (const change of [{ executions: 1 }, { untracked: 1 }, { scheduled: true }, { sprint: true }]) {
    assert.equal(read(request, { ...state, ...change }).complete, false);
  }
  assert.equal(read({ ...request, bindings: [] }, state).complete, false);
});

async function withChat(app, check) {
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const origin = `http://127.0.0.1:${server.address().port}`;
    await check((body, source = origin) => fetch(`${origin}/api/local-assistance`, {
      method: 'POST', headers: { origin: source, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }));
  } finally {
    server.close();
  }
}

test('Studio chat holds without a broker and refuses browser-supplied admission', async () => {
  const { app } = await import('../server.js');
  await withChat(app, async (ask) => {
    const response = await ask({ question: 'Explain rollback' });
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const result = await response.json();
    assert.equal(result.decision, 'HOLD');
    assert.equal(result.authorizes_dispatch, false);
    assert.equal(result.answer, undefined);
    assert.equal((await ask({ question: 'hello' }, 'https://other.invalid')).status, 403);
    for (const body of [{ question: ' ' }, { question: 'x'.repeat(2001) },
      { question: 'hello', authorizes_dispatch: true }, { question: 'hi', endpoint: 'other' }]) {
      assert.equal((await ask(body)).status, 400);
    }
  });
});

test('isolated chat adapter returns simulated text only for completed turns', async () => {
  const app = express();
  const turns = [];
  app.use(express.json());
  app.post('/api/local-assistance', localAssistanceHandler(async (turn) => {
    turns.push(turn);
    if (turns.length === 1) return { status: 'WOULD_FIT', answer: 'invalid' };
    if (turns.length === 2) throw new Error('private details');
    return { status: 'completed', answer: 'Simulated reply', token: 'private' };
  }));
  await withChat(app, async (ask) => {
    for (let i = 0; i < 2; i++) {
      const response = await ask({ question: ' Example ' });
      assert.equal(response.status, 503);
      assert.doesNotMatch(await response.text(), /private|invalid/);
    }
    const response = await ask({ question: ' Example ' });
    assert.deepEqual(await response.json(), {
      ok: true, answer: 'Simulated reply', authorizes_dispatch: false,
    });
    assert.equal(turns.length, 3);
    assert.deepEqual(turns[0], {
      operation: 'studio.read_only_chat', question: 'Example',
      context_tokens: 4096, max_output_tokens: 512,
    });
  });
});

test('OAuth state is single use and status polling is rate limited', async () => {
  const nonce = 'test-browser';
  const state = createOAuthState(nonce);
  assert.equal(consumeOAuthState(createOAuthState(nonce), 'other-browser'), false);
  assert.equal(consumeOAuthState(state, nonce), true);
  assert.equal(consumeOAuthState(state, nonce), false);
  const app = express();
  createGithubControl().registerRoutes(app, { getReadyTickets: () => [] });
  registerGithubOAuthRoutes(app);
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const url = `http://127.0.0.1:${server.address().port}/api/auth/status`;
    for (let i = 0; i <= 60; i++) {
      const response = await fetch(url);
      assert.equal(response.status, i === 60 ? 429 : 200);
      await response.text();
    }
  } finally {
    server.close();
  }
});

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const STUDIO_ROOT = path.resolve(ROOT, 'studio');

test('os-readiness returns clean Before/After Boot structure and repo separation', () => {
  const rd = buildOsReadiness(ROOT, {
    tickets: [],
    activeJobs: [],
    modelsRuntime: { gpu: { healthy: false }, cpu: { healthy: false } },
    githubSummary: null,
  });

  assert.equal(rd.separation.clean, true, 'Studio files must never leak into os/Containerfile');
  assert.deepEqual(rd.separation.leaked_refs, []);
  assert.ok(rd.phases.before_boot && rd.phases.after_boot, 'Both phases must exist');
  assert.equal(rd.pillars.filter((p) => p.phase === 'before_boot').length, 3);
  assert.equal(rd.pillars.filter((p) => p.phase === 'after_boot').length, 4);

  const svcPillar = rd.pillars.find((p) => p.id === 'services');
  assert.ok(svcPillar, 'services pillar must exist');
  assert.equal(svcPillar.pct, 100, 'All 7 core boot units must be enabled');

  assert.ok(rd.services_inventory.length >= 10, 'services inventory must track systemd units');
  assert.equal(rd.capabilities.filter((c) => c.phase === 'before_boot').length, 2);
  assert.equal(rd.capabilities.filter((c) => c.phase === 'after_boot').length, 7);
  assert.deepEqual(rd.graph.columns, ['Before Boot · Build & ISO', 'Boot Hand-off', 'After Boot · Running OS']);
});

test('readiness carries CI failures and local work into the summary and graph', () => {
  const readiness = buildOsReadiness(ROOT, {
    tickets: [{ status: 'pending' }, { status: 'running' }, { status: 'escalated' }],
    githubSummary: { ok: true, failed_runs: 1, latest_conclusion: 'failure', latest_status: 'completed' },
  });
  assert.equal(readiness.counts.tickets_total, 3);
  assert.equal(readiness.counts.tickets_pending, 1);
  assert.equal(readiness.counts.tickets_escalated, 1);
  assert.match(readiness.live_summary, /latest GitHub build failed/u);
  assert.match(readiness.live_summary, /1 local task running/u);
  const iso = readiness.graph.nodes.find((node) => node.id === 'ho-iso');
  assert.equal(iso.status, 'attention');
  assert.equal(iso.status_label, 'CI failed');
  assert.equal(iso.pct, readiness.overall_pct);
  const ids = new Set(readiness.graph.nodes.map((node) => node.id));
  for (const edge of readiness.graph.edges) {
    assert.ok(ids.has(edge.source) && ids.has(edge.target));
  }
});

test('os/Containerfile COPY lines exclude all Studio web files (S-07)', () => {
  const cf = fs.readFileSync(path.join(ROOT, 'os', 'Containerfile'), 'utf8');
  const copyLines = cf
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && l.startsWith('COPY '));
  const forbidden = ['server.js', 'os-readiness.js', 'github-oauth.js', 'github-control.js', 'public/', 'ai-os-studio.qml'];
  for (const token of forbidden) {
    for (const line of copyLines) {
      assert.equal(line.includes(token), false, `Forbidden Studio file "${token}" found in COPY line: ${line}`);
    }
  }
});

test('DOM contract: unique HTML IDs, zero missing JS getElementById targets, zero mojibake (S-42)', () => {
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');
  const ghJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'github-panel.js'), 'utf8');
  const css = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'styles.css'), 'utf8');

  const idCounts = new Map();
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
    idCounts.set(m[1], (idCounts.get(m[1]) || 0) + 1);
  }
  const dupIds = [...idCounts.entries()].filter(([, c]) => c > 1);
  assert.deepEqual(dupIds, [], `Duplicate HTML IDs detected: ${JSON.stringify(dupIds)}`);

  const refIds = new Set([
    ...[...appJs.matchAll(/getElementById\(['"]([^'"]+)['"]\)/g)].map((m) => m[1]),
    ...[...ghJs.matchAll(/getElementById\(['"]([^'"]+)['"]\)/g)].map((m) => m[1]),
  ]);
  const missing = [...refIds].filter((id) => !idCounts.has(id));
  assert.deepEqual(missing, [], `Missing HTML IDs referenced by JS: ${JSON.stringify(missing)}`);

  const mojibakeRe = /├â.|├óΓé¼|├óΓÇá|├óΓÇô|├ó┼ô|├ó┼í|├é·|├é |┬╖|ΓÇ[ªóö£¥ô]|Γ£[ôò]|Γù[ïÉÅ]|Γå[ÆùÉæö]|Γû[╛▓╝]/gu;
  for (const [name, content] of [['index.html', html], ['app.js', appJs], ['github-panel.js', ghJs], ['styles.css', css]]) {
    const matches = content.match(mojibakeRe) || [];
    assert.equal(matches.length, 0, `Mojibake detected in ${name}: ${matches.slice(0, 5).join(', ')}`);
  }

  // Ensure cache-buster version strings match across styles & scripts
  const styleVer = html.match(/styles\.css\?v=(\d+)/)?.[1];
  const appVer = html.match(/app\.js\?v=(\d+)/)?.[1];
  const ghVer = html.match(/github-panel\.js\?v=(\d+)/)?.[1];
  assert.ok(styleVer && styleVer === appVer && appVer === ghVer, `Asset version mismatch: css=${styleVer} app=${appVer} gh=${ghVer}`);
});

test('tasks/queue.json has valid JSON, unique IDs, and allowed statuses (S-03)', () => {
  const raw = fs.readFileSync(path.join(STUDIO_ROOT, 'tasks', 'queue.json'), 'utf8');
  const parsed = JSON.parse(raw);
  const items = Array.isArray(parsed) ? parsed : (parsed.tickets || parsed.tasks || []);
  assert.ok(Array.isArray(items) && items.length > 0, 'queue.json must contain tickets');

  const allowed = new Set(['passed', 'pending', 'running', 'failed', 'escalated', 'skipped', 'blocked']);
  const seen = new Set();
  for (const t of items) {
    assert.ok(t.id && typeof t.id === 'string', 'Every ticket must have a string id');
    assert.equal(seen.has(t.id), false, `Duplicate ticket id: ${t.id}`);
    seen.add(t.id);
    assert.ok(allowed.has(t.status), `Unexpected ticket status "${t.status}" on ${t.id}`);
  }
});

test('server.js defines security headers, readiness export, cache, rate limiting, Origin check, and graceful shutdown', () => {
  const src = fs.readFileSync(path.join(STUDIO_ROOT, 'server.js'), 'utf8');
  assert.ok(src.includes("X-Content-Type-Options', 'nosniff'"));
  assert.ok(src.includes('Content-Security-Policy'));
  assert.ok(src.includes('/api/os-readiness/export'));
  assert.ok(src.includes('READINESS_TTL_MS'));
  assert.ok(src.includes('mutationRateLimiter'));
  assert.ok(src.includes('Cross-origin mutation blocked.'));
  assert.ok(src.includes("process.on('SIGTERM'"));
  assert.ok(src.includes("process.on('SIGINT'"));
});

test('.env.example documents every process.env var used by Studio modules (S-56)', () => {
  const envExample = fs.readFileSync(path.join(STUDIO_ROOT, '.env.example'), 'utf8');
  const files = ['server.js', 'github-oauth.js', 'github-control.js', 'os-readiness.js'];
  const vars = new Set();
  for (const f of files) {
    const content = fs.readFileSync(path.join(STUDIO_ROOT, f), 'utf8');
    for (const m of content.matchAll(/process\.env\.([A-Z0-9_]+)/g)) {
      vars.add(m[1]);
    }
  }
  for (const v of vars) {
    assert.ok(envExample.includes(`${v}=`), `Missing env var "${v}" in .env.example`);
  }
});

test('Wave 2 UX hooks: filter persistence, escalation pack, and GitHub rate-limit backoff', () => {
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');
  const ghJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'github-panel.js'), 'utf8');
  assert.ok(appJs.includes('ai-os-kb-filter'));
  assert.ok(appJs.includes('ai-os-cap-filter'));
  assert.ok(appJs.includes('ai-os-task-filter'));
  assert.ok(appJs.includes('btn-copy-escalation'));
  assert.ok(!appJs.includes('.filter-pill'), 'Legacy .filter-pill selector should be gone');
  assert.ok(ghJs.includes('Number(rl.remaining) === 0'), 'GitHub poller must back off when rate limit is exhausted');
});

test('Wave 3 hardening & UX: recipe allowlist, URL safety, unified cancel, single-flight polls, git sync, and responsive CSS', () => {
  const serverSrc = fs.readFileSync(path.join(STUDIO_ROOT, 'server.js'), 'utf8');
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'styles.css'), 'utf8');

  assert.ok(serverSrc.includes('ALLOWED_RECIPES'), 'server.js must enforce ALLOWED_RECIPES');
  assert.ok(serverSrc.includes('function safeHttpUrl('), 'server.js must validate external URLs');
  assert.ok(serverSrc.includes('function readGitSyncStatus('), 'server.js must expose readGitSyncStatus');
  assert.ok(serverSrc.includes('Project already exists'), 'project creation must reject duplicates');

  assert.ok(appJs.includes('const safeHref ='), 'app.js must define safeHref');
  assert.ok(appJs.includes("replace(/\"/g, '&quot;')"), 'app.js esc() must escape double quotes');
  assert.ok(appJs.includes('settleActiveJob'), 'app.js must settle active job promises on cancel/error');
  assert.ok(appJs.includes('statePollInFlight') && appJs.includes('sprintLiveInFlight'), 'pollers must enforce single-flight');
  assert.ok(html.includes('id="btn-autopilot-cancel"'), 'index.html must include unified cancel button');
  for (const id of [
    'learning-formulas', 'btn-sprint-os', 'btn-sprint-safety', 'btn-sprint-phase3',
    'chk-sprint-autorun', 'btn-toggle-quick-task', 'btn-run-sprint', 'btn-retry-failed',
    'btn-preview-pr', 'btn-create-pr', 'git-status-pill', 'sprint-live-panel',
    'sprint-progress-fill', 'sprint-event-feed', 'btn-sprint-autopilot',
    'chk-autopilot-pr', 'chk-sprint-schedule', 'sel-schedule-interval',
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Studio is missing #${id}`);
  }
  assert.ok(css.includes('@media (max-width: 768px)') && css.includes('@media (max-width: 480px)'), 'CSS must cover tablet & mobile breakpoints');
  assert.ok(fs.existsSync(path.join(STUDIO_ROOT, 'projects', 'README.md')), 'projects/README.md must exist');
});

test('Wave 4 Studio polish: ticket scope drawer, bot summary strip, nightly preset, logger, and request helpers', () => {
  const serverSrc = fs.readFileSync(path.join(STUDIO_ROOT, 'server.js'), 'utf8');
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');
  const ghJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'github-panel.js'), 'utf8');
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');

  assert.ok(serverSrc.includes('function logStudioWarn('), 'server.js must define logStudioWarn');
  assert.ok(serverSrc.includes('function readJsonObject(') && serverSrc.includes('function readTrimmedStr('), 'server.js must define shared body helpers');
  assert.ok(appJs.includes('expandedTicketId') && appJs.includes('data-tact="scope"'), 'app.js must support expandable ticket scope drawer');
  assert.ok(appJs.includes('btn-preset-nightly'), 'app.js must wire Nightly Auto-Check preset');
  assert.ok(html.includes('id="btn-preset-nightly"') && html.includes('value="1440"'), 'index.html must include Nightly Auto-Check preset and Daily interval');
  assert.ok(ghJs.includes('id="gh-bot-summary-strip"'), 'github-panel.js must include Bot Review Summary strip');
});

test('Before Boot v6.0-v6.2 redesign: compact header, no-store cache headers, priority Open default, and non-clipping task rows', () => {
  const serverSrc = fs.readFileSync(path.join(STUDIO_ROOT, 'server.js'), 'utf8');
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');
  const ghJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'github-panel.js'), 'utf8');
  const css = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'styles.css'), 'utf8');

  assert.ok(serverSrc.includes('no-store, must-revalidate'), 'server.js must disable stale caching for HTML/JS/CSS');
  assert.ok(html.includes('class="bb-head"'), 'Before Boot must use compact .bb-head');
  assert.ok(!html.includes('id="agent-pipeline-strip"'), 'Contradictory 3rd pipeline strip must be removed');
  assert.ok(html.includes('id="gh-auth-empty-bar"'), 'Signed-out state must show clean empty bar instead of dash-wall');
  assert.ok(html.includes('class="action-menu"'), 'Secondary actions must be grouped into dropdown menus');
  assert.ok(html.includes('id="task-search"') && html.includes('data-tfilter="open"'), 'Task toolbar must include Open tab and inline search');
  assert.ok(html.includes('bb-table-wrap'), 'Task table wrapper must use bb-table-wrap for non-clipping menus');
  assert.ok(appJs.includes("let currentTaskFilter = 'open';"), 'Tasks tab must default to Open actionable items');
  assert.ok(appJs.includes('function isBlockerTicket('), 'Tasks list must highlight and prioritize release blockers');
  assert.ok(appJs.includes('data-toggle-scope') && appJs.includes('class="task-actions-inner"'), 'Task rows must support title scope toggle and inner flex actions');
  assert.ok(appJs.includes('class="row-menu"'), 'Task rows must tuck secondary actions into overflow menu');
  assert.ok(ghJs.includes('gh-auth-empty-bar'), 'github-panel.js must toggle empty bar vs metrics bar');
  assert.ok(css.includes('.action-menu-panel') && css.includes('.bb-pillars') && css.includes('.task-actions-inner'), 'styles.css must define v6.0-v6.2 layout classes');
});

test('Bridge dynamic RPC parity: discovers live protocol.rs and synthetic 12-RPC G:\\ai os next fixture with fail-safe gating', async () => {
  const { scanProtocolContract, parseProtocolContractFromText } = await import('../bridge-contract.js');

  const live = scanProtocolContract(ROOT, { separationClean: true });
  assert.ok(live.rpc_count >= 5, `Expected at least 5 RPCs from protocol.rs, got ${live.rpc_count}`);
  assert.equal(live.event_count, 3, 'Expected 3 HudVarlinkEvent variants from varlink_events.rs');
  assert.equal(live.parity_status, 'matched');
  for (const name of ['HudState', 'HudWatch', 'GetEgressPolicy']) {
    const method = live.rpc_methods.find((rpc) => rpc.name === name);
    assert.equal(method?.gate, 'read_only', `${name} must be read-only`);
  }
  assert.equal(live.transport_state, 'dry_run_only', 'Hosted preview must never fake a live Linux socket');

  // Synthetic 12-RPC fixture matching G:\ai os next + 1 unknown future RPC
  const proto12 = `
    pub const DEFAULT_SOCKET_PATH: &str = "/run/ai-os/ai-osd.sock";
    pub enum RpcMethod {
      GetStatus, ProbeHardware, EvaluateIntent, YieldVramForGame, SelectInferencePlan,
      SystemStatus, ControlService, ListContainers, InspectContainer, UpgradeBootc,
      ScopedReadFile, ScopedWriteFile, FutureMagicRpc,
    }
    impl RpcMethod {
      pub fn as_str(self) -> &'static str {
        match self {
          Self::GetStatus => "org.aios.Engine.GetStatus",
          Self::ProbeHardware => "org.aios.Engine.ProbeHardware",
          Self::EvaluateIntent => "org.aios.Engine.EvaluateIntent",
          Self::YieldVramForGame => "org.aios.Engine.YieldVramForGame",
          Self::SelectInferencePlan => "org.aios.Engine.SelectInferencePlan",
          Self::SystemStatus => "org.aios.Engine.SystemStatus",
          Self::ControlService => "org.aios.Engine.ControlService",
          Self::ListContainers => "org.aios.Engine.ListContainers",
          Self::InspectContainer => "org.aios.Engine.InspectContainer",
          Self::UpgradeBootc => "org.aios.Engine.UpgradeBootc",
          Self::ScopedReadFile => "org.aios.Engine.ScopedReadFile",
          Self::ScopedWriteFile => "org.aios.Engine.ScopedWriteFile",
          Self::FutureMagicRpc => "org.aios.Engine.FutureMagicRpc",
        }
      }
    }
  `;
  const ev3 = 'pub enum HudVarlinkEvent {\n    RequireHumanApproval {\n    },\n    GhostPillVerified {\n    },\n    GamingVramYielded {\n    },\n}';
  const parsed13 = parseProtocolContractFromText(proto12, ev3, { socketExists: false });
  assert.equal(parsed13.rpc_count, 13);
  assert.equal(parsed13.event_count, 3);
  assert.deepEqual(parsed13.unknown_methods, ['FutureMagicRpc']);
  assert.equal(parsed13.parity_status, 'review');
  const upgradeRpc = parsed13.rpc_methods.find((m) => m.name === 'UpgradeBootc');
  const controlRpc = parsed13.rpc_methods.find((m) => m.name === 'ControlService');
  const unknownRpc = parsed13.rpc_methods.find((m) => m.name === 'FutureMagicRpc');
  assert.equal(upgradeRpc.gate, 'approval_gated');
  assert.equal(controlRpc.gate, 'approval_gated');
  assert.equal(unknownRpc.gate, 'approval_gated', 'Unknown future RPC must fail safe to approval_gated');

  // Ensure os/Containerfile also excludes bridge-contract.js
  const cf = fs.readFileSync(path.join(ROOT, 'os', 'Containerfile'), 'utf8');
  assert.equal(cf.includes('bridge-contract.js'), false, 'bridge-contract.js must never leak into os/Containerfile');
});

test('Bridge Promotion Gate blocks AI self-approval, requires human confirmation, and maintains valid receipt hash chain', async () => {
  const os = await import('node:os');
  const { createBridgeEngine, verifyReceiptChain } = await import('../bridge-contract.js');
  const tmpFile = path.join(os.tmpdir(), `ai-os-bridge-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  try {
    const engine = createBridgeEngine({ rootDir: ROOT, stateFilePath: tmpFile, getSeparationClean: () => true, getTickets: () => [] });
    const created = engine.createProposal({ kind: 'image_promotion', title: 'Promote v2.5.2 bootc', target: 'os/Containerfile', rpc_method: 'org.aios.Engine.UpgradeBootc' });
    assert.equal(created.ok, true);
    assert.equal(created.proposal.dry_run, true);

    const selfAttempt = engine.decideProposal(created.proposal.id, { decision: 'approved', actor: 'model', human_confirmed: true });
    assert.equal(selfAttempt.ok, false);
    assert.equal(selfAttempt.status, 403);
    assert.equal(selfAttempt.receipt.decision, 'blocked');

    const unconfirmedAttempt = engine.decideProposal(created.proposal.id, { decision: 'approved', actor: 'human_operator', human_confirmed: false });
    assert.equal(unconfirmedAttempt.ok, false);
    assert.equal(unconfirmedAttempt.status, 403);

    const humanApprove = engine.decideProposal(created.proposal.id, { decision: 'approved', actor: 'human_operator', human_confirmed: true });
    assert.equal(humanApprove.ok, true);
    assert.equal(humanApprove.status, 200);
    assert.equal(humanApprove.proposal.status, 'approved');

    const ov = engine.getOverview();
    assert.equal(ov.receipts.chain_valid, true);
    assert.equal(ov.gate.pending_count, 0);

    // Tamper check detects edited receipt
    const tampered = ov.receipts.items.map((r, i) => (i === 0 ? { ...r, summary: 'tampered!' } : r));
    assert.equal(verifyReceiptChain(tampered).valid, false);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup errors for temporary fixture files
    }
  }
});

test('Bridge VRAM guardrail enforces 1 GPU model + 5,300/4,800 MB caps and GameYield preemption to 0 MB', async () => {
  const os = await import('node:os');
  const { createBridgeEngine } = await import('../bridge-contract.js');
  const tmpFile = path.join(os.tmpdir(), `ai-os-vram-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  try {
    const engine = createBridgeEngine({ rootDir: ROOT, stateFilePath: tmpFile, getSeparationClean: () => true, getTickets: () => [] });
    const first = engine.reserveVram({ id: 'qwen4b', model: 'Qwen3.5-4B', vram_mb: 3200, priority: 'InteractiveUser' });
    assert.equal(first.ok, true);
    assert.equal(first.vram.resident_count, 1);

    const second = engine.reserveVram({ id: 'qwen9b', model: 'Qwen3.5-9B', vram_mb: 4200, priority: 'InteractiveUser' });
    assert.equal(second.ok, false);
    assert.equal(second.status, 409);
    assert.equal(second.fallback, 'cpu_tier0');

    const yielded = engine.yieldVram({ reason: 'GameYield' });
    assert.equal(yielded.ok, true);
    assert.equal(yielded.ai_vram_mb, 0);
    assert.equal(yielded.vram.resident_count, 0);

    engine.setExternalMonitor(true);
    const overExt = engine.reserveVram({ id: 'big', model: 'BigModel', vram_mb: 5000, priority: 'InteractiveUser' });
    assert.equal(overExt.ok, false);
    assert.equal(overExt.status, 409);
    assert.equal(overExt.vram.cap_mb, 4800);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup errors for temporary fixture files
    }
  }
});

test('Bridge 4-tier router and Escalation Pack stay <= 1,500 tokens and include required invariants', async () => {
  const { routeTicketTier, buildEscalationPack } = await import('../bridge-contract.js');
  const hugeErr = 'ERROR line failure stack trace details '.repeat(800);
  const ticket = {
    id: 'L-99',
    title: 'Release blocker: independent rollback proof',
    status: 'pending',
    tier: 'tier3_cloud',
    target_files: ['crates/ai-osd-core/src/intent.rs'],
    attempts: 2,
    max_attempts: 2,
    goal: 'Verify rollback safety.',
    verify_cmd: 'cargo test',
    last_error: hugeErr,
  };
  const route = routeTicketTier(ticket);
  assert.equal(route.tier, 'tier3');
  assert.equal(route.security_gated, true);
  assert.equal(route.needs_escalation, true);

  const pack = buildEscalationPack(ticket, { rpc_count: 5, event_count: 3, parity_status: 'matched' });
  assert.equal(pack.within_budget, true);
  assert.ok(pack.token_estimate <= 1500, `Expected <= 1500 tokens, got ${pack.token_estimate}`);
  assert.ok(pack.text.includes('Relevant Invariants'));
  assert.ok(pack.text.includes('One Concrete Question'));
  assert.ok(pack.text.includes('Minimal Scope'));
});

test('Bridge UI slice: live Contract Strip, Promotion Gate, Receipt Log, and VRAM controls are wired cleanly', () => {
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');
  const serverSrc = fs.readFileSync(path.join(STUDIO_ROOT, 'server.js'), 'utf8');
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');

  assert.ok(html.includes('id="bridge-contract-strip"'));
  assert.ok(html.includes('id="bridge-gate-section"'));
  assert.ok(html.includes('id="bridge-receipts-disclosure"'));
  assert.ok(html.includes('id="btn-vram-reserve"') && html.includes('id="btn-vram-yield"'));
  assert.ok(!serverSrc.includes('/studio/research_updated'), 'Fake hardcoded /api/varlink-status strings must be removed');
  assert.ok(serverSrc.includes('/api/bridge/overview') && serverSrc.includes('/api/bridge/proposals/:id/decide'));
  assert.ok(appJs.includes('loadBridgeOverview') && appJs.includes('data-tact="escalation"'));
});

test('Studio Self-Check runs 9 live checks including dual-use VRAM invariant and SHA256 pins', async () => {
  const os = await import('node:os');
  const { createBridgeEngine, runStudioSelfCheck } = await import('../bridge-contract.js');
  const tmpFile = path.join(os.tmpdir(), `ai-os-selfcheck-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  try {
    const rawQueue = fs.readFileSync(path.join(STUDIO_ROOT, 'tasks', 'queue.json'), 'utf8').replace(/^\uFEFF/u, '');
    const parsedQueue = JSON.parse(rawQueue);
    const tickets = Array.isArray(parsedQueue) ? parsedQueue : (parsedQueue.tickets || parsedQueue.tasks || []);
    const bridge = createBridgeEngine({ rootDir: ROOT, stateFilePath: tmpFile, getSeparationClean: () => true, getTickets: () => tickets });
    const result = runStudioSelfCheck({ rootDir: ROOT, bridge, tickets, profilesCount: 2, port: 3000 });

    assert.equal(result.total, 9);
    assert.equal(result.ok, true);
    assert.equal(result.failed, 0);
    assert.ok(result.checks.some((c) => c.id === 'vram_guard' && c.status === 'pass'));
    assert.ok(result.checks.some((c) => c.id === 'models_manifest' && c.status !== 'fail'));
    assert.ok(result.checks.some((c) => c.id === 'receipts' && c.status === 'pass'));
    assert.ok(result.checks.some((c) => c.id === 'boundary' && c.status === 'pass'));
    const knowledge = result.checks.find((c) => c.id === 'knowledge');
    assert.equal(knowledge.status, 'warn');
    assert.match(knowledge.detail, /4 pack\(s\) declared/);
    assert.match(knowledge.detail, /index not verified/i);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup errors for temporary fixture files
    }
  }
});

test('Dual-use small models: 1 GPU primary + 1 CPU companion (0 MB VRAM) with RSS cap enforcement', async () => {
  const os = await import('node:os');
  const { createBridgeEngine } = await import('../bridge-contract.js');
  const tmpFile = path.join(os.tmpdir(), `ai-os-dual-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  try {
    const engine = createBridgeEngine({ rootDir: ROOT, stateFilePath: tmpFile, getSeparationClean: () => true, getTickets: () => [] });
    const gpuRes = engine.reserveVram({ id: 'qwen4b', model: 'Qwen3.5-4B-Q4_K_M.gguf', vram_mb: 3200, priority: 'InteractiveUser' });
    assert.equal(gpuRes.ok, true);

    const cpuRes = engine.reserveCpuCompanion({ id: 'lfm3', model: 'LFM3-1.7B-Q4_K_M.gguf', rss_mb: 1100, roles: ['scout', 'log-filter'] });
    assert.equal(cpuRes.ok, true);
    assert.equal(cpuRes.vram.resident_count, 1);
    assert.equal(cpuRes.vram.cpu_resident_count, 1);
    assert.equal(cpuRes.vram.cpu_companion.vram_mb, 0);
    assert.equal(cpuRes.vram.used_mb, 3200, 'CPU companion must add 0 MB to GPU VRAM budget');
    assert.equal(cpuRes.vram.dual_use_active, true);

    const overRss = engine.reserveCpuCompanion({ id: 'huge-cpu', model: 'TooBig-CPU.gguf', rss_mb: 3500 });
    assert.equal(overRss.ok, false);
    assert.equal(overRss.status, 409);

    const released = engine.releaseCpuCompanion();
    assert.equal(released.ok, true);
    assert.equal(released.vram.cpu_resident_count, 0);
    assert.equal(released.vram.dual_use_active, false);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup errors for temporary fixture files
    }
  }
});

test('Model recommender matches local tasks/knowledge and returns dual-use pairings', async () => {
  const { recommendModelsForTask } = await import('../bridge-contract.js');

  const codeRec = recommendModelsForTask({ rootDir: ROOT, query: 'Rust refactor intent.rs security', externalMonitor: false });
  assert.equal(codeRec.ok, true);
  assert.ok(codeRec.primary?.model_file);
  assert.ok(codeRec.cpu_companion && codeRec.cpu_companion.vram_mb === 0);
  assert.ok(codeRec.suggested_hf_query.includes('GGUF'));

  const searchRec = recommendModelsForTask({ rootDir: ROOT, query: 'search embed knowledge digest log', externalMonitor: false });
  assert.equal(searchRec.ok, true);
  assert.equal(searchRec.primary.device, 'cpu');
  assert.equal(searchRec.primary.max_vram_mb, 0);
  assert.equal(searchRec.cpu_companion.id, 'cpu-embed');
  assert.ok(searchRec.suggested_hf_query.toLowerCase().includes('embed'));

  const visionRec = recommendModelsForTask({ rootDir: ROOT, query: 'HUD QML screenshot layout vision', externalMonitor: false });
  assert.equal(visionRec.ok, true);
  assert.ok(visionRec.primary?.model_file.includes('Qwen3.5-4B'));
});

test('Model download validator and Hugging Face 6 GB laptop classifier enforce safety rules', async () => {
  const { validateModelDownloadRequest, classifyHfModelForLaptop } = await import('../bridge-contract.js');
  const validSha = 'a'.repeat(64);

  const okReq = validateModelDownloadRequest({
    filename: 'Qwen3.5-4B-Q4_K_M.gguf',
    url: 'https://huggingface.co/Qwen/Qwen3.5-4B-GGUF/resolve/main/Qwen3.5-4B-Q4_K_M.gguf',
    sha256: validSha,
  });
  assert.equal(okReq.ok, true);
  assert.equal(okReq.checksum_verified_pin, true);

  assert.equal(validateModelDownloadRequest({ filename: '../evil.gguf', url: 'https://huggingface.co/a/b.gguf' }).ok, false);
  assert.equal(validateModelDownloadRequest({ filename: 'model.bin', url: 'https://huggingface.co/a/model.bin' }).ok, false);
  assert.equal(validateModelDownloadRequest({ filename: 'ok.gguf', url: 'http://huggingface.co/a/ok.gguf' }).ok, false);
  assert.equal(validateModelDownloadRequest({ filename: 'ok.gguf', url: 'https://evil.example.com/ok.gguf' }).ok, false);
  assert.equal(validateModelDownloadRequest({ filename: 'ok.gguf', url: 'https://huggingface.co/a/ok.gguf', sha256: 'not-hex' }).ok, false);

  assert.equal(classifyHfModelForLaptop({ id: 'nomic-ai/nomic-embed-text-v1.5-GGUF' }).fit, 'cpu_companion');
  assert.equal(classifyHfModelForLaptop({ id: 'LiquidAI/LFM3-1.7B-GGUF' }).fit, 'cpu_companion');
  assert.equal(classifyHfModelForLaptop({ id: 'Qwen/Qwen3.5-4B-GGUF' }).fit, 'fits_6gb');
  assert.equal(classifyHfModelForLaptop({ id: 'Qwen/Qwen3-14B-GGUF' }).fit, 'gated_over_cap');
});

test('Self-Check and Smart Model Finder UI/API wiring is complete', () => {
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');
  const serverSrc = fs.readFileSync(path.join(STUDIO_ROOT, 'server.js'), 'utf8');
  const appJs = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'app.js'), 'utf8');

  assert.ok(html.includes('id="btn-self-check"') && html.includes('id="self-check-panel"'));
  assert.ok(html.includes('id="model-finder-card"') && html.includes('id="btn-model-search-online"'));
  assert.ok(html.includes('id="cpu-companion-slot"') && html.includes('id="btn-cpu-reserve"') && html.includes('id="btn-cpu-release"'));
  assert.ok(serverSrc.includes('/api/self-check') && serverSrc.includes('/api/models/recommend-for-task') && serverSrc.includes('/api/models/search-online'));
  assert.ok(serverSrc.includes('/api/bridge/vram/cpu'));
  assert.ok(appJs.includes('executeSelfCheck') && appJs.includes('runLocalModelMatch') && appJs.includes('runOnlineHfSearch'));
});

test('Bridge preserves receipt hash chain past 200 entries and rejects NaN/negative VRAM or RSS inputs', async () => {
  const os = await import('node:os');
  const { createBridgeEngine, MAX_RECEIPTS } = await import('../bridge-contract.js');
  const tmpFile = path.join(os.tmpdir(), `ai-os-anchor-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  try {
    const engine = createBridgeEngine({ rootDir: ROOT, stateFilePath: tmpFile, getSeparationClean: () => true, getTickets: () => [] });
    for (let i = 0; i < MAX_RECEIPTS + 5; i += 1) {
      engine.appendReceipt({ action: 'tick', tier: 'tier0', decision: 'dry_run', actor: 'system_gate', summary: `entry ${i}` });
    }
    const chain = engine.verifyReceiptChain();
    assert.equal(chain.valid, true, 'Receipt hash chain must stay valid after rolling past MAX_RECEIPTS');
    assert.equal(chain.checked, MAX_RECEIPTS);

    const badVram = engine.reserveVram({ model: 'Bad', vram_mb: 'not-a-number', external_monitor: true });
    assert.equal(badVram.ok, false);
    assert.equal(badVram.status, 400);
    assert.equal(engine.getVramStatus().external_monitor, false, 'Rejected reserveVram must not mutate external_monitor');

    const badRss = engine.reserveCpuCompanion({ model: 'BadCPU', rss_mb: -10 });
    assert.equal(badRss.ok, false);
    assert.equal(badRss.status, 400);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup errors for temporary fixture files
    }
  }
});

test('Rejected high-priority VRAM reservation leaves active slot, monitor flag, and receipts clean; classifyFit clamps <6 GB GPUs', async () => {
  const os = await import('node:os');
  const { createBridgeEngine } = await import('../bridge-contract.js');
  const tmpFile = path.join(os.tmpdir(), `ai-os-preempt-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  try {
    const engine = createBridgeEngine({ rootDir: ROOT, stateFilePath: tmpFile, getSeparationClean: () => true, getTickets: () => [] });
    const first = engine.reserveVram({ id: 'slot-a', model: 'Qwen3.5-4B', vram_mb: 2600, priority: 'InteractiveUser', external_monitor: false });
    assert.equal(first.ok, true);
    const beforeIds = new Set(engine.getOverview().receipts.items.map((r) => r.receipt_id));

    const denied = engine.reserveVram({ id: 'game-big', model: 'GameYieldBig', vram_mb: 5400, priority: 'GameYield', external_monitor: true });
    assert.equal(denied.ok, false);
    assert.equal(denied.status, 409);
    assert.equal(engine.getVramStatus().active_model.id, 'slot-a');
    assert.equal(engine.getVramStatus().external_monitor, false);
    const added = engine.getOverview().receipts.items.filter((r) => !beforeIds.has(r.receipt_id));
    assert.equal(added.length, 1, 'Rejected reservation must emit exactly one receipt');
    assert.ok(denied.receipt?.receipt_id && !beforeIds.has(denied.receipt.receipt_id), 'Expected unique receipt_id');
    assert.equal(added[0].receipt_id, denied.receipt.receipt_id);
    assert.equal(added[0].action, 'vram_reserve');
    assert.equal(added[0].decision, 'vram_blocked');
    assert.equal(added.some((r) => r.action === 'YieldVramForGame' && r.decision === 'preempted'), false);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup errors for temporary fixture files
    }
  }

  const { classifyFit, isMainEntry } = await import('../server.js');
  // 0 MB GPU: only 0 MB requirement fits.
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_internal_mb: 0 }, 0, 16384, false), 'FITS_INTERNAL');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_internal_mb: 1 }, 0, 16384, false), 'OVER_VRAM_CAP');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_external_mb: 1 }, 0, 16384, true), 'OVER_VRAM_CAP');

  // 4,096 MB GPU: 3,252 MB internal cap (844 reserve), 2,752 MB external cap (1,344 reserve).
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_internal_mb: 3252 }, 4096, 16384, false), 'FITS_INTERNAL');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_internal_mb: 3253 }, 4096, 16384, false), 'OVER_VRAM_CAP');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_external_mb: 2752 }, 4096, 16384, true), 'FITS_EXTERNAL');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_external_mb: 2753 }, 4096, 16384, true), 'OVER_VRAM_CAP');

  // 6,144 MB GPU: 5,300 MB internal cap, 4,800 MB external cap.
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_internal_mb: 5300 }, 6144, 16384, false), 'FITS_INTERNAL');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_internal_mb: 5301 }, 6144, 16384, false), 'OVER_VRAM_CAP');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_external_mb: 4800 }, 6144, 16384, true), 'FITS_EXTERNAL');
  assert.equal(classifyFit({ device: 'gpu', min_host_ram_mb: 8192, max_vram_external_mb: 4801 }, 6144, 16384, true), 'OVER_VRAM_CAP');

  // Verify direct and symlinked main-module entry detection (preserving import-only behavior).
  const serverPath = path.join(STUDIO_ROOT, 'server.js');
  const { pathToFileURL } = await import('node:url');
  const serverUrl = pathToFileURL(serverPath).href;
  assert.equal(isMainEntry(serverPath, serverUrl), true);
  assert.equal(isMainEntry(path.join(STUDIO_ROOT, 'bridge-contract.js'), serverUrl), false);
  const os2 = await import('node:os');
  const linkDir = fs.mkdtempSync(path.join(os2.tmpdir(), 'ai-os-sym-'));
  const linkPath = path.join(linkDir, 'server-link.js');
  try {
    fs.symlinkSync(serverPath, linkPath);
    assert.equal(isMainEntry(linkPath, serverUrl), true);
  } catch (err) {
    if (err?.code !== 'EPERM' && err?.code !== 'EACCES') throw err;
  } finally {
    fs.rmSync(linkDir, { recursive: true, force: true });
  }
});

test('DTCG token alignment, dark-ink rule, and reduced-motion contract', () => {
  const html = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'index.html'), 'utf8');
  const tokensCss = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'tokens.css'), 'utf8');
  const stylesCss = fs.readFileSync(path.join(STUDIO_ROOT, 'public', 'styles.css'), 'utf8');

  const tokensIdx = html.indexOf('/tokens.css?v=641');
  const stylesIdx = html.indexOf('/styles.css?v=641');
  assert.ok(tokensIdx !== -1 && stylesIdx !== -1 && tokensIdx < stylesIdx, 'tokens.css must load before styles.css with matching cache-buster');
  assert.equal(/<(?:link|script)[^>]+https?:\/\//iu.test(html), false, 'index.html must not reference external CDN assets');

  for (const hex of ['#03090D', '#07141C', '#101F29', '#234552', '#417588', '#488095', '#E5F4FA', '#92ACB9', '#55E5FF', '#B5ADFF', '#44E59B', '#FFB547', '#FF8F9E']) {
    assert.ok(tokensCss.includes(hex), `tokens.css missing canonical DTCG value ${hex}`);
  }
  assert.ok(tokensCss.includes('--aios-ink-on-accent: #03090D;'));
  assert.match(stylesCss, /\.btn-primary\s*\{[^}]*color:\s*var\(--ink-on-accent\)/u);
  assert.ok(stylesCss.includes('prefers-reduced-motion: reduce'));
  assert.ok(stylesCss.includes('tabular-nums'));
  assert.ok(stylesCss.includes('outline-offset:'));
  assert.equal(stylesCss.includes('backdrop-filter: blur('), false, 'Cinematic blur must stay off by default in Studio');
});

test('Read-only Studio CTO endpoints expose bootstrap, metrics, and cached brief with validation', async () => {
  const { app } = await import('../server.js');
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;

    const bootResp = await fetch(`${base}/api/cto/bootstrap`);
    assert.equal(bootResp.status, 200);
    const boot = await bootResp.json();
    assert.equal(boot.ci_status, 'UNKNOWN');
    assert.equal(boot.approval_status, 'UNKNOWN');
    assert.ok(boot.branch && boot.commit);

    const metricsResp = await fetch(`${base}/api/cto/metrics?limit=10`);
    assert.equal(metricsResp.status, 200);
    const metrics = await metricsResp.json();
    assert.ok(metrics.status === 'PRESENT' || metrics.status === 'MISSING');
    assert.equal(metrics.ci_status, 'UNKNOWN');

    const badBrief = await fetch(`${base}/api/cto/brief`);
    assert.equal(badBrief.status, 400);

    const briefResp = await fetch(`${base}/api/cto/brief?objective=hardware`);
    assert.equal(briefResp.status, 200);
    const brief = await briefResp.json();
    assert.equal(typeof brief.cache_hit, 'boolean');
    assert.equal(brief.project.ci_status, 'UNKNOWN');
  } finally {
    server.close();
  }
});

let egressSequence = 0;

function egressFrame(nonce, changes = {}) {
  const now = Date.now();
  return {
    method: 'org.aios.Engine.GetEgressPolicy',
    ok: true,
    result: {
      version: 1,
      nonce,
      seq: ++egressSequence,
      issued_at_ms: now,
      expires_at_ms: now + 1000,
      airgap_active: false,
      taint_mask: 0,
      overflow_opt_in: true,
      telemetry_opt_in: true,
      discovery_opt_in: true,
      huggingface_opt_in: true,
      ...changes,
    },
  };
}

test('T4 egress: a fresh, clean daemon opt-in is required before any external fetch', async () => {
  const { dispatchCloudOverflow, emitPosthogTelemetry, discoverExternal, fetchHuggingFaceModels } =
    await import('../cloud-edge.js');
  const env = {
    AIOS_CLOUD_OVERFLOW_OPT_IN: '1',
    AIOS_TELEMETRY_OPT_IN: '1',
    AIOS_STUDIO_DISCOVERY_OPT_IN: '1',
    AIOS_OVERFLOW_URL: 'https://edge.example/v1/overflow/chat/completions',
    AIOS_POSTHOG_KEY: 'phc_test',
  };
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return {
      ok: true, status: 200,
      async text() { return '{}'; },
      async json() { return []; },
    };
  };
  const hints = { airgap_active: false, taint_mask: 0, overflow_opt_in: true, telemetry_opt_in: true };
  const request = { ...hints, messages: [{ role: 'user', content: 'hello' }] };
  const consentToken = 'v1.fixture.signature';
  const config = { env, fetchImpl, hints, consentToken };
  const operations = [
    (opts) => dispatchCloudOverflow(request, opts),
    (opts) => emitPosthogTelemetry('vram_sample', { oom_event: true }, opts),
    (opts) => discoverExternal('ebpf', 'github', opts),
    (opts) => fetchHuggingFaceModels('Qwen GGUF', opts),
  ];
  const cases = [
    [() => null, 'egress_policy_unavailable'],
    [() => { throw new Error('daemon unavailable'); }, 'egress_policy_unavailable'],
    [(nonce) => egressFrame(nonce, { issued_at_ms: Date.now() - 50, expires_at_ms: Date.now() + 50 }),
      'egress_policy_unavailable'],
    [(nonce) => egressFrame(nonce, { expires_at_ms: 1 }), 'egress_policy_unavailable'],
    [(nonce) => egressFrame(nonce, { issued_at_ms: Date.now() + 100 }), 'egress_policy_unavailable'],
    [(nonce) => egressFrame(nonce, { taint_mask: '0' }), 'egress_policy_unavailable'],
    [(nonce) => egressFrame(nonce, { taint_mask: 2 }), 'taint_secret_read_blocked'],
    [(nonce) => egressFrame(nonce, { taint_mask: 1 }), 'tainted_context_blocked'],
    [(nonce) => egressFrame(nonce, { airgap_active: true }), 'airgap_blocked'],
  ];
  for (const [contextProvider, error] of cases) {
    for (const operation of operations) {
      const result = await operation({ ...config, contextProvider });
      assert.equal(result.ok, false);
      assert.equal(result.error ?? result.reason, error);
    }
    assert.equal(calls.length, 0, error);
  }

  const refused = await dispatchCloudOverflow(request, {
    ...config, contextProvider: (nonce) => egressFrame(nonce, { overflow_opt_in: false }),
  });
  assert.equal(refused.error, 'overflow_disabled');
  const missingConsent = await dispatchCloudOverflow(request, {
    ...config, contextProvider: egressFrame, consentToken: undefined,
  });
  assert.equal(missingConsent.error, 'consent_required');
  assert.equal(calls.length, 0);

  let captured;
  const first = await discoverExternal('ebpf', 'github', {
    ...config, contextProvider: (nonce) => { captured = egressFrame(nonce); return captured; },
  });
  assert.equal(first.ok, true);
  for (const operation of operations) {
    const result = await operation({ ...config, contextProvider: () => captured });
    assert.equal(result.error ?? result.reason, 'egress_policy_unavailable', 'still-fresh replay');
  }
  assert.equal(calls.length, 1, 'replayed response must not open another socket');

  for (const operation of operations) {
    assert.equal((await operation({ ...config, contextProvider: egressFrame })).ok, true);
  }
  assert.deepEqual(calls.map(({ url }) => new URL(url).hostname), [
    'api.github.com', 'edge.example', 'us.i.posthog.com', 'api.github.com', 'huggingface.co',
  ]);
  assert.ok(calls.every(({ options }) => options.redirect === 'error'));
  assert.equal(calls[1].options.headers['X-AIOS-Consent'], consentToken);
  assert.equal(calls[1].options.headers['X-AIOS-Telemetry-Opt-In'], '1');
  await dispatchCloudOverflow(request, {
    ...config, contextProvider: (nonce) => egressFrame(nonce, { telemetry_opt_in: false }),
  });
  assert.equal(calls.at(-1).options.headers['X-AIOS-Telemetry-Opt-In'], '0');
});

test('ADR-006 Phase 2: opt-in overflow, airgap/taint fail-closed, scrubbed PostHog, LanceDB fallback, and bootc exclusions', async () => {
  const os = await import('node:os');
  const {
    getEdgeConfig,
    sanitizeTelemetryPayload,
    dispatchCloudOverflow,
    emitPosthogTelemetry,
    discoverExternal,
  } = await import('../cloud-edge.js');
  const { createStudioRagAdapter } = await import('../rag-lancedb.js');

  // 1. Default OFF: zero outbound fetch calls.
  let fetchCount = 0;
  const mockFetch = async () => {
    fetchCount += 1;
    return { ok: true, status: 200, async text() { return '{"ok":true}'; } };
  };
  const defaultCfg = getEdgeConfig({});
  assert.equal(defaultCfg.overflow_opt_in, false);
  assert.equal(defaultCfg.telemetry_opt_in, false);
  assert.equal(defaultCfg.discovery_opt_in, false);
  assert.equal((await dispatchCloudOverflow({ messages: [{ role: 'user', content: 'hi' }] }, { env: {}, fetchImpl: mockFetch })).error, 'overflow_disabled');
  assert.equal((await emitPosthogTelemetry('oom_event', { oom_event: true }, { env: { AIOS_POSTHOG_KEY: 'phc_1' }, fetchImpl: mockFetch })).reason, 'telemetry_disabled');
  assert.equal((await discoverExternal('ebpf', 'github', { env: {}, fetchImpl: mockFetch })).error, 'discovery_disabled');
  assert.equal((await discoverExternal('ebpf', 'github', { env: { AIOS_AIRGAP_ACTIVE: '1', AIOS_STUDIO_DISCOVERY_OPT_IN: '1' }, fetchImpl: mockFetch })).error, 'airgap_blocked');
  assert.equal(fetchCount, 0);

  // Discovery only talks to fixed allowlisted endpoints with explicit redirect rejection.
  let seenDiscovery = null;
  const discoveryFetch = async (url, options) => {
    seenDiscovery = { url, options };
    return {
      ok: true,
      status: 200,
      async json() {
        return { items: [{ full_name: 'owner/repo', clone_url: 'https://github.com/owner/repo', description: 'demo', stargazers_count: 5 }] };
      },
    };
  };
  const found = await discoverExternal('ebpf', 'github', {
    env: { AIOS_STUDIO_DISCOVERY_OPT_IN: '1' },
    fetchImpl: discoveryFetch,
    contextProvider: egressFrame,
  });
  assert.equal(found.ok, true);
  assert.equal(found.items[0].name, 'owner/repo');
  assert.match(seenDiscovery.url, /^https:\/\/api\.github\.com\/search\/repositories\?/);
  assert.equal(seenDiscovery.options.redirect, 'error');
  assert.equal((await discoverExternal('x', 'evil', { env: { AIOS_STUDIO_DISCOVERY_OPT_IN: '1' }, fetchImpl: mockFetch })).error, 'unsupported_source');

  // 2. Opted in, but airgap or TAINT_SECRET_READ blocks BEFORE fetch.
  const optedInEnv = {
    AIOS_CLOUD_OVERFLOW_OPT_IN: '1',
    AIOS_TELEMETRY_OPT_IN: '1',
    AIOS_OVERFLOW_URL: 'https://edge.example/v1/overflow/chat/completions',
    AIOS_POSTHOG_KEY: 'phc_1',
  };
  assert.equal((await dispatchCloudOverflow({ messages: [{ role: 'user', content: 'hi' }] }, { env: { ...optedInEnv, AIOS_AIRGAP_ACTIVE: '1' }, fetchImpl: mockFetch })).error, 'airgap_blocked');
  assert.equal((await dispatchCloudOverflow({ taint_mask: 2, messages: [{ role: 'user', content: 'hi' }] }, { env: optedInEnv, fetchImpl: mockFetch })).error, 'taint_secret_read_blocked');
  assert.equal((await emitPosthogTelemetry('oom_event', { oom_event: true }, { env: { ...optedInEnv, AIOS_AIRGAP_ACTIVE: '1' }, fetchImpl: mockFetch })).reason, 'airgap_blocked');
  assert.equal(fetchCount, 0);

  // 3. Telemetry scrubber strips prompts, paths, emails, secrets, and unknown fields.
  const scrubbed = sanitizeTelemetryPayload('vram_sample', {
    oom_event: true,
    vram_yield_ms: 185,
    prompt_tokens: 40,
    completion_tokens: 10,
    prompt: 'SECRET_PROMPT',
    response: 'SECRET_COMPLETION',
    error_code: 'C:\\Users\\alice\\secret.txt',
    model: 'sk-1234567890abcdef',
    provider: 'alice@example.com',
    feature_flag: 'hud-v3',
  });
  assert.deepEqual(scrubbed.properties, {
    oom_event: true,
    vram_yield_ms: 185,
    prompt_tokens: 40,
    completion_tokens: 10,
    feature_flag: 'hud-v3',
  });

  // 4. Optional LanceDB RAG adapter: fallback JSONL preserves provenance and uses 0 MB GPU VRAM.
  const tmpRag = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-os-rag-'));
  try {
    const ragFallback = createStudioRagAdapter({
      dataDir: tmpRag,
      lancedbLoader: async () => { throw new Error('not installed'); },
    });
    await ragFallback.upsertDocuments([
      {
        id: 'd1',
        pack: 'pack-core',
        source: 'docs/ROADMAP.md',
        line: 12,
        trust: 'VERIFIED_LOCAL',
        verdict: 'accepted',
        text: 'RTX 3060 external monitor VRAM cap is 4800 MB',
      },
    ]);
    const st = await ragFallback.status();
    assert.equal(st.backend, 'jsonl_fallback');
    assert.equal(st.gpu_vram_mb, 0);
    assert.equal(st.document_count, 1);
    const hit = await ragFallback.query('VRAM 4800', { limit: 3 });
    assert.equal(hit.results.length, 1);
    assert.equal(hit.results[0].pack, 'pack-core');
    assert.equal(hit.results[0].source, 'docs/ROADMAP.md');
    assert.equal(hit.results[0].line, 12);
    assert.equal(hit.results[0].trust, 'VERIFIED_LOCAL');
    assert.equal(hit.results[0].verdict, 'accepted');

    // Mock @lancedb/lancedb loader path.
    const rows = [];
    const ragLance = createStudioRagAdapter({
      dataDir: path.join(tmpRag, 'lance'),
      lancedbLoader: async () => ({
        async connect() {
          return {
            async tableNames() { return rows.length ? ['aios_knowledge'] : []; },
            async createTable(_name, docs) { rows.push(...docs); },
            async openTable() {
              return {
                async countRows() { return rows.length; },
                async add(docs) { rows.push(...docs); },
                query() { return { limit() { return { async toArray() { return rows; } }; } }; },
              };
            },
          };
        },
      }),
    });
    await ragLance.upsertDocuments([{ id: 'l1', text: 'LanceDB local RAG test', pack: 'p1', source: 's1', line: 1, trust: 'TAINTED_EXTERNAL', verdict: 'review' }]);
    const lanceRes = await ragLance.query('LanceDB', { limit: 2 });
    assert.equal(lanceRes.backend, 'lancedb');
    assert.equal(lanceRes.gpu_vram_mb, 0);
    assert.equal(lanceRes.results[0].id, 'l1');
  } finally {
    fs.rmSync(tmpRag, { recursive: true, force: true });
  }

  // 5. .dockerignore and .containerignore both exclude cloud/.
  for (const ig of ['.dockerignore', '.containerignore']) {
    const content = fs.readFileSync(path.join(ROOT, ig), 'utf8');
    assert.match(content, /^cloud\/$/mu, `${ig} must exclude cloud/`);
  }

  // 6. Live Studio /api/edge/status + default-OFF /api/edge/overflow (403).
  const { app } = await import('../server.js');
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const edgeStatus = await (await fetch(`${base}/api/edge/status`)).json();
    assert.equal(edgeStatus.overflow_opt_in, false);
    assert.equal(edgeStatus.telemetry_opt_in, false);
    const overflowResp = await fetch(`${base}/api/edge/overflow`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'test' }] }),
    });
    assert.equal(overflowResp.status, 403);
    assert.equal((await overflowResp.json()).error, 'overflow_disabled');
    const discoverResp = await fetch(`${base}/api/discover`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'ebpf', source: 'github' }),
    });
    assert.equal(discoverResp.status, 403);
    assert.equal((await discoverResp.json()).error, 'discovery_disabled');
    const searchResp = await fetch(`${base}/api/models/search-online`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'Qwen GGUF', huggingface_opt_in: true, airgap_active: false, taint_mask: 0 }),
    });
    assert.equal(searchResp.status, 403);
    const scanResp = await fetch(`${base}/api/research/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ profile: 'default' }),
    });
    assert.equal(scanResp.status, 200);
    const research = await (await fetch(`${base}/api/research`)).json();
    assert.ok(Array.isArray(research.state));
    assert.ok(research.state.every((row) => row.status === 'UNVERIFIED' && row.verified === false));
  } finally {
    server.close();
  }
});


test('P2-1 live knowledge returns complete repository docs and actual git HEAD', async () => {
  const { app } = await import('../server.js');
  const { execFileSync } = await import('node:child_process');
  const { createHash } = await import('node:crypto');
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const knowledge = await (await fetch(`${base}/api/knowledge`)).json();
    const relative = 'docs/research/2026-12-27-deep-research-production-readiness-and-distillation.md';
    const raw = fs.readFileSync(path.join(ROOT, relative));
    assert.ok(raw.length > 8000);
    const packet = knowledge.research_packets.find((d) => d.name === path.basename(relative));
    assert.ok(packet, 'repository research must be loaded from the actual checkout');
    assert.equal(packet.content, raw.toString('utf8'));
    assert.equal(packet.sha256, createHash('sha256').update(raw).digest('hex'));
    assert.equal(packet.bytes, raw.length);
    assert.ok(knowledge.docs.some((d) => d.name === 'docs/ROADMAP.md'));
    const head = execFileSync('git', ['rev-parse', '--verify', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
    const status = await (await fetch(`${base}/api/git/status`)).json();
    assert.equal(status.source, 'git');
    assert.equal(status.head, head);
    const upgrade = await (await fetch(`${base}/api/self-upgrade/status`)).json();
    assert.equal(upgrade.head, head);
    await fetch(`${base}/api/research/scan`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ profile: 'default' }),
    });
    const radar = await (await fetch(`${base}/api/research`)).json();
    assert.ok(radar.state.length > 0);
    assert.ok(radar.state.every((r) => r.verified === false && r.latest_ref === null && typeof r.configured_ref === 'string'));
  } finally {
    server.close();
  }
});

test('P2-1 document snapshot is lossless, fresh, bounded and refuses linked files', async () => {
  const { loadDocs } = await import('../server.js');
  const os = await import('node:os');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aios-doc-'));
  try {
    const dir = path.join(tmp, 'docs', 'research');
    fs.mkdirSync(dir, { recursive: true });
    const target = path.join(dir, 'long.md');
    const text = '# Title\n' + '🌍'.repeat(9000) + '\nEND';
    fs.writeFileSync(target, text);
    assert.equal(loadDocs(tmp).researchPackets[0].content, text);
    fs.writeFileSync(target, text + 'changed');
    assert.equal(loadDocs(tmp).researchPackets[0].content, text + 'changed');
    fs.writeFileSync(target, Buffer.alloc(1024 * 1024 + 1));
    assert.equal(loadDocs(tmp).researchPackets[0].status, 'UNAVAILABLE');
    assert.equal(loadDocs(tmp).researchPackets[0].content, null);
    fs.writeFileSync(target, Buffer.from([0xff, 0xff]));
    assert.equal(loadDocs(tmp).researchPackets[0].status, 'UNAVAILABLE');
    fs.writeFileSync(target, text);
    fs.linkSync(target, path.join(dir, 'alias.md'));
    assert.ok(loadDocs(tmp).researchPackets.every((d) => d.status === 'UNAVAILABLE'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('EAA display is bounded, historical and never routing or release authority', async () => {
  const { readEaaEvidence } = await import('../eaa-evidence.js');
  const os = await import('node:os');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eaa-receipts-'));
  const dir = path.join(tmp, 'tools', 'ai_forge', 'state');
  fs.mkdirSync(dir, { recursive: true });
  const put = (name, value) => fs.writeFileSync(path.join(dir, name), JSON.stringify(value));
  const filename = 'eaa08-retrieval-paired-ee12981.json';
  const revision = 'a'.repeat(40);
  const data = {
    scope: 'offline pinned retrieval only', revision, identical_outputs: true,
    cases: ['L-1', 'L-2', 'L-3', 'L-4', 'L-5', 'L-6'],
    verified_model_quality: null, release_evidence: false,
    trials: [0, 1].map(i => ({ trial: i+1, order: i ? ['cached', 'uncached'] : ['uncached', 'cached'],
      uncached: { seconds: 2, git_calls: 8 }, cached: { seconds: 1, git_calls: 3 } })),
    median_reduction: 0.99, private: 'NOT EXPOSED'
  };
  try {
    assert.equal(readEaaEvidence(tmp).retrieval.status, 'UNAVAILABLE_OR_INVALID');
    put(filename, data);
    put('eaa10-replay-readiness.json', { revision, scope: 'offline R4 replay readiness only',
      source_worktree_clean: true, status: 'PLAN_ONLY', reason_code: 'FIXTURE_GRID_ONLY',
      available_episodes: 20, eligible_episodes: 20, expected_total_runs: 120, actual_runs: 0,
      dispatch_authorized: false });
    let summary = readEaaEvidence(tmp);
    assert.equal(summary.retrieval.median_reduction, 0.5); // recompute, not asserted summary
    assert.equal(summary.retrieval.speedup, 2);
    assert.equal(summary.replay.expected_total_runs, 120);
    assert.equal(summary.replay.actual_runs, 0);
    const profileName = 'eaa03-profile-3b0c371.json';
    const identity = { commit: revision, working_tree_clean: true, worktree_fingerprint: 'b'.repeat(64),
      pinned_tree_manifest_sha256: 'c'.repeat(64), pinned_tree_entry_count: 7,
      policy_hashes: { 'AGENTS.md': 'd'.repeat(64), 'llms.txt': 'e'.repeat(64) } };
    const profile = { status: 'PASSED', stable_snapshot: true, before: identity, after: { ...identity,
      policy_hashes: { 'llms.txt': 'e'.repeat(64), 'AGENTS.md': 'd'.repeat(64) } },
      tests_run: 10, skipped: 1, subprocess_spawns_in_test_process: 2, failures: 0, errors: 0,
      unexpected_successes: 0, wall_seconds: 1 };
    put(profileName, profile);
    const projected = readEaaEvidence(tmp).profile;
    assert.equal(projected.status, 'HISTORICAL_LOCAL_OBSERVATION');
    assert.equal(projected.identity_fields_present, true);
    assert.equal(projected.source_verified, false);
    for (const fields of [
      { worktree_fingerprint: undefined }, { policy_hashes: undefined }, { policy_hashes: {} },
      { pinned_tree_manifest_sha256: undefined }, { pinned_tree_entry_count: undefined },
      { worktree_fingerprint: '0'.repeat(64) }, { policy_hashes: { 'AGENTS.md': 'd'.repeat(64) } },
      { policy_hashes: { ...identity.policy_hashes, extra: 'f'.repeat(64) } }, { pinned_tree_entry_count: 0 },
    ]) {
      put(profileName, { ...profile, before: { ...identity, ...fields }, after: { ...identity, ...fields } });
      assert.equal(readEaaEvidence(tmp).profile.status, 'UNAVAILABLE_OR_INVALID');
    }
    for (const changed of [{ pinned_tree_manifest_sha256: 'f'.repeat(64) }, { pinned_tree_entry_count: 8 },
      { worktree_fingerprint: 'f'.repeat(64) }, { policy_hashes: { ...identity.policy_hashes, 'llms.txt': 'f'.repeat(64) } }]) {
      put(profileName, { ...profile, after: { ...identity, ...changed } });
      assert.equal(readEaaEvidence(tmp).profile.status, 'UNAVAILABLE_OR_INVALID');
    }
    assert.equal(summary.routing, 'HOLD');
    assert.equal(summary.dispatch_authorized, false);
    assert.equal(summary.release_evidence, false);
    assert.equal(summary.model_quality, null);
    assert.ok(!JSON.stringify(summary).includes('NOT EXPOSED'));
    put(filename, { ...data, release_evidence: true });
    assert.equal(readEaaEvidence(tmp).retrieval.status, 'UNAVAILABLE_OR_INVALID');
    fs.writeFileSync(path.join(dir, filename), 'x'.repeat(65537));
    assert.equal(readEaaEvidence(tmp).retrieval.status, 'UNAVAILABLE_OR_INVALID');
    fs.writeFileSync(path.join(dir, filename), '{broken');
    assert.equal(readEaaEvidence(tmp).retrieval.status, 'UNAVAILABLE_OR_INVALID');
    put('eaa10-replay-readiness.json', { revision, scope: 'offline R4 replay readiness only',
      source_worktree_clean: true, status: 'PLAN_ONLY', reason_code: 'FIXTURE_GRID_ONLY',
      available_episodes: 20, eligible_episodes: 20, expected_total_runs: 119,
      actual_runs: 0, dispatch_authorized: false });
    assert.equal(readEaaEvidence(tmp).replay.status, 'UNAVAILABLE_OR_INVALID');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('Studio EAA endpoint is read only and cannot authorize dispatch', async () => {
  const { app } = await import('../server.js');
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const resp = await fetch(`${base}/api/engineering-acceleration?file=../../AGENTS.md`);
    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('cache-control'), 'no-store');
    const body = await resp.json();
    assert.equal(body.trust, 'LOCAL_RECEIPT_UNVERIFIED');
    assert.equal(body.dispatch_authorized, false);
    assert.equal(body.routing, 'HOLD');
    assert.equal(body.performance_registry.mode, 'READ_ONLY_SHADOW');
    assert.equal(body.performance_registry.dispatch_authorized, false);
    assert.equal(body.performance_registry.coverage.live, 0);
    const post = await fetch(`${base}/api/engineering-acceleration`, { method: 'POST' });
    assert.equal(post.status, 501); // Existing unsupported-API fallback.
    await post.text();
  } finally { server.close(); }
});


test('performance registry has unique operation ids and does not invent missing timings', async () => {
  const { performanceRegistry } = await import('../performance-registry.js');
  const empty = performanceRegistry({});
  assert.equal(empty.coverage.registered, 40);
  assert.equal(new Set(empty.operations.map(o => o.id)).size, 40);
  assert.deepEqual(empty.coverage, { registered: 40, historical: 0, live: 0, unmeasured: 40 });
  assert.ok(empty.operations.every(o => o.status === 'UNMEASURED' && o.observation === null));
  assert.equal(empty.optimization_rank, null);
  const historical = performanceRegistry({
    retrieval: { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: 'a'.repeat(40),
      paired_trials: 5, cases: 6, median_uncached_s: 2, median_cached_s: 1 },
    profile: { status: 'HISTORICAL_LOCAL_OBSERVATION', revision: 'b'.repeat(40),
      wall_seconds: 30, tests_run: 285, skipped: 5 },
  });
  assert.deepEqual(historical.coverage, { registered: 40, historical: 2, live: 0, unmeasured: 38 });
  const retrieval = historical.operations.find(o => o.id === 'retrieval.exact_batch').observation;
  assert.equal(retrieval.baseline, 2000);
  assert.equal(retrieval.observed, 1000);
  assert.equal(retrieval.samples, 5);
  assert.equal(retrieval.workload_count, 6);
  assert.equal(retrieval.p95, null);
  assert.equal(retrieval.current_frequency, null);
  assert.equal(retrieval.trace_id, null);
  assert.equal(retrieval.trust, 'LOCAL_RECEIPT_UNVERIFIED');
  const profile = historical.operations.find(o => o.id === 'verify.forge_suite').observation;
  assert.equal(profile.samples, 1);
  assert.equal(profile.observed, 30000);
  assert.equal(profile.baseline, null);
  assert.equal(profile.skipped, 5);
  assert.equal(historical.operations.find(o => o.id === 'model.ttft').observation, null);
  assert.equal(historical.release_evidence, false);
  assert.equal(historical.dispatch_authorized, false);
  assert.equal(historical.live_instrumentation, false);
  assert.equal(performanceRegistry({ profile: { status: 'HISTORICAL_LOCAL_OBSERVATION',
    wall_seconds: Number.MAX_VALUE } }).coverage.historical, 0);
});


test('performance registry compact navigation is bounded and exact-ID only', async () => {
  const { app } = await import('../server.js');
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}/api/performance-registry`;
    const response = await fetch(base);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const raw = await response.text();
    assert.ok(Buffer.byteLength(raw) <= 2048);
    const summary = JSON.parse(raw);
    assert.equal(Object.values(summary.domains).flat().length, 40);
    assert.equal(summary.dispatch_authorized, false);
    assert.equal(summary.release_evidence, false);
    assert.ok(!('operations' in summary));
    const detail = await fetch(`${base}?operation=model.ttft`);
    const row = await detail.json();
    assert.equal(row.operation.id, 'model.ttft');
    assert.equal(row.operation.observation, null);
    assert.equal(row.dispatch_authorized, false);
    for (const [query, status] of [['?operation=not.registered', 404],
      ['?operation=../AGENTS.md', 400], ['?operation=model.ttft&operation=host.ram', 400],
      ['?file=AGENTS.md', 400]]) {
      const invalid = await fetch(base + query);
      assert.equal(invalid.status, status);
      await invalid.text();
    }
    const post = await fetch(base, { method: 'POST' });
    assert.equal(post.status, 501);
    await post.text();
  } finally { server.close(); }
});


test('governor historical lifecycle projection rejects unpinned and unsafe receipts', async () => {
  const { projectGovernorLifecycle, readEaaEvidence } = await import('../eaa-evidence.js');
  const { performanceRegistry } = await import('../performance-registry.js');
  const os = await import('node:os');
  const revision = 'f0e7dfe59346c8607d4c9a229315f04455c81aa1';
  const filename = 'pir-governor-corrected-linux-c9a6b15.json';
  // Test fixture, not runtime evidence. The filesystem adapter must reject it.
  const data = {
    schema_version: 1, source_revision: revision, commit: 'c9a6b15b0c390b82203f2053b8a89d44546014e8',
    fixture: { commit: revision, qemu_args: ['PRIVATE PATH'] },
    scope: 'single authorized corrected exact tracked offline Linux synthetic CPU lifecycle fixture',
    corrected_fixture_linux_status: 'PASS', guest_exit: 0, qemu_exit: 0,
    owned_exit_confirmed: true, lifecycle_workload_executed: true,
    actual_model_invocations: 0, dispatch_authorized: false, release_evidence: false,
    operation_ids: ['verify.command', 'verify.sandbox', 'host.ram', 'host.vram'],
    verification: { linux_guest_tests: 12, linux_guest_passed: 12, linux_guest_seconds: 0.3 },
    duration_s: 160, host_sample_count: 155, sampled_peak_ram_mib: 10400, sampled_peak_vram_mib: 670,
    observations: {
      live: { active_jobs_known: false, vram_used_mib: null, display: null },
      ipc: { decision: 'HOLD', authorizes_dispatch: false, releases_resources: false },
      recovery: { state: 'UNCERTAIN', retained_mib: 64, release: false, dispatch: false },
      cleanup: { reservation_retained: true, populated: 0 },
    },
  };
  const g = projectGovernorLifecycle(data);
  assert.equal(g.status, 'HISTORICAL_LOCAL_OBSERVATION');
  assert.equal(g.native_execution_verified, false);
  assert.equal(g.gpu_execution_verified, false);
  assert.equal(g.reservation_state, 'UNCERTAIN');
  assert.ok(!JSON.stringify(g).includes('PRIVATE PATH'));
  const r = performanceRegistry({ governor: g });
  assert.deepEqual(r.coverage, { registered: 40, historical: 3, live: 0, unmeasured: 37 });
  const obs = id => r.operations.find(o => o.id === id).observation;
  assert.equal(obs('verify.command').observed, 300);
  assert.equal(obs('verify.command').workload_count, 12);
  assert.equal(obs('host.ram').observed, 10400);
  assert.equal(obs('host.vram').sensor_samples, 155);
  assert.equal(obs('host.vram').samples, 1); // one run, not 155 independent benchmarks
  assert.equal(obs('host.vram').p95, null);
  assert.equal(obs('verify.sandbox'), null); // full VM wall time cannot be attributed to sandbox startup
  assert.equal(obs('model.generation'), null);
  assert.equal(r.dispatch_authorized, false);
  assert.equal(r.release_evidence, false);
  assert.equal(r.optimization_rank, null);
  assert.equal(performanceRegistry({ governor: { ...g, sampled_peak_ram_mib: null } }).coverage.historical, 0);
  assert.equal(performanceRegistry({ governor: { ...g, source: 'PRIVATE PATH' } }).coverage.historical, 0);
  for (const patch of [
    { guest_test_seconds: '0.3' }, { vm_wall_seconds: true }, { vm_wall_seconds: 3601 },
    { reservation_state: 'RELEASED' },
  ]) assert.equal(performanceRegistry({ governor: { ...g, ...patch } }).coverage.historical, 0);
  for (const patch of [
    { source_revision: 'a'.repeat(40) }, { guest_exit: 1 }, { qemu_exit: null },
    { lifecycle_workload_executed: false }, { release_evidence: true }, { dispatch_authorized: true },
    { actual_model_invocations: 1 }, { host_sample_count: 0 }, { sampled_peak_ram_mib: null },
    { sampled_peak_vram_mib: 4801 }, { duration_s: Infinity }, { verification: { ...data.verification, linux_guest_passed: 11 } },
    { observations: { ...data.observations, live: { ...data.observations.live, active_jobs_known: true } } },
    { observations: { ...data.observations, recovery: { ...data.observations.recovery, release: true } } },
    { operation_ids: ['verify.command', 'host.ram', 'host.ram', 'host.vram'] },
  ]) assert.equal(projectGovernorLifecycle({ ...data, ...patch }).status, 'UNAVAILABLE_OR_INVALID');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eaa-governor-'));
  try {
    const dir = path.join(tmp, 'tools', 'ai_forge', 'state');
    fs.mkdirSync(dir, { recursive: true });
    assert.equal(readEaaEvidence(tmp).governor.status, 'UNAVAILABLE_OR_INVALID');
    fs.writeFileSync(path.join(dir, filename), JSON.stringify(data));
    assert.equal(readEaaEvidence(tmp).governor.status, 'UNAVAILABLE_OR_INVALID');
    assert.equal(performanceRegistry(readEaaEvidence(tmp)).coverage.historical, 0);
    fs.writeFileSync(path.join(dir, filename), Buffer.alloc(65537));
    assert.equal(readEaaEvidence(tmp).governor.status, 'UNAVAILABLE_OR_INVALID');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});


test('matched CPU pilot registry preserves both outcomes and rejects incomplete or unpinned evidence', async () => {
  const { projectCpuPilots, readEaaEvidence } = await import('../eaa-evidence.js');
  const { performanceRegistry, performanceNavigation } = await import('../performance-registry.js');
  const os = await import('node:os');
  const names = ['pir-governor-offline-cpu-34f2de1.json', 'pir-governor-offline-qwen-fc94e80.json'];
  // Synthetic shape fixtures, explicitly not the pinned receipt bytes.
  const fixture = i => ({ schema_version: 1,
    scope: `one manually authorized ${i ? 'matched ' : ''}isolated offline CPU-model synthetic code candidate; not Studio dispatch`,
    source_revision: ['34f2de1765f730523fb6ba7e541abcd42487f389', 'fc94e80bfc286cc6efc6f65714928e95fa2ce76a'][i],
    comparison_receipt: names[0], authorizes_dispatch: false, release_authorized: false,
    readiness: 38, decision: 'HOLD', approval: 'AWAITING_HUMAN',
    model: { id: ['LiquidAI/LFM3-1.7B-GGUF', 'Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF'][i],
      sha256: ['3793e1e6e2266919d6e015287221b41100175a98eddaba92e111aed3b05c93c4',
        'cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046'][i],
      quantization: 'Q4_K_M', runtime: 'llama.cpp b11960',
      runtime_sha256: '31cc3a6bc638ac6c48dc4b1b74888f1eaadf3d14227c1e5f67daf9a49541d97a',
      context_tokens: 512, cpu_threads: 2, max_generated_tokens: 24 },
    observations: { inference_invocations: 1, runtime_exit: 0, guest_guard_pass: true, guest_exit: 1-i,
      qemu_exit: 0, owned_qemu_exit_confirmed: true, host_listener_pids_unchanged: true,
      hosted_inference_calls: 0, hosted_inference_cost: 0, service_elapsed_seconds: 2,
      reported_model_load_ms: 200, reported_eval_ms: 400, reported_eval_tokens_per_second: 20+i,
      reported_prompt_eval_tokens: 20, reported_eval_runs: 8, reported_total_eval_tokens: 28,
      exact_generated_token_count: null, display: 'external', host_ram_sampled_peak_mib: 12000,
      host_vram_sampled_peak_mib: 600, host_samples: 300, vm_wall_seconds: 170 },
    quality: { first_pass: i, verified_pass: i, recovered_pass: 0, failure_tag: i ? null : 'wrong_expression' },
    private_raw_text: 'PRIVATE RAW TEXT',
  });
  const lfm = fixture(0), qwen = fixture(1);
  const pair = projectCpuPilots(lfm, qwen);
  assert.equal(pair.status, 'HISTORICAL_LOCAL_OBSERVATION');
  assert.deepEqual(pair.rows.map(row => row.verified_pass), [0, 1]);
  assert.equal(pair.model_quality, null);
  assert.equal(pair.dispatch_authorized, false);
  assert.ok(!JSON.stringify(pair).includes('PRIVATE RAW TEXT'));
  const reg = performanceRegistry({ cpu_pilots: pair });
  assert.deepEqual(reg.coverage, { registered: 40, historical: 6, live: 0, unmeasured: 34 });
  const obs = id => reg.operations.find(o => o.id === id).observation;
  assert.deepEqual(obs('model.throughput').cpu_pilot_measurements.map(row => row.observed), [20, 21]);
  assert.equal(obs('model.throughput').observed, null);
  assert.equal(obs('model.throughput').baseline, null);
  assert.equal(obs('model.tokens').cpu_pilot_measurements[1].exact_generated_tokens, null);
  for (const id of ['verify.sandbox', 'verify.command', 'model.cost', 'model.ttft']) assert.equal(obs(id), null);
  for (const op of reg.operations) assert.ok(Buffer.byteLength(JSON.stringify(performanceNavigation(reg, op.id))) <= 2048);
  assert.ok(Buffer.byteLength(JSON.stringify(performanceNavigation(reg))) <= 2048);
  for (const patch of [ { authorizes_dispatch: true }, { release_authorized: true }, { decision: 'PROMOTE' },
    { source_revision: lfm.source_revision }, { model: { ...qwen.model, cpu_threads: 4 } },
    { quality: { ...qwen.quality, first_pass: 0 } },
    { observations: { ...qwen.observations, host_ram_sampled_peak_mib: 13501 } },
    { observations: { ...qwen.observations, host_vram_sampled_peak_mib: 4801 } },
    { observations: { ...qwen.observations, exact_generated_token_count: 8 } },
    { observations: { ...qwen.observations, reported_eval_ms: Infinity } },
    { observations: { ...qwen.observations, guest_exit: 1 } },
  ]) assert.equal(projectCpuPilots(lfm, { ...qwen, ...patch }).status, 'UNAVAILABLE_OR_INVALID');
  assert.equal(projectCpuPilots(lfm, null).status, 'UNAVAILABLE_OR_INVALID');
  assert.equal(performanceRegistry({ cpu_pilots: { ...pair, dispatch_authorized: true } }).coverage.historical, 0);
  for (const patch of [{ source: 'PRIVATE PATH' }, { model: 'x'.repeat(3000) },
    { revision: 'b'.repeat(40) }, { model_sha256: 'a'.repeat(64) }, { receipt_sha256: 'a'.repeat(64) },
    { reported_eval_runs: 25 }, { host_samples: 10001 }, { sample_window_s: '170' },
    { sample_window_s: 0.1 }, { decode_ms: 0 }, { prompt_eval_tokens: 0.1 },
    { sampled_peak_ram_mib: 13501 }, { sampled_peak_vram_mib: 4801 }]) {
    assert.equal(performanceRegistry({ cpu_pilots: { ...pair, rows: [pair.rows[0], { ...pair.rows[1], ...patch }] } }).coverage.historical, 0);
  }
  const governor = { status: 'HISTORICAL_LOCAL_OBSERVATION', workload_scope: 'ISOLATED_LINUX_SYNTHETIC_CPU',
    revision: 'f0e7dfe59346c8607d4c9a229315f04455c81aa1', source: 'pir-governor-corrected-linux-c9a6b15.json',
    evidence_commit: 'c9a6b15b0c390b82203f2053b8a89d44546014e8', native_execution_verified: false,
    gpu_execution_verified: false, active_jobs_known: false, dispatch_authorized: false, release_evidence: false,
    reservation_state: 'UNCERTAIN', actual_model_invocations: 0, guest_tests: 12, guest_passed: 12,
    guest_test_seconds: 0.3, vm_wall_seconds: 170, host_sample_count: 155, host_display: 'external',
    sampled_peak_ram_mib: 10400, sampled_peak_vram_mib: 670 };
  const combined = performanceRegistry({ governor, cpu_pilots: pair });
  assert.equal(combined.coverage.historical, 7);
  assert.equal(combined.operations.find(o => o.id === 'host.ram').observation.observed, 10400);
  assert.equal(combined.operations.find(o => o.id === 'host.ram').observation.cpu_pilot_measurements.length, 2);
  for (const op of combined.operations) assert.ok(Buffer.byteLength(JSON.stringify(performanceNavigation(combined, op.id))) <= 2048);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eaa-cpu-pilots-'));
  try {
    const dir = path.join(tmp, 'tools', 'ai_forge', 'state');
    fs.mkdirSync(dir, { recursive: true });
    assert.equal(readEaaEvidence(tmp).cpu_pilots.status, 'UNAVAILABLE_OR_INVALID');
    for (const [i, name] of names.entries()) fs.writeFileSync(path.join(dir, name), JSON.stringify(fixture(i)));
    assert.equal(readEaaEvidence(tmp).cpu_pilots.status, 'UNAVAILABLE_OR_INVALID');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});


test('manual cloud proposal links remain unverified and never create performance measurements', async () => {
  const { projectCloudProposal, readEaaEvidence } = await import('../eaa-evidence.js');
  const { performanceRegistry } = await import('../performance-registry.js');
  const record = { schema_version: 1, source_kind: 'manual_handoff', task_id: 'PIR-SYNTHETIC', attempt_id: 'a1',
    base_revision: 'a'.repeat(40), candidate_revision: 'b'.repeat(40), proposal_sha256: 'c'.repeat(64),
    allowed_paths: ['scripts/a.py'], changed_paths: ['scripts/a.py'], actual_model: null,
    model_identity_source_sha256: null, input_tokens: null, output_tokens: null, usage_source_sha256: null,
    proposal_wall_ms: null, verification: { candidate_revision: 'b'.repeat(40), log_sha256: 'd'.repeat(64),
      exit_code: 0, wall_ms: 125, kind: 'targeted_ci' }, outcome: 'accepted', dispatch_authorized: false, release_evidence: false };
  const p = projectCloudProposal(record);
  assert.equal(p.status, 'REPORTED_LOCAL_HANDOFF');
  assert.equal(p.source_verified, false);
  assert.equal(p.actual_model, null);
  assert.equal(p.input_tokens, null);
  assert.equal(p.proposal_wall_ms, null);
  assert.equal(p.cost, null);
  assert.equal(p.matched_baseline, null);
  assert.equal(p.verification.wall_ms, 125);
  assert.equal(p.changed_path_count, 1);
  assert.equal('allowed_paths' in p, false);
  assert.equal('changed_paths' in p, false);
  const registry = performanceRegistry({ cloud_proposal: p });
  assert.equal(registry.proposal_handoff_status, 'REPORTED_LOCAL_HANDOFF');
  assert.equal(registry.coverage.historical, 0);
  assert.equal(registry.coverage.live, 0);
  assert.equal(registry.dispatch_authorized, false);
  assert.equal(registry.release_evidence, false);
  for (const patch of [{ unknown_field: 'do not echo' }, { changed_paths: ['scripts/b.py'] },
    { allowed_paths: ['scripts/a.py', 'SCRIPTS/A.PY'] }, { allowed_paths: ['../a.py'] },
    { input_tokens: 0 }, { actual_model: 'unverified' }, { proposal_wall_ms: -1 }, { proposal_sha256: '0'.repeat(64) },
    { base_revision: '0'.repeat(40) }, { candidate_revision: '0'.repeat(40) },
    { verification: { ...record.verification, candidate_revision: 'd'.repeat(40) } },
    { verification: { ...record.verification, exit_code: 1 } }, { verification: null },
    { dispatch_authorized: true }, { release_evidence: true }]) {
    assert.equal(projectCloudProposal({ ...record, ...patch }).status, 'UNAVAILABLE_OR_INVALID');
  }
  const failed = projectCloudProposal({ ...record, verification: { ...record.verification, exit_code: 1 }, outcome: 'rejected' });
  assert.equal(failed.reported_outcome, 'rejected');
  assert.equal(failed.verification.exit_code, 1);
  assert.equal(projectCloudProposal({ ...record, verification: null, outcome: 'blocked' }).reported_outcome, 'blocked');
  const os = await import('node:os');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eaa-cloud-proposal-'));
  try {
    const dir = path.join(tmp, 'tools', 'ai_forge', 'state');
    fs.mkdirSync(dir, { recursive: true });
    assert.equal(readEaaEvidence(tmp).cloud_proposal.status, 'UNAVAILABLE_OR_INVALID');
    const file = path.join(dir, 'pir-cloud-proposal-v1.json');
    fs.writeFileSync(file, JSON.stringify(record));
    assert.equal(readEaaEvidence(tmp).cloud_proposal.status, 'REPORTED_LOCAL_HANDOFF');
    fs.writeFileSync(file, 'x'.repeat(65537));
    assert.equal(readEaaEvidence(tmp).cloud_proposal.status, 'UNAVAILABLE_OR_INVALID');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
