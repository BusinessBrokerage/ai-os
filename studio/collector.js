// Private stdin/stdout protocols. Never register an HTTP signing route.
import { createHmac } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

function identity(value) {
  if (!value || value.platform !== 'windows' || value.epoch !== 'windows-filetime-v1'
      || !Number.isInteger(value.pid) || value.pid <= 0 || value.pid > 0xffffffff
      || typeof value.birth !== 'string' || !/^[1-9]\d{0,19}$/.test(value.birth)) {
    throw new Error('Invalid Windows process pin');
  }
  // Match Python's sorted context keys; never convert FILETIME to a JS Number.
  return { birth: value.birth, epoch: value.epoch, pid: value.pid, platform: value.platform };
}

async function waitForSampleClock(request) {
  const issued = request?.not_before;
  const issuedMs = typeof issued === 'number' && Number.isFinite(issued) ? Math.ceil(issued * 1000) : NaN;
  if (!Number.isSafeInteger(issuedMs) || issuedMs <= 0) throw new Error('Invalid receipt clock');
  // Date.now truncates to milliseconds and can lag the broker's clock.
  // Observe strictly after both receipt and broker issuance.
  const target = Math.max(Date.now(), issuedMs) + 1;
  while (Date.now() < target) await new Promise((resolve) => setTimeout(resolve, 1));
}

function attributedJobs(state, owner, bindings) {
  if (!(state.jobs instanceof Map) || !Array.isArray(bindings) || bindings.length > 12
      || state.executions !== 0 || state.sprint !== false || state.scheduled !== false
      || state.untracked !== 0) return null;
  const jobs = [];
  const workers = new Set();
  for (const [id, job] of state.jobs) {
    if (!job || job.id !== id) return null;
    if (['passed', 'cancelled', 'needs_linux_toolchain'].includes(job.status)) continue;
    if (job.status !== 'running' || typeof id !== 'string' || !/^[\w.-]{1,128}$/.test(id)) return null;
    const binding = bindings.find((item) => item?.job_id === id);
    if (!binding || typeof job.gpu !== 'boolean' || binding.gpu !== job.gpu) return null;
    const worker = identity(binding.worker);
    if (worker.pid === owner.pid || workers.has(worker.pid)
        || job.workerPid !== worker.pid || job.workerBirth !== worker.birth) return null;
    workers.add(worker.pid);
    jobs.push({ job_id: id, owner, worker, gpu: job.gpu });
  }
  return jobs.length === bindings.length ? jobs : null;
}

export function studioFrame(request, state) {
  const { challenge, generation, key, bindings } = request;
  const owner = identity(request.process);
  if (owner.pid !== process.pid || typeof key !== 'string' || !/^[a-f0-9]{64}$/.test(key)
      || ![generation, challenge].every((v) => typeof v === 'string' && /^[a-f0-9]{32}$/.test(v))) {
    throw new Error('Invalid provisioning');
  }
  const jobs = attributedJobs(state, owner, bindings);
  const payload = Buffer.from(JSON.stringify({
    source: 'studio', generation, captured_at: Date.now() / 1000, complete: jobs !== null, jobs: jobs ?? [],
  }));
  if (payload.length > 4064) throw new Error('Oversized report');
  const context = JSON.stringify(['aios.collector.v1', 'studio', generation, challenge, owner]);
  const secret = Buffer.from(key, 'hex');
  try {
    const tag = createHmac('sha256', secret).update(context).update('\n').update(payload).digest();
    return Buffer.concat([tag, payload]);
  } finally {
    secret.fill(0);
  }
}

export function serveCollector(server, snapshot) {
  const stop = () => server.close(() => process.exit(0));
  const reject = () => process.exit(1);
  setTimeout(reject, 10000).unref();
  process.stdin.on('end', stop);
  process.stdin.on('error', reject);
  let input = Buffer.alloc(0);
  let used = false;
  process.stdin.on('data', async (chunk) => {
    if (used || input.length + chunk.length > 4096) return reject();
    input = Buffer.concat([input, chunk]);
    const end = input.indexOf(10);
    if (end === -1) return;
    if (end !== input.length - 1) return reject();
    used = true;
    try {
      const request = JSON.parse(input.toString('utf8'));
      input.fill(0);
      await waitForSampleClock(request);
      const frame = studioFrame(request, snapshot());
      process.stdout.write(`${frame.toString('base64')}\n`);
    } catch {
      reject();
    }
  });
}

// Only the inherited controller pipe can exercise this fixed lifecycle probe.
// Keep it separate from HTTP jobs, whose status can be changed by the UI.
export function serveDashboardCollector(server, snapshot) {
  let child;
  let birth;
  let session;
  let started = false;
  let idleConfirmed = false;
  const seen = new Set();
  const reply = (value) => process.stdout.write(`${value}\n`);
  const reject = () => {
    child?.stdin.destroy();
    process.exit(1);
  };
  process.stdin.on('error', reject);
  process.stdin.on('end', () => {
    child?.stdin.end();
    server.close(() => process.exit(0));
    setTimeout(reject, 1500).unref();
  });
  let input = Buffer.alloc(0);
  let busy = false;
  process.stdin.on('data', async (chunk) => {
    if (busy || input.length + chunk.length > 4096) return reject();
    input = Buffer.concat([input, chunk]);
    const end = input.indexOf(10);
    if (end === -1) return;
    if (end !== input.length - 1) return reject();
    busy = true;
    try {
      const request = JSON.parse(input.toString('utf8'));
      input.fill(0);
      input = Buffer.alloc(0);
      if (request === 'start-probe' && idleConfirmed && !started) {
        const state = snapshot();
        if (attributedJobs(state, { pid: process.pid }, []) === null) return reject();
        started = true;
        child = spawn(process.execPath, ['-e',
          'process.stdin.resume(); process.stdin.on("end",()=>process.exit(0)); setTimeout(()=>process.exit(1),30000)'],
        { windowsHide: true, stdio: ['pipe', 'ignore', 'ignore'] });
        child.stdin.on('error', reject);
        await once(child, 'spawn');
        reply(child.pid);
      } else if (request === 'stop-probe' && child && child.exitCode === null) {
        const closed = once(child, 'close');
        child.stdin.end();
        const [code] = await closed;
        if (code !== 0) return reject();
        child = undefined;
        reply('stopped');
      } else {
        const { generation, challenge, key, process: owner, bindings } = request;
        const current = JSON.stringify([generation, key, identity(owner)]);
        if ((session && session !== current) || seen.has(challenge) || seen.size >= 128) return reject();
        session = current;
        seen.add(challenge);
        await waitForSampleClock(request);
        const state = snapshot();
        if (child) {
          if (child.exitCode !== null || child.signalCode !== null || state.untracked !== 1) return reject();
          const worker = bindings?.[0]?.worker;
          if (worker?.pid !== child.pid || bindings.length !== 1) return reject();
          // The broker reads creation time from Windows. Bind it once to
          // Studio's independently retained, still-live ChildProcess handle.
          birth ??= identity(worker).birth;
          state.jobs = new Map(state.jobs);
          state.jobs.set('studio-probe', { id: 'studio-probe', status: 'running',
            workerPid: child.pid, workerBirth: birth, gpu: false });
          state.untracked -= 1;
        }
        const frame = studioFrame(request, state);
        idleConfirmed = !child && attributedJobs(state, owner, bindings)?.length === 0;
        reply(frame.toString('base64'));
      }
    } catch {
      reject();
    } finally {
      busy = false;
    }
  });
}
