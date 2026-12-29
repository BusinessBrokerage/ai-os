// Private, single-use stdin/stdout protocol. Never register an HTTP signing route.
import { createHmac } from 'node:crypto';

function identity(value) {
  if (!value || value.platform !== 'windows' || value.epoch !== 'windows-filetime-v1'
      || !Number.isInteger(value.pid) || value.pid <= 0 || value.pid > 0xffffffff
      || typeof value.birth !== 'string' || !/^[1-9]\d{0,19}$/.test(value.birth)) {
    throw new Error('Invalid Windows process pin');
  }
  // Match Python's sorted context keys; never convert FILETIME to a JS Number.
  return { birth: value.birth, epoch: value.epoch, pid: value.pid, platform: value.platform };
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
      // Date.now truncates to milliseconds. Observe after the receipt tick
      // so a sub-millisecond broker issuance never appears newer than our sample.
      const received = Date.now();
      while (Date.now() <= received) await new Promise((resolve) => setTimeout(resolve, 2));
      const frame = studioFrame(request, snapshot());
      process.stdout.write(`${frame.toString('base64')}\n`);
    } catch {
      reject();
    }
  });
}
