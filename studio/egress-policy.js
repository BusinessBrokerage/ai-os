import { randomBytes } from 'node:crypto';
import { createConnection } from 'node:net';

const DAEMON_SOCKET = '/run/ai-os/ai-osd.sock';
const METHOD = 'org.aios.Engine.GetEgressPolicy';
const CONTEXT_TTL_MS = 1000;
const MAX_FRAME_BYTES = 4096;
const OPT_IN_FLAGS = ['discovery_opt_in', 'huggingface_opt_in', 'overflow_opt_in', 'telemetry_opt_in'];
const SECRET_READ_BIT = 2;

function queryDaemon(nonce) {
  if (process.platform !== 'linux') return null;
  return new Promise((resolve) => {
    const socket = createConnection({ path: DAEMON_SOCKET });
    const timer = setTimeout(() => finish(null), CONTEXT_TTL_MS);
    let response = Buffer.alloc(0);

    function finish(frame) {
      clearTimeout(timer);
      socket.destroy();
      resolve(frame);
    }

    socket.once('connect', () => {
      socket.write(`${JSON.stringify({ method: METHOD, priority: 2, params: { nonce } })}\n`);
    });
    socket.once('error', () => finish(null));
    socket.once('close', () => finish(null));
    socket.on('data', (chunk) => {
      if (response.length + chunk.length > MAX_FRAME_BYTES) return finish(null);
      response = Buffer.concat([response, chunk]);
      const newline = response.indexOf(0x0a);
      if (newline === -1) return;
      try {
        finish(JSON.parse(response.subarray(0, newline).toString('utf8')));
      } catch {
        finish(null);
      }
    });
  });
}

export async function freshEgressContext(contextProvider = queryDaemon) {
  try {
    // A snapshot from another request is invalid even within its TTL.
    const nonce = randomBytes(16).toString('hex');
    const started = Date.now();
    const startedMonotonic = performance.now();
    const frame = await contextProvider(nonce);
    const now = Date.now();
    const context = frame?.result;
    if (frame?.method !== METHOD || frame.ok !== true || !context ||
        context.version !== 1 || context.nonce !== nonce ||
        !Number.isSafeInteger(context.seq) || context.seq < 1 ||
        !Number.isSafeInteger(context.issued_at_ms) || !Number.isSafeInteger(context.expires_at_ms) ||
        context.issued_at_ms < started || context.issued_at_ms > now ||
        context.expires_at_ms <= now || context.expires_at_ms - context.issued_at_ms > CONTEXT_TTL_MS ||
        performance.now() - startedMonotonic >= CONTEXT_TTL_MS ||
        typeof context.airgap_active !== 'boolean' ||
        !Number.isInteger(context.taint_mask) || context.taint_mask < 0 || context.taint_mask > 3 ||
        !OPT_IN_FLAGS.every((flag) => typeof context[flag] === 'boolean')) {
      return null;
    }
    return context;
  } catch {
    return null;
  }
}

export async function authorizeEgress(purpose, { contextProvider, hints = {} } = {}) {
  // Request flags are deny-only. Only the Unix RPC can supply an allow decision.
  if (hints.airgap_active === true) return { error: 'airgap_blocked' };
  const mask = Number(hints.taint_mask ?? 0);
  if (hints.taint_secret_read === true || hints.secret_read === true ||
      (Number.isSafeInteger(mask) && (mask & SECRET_READ_BIT) !== 0)) {
    return { error: 'taint_secret_read_blocked' };
  }
  if (mask !== 0 || hints.tainted === true) return { error: 'tainted_context_blocked' };

  const context = await freshEgressContext(contextProvider);
  if (!context) return { error: 'egress_policy_unavailable' };
  if (context.airgap_active) return { error: 'airgap_blocked' };
  if ((context.taint_mask & SECRET_READ_BIT) !== 0) return { error: 'taint_secret_read_blocked' };
  if (context.taint_mask !== 0) return { error: 'tainted_context_blocked' };
  if (context[`${purpose}_opt_in`] !== true) return { error: `${purpose}_disabled` };
  return { context };
}
