// Exact read-only projection of the existing MCP status public fields.
// Does not assemble full Studio state, invoke tools, or authorize dispatch.
export const MAX_MCP_STATUS_BYTES = 2048; // Align with MCP MAX_NAVIGATION_BYTES.
const MAX_STATUS_TICKETS = 100000;
const MAX_STATUS_KINDS = 64;
const MAX_STATUS_KEY_BYTES = 128;
export function projectMcpStatus(model, gpu, tickets, sprint) {
  if (!Array.isArray(tickets) || tickets.length > MAX_STATUS_TICKETS) throw Error('Invalid ticket count.');
  const counts = new Map();
  for (const ticket of tickets) {
    const status = ticket?.status;
    if (typeof status !== 'string' || status.length > MAX_STATUS_KEY_BYTES
        || Buffer.byteLength(status, 'utf8') > MAX_STATUS_KEY_BYTES) throw Error('Invalid ticket status.');
    if (!counts.has(status) && counts.size >= MAX_STATUS_KINDS) throw Error('Invalid ticket status count.');
    counts.set(status, (counts.get(status) ?? 0) + 1);
  }
  return {
    schema_version: 1, dispatch_authorized: false,
    model: model ?? null,
    health: { healthy: gpu.healthy, detail: gpu.detail ?? null },
    counts: Object.fromEntries(counts),
    sprint: {
      running: sprint.running ?? null, stage: sprint.stage ?? null,
      summary: sprint.summary ?? null, current_ticket_id: sprint.current_ticket_id ?? null,
      completed_count: sprint.completed_count ?? null, total_count: sprint.total_count ?? null,
    },
  };
}

// Serialize exactly once; a compact failure must not spill the larger state,
// truncate a count, echo invalid values, or fall back to another endpoint.
export function serializeMcpStatus(model, gpu, tickets, sprint) {
  try {
    const projection = projectMcpStatus(model, gpu, tickets, sprint);
    const safeText = value => value === null || (typeof value === 'string'
      && value.length <= MAX_MCP_STATUS_BYTES && Buffer.byteLength(value, 'utf8') <= MAX_MCP_STATUS_BYTES);
    const safeCount = value => value === null || (Number.isSafeInteger(value) && value >= 0);
    const {health, sprint: state} = projection;
    if (typeof health.healthy !== 'boolean' || typeof state.running !== 'boolean'
        || ![projection.model, health.detail, state.stage, state.summary, state.current_ticket_id].every(safeText)
        || ![state.completed_count, state.total_count].every(safeCount)) return null;
    const body = JSON.stringify(projection);
    return Buffer.byteLength(body, 'utf8') <= MAX_MCP_STATUS_BYTES ? body : null;
  } catch { return null; }
}
