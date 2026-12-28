import { DurableObject } from 'cloudflare:workers';
import { applyConsentConsumption } from './replay-core.mjs';

const STATE_KEY = 'consent_replay_state_v1';

/**
 * Durable one-time consent and quota guard for the overflow route.
 * The Worker route fails closed when this binding is absent.
 */
export class ConsentReplayDO extends DurableObject {
  async consume(entry) {
    return this.ctx.storage.transaction(async (txn) => {
      const prior = await txn.get(STATE_KEY);
      const outcome = applyConsentConsumption(prior, entry);
      if (!outcome.ok) {
        return { ok: false, error: outcome.error };
      }
      await txn.put(STATE_KEY, outcome.state);
      return { ok: true, remaining: outcome.remaining };
    });
  }
}
