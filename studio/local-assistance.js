// Only a future independently reviewed broker may admit AND execute a turn.
// No direct gateway client, client-supplied grants, or fallback transport.
export function localAssistanceHandler(executeTurn) {
  let busy = false;
  return async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const hold = (status, error) => res.status(status).json({
      ok: false, decision: 'HOLD', error, authorizes_dispatch: false,
    });
    const host = req.headers.host;
    const port = req.socket.localPort;
    if (req.socket.remoteAddress !== '127.0.0.1'
        || ![`127.0.0.1:${port}`, `localhost:${port}`].includes(host)
        || req.headers.origin !== `http://${host}`) {
      return hold(403, 'Use Studio from its local browser address.');
    }
    const question = req.body?.question;
    if (!req.is('application/json') || typeof question !== 'string'
        || Object.keys(req.body).length !== 1 || !question.trim()
        || question.length > 2000) {
      return hold(400, 'Enter a question of 1–2,000 characters only.');
    }
    if (!executeTurn) {
      return hold(503, 'No verified broker is connected. Complete workload inventory and a shared reservation are required. No prompt was sent to a model.');
    }
    if (busy) return hold(409, 'Another local question is pending.');
    busy = true;
    try {
      const reply = await executeTurn(Object.freeze({
        operation: 'studio.read_only_chat', question: question.trim(),
        context_tokens: 4096, max_output_tokens: 512,
      }));
      if (reply?.status !== 'completed' || typeof reply.answer !== 'string'
          || !reply.answer.trim() || reply.answer.length > 16384) {
        return hold(503, 'No completed broker response.');
      }
      return res.json({ ok: true, answer: reply.answer, authorizes_dispatch: false });
    } catch {
      return hold(503, 'Broker unavailable. No automatic retry.');
    } finally {
      busy = false;
    }
  };
}
