/**
 * AI-OS ADR-006 Phase 2 — Optional Disk-Backed Local RAG Adapter for Studio (Product B).
 *
 * Strictly CPU-only (0 MB GPU VRAM). Attempts optional `@lancedb/lancedb` first and falls back
 * cleanly to a deterministic disk-backed JSONL store when `@lancedb/lancedb` is not installed.
 * Always preserves provenance fields (pack, source, line, trust, verdict).
 */

import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_TABLE = 'aios_knowledge';

function normalizeDoc(doc, idx) {
  const safe = doc && typeof doc === 'object' ? doc : {};
  const text = String(safe.text ?? '').trim();
  if (!text) return null;
  return {
    id: String(safe.id ?? `doc-${idx}`).trim(),
    pack: String(safe.pack ?? 'unknown').trim(),
    source: String(safe.source ?? 'unknown').trim(),
    line: Number.isInteger(safe.line) && safe.line > 0 ? safe.line : 1,
    trust: String(safe.trust ?? 'TAINTED_EXTERNAL').trim(),
    verdict: String(safe.verdict ?? 'unverified').trim(),
    text,
  };
}

function scoreKeyword(queryTokens, docText) {
  if (queryTokens.length === 0) return 0;
  const hay = docText.toLowerCase();
  let hits = 0;
  for (const tok of queryTokens) {
    if (hay.includes(tok)) hits += 1;
  }
  return hits / queryTokens.length;
}

export function createStudioRagAdapter({
  dataDir,
  lancedbLoader = () => import('@lancedb/lancedb'),
} = {}) {
  const resolvedDir = path.resolve(dataDir || path.join(process.cwd(), '.data', 'rag'));
  const jsonlPath = path.join(resolvedDir, 'knowledge_rag.jsonl');
  let cachedBackend = null;
  let cachedLanceDb = null;

  async function resolveBackend() {
    if (cachedBackend) return cachedBackend;
    try {
      const mod = await lancedbLoader();
      const connect = mod?.connect || mod?.default?.connect;
      if (typeof connect === 'function') {
        fs.mkdirSync(resolvedDir, { recursive: true });
        cachedLanceDb = await connect(resolvedDir);
        cachedBackend = 'lancedb';
        return cachedBackend;
      }
    } catch {
      // Optional dependency absent or unavailable — use disk JSONL fallback.
    }
    cachedBackend = 'jsonl_fallback';
    return cachedBackend;
  }

  function readJsonlDocs() {
    if (!fs.existsSync(jsonlPath)) return [];
    const lines = fs.readFileSync(jsonlPath, 'utf8').split(/\r?\n/);
    const docs = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        docs.push(JSON.parse(trimmed));
      } catch {
        // Ignore malformed tail entries cleanly.
      }
    }
    return docs;
  }

  return {
    async status() {
      const backend = await resolveBackend();
      let documentCount = 0;
      if (backend === 'jsonl_fallback') {
        documentCount = readJsonlDocs().length;
      } else if (cachedLanceDb && typeof cachedLanceDb.tableNames === 'function') {
        const tables = await cachedLanceDb.tableNames();
        if (tables.includes(DEFAULT_TABLE) && typeof cachedLanceDb.openTable === 'function') {
          const table = await cachedLanceDb.openTable(DEFAULT_TABLE);
          if (typeof table.countRows === 'function') {
            documentCount = await table.countRows();
          }
        }
      }
      return {
        backend,
        gpu_vram_mb: 0,
        cpu_only: true,
        data_dir: resolvedDir,
        document_count: documentCount,
      };
    },

    async upsertDocuments(rawDocs = []) {
      const normalized = [];
      for (let i = 0; i < rawDocs.length; i += 1) {
        const item = normalizeDoc(rawDocs[i], i + 1);
        if (item) normalized.push(item);
      }
      const backend = await resolveBackend();
      if (backend === 'lancedb' && cachedLanceDb) {
        const tables = typeof cachedLanceDb.tableNames === 'function' ? await cachedLanceDb.tableNames() : [];
        if (tables.includes(DEFAULT_TABLE) && typeof cachedLanceDb.openTable === 'function') {
          const table = await cachedLanceDb.openTable(DEFAULT_TABLE);
          await table.add(normalized);
        } else {
          await cachedLanceDb.createTable(DEFAULT_TABLE, normalized);
        }
        return { backend, gpu_vram_mb: 0, inserted: normalized.length };
      }

      fs.mkdirSync(resolvedDir, { recursive: true });
      const byId = new Map();
      for (const existing of readJsonlDocs()) byId.set(existing.id, existing);
      for (const doc of normalized) byId.set(doc.id, doc);
      const serialized = [...byId.values()].map((d) => JSON.stringify(d)).join('\n');
      fs.writeFileSync(jsonlPath, serialized ? `${serialized}\n` : '', 'utf8');
      return { backend, gpu_vram_mb: 0, inserted: normalized.length };
    },

    async query(queryText, { limit = 5 } = {}) {
      const clampedLimit = Math.max(1, Math.min(25, Number.parseInt(String(limit ?? 5), 10) || 5));
      const queryTokens = String(queryText || '')
        .toLowerCase()
        .split(/[^a-z0-9_-]+/)
        .filter((tok) => tok.length >= 2);
      const backend = await resolveBackend();

      let candidates = [];
      if (backend === 'lancedb' && cachedLanceDb && typeof cachedLanceDb.openTable === 'function') {
        const tables = typeof cachedLanceDb.tableNames === 'function' ? await cachedLanceDb.tableNames() : [];
        if (tables.includes(DEFAULT_TABLE)) {
          const table = await cachedLanceDb.openTable(DEFAULT_TABLE);
          if (typeof table.query === 'function') {
            candidates = await table.query().limit(200).toArray();
          }
        }
      } else {
        candidates = readJsonlDocs();
      }

      const ranked = candidates
        .map((doc) => ({ ...doc, score: scoreKeyword(queryTokens, doc.text || '') }))
        .filter((doc) => queryTokens.length === 0 || doc.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, clampedLimit);
      return { backend, gpu_vram_mb: 0, results: ranked };
    },
  };
}
