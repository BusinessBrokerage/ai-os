"""Curated Git-pinned source and test links; not runtime call-graph evidence."""
from __future__ import annotations

import argparse
import hashlib
import json

from scripts.eaa_context import CTO, ROOT, PinnedSnapshot
from tools.ai_forge.cto.core import CTOError

# Initial manually reviewed three-edge shelf. Whole-file pins intentionally
# invalidate links on any drift, including a new shadowing import or test change.
# Refresh pins only after human/source review, never from observed names alone.
REVIEWED_REVISION = '248c2014d202cf3597990e2120559b88ba49911c'
_REVIEWED = (('studio.eaa_read',
  (('caller',
    ('studio/server.js',
     '03dc2d2ba7ac9677c2ac341533082ed03fecdcb0429640cd6cbee00a7dbd3624',
     ("import { readEaaEvidence } from './eaa-evidence.js';",
      "app.get('/api/engineering-acceleration', (_req, res) => {\n"
      "  res.setHeader('Cache-Control', 'no-store');\n"
      '  const evidence = readEaaEvidence(REPO_ROOT);\n'
      '  res.json({ ...evidence, performance_registry: performanceRegistry(evidence) });\n'
      '});'))),
   ('target',
    ('studio/eaa-evidence.js',
     '6522a962d11625dcc0eb9ce2a285671b9a736bb3ef41a775c1671853ef76973c',
     ('export function readEaaEvidence(root) {',))),
   ('test',
    ('studio/tests/studio.test.mjs',
     'a30cff5f960f3054d07bda62dd23b8ad3e86c7f0fbdcc19369ba528af987e07b',
     ("test('Studio EAA endpoint is read only and cannot authorize dispatch', async () => {",
      "    assert.equal(body.trust, 'LOCAL_RECEIPT_UNVERIFIED');\n"
      '    assert.equal(body.dispatch_authorized, false);\n'
      "    assert.equal(body.routing, 'HOLD');"))))),
 ('studio.manual_proposal_projection',
  (('caller',
    ('studio/eaa-evidence.js',
     '6522a962d11625dcc0eb9ce2a285671b9a736bb3ef41a775c1671853ef76973c',
     ('export function readEaaEvidence(root) {', '    cloud_proposal: read(PROPOSAL, projectCloudProposal),'))),
   ('target',
    ('studio/eaa-evidence.js',
     '6522a962d11625dcc0eb9ce2a285671b9a736bb3ef41a775c1671853ef76973c',
     ('export function projectCloudProposal(r) {',))),
   ('test',
    ('studio/tests/studio.test.mjs',
     'a30cff5f960f3054d07bda62dd23b8ad3e86c7f0fbdcc19369ba528af987e07b',
     ("test('manual cloud proposal links remain unverified and never create performance measurements', async () "
      '=> {',
      "  assert.equal(p.status, 'REPORTED_LOCAL_HANDOFF');\n  assert.equal(p.source_verified, false);",
      "    assert.equal(readEaaEvidence(tmp).cloud_proposal.status, 'REPORTED_LOCAL_HANDOFF');"))))),
 ('cto.cloud_preflight_projection',
  (('caller',
    ('tools/ai_forge/cto/cli.py',
     '5fba3a95bf8f1f4e33110aea04b57fee9dd84da972ab8e35e6d5a76d0786fd91',
     ('    from ..provider_wire import present_cloud_registry',
      '    return present_cloud_registry(catalog_view=read("provider-catalog-current.json", 2 * 1024 * 1024),',
      '    if args.command == "cloud-preflight":'))),
   ('target',
    ('tools/ai_forge/provider_wire.py',
     '493bc5d4aa4a8fd85524bafe43b7b0f10cf174c1190fcc6d1db6f6b78c7e9148',
     ('def present_cloud_registry(*, catalog_view: bytes, endpoint_view: bytes,',
      '    result = project_cloud_preflight(catalog=b"", catalog_at=now, endpoint=b"", endpoint_at=now,'))),
   ('test',
    ('tools/ai_forge/tests/test_cto.py',
     'cc8ab5992e44a335a9d29812630ce564a532b301420e5225f0eb5f42c25edd5c',
     ('    def test_cloud_preflight_is_read_only_without_registry_or_engine(self) -> None:',
      '        self.assertEqual(code, 0)  # read-only report, not a qualification exit\n'
      '        self.assertEqual(result["status"], "HOLD")\n'
      '        self.assertFalse(result["dispatch_allowed"])'))))))

def _check_anchor(snapshot, pin):
    path, reviewed_hash, anchors = pin
    try:
        record = snapshot.read(path)
        text = record["text"]
        if (record["path"] != path or record["commit"] != snapshot.revision
                or record["sha256"] != reviewed_hash
                or hashlib.sha256(text.encode("utf-8")).hexdigest() != reviewed_hash):
            return None
        spans = []
        for anchor in anchors:
            if text.count(anchor) != 1:
                return None
            first = text[:text.index(anchor)].count("\n") + 1
            spans.append({"first_line": first, "last_line": first + anchor.count("\n"),
                          "anchor_sha256": hashlib.sha256(anchor.encode("utf-8")).hexdigest()})
        return {"path": path, "source_sha256": reviewed_hash, "spans": spans}
    except (ValueError, KeyError, TypeError, UnicodeError, OSError, CTOError):
        return None


def project_reviewed_links(snapshot, *, target_path=None):
    """Report source and test-link presence separately from execution."""
    rows = []
    for edge_id, roles in _REVIEWED:
        if target_path is not None and dict(roles)["target"][0] != target_path:
            continue
        sources = {role: _check_anchor(snapshot, pin) for role, pin in roles}
        wired = sources["caller"] is not None and sources["target"] is not None
        rows.append({"edge_id": edge_id, "anchors": sources,
                     "wiring": "REVIEWED_SOURCE_EDGE" if wired else "UNVERIFIED",
                     "test_linkage": "TEST_LINK_PRESENT_NOT_RUN" if wired and sources["test"] is not None else "UNVERIFIED",
                     "runtime": "UNVERIFIED", "dispatch_allowed": False})
    return {"schema_version": 1, "revision": snapshot.revision,
            "reviewed_revision": REVIEWED_REVISION, "trust": "REVIEWED_SOURCE_ONLY",
            "status": "ADVISORY_ONLY", "release_evidence": False,
            "dispatch_allowed": False, "edges": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args(argv)
    print(json.dumps(project_reviewed_links(PinnedSnapshot(CTO(ROOT), args.revision)), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
