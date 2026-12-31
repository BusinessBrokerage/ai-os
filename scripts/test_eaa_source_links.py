"""Pure curated source-link projection regressions, no Git or native launch."""
import hashlib
import unittest
from unittest.mock import patch

from scripts import eaa_source_links as links


class TestCuratedSourceLinks(unittest.TestCase):
    def test_exact_hashes_and_unique_anchors_or_unverified(self):
        class Snapshot:
            revision = "a" * 40
            def __init__(self):
                self.bodies = {"a.py": "from b import work\nwork()\n",
                               "b.py": "def work():\n    return 1\n",
                               "test.py": "def test_work():\n    assert work() == 1\n"}
            def read(self, path):
                text = self.bodies[path]
                return {"path": path, "commit": self.revision, "text": text,
                        "sha256": hashlib.sha256(text.encode()).hexdigest()}
        s = Snapshot()
        def pin(path, anchor):
            return path, s.read(path)["sha256"], (anchor,)
        shelf = (("fixture", (("caller", pin("a.py", "work()")),
                              ("target", pin("b.py", "def work():")),
                              ("test", pin("test.py", "assert work() == 1")))),)
        with patch.object(links, "_REVIEWED", shelf):
            r = links.project_reviewed_links(s)
            self.assertFalse(r["dispatch_allowed"])
            self.assertFalse(r["release_evidence"])
            e = r["edges"][0]
            self.assertEqual(e["wiring"], "REVIEWED_SOURCE_EDGE")
            self.assertEqual(e["test_linkage"], "TEST_LINK_PRESENT_NOT_RUN")
            self.assertEqual(e["runtime"], "UNVERIFIED")
            # A matching call name is insufficient after a shadowing edit.
            s.bodies["a.py"] = "work = other\nwork()\n"
            self.assertEqual(links.project_reviewed_links(s)["edges"][0]["wiring"], "UNVERIFIED")
            s.bodies["a.py"] = "from b import work\nwork()\n"
            s.bodies["test.py"] = "def test_work():\n    assert True\n"
            e = links.project_reviewed_links(s)["edges"][0]
            self.assertEqual(e["wiring"], "REVIEWED_SOURCE_EDGE")
            self.assertEqual(e["test_linkage"], "UNVERIFIED")
            del s.bodies["b.py"]
            self.assertEqual(links.project_reviewed_links(s)["edges"][0]["wiring"], "UNVERIFIED")

    def test_reviewed_shelf_is_three_distinct_edges(self):
        self.assertEqual(len(links._REVIEWED), 3)
        self.assertEqual(len({edge for edge, _ in links._REVIEWED}), 3)
        for _, roles in links._REVIEWED:
            self.assertEqual({role for role, _ in roles}, {"caller", "target", "test"})
            for _, (_, digest, anchors) in roles:
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertTrue(anchors)
