import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ai_forge.build_runner import JobManager, detect_host_capabilities  # noqa: E402
from ai_forge.layers import ProfileManager  # noqa: E402


class TestBuildRunner(unittest.TestCase):
    def test_host_capabilities_and_custom_job_streaming(self) -> None:
        caps = detect_host_capabilities()
        self.assertGreaterEqual(caps["cpu_threads"], 1)
        self.assertGreater(caps["ram_mb"], 0)
        self.assertIn("cargo", caps["tools"])

        with tempfile.TemporaryDirectory() as td:
            jm = JobManager(pathlib.Path(td))
            job = jm.start_job(
                "custom-echo",
                profile="default",
                custom_cmd=[sys.executable, "-c", "print('line1'); print('line2')"],
            )
            lines = list(jm.subscribe(job.id))
            self.assertTrue(any("line1" in l for l in lines))
            self.assertTrue(any("line2" in l for l in lines))
            self.assertEqual(jm.get_job(job.id).status, "passed")
            explicit = jm.start_job(
                "custom-id",
                custom_cmd=[sys.executable, "-c", "print('explicit')"],
                job_id="stable-job",
            )
            list(jm.subscribe(explicit.id))
            self.assertEqual(explicit.id, "stable-job")
            with self.assertRaises(ValueError):
                jm.start_job("custom-id", custom_cmd=[sys.executable, "-c", "pass"], job_id="stable-job")

    def test_export_bundle_writes_containerfile_and_lockfile(self) -> None:
        real_pm = ProfileManager(pathlib.Path(__file__).resolve().parents[3])
        base_layers = real_pm.load_layers("default")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            pm = ProfileManager(root)
            pm.save_layers("default", base_layers)
            jm = JobManager(root)
            job = jm.start_job("export-bundle", profile="default")
            list(jm.subscribe(job.id))
            self.assertEqual(jm.get_job(job.id).status, "passed")
            dist = root / "projects" / "default" / "dist"
            self.assertTrue((dist / "os" / "Containerfile").exists())
            self.assertTrue((dist / "config" / "layers.lock.json").exists())
            self.assertTrue((dist / "BUILD_INSTRUCTIONS.md").exists())


if __name__ == "__main__":
    unittest.main()
