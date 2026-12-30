import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from tools.ai_forge.governor import Snapshot
from tools.ai_forge.governor_collectors import CollectorBroker, Pin, encode_report
from tools.ai_forge.governor_inventory import HostScan, Job, Report, SOURCES
from tools.ai_forge.governor_jobs import ProcessIdentity, windows_identity
from tools.ai_forge.governor_managed import ShadowManagedStore


class Channel:
    def __init__(self, source, pin):
        self.source, self.pin = source, pin
        self.jobs = ()
        self.changes = {}
        self.challenges = []

    def peer(self):
        return self.pin.process

    def exchange(self, generation, challenge, deadline):
        self.challenges.append(challenge)
        report = Report(self.source, generation, time.time(), True, self.jobs)
        self.frame = encode_report(self.pin, challenge, replace(report, **self.changes))
        return self.frame


class CollectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = ShadowManagedStore.create_fixture(Path(temp.name) / "inventory.sqlite")
        self.pins = {s: Pin(ProcessIdentity("windows", i, "windows-filetime-v1", "123"),
                            secrets.token_bytes(32)) for i, s in enumerate(SOURCES, 101)}
        self.channels = {s: Channel(s, pin) for s, pin in self.pins.items()}
        self.broker = CollectorBroker(self.pins)
        self.processes, self.source_pins = (), {}

    def observe(self, consistent=False):
        now = time.time()
        result = self.broker.observe(
            self.channels, store=self.store, expected_store_id=self.store.store_id,
            source_pins=self.source_pins, snapshot=Snapshot(now, 8000, 7000, 6000, 500, "external", True),
            scan=HostScan(self.broker.generation, now, True, self.processes, ()))
        self.assertIs(result["consistent"], consistent, result)
        self.assertEqual(result["decision"], "HOLD")
        for field in ("authorizes_dispatch", "inventory_verified", "releases_resources"):
            self.assertIs(result[field], False)
        return result

    def test_six_sources_and_nonempty_journal_are_read_only(self):
        owner = self.pins["studio"].process
        worker = replace(owner, pid=401)
        self.store.begin_fixture(job_id="a", ram_mib=1, vram_mib=0, gpu=False,
                                 owner=owner, verify_owner=lambda: owner,
                                 sample=lambda: Snapshot(time.time(), 8000, 7000, 6000, 500, "external", True))
        self.store.bind_fixture("a", worker.pid, probe=lambda _: worker, verify_owner=lambda: owner)
        self.processes = (owner, worker)
        self.source_pins = {"a": "studio"}
        self.channels["studio"].jobs = (Job("a", owner, worker, False),)
        before = self.store.path.read_bytes()
        self.observe(True)
        self.assertEqual(len({ch.challenges[0] for ch in self.channels.values()}), 6)
        self.channels["studio"].jobs = ()
        self.observe()
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_retained_round_requires_v4_and_complete_exchange(self):
        from tools.ai_forge.governor_windows_claim_contract import ProtectedClaimRehearsal
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        store=ProtectedClaimRehearsal.create_rehearsal(Path(temp.name)/"v4.sqlite")
        def collect(target):
            now=time.time()
            return self.broker.collect_fixture_round(self.channels,store=target,expected_store_id=target.store_id,
                source_pins={},snapshot=Snapshot(now,8000,7000,6000,500,"external",True),
                scan=HostScan(self.broker.generation,now,True,(),()))
        result,round_evidence=collect(store)
        self.assertTrue(result["consistent"]);self.assertFalse(result["authorizes_dispatch"])
        self.assertEqual(len(round_evidence.digest()),64)
        self.assertEqual(tuple(s for s,_,_ in round_evidence.frame_pins),SOURCES)
        self.assertEqual(round_evidence.source_pins,())
        self.assertEqual(tuple(s for s,_ in round_evidence.source_owner_pins),SOURCES)
        before=[len(ch.challenges) for ch in self.channels.values()]
        replay,none=collect(store)
        self.assertIsNone(none);self.assertEqual(replay["reason"],"generation already retained")
        self.assertEqual([len(ch.challenges) for ch in self.channels.values()],before)
        self.observe(True)  # legacy advisory round remains compatible
        self.broker=CollectorBroker(self.pins)
        self.assertIsNone(collect(self.store)[1])
        self.channels["forge"].changes={"complete":False}
        self.assertIsNone(collect(store)[1])

    def test_round_expired_after_digest_is_not_retained(self):
        from tools.ai_forge.governor_collectors import FixtureRound
        from tools.ai_forge.governor_windows_claim_contract import ProtectedClaimRehearsal
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        store=ProtectedClaimRehearsal.create_rehearsal(Path(temp.name)/"v4.sqlite")
        original=FixtureRound.digest; monotonic=time.monotonic; expired=[False]
        def digest(round_evidence):
            value=original(round_evidence);expired[0]=True;return value
        now=time.time()
        with patch.object(FixtureRound,"digest",digest),patch("tools.ai_forge.governor_collectors.time.monotonic",side_effect=lambda:monotonic()+(100 if expired[0] else 0)):
            result,retained=self.broker.collect_fixture_round(self.channels,store=store,expected_store_id=store.store_id,
                source_pins={},snapshot=Snapshot(now,8000,7000,6000,500,"external",True),
                scan=HostScan(self.broker.generation,now,True,(),()))
        self.assertFalse(result["consistent"]);self.assertIsNone(retained);self.assertFalse(self.broker._round_retained)

    def test_signed_report_cannot_claim_another_collector_owner_or_worker(self):
        # A valid signature authenticates the source, not a foreign process.
        owner = self.pins["forge"].process
        worker = replace(owner, pid=401)
        for source, job_owner, job_worker in (
                ("studio", owner, worker),
                ("forge", owner, self.pins["studio"].process)):
            with self.subTest(source=source, worker=job_worker):
                temp = tempfile.TemporaryDirectory()
                self.addCleanup(temp.cleanup)
                self.store = ShadowManagedStore.create_fixture(Path(temp.name) / "inventory.sqlite")
                self.store.begin_fixture(job_id="a", ram_mib=1, vram_mib=0, gpu=False,
                                         owner=job_owner, verify_owner=lambda: job_owner,
                                         sample=lambda: Snapshot(time.time(), 8000, 7000, 6000, 500, "external", True))
                self.store.bind_fixture("a", job_worker.pid, probe=lambda _: job_worker,
                                        verify_owner=lambda: job_owner)
                self.processes = (job_owner, job_worker)
                self.source_pins = {"a": source}
                for channel in self.channels.values():
                    channel.jobs = ()
                self.channels[source].jobs = (Job("a", job_owner, job_worker, False),)
                before = self.store.path.read_bytes()
                self.observe(False)
                self.assertEqual(self.store.path.read_bytes(), before)
                self.channels[source].jobs = ()

    def test_missing_and_shared_pins_or_channels(self):
        for source in SOURCES:
            pins = self.pins.copy()
            del pins[source]
            with self.assertRaises(ValueError):
                CollectorBroker(pins)
            channel = self.channels.pop(source)
            self.observe()
            self.channels[source] = channel
        for changes in (dict(key=self.pins["forge"].key), dict(process=self.pins["forge"].process)):
            with self.assertRaises(ValueError):
                CollectorBroker({**self.pins, "studio": replace(self.pins["studio"], **changes)})

    def test_replay_with_identical_timestamp_and_after_restart(self):
        with patch("time.time", return_value=time.time()):
            self.observe(True)
            channel = self.channels["ollama"]
            old = channel.frame
            with patch.object(channel, "exchange", return_value=old):
                self.observe()
                generation = self.broker.generation
                self.broker = CollectorBroker(self.pins)
                self.assertNotEqual(generation, self.broker.generation)
                self.observe()
            self.observe(True)

    def test_concurrent_round_rejected_without_contacting_sources(self):
        with self.broker._lock:
            self.assertEqual(self.observe()["reason"], "round already active")
        self.assertTrue(all(not ch.challenges for ch in self.channels.values()))
        self.observe(True)

    def test_wrong_key_payload_tamper_and_invalid_frames(self):
        channel = self.channels["cline"]
        original = channel.exchange
        with patch.object(channel, "pin", replace(channel.pin, key=secrets.token_bytes(32))):
            self.observe()
        for transform in (lambda f: f[:-1] + b" ", lambda f: f + f,
                          lambda f: b"", lambda f: b"x" * 4097, lambda f: None):
            with patch.object(channel, "exchange", side_effect=lambda *a: transform(original(*a))):
                self.observe()

    def test_signed_incomplete_stale_future_or_wrong_source(self):
        channel = self.channels["opencode"]
        for changes in (dict(complete=False), dict(complete=1), dict(captured_at=time.time()-1),
                        dict(captured_at=time.time()+60), dict(generation="0"*32), dict(source="studio")):
            channel.changes = changes
            self.observe()

    def test_subsecond_future_clock_skew_tolerated_beyond_limit_rejected(self):
        now = time.time()
        channel = self.channels["opencode"]
        channel.changes = dict(captured_at=now + 0.01)
        with patch("time.time", return_value=now):
            self.observe(True)
        for delta in (0.1, 1, 60):
            channel.changes = dict(captured_at=now + delta)
            with patch("time.time", return_value=now):
                self.observe(False)
        channel.changes = dict(captured_at=now - 0.001)
        with patch("time.time", return_value=now):
            self.observe(False)

    def test_peer_changed_before_during_or_after_exchange(self):
        channel = self.channels["forge"]
        peer = channel.peer()
        for i in range(3):
            with patch.object(channel, "peer", side_effect=[peer]*i + [replace(peer, birth="124")]):
                self.observe()
        with patch.object(channel, "peer", side_effect=OSError("sensitive")):
            self.assertNotIn("sensitive", str(self.observe()))
        with patch("tools.ai_forge.governor_collectors.time.monotonic", side_effect=[0, 0, 5]):
            self.observe()

    @unittest.skipUnless(os.name == "nt", "native Windows pipe")
    def test_native_pinned_pipe_with_ephemeral_key(self):
        from tools.ai_forge import governor_windows_fixture as win
        name = win.fixture_name()
        parent = windows_identity(os.getpid())
        script = """
import os, sys, time
from tools.ai_forge import governor_windows_fixture as win
from tools.ai_forge.governor_collectors import Pin, encode_report
from tools.ai_forge.governor_inventory import Report
from tools.ai_forge.governor_jobs import ProcessIdentity, windows_identity
name, pid, epoch, birth = sys.argv[1:]
pin = Pin(windows_identity(os.getpid()), sys.stdin.buffer.read(32))
with win.fixture_client(name, ProcessIdentity("windows", int(pid), epoch, birth)) as handle:
    api, deadline = win._Api(), time.monotonic() + 5
    generation, challenge = win._read_message(api, handle, deadline).decode().split()
    report = Report("studio", generation, time.time(), True, ())
    win._write_message(api, handle, encode_report(pin, challenge, report), deadline)
    if win._read_message(api, handle, deadline) != b"HOLD":
        sys.exit(2)
"""
        with win.fixture_server(name) as pipe, subprocess.Popen(
                [sys.executable, "-B", "-c", script, name, str(parent.pid), parent.epoch, parent.birth],
                stdin=subprocess.PIPE) as child:
            try:
                pin = Pin(windows_identity(child.pid), secrets.token_bytes(32))
                child.stdin.write(pin.key)
                child.stdin.flush()
                deadline = time.monotonic() + 5
                while not win.fixture_connected(pipe):
                    if child.poll() is not None or time.monotonic() >= deadline:
                        self.fail("collector connection failed")
                    time.sleep(0.01)

                class Pipe:
                    def peer(self):
                        return win.fixture_peer(pipe, pin.process, server_end=True)

                    def exchange(self, generation, challenge, deadline):
                        api = win._Api()
                        win._write_message(api, pipe, f"{generation} {challenge}".encode(), deadline)
                        return win._read_message(api, pipe, deadline)

                self.channels["studio"] = Pipe()
                self.broker = CollectorBroker({**self.pins, "studio": pin})
                self.observe(True)
                win._write_message(win._Api(), pipe, b"HOLD", deadline)
                self.assertEqual(child.wait(timeout=5), 0)
            finally:
                if child.poll() is None:
                    child.kill()

    def require_ordinary(self):
        import ctypes
        if ctypes.windll.shell32.IsUserAnAdmin():
            self.skipTest("non-elevated only")

    def require_studio(self):
        self.require_ordinary()
        if not (Path(__file__).resolve().parents[3] / "studio/node_modules/express").is_dir():
            self.skipTest("Studio dependencies unavailable")

    def require_lmstudio(self):
        self.require_ordinary()
        from tools.ai_forge.governor_lmstudio_native import _find_runtime
        try:
            _find_runtime()
        except (FileNotFoundError, OSError):
            self.skipTest("LM Studio CPU llama-server runtime unavailable")

    @unittest.skipUnless(os.name == "nt", "Windows Forge pin")
    def test_forge_real_worker_reconciliation(self):
        from tools.ai_forge.governor_forge_native import launch_forge
        self.require_ordinary()
        with launch_forge() as channel:
            owner = channel.peer()
            self.channels["forge"] = channel
            self.broker = CollectorBroker({**self.pins, "forge": channel.pin})
            with self.assertRaises(PermissionError):
                channel.start_probe()
            self.observe(True)
            sample = lambda: Snapshot(time.time(), 8000, 7000, 6000, 500, "external", True)
            reserved = self.store.begin_fixture(job_id="forge-probe", ram_mib=64, vram_mib=0,
                                                gpu=False, owner=owner, verify_owner=channel.peer,
                                                sample=sample)
            self.assertEqual(reserved["decision"], "SHADOW_RESERVED")
            self.assertFalse(reserved["authorizes_dispatch"])
            job = channel.start_probe()
            self.assertEqual(job.job_id, "forge-probe")
            self.assertEqual(job.owner, owner)
            self.assertEqual(windows_identity(job.worker.pid), job.worker)
            self.assertNotEqual(job.owner.pid, job.worker.pid)
            self.store.bind_fixture(job.job_id, job.worker.pid, verify_owner=channel.peer)
            self.processes = (owner, job.worker)
            self.source_pins = {job.job_id: "forge"}
            self.assertEqual(self.store.reconcile_fixture()[0]["state"], "OBSERVED")
            self.observe(True)
            generation = self.broker.generation
            nonce = secrets.token_hex(16)
            frame = channel.exchange(generation, nonce, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(generation, nonce, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(secrets.token_hex(16), secrets.token_hex(16), time.monotonic() + 5)
            with patch.object(channel, "exchange", return_value=frame):
                self.observe(False)
            self.observe(True)
            channel.stop_probe()
            self.assertNotEqual(windows_identity(job.worker.pid), job.worker)
            self.processes = ()
            reconciled = self.store.reconcile_fixture()[0]
            self.assertEqual(reconciled["state"], "UNCERTAIN")
            self.assertFalse(reconciled["releases_resources"])
            self.assertEqual(self.observe()["reason"], "reservation coverage mismatch")
            blocked = self.store.begin_fixture(job_id="next", ram_mib=1, vram_mib=0,
                                               gpu=False, sample=sample)
            self.assertEqual(blocked["decision"], "HOLD")
        self.assertNotEqual(windows_identity(owner.pid), owner)

    @unittest.skipUnless(os.name == "nt", "Windows Forge pin")
    def test_forge_replayed_request_reaps_probe(self):
        from dataclasses import asdict
        from tools.ai_forge.governor_collectors import _json
        from tools.ai_forge.governor_forge_native import launch_forge
        self.require_ordinary()
        with launch_forge() as channel:
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            channel.exchange(gen, challenge, time.monotonic() + 5)
            job = channel.start_probe()
            duplicate = _json({
                "generation": gen, "challenge": challenge, "process": asdict(job.owner),
                "key": channel.pin.key.hex(),
                "bindings": [{"job_id": job.job_id, "worker": asdict(job.worker), "gpu": False}],
            })
            channel._send(duplicate)
            self.assertEqual(channel._child.wait(timeout=5), 1)
        deadline = time.monotonic() + 3
        while windows_identity(job.worker.pid) == job.worker:
            if time.monotonic() >= deadline:
                self.fail("disposable Forge worker survived channel exit")
            time.sleep(0.01)

    @unittest.skipUnless(os.name == "nt", "Windows Forge pin")
    def test_forge_native_in_process_round_and_replay(self):
        from tools.ai_forge.governor_forge_native import launch_forge, observe_native
        from tools.ai_forge.governor_collectors import _decode
        self.require_ordinary()
        with launch_forge() as channel:
            owner = channel.peer()
            self.assertEqual(channel.pin.process, owner)
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            issued = time.time()
            frame = channel.exchange(gen, challenge, time.monotonic() + 5)
            self.assertEqual(_decode(frame, channel.pin, "forge", gen, challenge, issued).jobs, ())
            with self.assertRaises(PermissionError):
                channel.exchange(gen, challenge, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(secrets.token_hex(16), secrets.token_hex(16), time.monotonic() + 5)
            with self.assertRaises(ValueError):
                _decode(frame, channel.pin, "forge", gen, "d" * 32, issued)
            fresh_challenge = secrets.token_hex(16)
            fresh = channel.exchange(gen, fresh_challenge, time.monotonic() + 5)
            self.assertEqual(_decode(fresh, channel.pin, "forge", gen, fresh_challenge, issued).jobs, ())
        self.assertNotEqual(windows_identity(owner.pid), owner)
        result = observe_native()
        self.assertEqual(result["source"], "forge")
        self.assertEqual(result["decision"], "HOLD")
        for key in ("source_authenticated", "complete", "report_accepted"):
            self.assertIs(result[key], True)
        for key in ("inventory_verified", "authorizes_dispatch", "releases_resources"):
            self.assertIs(result[key], False)
        self.assertEqual(result["job_count"], 0)

    @unittest.skipUnless(os.name == "nt", "Windows Studio pin")
    def test_managed_dashboard_real_worker_reconciliation(self):
        import http.client
        import json
        from tools.ai_forge.governor_studio_native import launch_studio
        self.require_studio()
        with launch_studio(dashboard=True) as channel:
            owner = channel.peer()
            self.assertNotEqual(channel.port, 3000)
            self.channels["studio"] = channel
            self.broker = CollectorBroker({**self.pins, "studio": channel.pin})
            origin = f"http://127.0.0.1:{channel.port}"
            conn = http.client.HTTPConnection("127.0.0.1", channel.port, timeout=3)

            def request(path, body=None, status=200):
                conn.request("GET" if body is None else "POST", path,
                             None if body is None else json.dumps(body),
                             {"Content-Type": "application/json", "Origin": origin})
                response = conn.getresponse()
                self.assertEqual(response.status, status)
                return response.read()

            try:
                self.assertIn(b"local-assistance", request("/"))
                self.assertIn(b"local-assistance", request("/app.js"))
                state = json.loads(request("/api/state"))
                ticket = state["tickets"][0]["id"]
                dry = json.loads(request("/api/run", {"ticket_id": ticket, "backend": "dry-run"}))
                self.assertEqual(dry["route"], "dry_run")
                self.assertEqual(dry["local_tokens_used"], 0)
                held = json.loads(request("/api/local-assistance", {"question": "test"}, 503))
                self.assertEqual(held["decision"], "HOLD")
            finally:
                conn.close()
            with self.assertRaises(PermissionError):
                channel.start_probe()
            self.observe(True)
            sample = lambda: Snapshot(time.time(), 8000, 7000, 6000, 500, "external", True)
            reserved = self.store.begin_fixture(job_id="studio-probe", ram_mib=64, vram_mib=0,
                                                gpu=False, owner=owner, verify_owner=channel.peer,
                                                sample=sample)
            self.assertEqual(reserved["decision"], "SHADOW_RESERVED")
            self.assertFalse(reserved["authorizes_dispatch"])
            job = channel.start_probe()
            self.assertEqual(job.owner, owner)
            self.assertEqual(windows_identity(job.worker.pid), job.worker)
            self.assertNotEqual(job.owner.pid, job.worker.pid)
            self.store.bind_fixture(job.job_id, job.worker.pid, verify_owner=channel.peer)
            self.processes = (owner, job.worker)
            self.source_pins = {job.job_id: "studio"}
            self.assertEqual(self.store.reconcile_fixture()[0]["state"], "OBSERVED")
            self.observe(True)
            generation = self.broker.generation
            nonce = secrets.token_hex(16)
            frame = channel.exchange(generation, nonce, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(generation, nonce, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(secrets.token_hex(16), secrets.token_hex(16), time.monotonic() + 5)
            with patch.object(channel, "exchange", return_value=frame):
                self.observe(False)
            self.observe(True)
            channel.stop_probe()
            self.assertNotEqual(windows_identity(job.worker.pid), job.worker)
            self.processes = ()
            reconciled = self.store.reconcile_fixture()[0]
            self.assertEqual(reconciled["state"], "UNCERTAIN")
            self.assertFalse(reconciled["releases_resources"])
            self.assertEqual(self.observe()["reason"], "reservation coverage mismatch")
            blocked = self.store.begin_fixture(job_id="next", ram_mib=1, vram_mib=0,
                                               gpu=False, sample=sample)
            self.assertEqual(blocked["decision"], "HOLD")
        self.assertNotEqual(windows_identity(owner.pid), owner)

    @unittest.skipUnless(os.name == "nt", "Windows Studio pin")
    def test_dashboard_rejects_replayed_request_and_reaps_probe(self):
        from dataclasses import asdict
        from tools.ai_forge.governor_studio_native import launch_studio
        self.require_studio()
        with launch_studio(dashboard=True) as channel:
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            channel.exchange(gen, challenge, time.monotonic() + 5)
            job = channel.start_probe()
            # Bypass the Python replay guard to exercise Node's independent check.
            with self.assertRaises(ValueError):
                channel._command({"generation": gen, "challenge": challenge,
                                  "process": asdict(job.owner), "key": channel.pin.key.hex(),
                                  "bindings": [{"job_id": job.job_id, "worker": asdict(job.worker),
                                                "gpu": False}], "not_before": time.time()})
            self.assertEqual(channel._child.wait(timeout=3), 1)
        deadline = time.monotonic() + 3
        while windows_identity(job.worker.pid) == job.worker:
            if time.monotonic() >= deadline:
                self.fail("disposable worker survived dashboard exit")
            time.sleep(0.01)

    @unittest.skipUnless(os.name == "nt", "Windows Studio pin")
    def test_native_studio_in_process_round_and_replay(self):
        import http.client
        from tools.ai_forge.governor_studio_native import launch_studio
        from tools.ai_forge.governor_collectors import _decode
        self.require_studio()
        with launch_studio() as channel:
            owner = channel.peer()
            self.assertEqual(channel.pin.process, owner)
            conn = http.client.HTTPConnection("127.0.0.1", channel.port, timeout=2)
            try:
                conn.request("GET", "/api/jobs")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                response.read()
                conn.request("POST", "/api/local-assistance", b"{}")
                self.assertEqual(conn.getresponse().status, 403)
            finally:
                conn.close()
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            issued = time.time()
            frame = channel.exchange(gen, challenge, time.monotonic() + 5)
            self.assertEqual(_decode(frame, channel.pin, "studio", gen, challenge, issued).jobs, ())
            with self.assertRaises(PermissionError):
                channel.exchange(gen, challenge, time.monotonic() + 5)
            with self.assertRaises(ValueError):
                _decode(frame, channel.pin, "studio", gen, "d"*32, issued)
        self.assertNotEqual(windows_identity(owner.pid), owner)
        with launch_studio() as channel:
            self.channels["studio"] = channel
            self.broker = CollectorBroker({**self.pins, "studio": channel.pin})
            self.observe(True)
        # A real process pin alone cannot invent a running Studio job.
        with launch_studio(bindings_for=lambda p: (
                Job("invented", p, windows_identity(os.getpid()), False),)) as channel:
            self.channels["studio"] = channel
            self.broker = CollectorBroker({**self.pins, "studio": channel.pin})
            self.observe(False)

    @unittest.skipUnless(os.name == "nt", "Windows LM Studio pin")
    def test_lmstudio_missing_runtime_holds(self):
        from tools.ai_forge import governor_lmstudio_native as lms
        with patch.object(lms, "_find_runtime", side_effect=FileNotFoundError("absent")):
            result = lms.observe_native()
        self.assertEqual(result["source"], "lm-studio")
        self.assertEqual(result["decision"], "HOLD")
        self.assertFalse(result["source_authenticated"])
        for key in ("report_accepted", "inventory_verified", "authorizes_dispatch",
                    "releases_resources"):
            self.assertIs(result[key], False)

    @unittest.skipUnless(os.name == "nt", "Windows LM Studio pin")
    def test_lmstudio_real_worker_reconciliation(self):
        from tools.ai_forge.governor_lmstudio_native import launch_lmstudio
        self.require_lmstudio()
        with launch_lmstudio() as channel:
            owner = channel.peer()
            self.channels["lm-studio"] = channel
            self.broker = CollectorBroker({**self.pins, "lm-studio": channel.pin})
            with self.assertRaises(PermissionError):
                channel.start_probe()
            self.observe(True)
            sample = lambda: Snapshot(time.time(), 8000, 7000, 6000, 500, "external", True)
            reserved = self.store.begin_fixture(job_id="lmstudio-probe", ram_mib=64, vram_mib=0,
                                                gpu=False, owner=owner, verify_owner=channel.peer,
                                                sample=sample)
            self.assertEqual(reserved["decision"], "SHADOW_RESERVED")
            self.assertFalse(reserved["authorizes_dispatch"])
            job = channel.start_probe()
            self.assertEqual(job.job_id, "lmstudio-probe")
            self.assertEqual(job.owner, owner)
            self.assertEqual(windows_identity(job.worker.pid), job.worker)
            self.assertNotEqual(job.owner.pid, job.worker.pid)
            self.assertNotIn(channel._port, (1234, 3000))
            self.store.bind_fixture(job.job_id, job.worker.pid, verify_owner=channel.peer)
            self.processes = (owner, job.worker)
            self.source_pins = {job.job_id: "lm-studio"}
            self.assertEqual(self.store.reconcile_fixture()[0]["state"], "OBSERVED")
            self.observe(True)
            generation = self.broker.generation
            nonce = secrets.token_hex(16)
            frame = channel.exchange(generation, nonce, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(generation, nonce, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(secrets.token_hex(16), secrets.token_hex(16), time.monotonic() + 5)
            with patch.object(channel, "exchange", return_value=frame):
                self.observe(False)
            self.observe(True)
            channel.stop_probe()
            self.assertNotEqual(windows_identity(job.worker.pid), job.worker)
            self.processes = ()
            reconciled = self.store.reconcile_fixture()[0]
            self.assertEqual(reconciled["state"], "UNCERTAIN")
            self.assertFalse(reconciled["releases_resources"])
            self.assertEqual(self.observe()["reason"], "reservation coverage mismatch")
            blocked = self.store.begin_fixture(job_id="next", ram_mib=1, vram_mib=0,
                                               gpu=False, sample=sample)
            self.assertEqual(blocked["decision"], "HOLD")
        self.assertNotEqual(windows_identity(owner.pid), owner)

    @unittest.skipUnless(os.name == "nt", "Windows LM Studio pin")
    def test_lmstudio_replayed_request_reaps_probe(self):
        from dataclasses import asdict
        from tools.ai_forge.governor_collectors import _json
        from tools.ai_forge.governor_lmstudio_native import launch_lmstudio
        self.require_lmstudio()
        with launch_lmstudio() as channel:
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            channel.exchange(gen, challenge, time.monotonic() + 5)
            job = channel.start_probe()
            duplicate = _json({
                "generation": gen, "challenge": challenge, "process": asdict(job.owner),
                "key": channel.pin.key.hex(),
                "bindings": [{"job_id": job.job_id, "worker": asdict(job.worker), "gpu": False}],
            })
            channel._send(duplicate)
            self.assertEqual(channel._child.wait(timeout=5), 1)
        deadline = time.monotonic() + 3
        while windows_identity(job.worker.pid) == job.worker:
            if time.monotonic() >= deadline:
                self.fail("disposable LM Studio worker survived channel exit")
            time.sleep(0.01)

    @unittest.skipUnless(os.name == "nt", "Windows LM Studio pin")
    def test_lmstudio_native_in_process_round_and_replay(self):
        from tools.ai_forge.governor_lmstudio_native import launch_lmstudio, observe_native
        from tools.ai_forge.governor_collectors import _decode
        self.require_lmstudio()
        with launch_lmstudio() as channel:
            owner = channel.peer()
            self.assertEqual(channel.pin.process, owner)
            gen, challenge = secrets.token_hex(16), secrets.token_hex(16)
            issued = time.time()
            frame = channel.exchange(gen, challenge, time.monotonic() + 5)
            self.assertEqual(_decode(frame, channel.pin, "lm-studio", gen, challenge, issued).jobs, ())
            with self.assertRaises(PermissionError):
                channel.exchange(gen, challenge, time.monotonic() + 5)
            with self.assertRaises(PermissionError):
                channel.exchange(secrets.token_hex(16), secrets.token_hex(16), time.monotonic() + 5)
            with self.assertRaises(ValueError):
                _decode(frame, channel.pin, "lm-studio", gen, "d" * 32, issued)
            fresh_challenge = secrets.token_hex(16)
            fresh = channel.exchange(gen, fresh_challenge, time.monotonic() + 5)
            self.assertEqual(
                _decode(fresh, channel.pin, "lm-studio", gen, fresh_challenge, issued).jobs, ())
            job = channel.start_probe()
            active_challenge = secrets.token_hex(16)
            active = channel.exchange(gen, active_challenge, time.monotonic() + 5)
            report = _decode(active, channel.pin, "lm-studio", gen, active_challenge, issued)
            self.assertEqual(report.jobs, (job,))
            channel.stop_probe()
        with self.assertRaises(PermissionError):
            channel.peer()
        self.assertNotEqual(windows_identity(owner.pid), owner)
        result = observe_native()
        self.assertEqual(result["source"], "lm-studio")
        self.assertEqual(result["decision"], "HOLD")
        for key in ("source_authenticated", "complete", "report_accepted"):
            self.assertIs(result[key], True)
        for key in ("inventory_verified", "authorizes_dispatch", "releases_resources"):
            self.assertIs(result[key], False)
        self.assertEqual(result["job_count"], 0)

    @unittest.skipUnless(os.name == "nt", "Windows LM Studio pin")
    def test_lmstudio_unattributed_binding_rejected(self):
        import base64
        from dataclasses import asdict
        import json
        from tools.ai_forge.governor_collectors import _decode, _json
        from tools.ai_forge.governor_lmstudio_native import launch_lmstudio
        from tools.ai_forge.governor_studio_native import _line
        self.require_lmstudio()
        with launch_lmstudio() as channel:
            generation, challenge = secrets.token_hex(16), secrets.token_hex(16)
            fake_worker = windows_identity(os.getpid())
            request = _json({
                "generation": generation, "challenge": challenge,
                "process": asdict(channel.pin.process), "key": channel.pin.key.hex(),
                "bindings": [{"job_id": "lmstudio-probe",
                              "worker": asdict(fake_worker), "gpu": False}],
            })
            issued = time.time()
            channel._send(request)
            frame = base64.b64decode(
                _line(channel._child.stdout, time.monotonic() + 5), validate=True)
            with self.assertRaises(ValueError):
                _decode(frame, channel.pin, "lm-studio", generation, challenge, issued)
            self.assertIs(json.loads(frame[32:].decode("ascii"))["complete"], False)


    def test_lmstudio_isolated_port_rejects_all_reserved_endpoints_before_http(self):
        from tools.ai_forge import governor_lmstudio_native as lms
        with patch.object(lms.http.client, "HTTPConnection") as connect:
            for port in (1234, 3000, 8080, 8081, 8795, 11434, 12349, 0, 65536, True):
                with self.subTest(port=port), self.assertRaises(ValueError):
                    lms._verify_empty_models(port)
            connect.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows LM Studio job tree")
    def test_lmstudio_owner_crash_reaps_only_contained_probe(self):
        from tools.ai_forge.governor_lmstudio_native import launch_lmstudio
        from tools.ai_forge.governor_windows_fixture import fixture_job_members
        self.require_lmstudio()
        with launch_lmstudio() as channel:
            generation = secrets.token_hex(16)
            channel.exchange(generation, secrets.token_hex(16), time.monotonic() + 5)
            job = channel.start_probe()
            self.assertEqual(set(fixture_job_members(channel._job_handle)), {job.owner, job.worker})
            # Kill only our disposable supervisor; the controller owns the job.
            channel._child.kill()
            channel._child.wait(timeout=3)
            with self.assertRaises(PermissionError):
                channel.exchange(generation, secrets.token_hex(16), time.monotonic() + 5)
        self.assertNotEqual(windows_identity(job.worker.pid), job.worker)
        self.assertNotEqual(windows_identity(job.owner.pid), job.owner)
        self.assertIsNotNone(windows_identity(os.getpid()))
