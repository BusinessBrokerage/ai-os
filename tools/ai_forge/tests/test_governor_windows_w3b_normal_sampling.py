"""Compile-only W3-B normal sampling candidates; execute only pure harnesses."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tools.ai_forge.tests import test_governor_windows_w3b_startup as startup


@unittest.skipUnless(os.name == "nt", "Windows MSVC x64 compiler required")
class W3BNormalSamplingNativeTests(unittest.TestCase):
    def test_native_self_handle_read_only(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        parent = (fixtures / "windows_service_w3b_native_sampling_parent.hpp").read_text(encoding="utf-8")
        self.assertNotRegex(parent, r"(?:process_birth|exact_role_process)\(GetCurrentProcess\(")
        with tempfile.TemporaryDirectory(prefix="aios-w3b-self-handle-") as temp:
            binary = Path(temp) / "self-handle.read-only.exe"
            built = subprocess.run(
                [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc",
                 "/MT", "/guard:cf", "/DUNICODE", "/D_UNICODE",
                 str(fixtures / "test_w3b_native_self_handle.cpp"), f"/Fe:{binary}",
                 "/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro"],
                cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Entry executes only self-query/synchronize, not the canary.
            result = subprocess.run([str(binary)], cwd=temp, capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_native_disposable_first_pipe_flags_and_acl(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-pipe-unit-") as temp:
            binary = Path(temp) / "sampling-pipe.unit.exe"
            built = subprocess.run(
                [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc",
                 "/MT", "/guard:cf", "/DUNICODE", "/D_UNICODE",
                 str(fixtures / "test_w3b_native_sampling_pipe.cpp"), f"/Fe:{binary}",
                 "/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro"],
                cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Unit only: random local pipe, no peer, no UAC, immediate close.
            result = subprocess.run([str(binary)], cwd=temp, capture_output=True,
                                    text=True, timeout=5)
            if result.returncode == 77:
                self.skipTest("filtered-medium token unavailable; no native role evidence")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_obs8_native_transport_compile_only(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-obs8-compile-") as temp:
            unit = Path(temp) / "obs8.compile.cpp"
            unit.write_text('#include "test_w3b_obs8_native_transport_compile.cpp"\n'
                            '#include "windows_service_w3b_obs8_high_controller.hpp"\n'
                            'int compile_obs8_high(const obs8_native::Pins& pins,const startup_native::obs8_bundle& bundle){'
                            'obs8_native::HighControllerObservation high(pins,bundle);return high.run();}\n', encoding="ascii")
            target = Path(temp) / "obs8.compile.obj"
            built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                    "/DUNICODE", "/D_UNICODE", f"/I{fixtures}", "/c", str(unit), f"/Fo{target}"],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            self.assertTrue(target.is_file())
            # No executable is linked or run; no native transport evidence.
            self.assertFalse(any(Path(temp).glob("*.exe")))
            # Dedicated OBS8 candidate and optional lower-bound timing helper:
            # compile only; neither native Main is invoked here.
            for name in ("windows_service_w3b_obs8_native_candidate.cpp", "test_w3b_obs8_ordinary_ram_timing.cpp"):
                obj = Path(temp) / (name + ".obj")
                built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                        "/DUNICODE", "/D_UNICODE", "/c", str(fixtures / name), f"/Fo{obj}"],
                                       cwd=temp, env=env, capture_output=True, text=True, timeout=45)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                self.assertTrue(obj.is_file())
            # Explicit pure main, legacy wmain renamed, no native API reached.
            for name in ("test_w3b_obs8_high_pure.cpp", "test_w3b_obs8_entry_pure.cpp"):
                pure = Path(temp) / (name + ".pure.exe")
                built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                        "/DUNICODE", "/D_UNICODE", str(fixtures / name), f"/Fe:{pure}"],
                                       cwd=temp, env=env, capture_output=True, text=True, timeout=45)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                checked = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
                self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr + f" pure exit={checked.returncode}")

    def test_native_parent_compile_imports_and_pure_protocol(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-normal-parent-pure-") as temp:
            native = Path(temp) / "normal-sampling-parent.compile.exe"
            pure = Path(temp) / "normal-sampling-protocol.pure.exe"
            common = [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc",
                      "/MT", "/guard:cf", "/DUNICODE", "/D_UNICODE"]
            link = ["/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro"]
            for source, output in (("windows_service_w3b_native_sampling_parent_candidate.cpp", native),
                                   ("test_w3b_normal_sampling_protocol.cpp", pure)):
                self.assertTrue((fixtures / source).is_file(), source)
                built = subprocess.run([*common, str(fixtures / source), f"/Fe:{output}", *link],
                                       cwd=temp, env=env, capture_output=True, text=True, timeout=45)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                self.assertTrue(output.is_file())
            # Never run native parent (contains bounded process/UAC controls).
            checked = subprocess.run([str(pure)], cwd=temp, capture_output=True,
                                     text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
            dumpbin = compiler.with_name("dumpbin.exe")
            if not dumpbin.is_file():
                self.skipTest("dumpbin unavailable; direct native import audit not observed")
            audit = subprocess.run([str(dumpbin), "/headers", "/imports", "/loadconfig", str(native)],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(audit.returncode, 0, audit.stderr)
            output = audit.stdout
            imports = {name.lower() for name in re.findall(r"^\s+([A-Za-z0-9._-]+\.dll)\s*$", output, re.I | re.M)}
            self.assertEqual(imports, {"advapi32.dll", "bcrypt.dll", "kernel32.dll", "shell32.dll"})
            for expected in ("8664 machine (x64)", "PE32+", "Dynamic base", "NX compatible",
                             "Control Flow Guard", "0800 Dependent Load Flag", "CF instrumented",
                             "BCryptGenRandom", "CreateNamedPipeW", "ConnectNamedPipe",
                             "CreateProcessW", "ShellExecuteExW"):
                self.assertIn(expected, output)
            self.assertRegex(output, r"0\s+\[\s*0\] RVA \[size\] of Delay Import Directory")
            self.assertRegex(output, r"0\s+\[\s*0\] RVA \[size\] of COM Descriptor Directory")
            # Direct-import audit only; not proof of behavior or absence of all
            # dynamic resolution. Parent's two fixed launch APIs are intentional.
            forbidden = (r"nvml\w*|_CorExeMain|_CorDllMain|CLRCreateInstance|CorBindToRuntime\w*|"
                         r"OpenSCManager\w*|OpenService\w*|CreateService\w*|StartService\w*|"
                         r"ChangeServiceConfig\w*|ControlService\w*|DeleteService|"
                         r"NetUser\w*|NetLocalGroup\w*|CreateProcessAsUser\w*|CreateProcessWithLogon\w*|"
                         r"CreateProcessWithToken\w*|VirtualAllocEx\w*|VirtualProtectEx\w*|"
                         r"WriteProcessMemory|CreateRemoteThread\w*|NtCreateThreadEx|QueueUserAPC\w*|"
                         r"SetThreadContext|ResumeThread|SetWindowsHookEx\w*")
            self.assertIsNone(re.search(r"\b(?:" + forbidden + r")\b", output, re.I),
                              "unexpected direct privileged/injection/telemetry import")


@unittest.skipUnless(os.name == "nt", "Windows Framework x64 compiler required")
class W3BNormalSamplingActorTests(unittest.TestCase):
    def test_normal_actor_compile_and_three_pure_harnesses(self):
        compiler = (Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" /
                    "v4.0.30319" / "csc.exe")
        if not compiler.is_file():
            self.skipTest("Windows Framework x64 compiler unavailable")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        names = (
            "windows_service_normal_sampling_actor_draft.cs",
            "windows_service_normal_sampling_actor_ipc_draft.cs",
            "windows_service_normal_sampling_entry_draft.cs",
            "windows_service_normal_sampling_live_draft.cs",
            "windows_service_normal_sampling_watchdog_draft.cs",
            "windows_service_w3b_manifest_v2.cs",
            "windows_service_w3b_native_parent_consent.cs",
            "windows_service_elevated_telemetry.cs",
            "windows_service_token_groups.cs",
            "windows_service_host_guard.cs",
            "windows_service_host_watchdog.cs",
        )
        sources = [str(fixtures / name) for name in names]
        for source in sources:
            self.assertTrue(Path(source).is_file(), source)
        with tempfile.TemporaryDirectory(prefix="aios-w3b-normal-actor-pure-") as temp:
            common = [str(compiler), "/nologo", "/target:exe", "/platform:x64", "/warnaserror+"]
            candidate = Path(temp) / "normal-sampling-actor.compile.exe"
            built = subprocess.run([*common, "/main:NormalSamplingActorEntryDraft",
                                    f"/out:{candidate}", *sources], cwd=temp,
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            self.assertTrue(candidate.is_file())
            # The normal actor candidate must NEVER execute here. Harnesses
            # select explicit pure Main types and exercise only static parsers,
            # synthetic snapshots/results and invalid input before native APIs.
            for filename, main in (("test_normal_sampling_actor_ipc_pure.cs", "NormalSamplingActorIpcPure"),
                                   ("test_normal_sampling_entry_pure.cs", "NormalSamplingEntryPure"),
                                   ("test_normal_sampling_live_pure.cs", "NormalSamplingLivePure"),
                                   ("test_w3b_obs8_actor_ipc_pure.cs", "W3BObs8ActorIpcPure")):
                with self.subTest(main=main):
                    source = fixtures / filename
                    self.assertTrue(source.is_file(), filename)
                    pure = Path(temp) / (main + ".pure.exe")
                    extra = []
                    if main in ("NormalSamplingLivePure", "W3BObs8ActorIpcPure"):
                        # The actor-side stage draft is only in the pure harness;
                        # the proven normal canary candidate is unchanged.
                        vectors = json.loads((fixtures / "windows_service_w3b_stage_frame_vectors.json").read_text(encoding="utf-8"))
                        generated = Path(temp) / "StageActorVectors.cs"
                        generated.write_text("internal static class StageActorVectors {internal static readonly string[] Frames=new[]{" +
                                             ",".join(json.dumps(row["frame"], ensure_ascii=True) for row in vectors["valid_ordered_frames"]) + "};}", encoding="utf-8")
                        extra = [str(generated), *(str(fixtures / name) for name in (
                            "windows_service_w3b_stage_actor_receipt_draft.cs",
                            "windows_service_w3b_stage_frame_codec.cs",
                            "windows_service_w3b_stage_observation_gate.cs",
                        ))]
                        if main == "W3BObs8ActorIpcPure":
                            extra.extend(str(fixtures / name) for name in (
                                "windows_service_w3b_obs8_actor_ipc_draft.cs",
                                "windows_service_w3b_obs8_actor_setup_ipc_draft.cs",
                                "windows_service_w3b_obs8_actor_entry_draft.cs",
                            ))
                            candidate = Path(temp) / "obs8-actor.compile.exe"
                            built = subprocess.run([*common, "/main:FixtureW3BObs8ActorEntryDraft", f"/out:{candidate}", *sources, *extra],
                                                   cwd=temp, capture_output=True, text=True, timeout=30)
                            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                            self.assertTrue(candidate.is_file())
                    built = subprocess.run([*common, f"/main:{main}", f"/out:{pure}", str(source), *sources, *extra],
                                           cwd=temp, capture_output=True, text=True, timeout=30)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                    checked = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
                    self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)


if __name__ == "__main__":
    unittest.main()
