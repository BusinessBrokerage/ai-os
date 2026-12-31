"""Compile-only W3-B normal sampling candidates; execute only pure harnesses."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tools.ai_forge.tests import test_governor_windows_w3b_startup as startup


def nominated_direct_pseudo_calls(source):
    """Narrow lexical review candidates; not a C++ parser or alias analysis."""
    return tuple(re.findall(r"\b(process_birth|exact_role_process)\s*\(\s*GetCurrentProcess\s*\(\s*\)", source))


def compatible_record_headers(producer, consumer):
    """Necessary exact ordered header agreement, not full protocol validity."""
    return (type(producer) is tuple and type(consumer) is tuple
            and len(producer) == 3 and all(type(x) is str and x for x in producer)
            and len(set(producer)) == 3 and producer == consumer)


class W3BSemanticContractReviewTests(unittest.TestCase):
    def test_direct_pseudo_handle_nominations(self):
        for bad in ("process_birth(GetCurrentProcess(),pid)",
                    "exact_role_process( GetCurrentProcess ( ), high)"):
            self.assertEqual(len(nominated_direct_pseudo_calls(bad)), 1)
        self.assertEqual(nominated_direct_pseudo_calls(
            "handle self=open_self_process(); process_birth(self.h,pid); exact_role_process(self.h,high);"), ())
        self.assertEqual(nominated_direct_pseudo_calls("TerminateProcess(GetCurrentProcess(),47);"), ())
        # Alias / macros are intentionally not proven by this lexical check.
        self.assertEqual(nominated_direct_pseudo_calls("auto x=GetCurrentProcess(); process_birth(x,pid);"), ())

    def test_record_header_contract_mismatch_is_not_compatible(self):
        names = ("AIOS_INERT_STAGE_INTENT", "AIOS_INERT_STAGE_COMPLETE", "AIOS_INERT_LAUNCH_CONSUMED")
        v2 = tuple(x + "_V2" for x in names)
        lifetime = tuple(x + "_ACTOR_LIFETIME_V3" for x in names)
        self.assertTrue(compatible_record_headers(v2, v2))
        self.assertTrue(compatible_record_headers(lifetime, lifetime))
        for bad in (lifetime, v2[:-1], v2+(v2[0],), v2[::-1], (v2[0]+" ",)+v2[1:], [*v2], None):
            self.assertFalse(compatible_record_headers(v2, bad))
        self.assertFalse(compatible_record_headers(("", "", ""), ("", "", "")))


@unittest.skipUnless(os.name == "nt", "Windows MSVC x64 compiler required")
class W3BNormalSamplingNativeTests(unittest.TestCase):
    def test_w3a_retained_archive_observer_compile_only(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        # Dedicated observer image only; never load it or read ProgramData.
        with tempfile.TemporaryDirectory(prefix="aios-w3a-archive-compile-") as temp:
            observer = Path(temp) / "w3a-retained-archive.compile.exe"
            linkmap = Path(temp) / "w3a-retained-archive.map"
            linked = subprocess.run(
                [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                 "/guard:cf", "/Gy", "/DUNICODE", "/D_UNICODE",
                 str(fixtures / "windows_service_w3a_retained_archive_verify.cpp"), f"/Fe:{observer}",
                 "/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro",
                 "/OPT:REF", f"/MAP:{linkmap}"], cwd=temp, env=env, capture_output=True,
                text=True, timeout=45)
            self.assertEqual(linked.returncode, 0, linked.stdout + linked.stderr)
            self.assertTrue(observer.is_file())
            dumpbin = compiler.with_name("dumpbin.exe")
            if not dumpbin.is_file():
                self.skipTest("dumpbin unavailable; W3-A archive observer PE audit unobserved")
            audit = subprocess.run([str(dumpbin), "/headers", "/imports", "/loadconfig", str(observer)],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(audit.returncode, 0, audit.stderr)
            imports = {name.lower() for name in re.findall(r"^\s+([A-Za-z0-9._-]+\.dll)\s*$", audit.stdout, re.I | re.M)}
            self.assertEqual(imports, {"advapi32.dll", "bcrypt.dll", "kernel32.dll", "shell32.dll"})
            for expected in ("8664 machine (x64)", "PE32+", "Dynamic base", "NX compatible",
                             "Control Flow Guard", "0800 Dependent Load Flag", "CF instrumented",
                             "GetFileInformationByHandle", "GetSecurityInfo", "BCryptHashData", "SHGetFolderPathW"):
                self.assertIn(expected, audit.stdout)
            self.assertRegex(audit.stdout, r"0\s+\[\s*0\] RVA \[size\] of Delay Import Directory")
            self.assertRegex(audit.stdout, r"0\s+\[\s*0\] RVA \[size\] of COM Descriptor Directory")
            forbidden = (r"CreateProcess\w*|ShellExecute\w*|WinExec|OpenProcess|OpenProcessToken|"
                         r"CreateNamedPipe\w*|ConnectNamedPipe|ImpersonateNamedPipeClient|OpenSCManager\w*|"
                         r"OpenService\w*|CreateService\w*|StartService\w*|ControlService\w*|"
                         r"ChangeServiceConfig\w*|DeleteService|NetUser\w*|NetLocalGroup\w*|"
                         r"DeleteFile\w*|MoveFile\w*|RemoveDirectory\w*|CreateDirectory\w*|SetSecurityInfo|"
                         r"SetFileInformationByHandle|WriteProcessMemory|CreateRemoteThread\w*|WSA\w*|WinHttp\w*")
            self.assertIsNone(re.search(r"\b(?:" + forbidden + r")\b", audit.stdout, re.I))
            symbols = linkmap.read_text(encoding="utf-8", errors="strict")
            self.assertRegex(symbols, r"\bwmain\b")
            self.assertNotRegex(symbols, r"aios_legacy_control_compile_only|run_normal_sampling_parent|run_obs8_parent|run_obs8_high")

    def test_account_archive_json_pure(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-account-json-pure-") as temp:
            binary = Path(temp) / "account-json.pure.exe"
            built = subprocess.run(
                [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                 str(fixtures / "test_w3b_lifecycle_account_json.cpp"), f"/Fe:{binary}"],
                cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # Pure in-memory parser vectors only: no files, services, accounts or authority.
            result = subprocess.run([str(binary)], cwd=temp, capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("account JSON pure: 1 positive", result.stdout)

    def test_stage_receipts_pure(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-stage-receipts-pure-") as temp:
            binary = Path(temp) / "stage-receipts.pure.exe"
            built = subprocess.run(
                [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                 str(fixtures / "test_w3b_lifecycle_stage_receipts.cpp"), f"/Fe:{binary}"],
                cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            # In-memory receipt vectors only; no protected reads or native lifecycle actions.
            result = subprocess.run([str(binary)], cwd=temp, capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("stage receipts pure: 1 positive, 69 negatives", result.stdout)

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

    def test_scoped_observation_compile_and_link_only(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        sources = fixtures / "scoped_observation"
        groups = {
            "closed": ["controller", "closed_host"],
            "review": ["approved_controller", "unprovisioned"],
            "observer": ["test_parent", "issuer"],
            "actor": ["actor"],
        }
        units = [name for group in groups.values() for name in group]
        units.extend(["test_order", "test_exit", "test_issuer"])
        with tempfile.TemporaryDirectory(prefix="aios-scope-build-") as temp:
            def build(*args):
                result = subprocess.run([str(compiler), "/nologo", *args], cwd=temp, env=env,
                                        capture_output=True, text=True, timeout=100)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            build("/std:c++17", "/W4", "/WX", "/EHsc", "/MT", "/guard:cf", f"/I{fixtures}",
                  "/c", *(str(sources / (name + ".cpp")) for name in units))
            for target, group in groups.items():
                build(*(name + ".obj" for name in group), f"/Fe:{target}.exe",
                      "/link", "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/OPT:NOREF",
                      "/GUARD:CF", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT")
                self.assertTrue((Path(temp) / (target + ".exe")).is_file())

    def test_inert_egress_shape_and_native_compile_only(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-egress-inert-compile-") as temp:
            common = [str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                      "/DUNICODE", "/D_UNICODE"]
            for name in ("test_windows_egress_inert_entry_compile.cpp", "windows_egress_inert_candidate.cpp"):
                obj = Path(temp) / (name + ".obj")
                built = subprocess.run([*common, "/c", str(fixtures / name), f"/Fo{obj}"],
                                       cwd=temp, env=env, capture_output=True, text=True, timeout=45)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                self.assertTrue(obj.is_file())
            self.assertFalse(any(Path(temp).glob("*.exe")))
            # Link and inspect the actual dedicated image without loading or
            # executing it. Pure harness below remains the only executable run.
            candidate = Path(temp) / "egress-inert.compile.exe"
            linkmap = Path(temp) / "egress-inert.map"
            linked = subprocess.run([*common, "/guard:cf", "/Gy",
                                     str(fixtures / "windows_egress_inert_candidate.cpp"), f"/Fe:{candidate}",
                                     "/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro",
                                     "/OPT:REF", f"/MAP:{linkmap}"], cwd=temp, env=env,
                                    capture_output=True, text=True, timeout=45)
            self.assertEqual(linked.returncode, 0, linked.stdout + linked.stderr)
            self.assertTrue(candidate.is_file())
            self._audit_parent_imports(compiler, env, temp, candidate, allow_create_process=False)
            symbols = linkmap.read_text(encoding="utf-8", errors="strict")
            self.assertRegex(symbols, r"\bwmain\b")
            self.assertNotRegex(symbols, r"aios_legacy_control_compile_only|run_normal_sampling_parent|run_obs8_parent|run_obs8_high")
            # Independent artifact observer is a distinct image built from
            # artifact primitives only. Never invoke its wmain or load its PE.
            observer = Path(temp) / "egress-artifacts.compile.exe"
            observer_map = Path(temp) / "egress-artifacts.map"
            linked = subprocess.run([*common, "/guard:cf", "/Gy",
                                     str(fixtures / "windows_egress_inert_artifact_verify.cpp"),
                                     f"/Fe:{observer}", "/link", "/DEPENDENTLOADFLAG:0x800",
                                     "/DYNAMICBASE", "/NXCOMPAT", "/Brepro", "/OPT:REF", f"/MAP:{observer_map}"],
                                    cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(linked.returncode, 0, linked.stdout + linked.stderr)
            self.assertTrue(observer.is_file())
            dumpbin = compiler.with_name("dumpbin.exe")
            if not dumpbin.is_file():
                self.skipTest("dumpbin unavailable; inert artifact PE audit unobserved")
            audit = subprocess.run([str(dumpbin), "/headers", "/imports", "/loadconfig", str(observer)],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(audit.returncode, 0, audit.stderr)
            imports = {name.lower() for name in re.findall(r"^\s+([A-Za-z0-9._-]+\.dll)\s*$", audit.stdout, re.I | re.M)}
            self.assertEqual(imports, {"advapi32.dll", "bcrypt.dll", "kernel32.dll"})
            for expected in ("8664 machine (x64)", "PE32+", "Dynamic base", "NX compatible",
                             "Control Flow Guard", "0800 Dependent Load Flag", "CF instrumented",
                             "GetFileInformationByHandle", "GetSecurityInfo", "BCryptHashData"):
                self.assertIn(expected, audit.stdout)
            self.assertRegex(audit.stdout, r"0\s+\[\s*0\] RVA \[size\] of Delay Import Directory")
            self.assertRegex(audit.stdout, r"0\s+\[\s*0\] RVA \[size\] of COM Descriptor Directory")
            # Direct-import check; runtime/CRT self-management is not peer
            # process access, and imports alone cannot prove all behavior.
            forbidden = (r"CreateProcess\w*|ShellExecute\w*|WinExec|OpenProcess|OpenProcessToken|"
                         r"QueryFullProcessImageName\w*|GetNamedPipe\w*|CreateNamedPipe\w*|ConnectNamedPipe|"
                         r"ImpersonateNamedPipeClient|OpenSCManager\w*|OpenService\w*|CreateService\w*|"
                         r"StartService\w*|ControlService\w*|ChangeServiceConfig\w*|DeleteService|"
                         r"NetUser\w*|NetLocalGroup\w*|VirtualAllocEx\w*|VirtualProtectEx\w*|"
                         r"WriteProcessMemory|CreateRemoteThread\w*|ResumeThread|WSA\w*|"
                         r"socket|connect|send|recv|WinHttp\w*|InternetOpen\w*|HttpSendRequest\w*")
            self.assertIsNone(re.search(r"\b(?:" + forbidden + r")\b", audit.stdout, re.I),
                              "unexpected artifact-observer direct import")
            observer_symbols = observer_map.read_text(encoding="utf-8", errors="strict")
            self.assertRegex(observer_symbols, r"\bwmain\b")
            self.assertNotRegex(observer_symbols, r"aios_legacy_control_compile_only|run_normal_sampling_parent|"
                                r"run_obs8_parent|run_obs8_high|run_parent@inert_egress_native|run_high@inert_egress_native|"
                                r"exchange@Endpoint@inert_egress_native")
            pure = Path(temp) / "egress-shape.pure.exe"
            built = subprocess.run([*common, str(fixtures / "test_windows_egress_inert_contract.cpp"),
                                    f"/Fe:{pure}"], cwd=temp, env=env,
                                   capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            checked = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_obs8_native_transport_compile_only(self):
        compiler, env = startup.W3BStartupTests._compiler_environment(self)
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        with tempfile.TemporaryDirectory(prefix="aios-w3b-obs8-compile-") as temp:
            unit = Path(temp) / "obs8.compile.cpp"
            unit.write_text('#include "test_w3b_obs8_native_transport_compile.cpp"\n'
                            '#include "windows_service_w3b_obs8_high_controller.hpp"\n'
                            '#include "windows_service_w3b_lifecycle_high_observer.hpp"\n'
                            'int compile_obs8_high(const obs8_native::Pins& pins,const startup_native::obs8_bundle& bundle){'
                            'obs8_native::HighControllerObservation high(pins,bundle);return high.run();}\n', encoding="ascii")
            target = Path(temp) / "obs8.compile.obj"
            built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                    "/DUNICODE", "/D_UNICODE", f"/I{fixtures}", "/c", str(unit), f"/Fo{target}"],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            self.assertTrue(target.is_file())
            # The transport unit above is object-only; no native transport evidence.
            self.assertFalse(any(Path(temp).glob("*.exe")))
            # Dedicated OBS8 candidate and optional lower-bound timing helper:
            # compile only; neither native Main is invoked here.
            for name in ("windows_service_w3b_obs8_native_candidate.cpp", "test_w3b_obs8_ordinary_ram_timing.cpp",
                         "windows_service_w3b_obs8_artifact_verify.cpp", "test_w3b_lifecycle_child_startup_compile.cpp"):
                obj = Path(temp) / (name + ".obj")
                built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                        "/DUNICODE", "/D_UNICODE", "/c", str(fixtures / name), f"/Fo{obj}"],
                                       cwd=temp, env=env, capture_output=True, text=True, timeout=45)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                self.assertTrue(obj.is_file())
            # Link the actual dedicated entry with native loader hardening;
            # static PE checks are not runtime evidence. Never execute it.
            candidate = Path(temp) / "obs8-native.compile.exe"
            linkmap = Path(temp) / "obs8-native.map"
            built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                    "/guard:cf", "/Gy", "/DUNICODE", "/D_UNICODE",
                                    str(fixtures / "windows_service_w3b_obs8_native_candidate.cpp"), f"/Fe:{candidate}",
                                    "/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro", "/OPT:REF", f"/MAP:{linkmap}"],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            self.assertTrue(candidate.is_file())
            self._audit_parent_imports(compiler, env, temp, candidate)
            symbols = linkmap.read_text(encoding="utf-8", errors="strict")
            self.assertRegex(symbols, r"\bwmain\b")
            self.assertNotRegex(symbols, r"aios_legacy_control_compile_only|run_normal_sampling_parent")
            # Link the separate artifact readback observer; no process launch.
            verifier = Path(temp) / "obs8-artifacts.compile.exe"
            built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX", "/EHsc", "/MT",
                                    "/guard:cf", "/Gy", "/DUNICODE", "/D_UNICODE",
                                    str(fixtures / "windows_service_w3b_obs8_artifact_verify.cpp"), f"/Fe:{verifier}",
                                    "/link", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT", "/Brepro", "/OPT:REF"],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            dumpbin = compiler.with_name("dumpbin.exe")
            audit = subprocess.run([str(dumpbin), "/headers", "/imports", "/loadconfig", str(verifier)],
                                   cwd=temp, env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(audit.returncode, 0, audit.stderr)
            for expected in ("8664 machine (x64)", "PE32+", "Dynamic base", "NX compatible",
                             "Control Flow Guard", "0800 Dependent Load Flag"):
                self.assertIn(expected, audit.stdout)
            self.assertNotRegex(audit.stdout, r"\b(CreateProcessW|ShellExecuteExW|CreateNamedPipeW|ConnectNamedPipe|OpenSCManagerW|NetUserAdd)\b")
            # Explicit pure main, no native API reached.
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
            self._audit_parent_imports(compiler, env, temp, native)

    def _audit_parent_imports(self, compiler, env, temp, native, *, allow_create_process=True):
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
                         "ShellExecuteExW"):
            self.assertIn(expected, output)
        if allow_create_process:
            self.assertIn("CreateProcessW", output)
        else:
            self.assertNotIn("CreateProcessW", output)
            # Impersonation-revert failure must retain the exact existing
            # SELF-only fail-safe; a PE import cannot prove its target.
            self.assertIn("TerminateProcess", output)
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
            # The pinned inert artifact is compile-only and never called by OBS8.
            inert = Path(temp) / "obs8-fixture.compile.exe"
            compiled = subprocess.run([*common, "/main:FixtureW3BObs8Inert", f"/out:{inert}",
                                       str(fixtures / "windows_service_w3b_obs8_inert_fixture.cs")],
                                      cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            self.assertTrue(inert.is_file())
            # Independent read-only observer: compile actual Main, run only pure Main.
            census = fixtures / "windows_service_w3b_obs8_absence_census.cs"
            self.assertNotIn(".IsInRole(", census.read_text(encoding="utf-8"))
            census_exe = Path(temp) / "obs8-census.compile.exe"
            census_pure = Path(temp) / "obs8-census.pure.exe"
            for main, output, inputs in (
                ("Obs8AbsenceCensus", census_exe, [census, fixtures / "windows_service_token_groups.cs"]),
                ("Obs8AbsencePure", census_pure, [census, fixtures / "windows_service_token_groups.cs",
                                                fixtures / "test_w3b_obs8_absence_census_pure.cs"]),
            ):
                built = subprocess.run([*common, f"/main:{main}", f"/out:{output}", *(str(x) for x in inputs)],
                                       cwd=temp, capture_output=True, text=True, timeout=30)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                self.assertTrue(output.is_file())
            checked = subprocess.run([str(census_pure)], cwd=temp, capture_output=True, text=True, timeout=5)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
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
                                "windows_service_w3b_lifecycle_mirror.cs",
                                "windows_service_w3b_obs8_actor_entry_draft.cs",
                            ))
                            candidate = Path(temp) / "obs8-actor.compile.exe"
                            production = [str(fixtures / name) for name in names if name not in (
                                "windows_service_normal_sampling_actor_ipc_draft.cs",
                                "windows_service_normal_sampling_entry_draft.cs",
                                "windows_service_elevated_telemetry.cs",
                                "windows_service_host_watchdog.cs",
                            )]
                            built = subprocess.run([*common, "/main:FixtureW3BObs8ActorEntryDraft", f"/out:{candidate}", *production, *extra[1:]],
                                                   cwd=temp, capture_output=True, text=True, timeout=30)
                            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                            self.assertTrue(candidate.is_file())
                            # Separate purpose-specific actor entry, compile only.
                            lifecycle_candidate = Path(temp) / "lifecycle-actor.compile.exe"
                            built = subprocess.run([*common, "/main:FixtureW3BLifecycleActorEntryDraft", f"/out:{lifecycle_candidate}", *production, *extra[1:]],
                                                   cwd=temp, capture_output=True, text=True, timeout=30)
                            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                            self.assertTrue(lifecycle_candidate.is_file())
                    built = subprocess.run([*common, f"/main:{main}", f"/out:{pure}", str(source), *sources, *extra],
                                           cwd=temp, capture_output=True, text=True, timeout=30)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                    checked = subprocess.run([str(pure)], cwd=temp, capture_output=True, text=True, timeout=5)
                    self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)


if __name__ == "__main__":
    unittest.main()
