"""Compile-only W3-B normal sampling candidates; execute only pure harnesses."""
import json
import os
from pathlib import Path
import re
import shutil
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

    def test_scoped_observation_pure_cpp_contracts(self):
        compiler = shutil.which("g++") or shutil.which("clang++")
        if not compiler:
            self.skipTest("host C++17 compiler unavailable")
        sources = Path(__file__).resolve().parents[1] / "fixtures" / "scoped_observation"
        with tempfile.TemporaryDirectory(prefix="aios-scope-pure-") as temp:
            for stem in ("test_issuer", "test_order"):
                with self.subTest(compile_only=stem):
                    obj = Path(temp) / (stem + ".o")
                    built = subprocess.run(
                        [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-c", str(sources / (stem + ".cpp")), "-o", str(obj)],
                        cwd=temp, capture_output=True, text=True, timeout=60)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            for stem, marker in (("test_enrollment", "enrollment pure tests: PASS"),
                                 ("test_deployment", "deployment pure tests: PASS")):
                with self.subTest(test=stem):
                    exe = Path(temp) / stem
                    built = subprocess.run(
                        [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O1",
                         str(sources / (stem + ".cpp")), "-o", str(exe)],
                        cwd=temp, capture_output=True, text=True, timeout=60)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                    ran = subprocess.run([str(exe)], cwd=temp, capture_output=True, text=True, timeout=15)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn(marker, ran.stdout)

    def test_scoped_observation_review_guards(self):
        sources = Path(__file__).resolve().parents[1] / "fixtures" / "scoped_observation"
        for path in sorted(sources.iterdir()):
            if not path.is_file():
                continue
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path.name}")
            self.assertNotIn(b"\r", raw, f"CR in {path.name}")

        issuer = (sources / "issuer.cpp").read_text(encoding="utf-8")
        cd_pos = issuer.find("returned_client_data_valid")
        sig_pos = issuer.find("verify_es256_digest")
        hash_pos = issuer.find("crypto.hash(verified_client_data")
        self.assertGreater(cd_pos, 0)
        self.assertGreater(hash_pos, cd_pos)
        self.assertGreater(sig_pos, hash_pos)

        enrollment = (sources / "enrollment.cpp").read_text(encoding="utf-8")
        self.assertIn("returned_client_data_valid", enrollment)
        self.assertIn("WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM", enrollment)
        self.assertIn("WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED", enrollment)
        self.assertIn("WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT", enrollment)
        self.assertIn("WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256", enrollment)

        approved = (sources / "approved_host.hpp").read_text(encoding="utf-8")
        self.assertNotIn("verify_scope_census(*this,true", approved)
        self.assertNotIn("verify_scope_census(*this, true", approved)
        self.assertIn("lease_phase_valid", approved)

        exit_obs = (sources / "controller_exit_observer.hpp").read_text(encoding="utf-8")
        self.assertNotIn("verify_scope_census(scope_,false", exit_obs)
        self.assertIn("expects_controller_live(ObservationPhase::after_controller_exit)", exit_obs)

        stage = (sources / "stage_scoped_observation.ps1").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(?:Start-Process|&\s+['\"]?[^\n]*)(?:observer\.exe|aios-scope-inert-controller\.exe|actor\.exe)", stage, re.I))
        self.assertNotIn("Test-Pending", stage)
        self.assertIn("STAGED_NOT_LAUNCHED", stage)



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
            "review_unprovisioned": ["approved_controller", "unprovisioned"],
            "review_provisioned": ["approved_controller", "provisioned_deployment"],
            "observer_stub": ["test_parent", "issuer"],
            "observer_host": ["observer_host", "issuer", "enrollment", "provisioned_enrollment"],
            "enroll": ["enroll_main", "enrollment"],
            "actor": ["actor"],
            "inert_child": ["inert_child"],
        }
        units = sorted({name for group in groups.values() for name in group} - {"provisioned_deployment"})
        units.extend(["test_order", "test_exit", "test_issuer"])
        pure_units = [("test_enrollment", "enrollment pure tests: PASS"),
                      ("test_deployment", "deployment pure tests: PASS")]
        with tempfile.TemporaryDirectory(prefix="aios-scope-build-") as temp:
            def build(*args):
                result = subprocess.run([str(compiler), "/nologo", *args], cwd=temp, env=env,
                                        capture_output=True, text=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            common = ["/std:c++17", "/W4", "/WX", "/EHsc", "/MT", "/guard:cf",
                      "/DUNICODE", "/D_UNICODE", f"/I{fixtures}"]
            build(*common, "/c", *(str(sources / (name + ".cpp")) for name in units))
            # Compile provisioned_deployment.cpp with synthetic valid reviewed pins (never executed).
            build(*common,
                  "/DAIOS_REVIEWED_RUN=0123456789abcdef0123456789abcdef",
                  "/DAIOS_REVIEWED_OWNER=S-1-5-21-1000-2000-3000-1001",
                  "/DAIOS_REVIEWED_CHILD=" + ("1" * 64),
                  "/DAIOS_REVIEWED_CLOSURE=" + ("2" * 64),
                  "/DAIOS_REVIEWED_ACTOR=" + ("3" * 64),
                  "/DAIOS_REVIEWED_OBSERVER=" + ("4" * 64),
                  "/c", str(sources / "provisioned_deployment.cpp"))
            for target, group in groups.items():
                build(*(name + ".obj" for name in group), f"/Fe:{target}.exe",
                      "/link", "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/OPT:NOREF",
                      "/GUARD:CF", "/DEPENDENTLOADFLAG:0x800", "/DYNAMICBASE", "/NXCOMPAT")
                self.assertTrue((Path(temp) / (target + ".exe")).is_file())

            # Execute ONLY pure in-memory contract test executables.
            for stem, marker in pure_units:
                exe = Path(temp) / (stem + ".pure.exe")
                build(*common, str(sources / (stem + ".cpp")), f"/Fe:{exe}")
                ran = subprocess.run([str(exe)], cwd=temp, capture_output=True, text=True, timeout=15)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn(marker, ran.stdout)

        # Read-only PowerShell AST syntax check on stage_scoped_observation.ps1.
        ps = shutil.which("powershell.exe") or shutil.which("powershell")
        self.assertIsNotNone(ps, "powershell unavailable for AST syntax check")
        script = str(sources / "stage_scoped_observation.ps1").replace("'", "''")
        ast_cmd = (
            "$tokens=$null; $errors=$null; "
            f"$null=[System.Management.Automation.Language.Parser]::ParseFile('{script}',[ref]$tokens,[ref]$errors); "
            "if($errors.Count){ $errors | ForEach-Object { Write-Error $_ }; exit 1 }"
        )
        parsed = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", ast_cmd],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(parsed.returncode, 0, parsed.stdout + parsed.stderr)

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
