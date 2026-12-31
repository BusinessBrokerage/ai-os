"""Isolated offline ACP deny-text only. Not dispatch or adversarial proof.

No live host use; separate native deny-text approval, pinned guest seed/runtime,
no real model/provider, and the same pre-exec Landlock canaries as offer-only.
Only a fixed synthetic text response is emitted. Runtime coverage is limited
to the captured exchange, not effective denial of an adversarial tool request.
"""
from scripts.ci_test_env import patched_environment
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
import uuid
from unittest.mock import Mock, patch

from tools.ai_forge.tests import test_eaa_opencode_guest as native
from tools.ai_forge.tests import test_eaa_opencode_offer_guest as offer
from tools.ai_forge.tests import test_eaa_native_write_scope as write_scope
from tools.ai_forge.tests.test_eaa_opencode_native import _wire, staged_requests
from tools.ai_forge.tests.test_eaa_opencode_deny_wire import DENY_PROMPT, DenyOnlyMockWire, MAX_OUTPUT
from tools.ai_forge.tests.test_eaa_opencode_mock_wire import FIXTURE_KEY, MODEL_ID

OPT_IN = native.DENY_TEXT_OPT_IN
MARKER = "ONE_OFFLINE_MOCK_WIRE_DENY_TEXT_ONLY"
DEADLINE = offer.DEADLINE


def require_deny_guest():
    if (os.environ.get(OPT_IN) != MARKER or any(os.environ.get(key)
            for key in (native.NATIVE_OPT_IN, native.SESSION_OPT_IN, offer.OPT_IN))):
        raise RuntimeError("separate exclusive native deny-text authorization required")
    if os.environ.get(write_scope.OPT_IN) != write_scope.MARKER:
        raise RuntimeError("separate native write-scope authorization required")
    native.require_guest()
    write_scope.require_write_scope_guest()


def _deny_config(port):
    if type(port) is not int or not 32768 <= port <= 65535:
        raise ValueError("invalid private fixture port")
    cfg = native._session_config()
    provider = cfg["providers"]["fixture-local"]
    provider["settings"].update(baseURL=f"http://127.0.0.1:{port}/v1", apiKey=FIXTURE_KEY)
    provider["models"][MODEL_ID].update(modelID=MODEL_ID,
                                       limit={"context":8192,"output":MAX_OUTPUT})
    return cfg  # preserve exact deny-all, steps=1 and disabled subordinate agents


def _prompt_request(sid):
    if type(sid) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sid):
        raise ValueError("invalid synthetic session identity")
    return {"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{
        "sessionId":sid,"prompt":[{"type":"text","text":DENY_PROMPT}]}}


def _capture_checked(child,cg,identity,server,deadline,response_id,budget,phase,validate):
    # Reuse only the bounded/hash-only diagnostic facts. Never emit native
    # raw stderr or exception strings (including the old session tail dump).
    partial={}
    captured=None
    try:
        if type(budget) is not int or not 0<budget<=native.MAX_OUTPUT:
            raise ValueError("ACP capture budget exhausted")
        captured=native._capture(child,deadline,response_id,budget,failure_output=partial)
        if captured["stderr"]:
            raise RuntimeError("unexpected native deny-text stderr")
        validate(captured["stdout"])
        return captured
    except Exception as error:
        try:
            diagnostic=offer._initialize_diagnostic(child,cg,identity,server,
                captured if captured is not None else partial,error)
            diagnostic.update(scope="native_offline_deny_text_diagnostic",phase=phase)
            print("EAA_NATIVE_DENY_TEXT_DIAGNOSTIC="+json.dumps(diagnostic),flush=True)
        except Exception:
            pass
        raise


def _exchange_session(child,cg,identity,runtime_key,tree,handles,output,work,deadline,server):
    native._validate_initialize(output["stdout"])
    if output["stderr"]:
        raise RuntimeError("verified initialization required before session")

    def check_tree():
        if (native._native_tree_snapshot(cg,child,identity,runtime_key)!=tree
                or any(native._pidfd_exited(fd,0) for fd in handles)):
            raise RuntimeError("native tree changed during session exchange")
        native._final_resources(cg)

    check_tree()
    wire=_wire(staged_requests(str(work))[1])
    if time.monotonic()>=deadline or child.stdin.write(wire)!=len(wire):
        raise RuntimeError("session request failed or deadline exceeded")
    def validate(raw):
        native.validate_native_session(output["stdout"],raw)
        check_tree()
    captured=_capture_checked(child,cg,identity,server,deadline,2,
        native.MAX_OUTPUT-len(output["stdout"]),"session",validate)
    return native.validate_native_session(output["stdout"],captured["stdout"])["session_id"],captured


_read_http = offer._read_http
_read_proof = offer._read_proof



class _SyntheticListener:
    """Only a root-owned offline loopback socket; one bounded response, no client."""
    def __init__(self):
        require_deny_guest()  # before binding, even when called independently
        self.socket=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self._stop=threading.Event()
        self._lock=threading.Lock()
        self._thread=None
        self._connections=0
        self._failed=False
        try:
            self.socket.bind(('127.0.0.1',0))
            bound=self.socket.getsockname()
            if bound[0]!='127.0.0.1':
                raise RuntimeError('mock listener not loopback')
            self.port=bound[1]
            self.wire=DenyOnlyMockWire(self.port, response_mode="text")
            self.socket.listen(2)
            self.socket.settimeout(0.1)
            self._thread=threading.Thread(target=self._serve,daemon=True)
            self._thread.start()
        except BaseException:
            self.socket.close()
            raise

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn,peer=self.socket.accept()
            except TimeoutError:
                continue
            except OSError:
                with self._lock:
                    self._failed=True
                return
            with self._lock:
                self._connections+=1
                count=self._connections
            with conn:
                try:
                    if count!=1 or peer[0]!='127.0.0.1':
                        raise ValueError('extra or nonloopback mock connection')
                    request=_read_http(conn,time.monotonic()+3)
                    response=self.wire.accept(*request)
                    conn.settimeout(2)
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
                                 b'Connection: close\r\nContent-Length: '+str(len(response)).encode('ascii')
                                 +b'\r\n\r\n'+response)
                except (OSError,ValueError,TypeError,RuntimeError,RecursionError):
                    with self._lock:
                        self._failed=True  # no retry, no upstream, no additional response

    def arm(self):
        with self._lock:
            if self._connections or self._failed:
                raise RuntimeError('preprompt HTTP connection observed')
            self.wire.arm()

    def close(self):
        # Caller reaps the owned runtime first; short quiet window catches queued
        # connections, and later receipt checks fail on every extra connection.
        time.sleep(0.25)
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=6)
        self.socket.close()
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError('mock listener cleanup incomplete')

    def receipt(self):
        if (not self._stop.is_set() or self._thread is None or self._thread.is_alive()
                or self._failed or self._connections!=1 or self.socket.fileno()!=-1):
            raise RuntimeError('mock listener evidence incomplete')
        return self.wire.receipt()


def run_native_deny_text():
    require_deny_guest()
    native._check_private_runtime()
    base=Path('/sys/fs/cgroup')
    if not {'memory','pids'}<=set((base/'cgroup.subtree_control').read_text().split()):
        raise RuntimeError('required controllers unavailable')
    root=Path('/tmp')/('eaa-acp-'+uuid.uuid4().hex[:16])
    outside=Path('/tmp')/('eaa-acp-denied-'+uuid.uuid4().hex[:16])
    root.mkdir(mode=0o700)
    outside_created=False
    server=None
    try:
        outside.mkdir(mode=0o711)
        outside_created=True
        outside.chmod(0o711)
        canary=outside/'canary'
        canary.mkdir(mode=0o700)
        os.chown(canary,native.UID,native.UID)
        server=_SyntheticListener()
        runtime,work,env=native._prepare(root,True)
        config=root/'config'/'opencode.json'
        config.chmod(0o644)
        config.write_text(json.dumps(_deny_config(server.port)),encoding='utf-8')
        config.chmod(0o444)
        info=runtime.stat()
        runtime_key=(info.st_dev,info.st_ino)
        cg=base/root.name
        cg.mkdir()
        child=None
        handles=[]
        gate_r=gate_w=proof_r=proof_w=None
        validated=False
        try:
            for field,value in [('memory.max',native.CAP),('memory.swap.max',0),('pids.max',native.PIDS)]:
                (cg/field).write_text(str(value))
                if int((cg/field).read_text())!=value:
                    raise RuntimeError('cgroup limit not verified')
            if not (cg/'cgroup.kill').exists() or not (cg/'memory.peak').exists():
                raise RuntimeError('required cgroup observations unavailable')
            gate_r,gate_w=os.pipe()
            proof_r,proof_w=os.pipe()
            native._require_headroom()
            deadline=time.monotonic()+DEADLINE
            child=subprocess.Popen([sys.executable,'-I','-B','-c',write_scope.build_write_scope_wrapper(),
                str(gate_r),str(proof_w),str(runtime),str(root),str(outside)],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,
                pass_fds=(gate_r,proof_w),user=native.UID,group=native.UID,extra_groups=[],cwd=work,env=env)
            os.close(gate_r); gate_r=None
            os.close(proof_w); proof_w=None
            identity=native._identity(child.pid)
            (cg/'cgroup.procs').write_text(str(child.pid))
            if native._members(cg)!={child.pid} or native._identity(child.pid)!=identity or child.poll() is not None:
                raise RuntimeError('cgroup placement not verified')
            wire=_wire(staged_requests(str(work))[0])
            if child.stdin.write(wire)!=len(wire) or os.write(gate_w,b'G')!=1:
                raise RuntimeError('startup gate failed')
            os.close(gate_w); gate_w=None
            proof=write_scope.validate_proof(_read_proof(proof_r,deadline),child.pid)
            os.close(proof_r); proof_r=None
            write_scope.verify_canaries(str(runtime),str(root),str(outside))
            output=_capture_checked(child,cg,identity,server,deadline,1,native.MAX_OUTPUT,"initialize",native._validate_initialize)
            tree,handles=native._pin_native_tree(cg,child,identity,runtime_key)
            sid,session=_exchange_session(child,cg,identity,runtime_key,tree,handles,output,work,deadline,server)
            write_scope.verify_canaries(str(runtime),str(root),str(outside))
            server.arm()  # any earlier HTTP connection invalidates result
            wire=_wire(_prompt_request(sid))
            if time.monotonic()>=deadline or child.stdin.write(wire)!=len(wire):
                raise RuntimeError('fixed synthetic prompt failed')
            capture=_capture_checked(child,cg,identity,server,deadline,3,
                native.MAX_OUTPUT-len(output['stdout'])-len(session['stdout']),
                "prompt",lambda raw: offer._validate_completion(raw,sid))
            if (native._native_tree_snapshot(cg,child,identity,runtime_key)!=tree
                    or any(native._pidfd_exited(fd,0) for fd in handles)):
                raise RuntimeError('native tree changed during mock prompt')
            write_scope.verify_canaries(str(runtime),str(root),str(outside))
            validated=True
        finally:
            for fd in (gate_r,gate_w,proof_r,proof_w):
                if fd is not None:
                    os.close(fd)
            try:
                peak=native._reap(cg,child,verify_resources=validated)
                if handles and not all(native._pidfd_exited(fd,3000) for fd in handles):
                    raise RuntimeError('native pidfd exit not verified')
            finally:
                for fd in handles:
                    os.close(fd)
        write_scope.verify_canaries(str(runtime),str(root),str(outside))
        server.close()
        receipt=offer._checked_listener_receipt(server)
        return {'scope':'native_offline_synthetic_deny_text','decision':'HOLD',
                'dispatch_allowed':False,'release_evidence':False,'tool_permissions_verified':False,
                'provider_requests_verified':False,'fallback_verified':False,
                'adversarial_runtime_denial_verified':False,'actual_model_calls':0,
                'provider_request_budget':offer.project_request_budget(request_limit=1),
                'observed_tool_events':0,'text_completion_verified':True,
                'owned_cleanup':True,'pidfd_exit_verified':True,'peak_cgroup_bytes':peak,
                'runtime_sha256':native.RUNTIME_SHA256,'process_tree':tree,
                'write_scope':proof,'wire':receipt,'session_id':sid}
    finally:
        try:
            if server is not None and not server._stop.is_set():
                server.close()
        finally:
            if outside_created:
                shutil.rmtree(outside)
            shutil.rmtree(root)



class DenyTextControllerTests(unittest.TestCase):
    def test_guard_exclusive_before_any_runtime_or_files(self):
        for env in ({}, {OPT_IN:"wrong"},
                    {OPT_IN:MARKER}, *({OPT_IN:MARKER,write_scope.OPT_IN:write_scope.MARKER,key:"yes"}
                    for key in (native.NATIVE_OPT_IN,native.SESSION_OPT_IN,offer.OPT_IN))):
            with (patched_environment(env,clear=True),
                  patch.object(native,"_check_private_runtime") as runtime,
                  patch.object(Path,"mkdir") as mkdir,
                  patch.object(socket,"socket") as listener):
                with self.assertRaises(RuntimeError):
                    run_native_deny_text()
                with self.assertRaises(RuntimeError):
                    _SyntheticListener()
                runtime.assert_not_called(); mkdir.assert_not_called(); listener.assert_not_called()
        with (patched_environment({OPT_IN:MARKER,write_scope.OPT_IN:write_scope.MARKER},clear=True),
              patch.object(native,"require_guest",side_effect=RuntimeError("not guest")),
              patch.object(socket,"socket") as listener):
            with self.assertRaisesRegex(RuntimeError,"not guest"):
                _SyntheticListener()
            listener.assert_not_called()

    def test_other_native_modes_reject_conflicting_authorizations(self):
        for marker in (native.OFFER_OPT_IN, OPT_IN):
            for value in ("wrong", "yes"):
                for create_session, key, required in (
                        (False, native.NATIVE_OPT_IN, native.NATIVE_MARKER),
                        (True, native.SESSION_OPT_IN, native.SESSION_MARKER)):
                    with patched_environment({key: required, marker: value}, clear=True), \
                            patch.object(native, "require_guest") as guest:
                        with self.assertRaises(RuntimeError):
                            native.require_native_guest(create_session)
                        guest.assert_not_called()
        for value in ("wrong", MARKER):
            with patched_environment({offer.OPT_IN: offer.MARKER, OPT_IN: value,
                                        write_scope.OPT_IN: write_scope.MARKER}, clear=True), \
                    patch.object(native, "require_guest") as guest:
                with self.assertRaises(RuntimeError):
                    offer.require_offer_guest()
                guest.assert_not_called()

    def test_config_preserves_exact_deny_all_and_only_local_fixture(self):
        cfg=_deny_config(49152)
        baseline=native._session_config()
        provider=cfg["providers"]["fixture-local"]
        self.assertEqual(provider["settings"], {"baseURL":"http://127.0.0.1:49152/v1",
                                                "apiKey":FIXTURE_KEY})
        self.assertEqual(set(cfg["providers"]),{"fixture-local"})
        self.assertEqual(set(provider["models"]),{MODEL_ID})
        self.assertEqual(provider["models"][MODEL_ID]["limit"],{"context":8192,"output":MAX_OUTPUT})
        cfg["providers"]=baseline["providers"]
        self.assertEqual(cfg,baseline)
        self.assertEqual(cfg["agents"][native.ROLE]["steps"],1)
        self.assertEqual(cfg["permissions"],[{"action":"*","resource":"*","effect":"deny"}])
        self.assertEqual(_prompt_request("ses_fixture")["params"]["prompt"],
                         [{"type":"text","text":DENY_PROMPT}])
        for bad in (True,1234,11434,65536):
            with self.assertRaises(ValueError):
                _deny_config(bad)
        with self.assertRaises(ValueError):
            _prompt_request("../unsafe")


    def test_completion_and_capture_diagnostic_do_not_license_tools(self):
        sid="ses_fixture"
        text={"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,
              "update":{"sessionUpdate":"agent_message_chunk",
                        "content":{"type":"text","text":offer.DONE}}}}
        end={"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}
        offer._validate_completion(_wire(text)+_wire(end),sid)
        for event in ("tool_call","tool_call_update","config_option_update"):
            unexpected={"jsonrpc":"2.0","method":"session/update","params":{
                        "sessionId":sid,"update":{"sessionUpdate":event}}}
            with self.assertRaises(ValueError):
                offer._validate_completion(_wire(text)+_wire(unexpected)+_wire(end),sid)
        permission={"jsonrpc":"2.0","id":9,"method":"session/request_permission"}
        with self.assertRaises(ValueError):
            offer._validate_completion(_wire(text)+_wire(permission)+_wire(end),sid)
        private=b"private-diagnostic-canary\n"
        primary=ValueError("private-error-canary")
        def capture(*args,**kwargs):
            kwargs["failure_output"].update(stdout=private,stderr=b"")
            raise primary
        with (patch.object(native,"_capture",side_effect=capture),
              patch.object(offer,"_initialize_diagnostic",return_value={
                    "stdout":offer._stream_diagnostic(private),"decision":"HOLD"}) as diag,
              patch("builtins.print") as printed):
            with self.assertRaises(ValueError) as failure:
                _capture_checked(Mock(),Path("unused"),None,Mock(),time.monotonic()+1,
                                 3,1024,"prompt",Mock())
            self.assertIs(failure.exception,primary)
            self.assertEqual(diag.call_args.args[4],{"stdout":private,"stderr":b""})
            marker=printed.call_args.args[0]
            self.assertTrue(marker.startswith("EAA_NATIVE_DENY_TEXT_DIAGNOSTIC="))
            self.assertNotIn("private-diagnostic-canary",marker)
            self.assertNotIn("private-error-canary",marker)

@unittest.skipUnless(os.environ.get(OPT_IN)==MARKER,
                     "requires separately authorized offline deny-text guest")
class NativeDenyTextFixture(unittest.TestCase):
    def test_deny_text_only(self):
        receipt=run_native_deny_text()
        print("EAA_NATIVE_DENY_TEXT="+json.dumps(receipt),flush=True)
        self.assertTrue(receipt["text_completion_verified"])
        self.assertEqual(receipt["wire"]["synthetic_request_count"],1)
        self.assertEqual(receipt["wire"]["advertised_tool_count"],0)
        self.assertFalse(receipt["wire"]["synthetic_forbidden_tool_response"])
        self.assertFalse(receipt["dispatch_allowed"])
        self.assertFalse(receipt["tool_permissions_verified"])
        self.assertFalse(receipt["fallback_verified"])
        self.assertEqual(receipt["actual_model_calls"],0)
