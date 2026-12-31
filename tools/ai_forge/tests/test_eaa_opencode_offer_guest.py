"""Staged offline native offer-only mock wire. No model or tool execution.

Requires separate guest approval, pinned native ACP runtime and pre-exec
Landlock write-operation proof. Never use on the live workstation. The only
HTTP endpoint is a controller-owned guest loopback synthetic responder.
"""
from scripts.ci_test_env import patched_environment
import hashlib
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
import uuid
from unittest.mock import MagicMock, Mock, patch

from tools.ai_forge.tests import test_eaa_opencode_guest as native
from tools.ai_forge.tests import test_eaa_native_write_scope as write_scope
from tools.ai_forge.tests.test_eaa_opencode_native import _frame, _result, _wire, staged_requests
from tools.ai_forge.tests.test_eaa_opencode_mock_wire import (
    DONE, FIXTURE_KEY, MAX_BODY, MAX_HEADER_BYTES, MAX_OUTPUT, MODEL_ID, PROMPT,
    OfferOnlyMockWire, project_request_budget,
)

OPT_IN = native.OFFER_OPT_IN
MARKER = 'ONE_OFFLINE_MOCK_WIRE_OFFER_ONLY'
DEADLINE = 35


def require_offer_guest():
    if (os.environ.get(OPT_IN) != MARKER or os.environ.get(native.NATIVE_OPT_IN)
            or os.environ.get(native.SESSION_OPT_IN) or os.environ.get(native.DENY_TEXT_OPT_IN)):
        raise RuntimeError('separate exclusive native offer-only authorization required')
    if os.environ.get(write_scope.OPT_IN) != write_scope.MARKER:
        raise RuntimeError('separate native write-scope authorization required')
    native.require_guest()
    write_scope.require_write_scope_guest()


def _offer_config(port):
    # The same model and primary role as the verified no-prompt session.
    cfg = native._session_config()
    provider = cfg['providers']['fixture-local']
    provider['settings'].update(baseURL=f'http://127.0.0.1:{port}/v1', apiKey=FIXTURE_KEY)
    provider['models'][MODEL_ID].update(modelID=MODEL_ID, limit={'context': 8192, 'output': MAX_OUTPUT})
    cfg['agents'][native.ROLE]['steps'] = 2  # offer tools, but never execute one
    cfg['agents'][native.ROLE]['permissions'] = [*cfg['agents'][native.ROLE]['permissions'],
        {'action':'read','resource':write_scope.CANARY,'effect':'allow'}]
    cfg['policies'].append({'action':'tool.use','resource':'read:*','effect':'allow'})
    return cfg


def _read_http(conn, deadline):
    """One bounded HTTP/1.1 request; never forward data or read pipelined work."""
    data = bytearray()

    def read(bound):
        remaining = deadline-time.monotonic()
        if remaining <= 0 or bound <= 0:
            raise TimeoutError('mock request deadline or size')
        conn.settimeout(remaining)
        chunk = conn.recv(min(bound, 4096))
        if not chunk:
            raise ValueError('incomplete mock request')
        return chunk

    while b'\r\n\r\n' not in data:
        data.extend(read(MAX_HEADER_BYTES+4-len(data)))
    raw_head, body = bytes(data).split(b'\r\n\r\n',1)
    if not 1<=len(raw_head)<=MAX_HEADER_BYTES:
        raise ValueError('mock header size')
    request, *lines = raw_head.decode('ascii').split('\r\n')
    method,path,version = request.split(' ')
    if version != 'HTTP/1.1':
        raise ValueError('mock HTTP version')
    fields = []
    for line in lines:
        name, sep, value = line.partition(':')
        if not sep or not name:
            raise ValueError('mock header framing')
        fields.append((name,value.lstrip(' ')))
    lengths = [value for name,value in fields if name.lower()=='content-length']
    if len(lengths)!=1 or not re.fullmatch(r'[1-9][0-9]{0,5}', lengths[0]):
        raise ValueError('mock request length')
    length=int(lengths[0])
    if not 1<=length<=MAX_BODY or len(body)>length:
        raise ValueError('mock body bound or pipelining')
    body=bytearray(body)
    while len(body)<length:
        body.extend(read(length-len(body)))
    return method,path,tuple(fields),bytes(body)


class _SyntheticListener:
    """Only a root-owned offline loopback socket; one bounded response, no client."""
    def __init__(self):
        require_offer_guest()  # before binding, even when called independently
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
            self.wire=OfferOnlyMockWire(self.port)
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


def _read_proof(fd,deadline):
    os.set_blocking(fd,False)
    data=bytearray()
    while True:
        remaining=deadline-time.monotonic()
        if remaining<=0 or not select.select([fd],[],[],remaining)[0]:
            raise TimeoutError('write-scope proof deadline')
        part=os.read(fd,write_scope.PROOF_LIMIT+1-len(data))
        if not part:
            return bytes(data)
        data.extend(part)
        if len(data)>write_scope.PROOF_LIMIT:
            raise ValueError('oversized write-scope proof')


_ERROR_TAGS = {
    'permission_denied': (b'permission denied', b'eacces'),
    'not_permitted': (b'operation not permitted', b'eperm'),
    'read_only': (b'read-only file system', b'erofs'),
    'not_found': (b'no such file or directory', b'enoent'),
    'out_of_memory': (b'out of memory', b'enomem'),
    'landlock': (b'landlock',),
    'sqlite': (b'sqlite', b'database'),
    'config': (b'configuration', b'config'),
    'plugin': (b'plugin',),
    'cache': (b'cache',),
    'socket': (b'socket',),
    'network': (b'network', b'connect'),
    'runtime': (b'runtime', b'bun'),
    'directory': (b'directory', b'mkdir'),
    'unsupported': (b'unsupported',),
}


# Fixed vocabulary only. A stack/error message can mention unrelated paths;
# these are leads for a later exact syscall probe, never a denial finding.
_STARTUP_ERRNOS = ('EACCES', 'EPERM', 'EXDEV', 'EROFS', 'ENOENT')
_STARTUP_OPERATIONS = ('open', 'openat', 'openat2', 'mkdir', 'mkdirat',
                       'rename', 'renameat', 'renameat2', 'unlink', 'unlinkat',
                       'truncate', 'ftruncate', 'bind', 'socket', 'mkfifo',
                       'symlink', 'symlinkat', 'link', 'linkat', 'execve')
_PATH_MENTION = re.compile(rb"(?<![A-Za-z0-9_./])/(?:[A-Za-z0-9_.$@%+~/-]+)")
_PRIVATE_ROOT = re.compile(rb'/tmp/eaa-acp-[0-9a-f]{16}(?:/|$)')
_PRIVATE_FOLDERS = {
    b'home': 'fixture_home', b'config': 'fixture_config',
    b'xdg-config': 'fixture_config', b'xdg-data': 'fixture_data',
    b'xdg-cache': 'fixture_cache', b'xdg-state': 'fixture_state',
    b'xdg-runtime': 'fixture_runtime', b'tmp': 'fixture_tmp',
    b'work': 'fixture_work', b'opencode': 'fixture_executable',
}


def _startup_hints(data):
    """Classify bounded message mentions without outputting path or error text."""
    if type(data) is not bytes or len(data)>native.MAX_OUTPUT:
        return None
    locations=set()
    for match in _PATH_MENTION.finditer(data):
        path=match.group()
        root=_PRIVATE_ROOT.match(path)
        if root:
            folder=path[root.end():].split(b'/',1)[0]
            locations.add(_PRIVATE_FOLDERS.get(folder,'fixture_other'))
        elif path==b'/dev/null':
            locations.add('dev_null')
        elif path==b'/dev/shm' or path.startswith(b'/dev/shm/'):
            locations.add('dev_shm')
        elif path==b'/tmp' or path.startswith(b'/tmp/'):
            locations.add('other_tmp')
        elif path.startswith(b'/$bunfs/'):
            locations.add('bun_virtual_fs')
        elif path==b'/proc' or path.startswith(b'/proc/'):
            locations.add('proc')
        elif path==b'/dev' or path.startswith(b'/dev/'):
            locations.add('other_dev')
        else:
            locations.add('other_absolute')
    lower=data.lower()
    def contains(word):
        return re.search(rb'(?<![a-z0-9_])'+word.encode('ascii')+rb'(?![a-z0-9_])',lower) is not None
    return {'scope':'message_mentions_only',
            'errno_mentions':[word for word in _STARTUP_ERRNOS if contains(word.lower())],
            'operation_mentions':[word for word in _STARTUP_OPERATIONS if contains(word)],
            'path_categories':sorted(locations)}


def _stream_diagnostic(data):
    """Only bounded shape, hash and fixed vocabulary; never return raw output."""
    if type(data) is not bytes:
        return {'available':False}
    if len(data)>native.MAX_OUTPUT:
        return {'available':True,'bytes':len(data),'over_limit':True}
    lower=data.lower()
    return {'available':True,'bytes':len(data),'over_limit':False,
            'sha256':hashlib.sha256(data).hexdigest(),'newlines':data.count(b'\n'),
            'ends_newline':data.endswith(b'\n'),'starts_json_object':data.startswith(b'{'),
            'error_tags':[tag for tag,tokens in _ERROR_TAGS.items() if any(token in lower for token in tokens)],
            'startup_hints':_startup_hints(data)}


def _counter_diagnostic(cg,filename,keys):
    try:
        with (cg/filename).open('rb') as stream:
            raw=stream.read(4097)
        if len(raw)>4096:
            return None
        result={}
        for line in raw.decode('ascii').splitlines():
            name,value=line.split()
            if name in keys:
                if name in result or not re.fullmatch(r'[0-9]{1,20}',value):
                    return None
                result[name]=int(value)
        return result if set(result)==set(keys) else None
    except (OSError,ValueError,TypeError):
        return None


def _peak_diagnostic(cg):
    """Bound the diagnostic read; do not infer a healthy value on failure."""
    try:
        with (cg/'memory.peak').open('rb') as stream:
            raw=stream.read(32)
        if not re.fullmatch(rb'[0-9]{1,20}\n?',raw):
            return None
        value=int(raw)
        return value if value<=2**64-1 else None
    except (OSError,ValueError,TypeError):
        return None

def _listener_budget_diagnostic(server):
    """Bounded local observations only, never infer provider calls from connections."""
    with server._lock:
        connections, failed = server._connections, server._failed
        # Both lock acquisitions follow the same order as arm().
        try:
            wire_budget=server.wire.budget_diagnostic()
        except (AttributeError, RuntimeError, ValueError, TypeError):
            wire_budget=None
    if type(connections) is not int or not 0 <= connections <= 2**53-1:
        connections=None
    if type(wire_budget) is not dict:
        wire_budget=None
    return {'synthetic_connections':connections,
            'synthetic_listener_failed':failed if type(failed) is bool else None,
            'synthetic_connection_budget_status':(
              "EXTRA_CONNECTION" if connections is not None and connections > 1
              else "INCOMPLETE_OR_SINGLE_CONNECTION"),
            'synthetic_wire_budget':wire_budget,
            'provider_request_budget':project_request_budget(request_limit=1)}


def _checked_listener_receipt(server):
    # A late auxiliary request/retry can invalidate an otherwise valid ACP
    # completion. Keep the bounded count even when the final receipt fails.
    try:
        return server.receipt()
    except (RuntimeError, ValueError, OSError):
        try:
            diagnostic=_listener_budget_diagnostic(server)
            diagnostic.update(scope='native_offline_synthetic_request_budget_diagnostic',
                              decision='HOLD',dispatch_allowed=False,release_evidence=False)
            print('EAA_NATIVE_REQUEST_BUDGET_DIAGNOSTIC='+json.dumps(diagnostic),flush=True)
        except Exception:
            pass  # never mask the original failure
        raise


def _initialize_diagnostic(child,cg,identity,server,output,error):
    """Retain diagnostic facts, not an assertion of causation or readiness."""
    def observe(fn):
        try:
            return fn()
        except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError):
            return None
    rc=observe(child.poll)
    members=observe(lambda:len(native._members(cg)))
    same_identity=observe(lambda:native._identity(child.pid)==identity) if rc is None else None
    budget=_listener_budget_diagnostic(server)
    error_name=type(error).__name__
    if error_name not in {'ValueError','RuntimeError','TimeoutError','OSError','PermissionError',
                          'TypeError','KeyError','UnicodeError','RecursionError'}:
        error_name='Other'
    peak=_peak_diagnostic(cg)
    output=output if type(output) is dict else {}
    return {'scope':'native_offline_offer_initialize_diagnostic','decision':'HOLD',
            'dispatch_allowed':False,'release_evidence':False,'error_kind':error_name,
            'returncode':rc,'member_count':members,'identity_matched':same_identity,
            'peak_cgroup_bytes':peak,
            'memory_events':_counter_diagnostic(cg,'memory.events',('max','oom','oom_kill')),
            'pids_events':_counter_diagnostic(cg,'pids.events',('max',)),
            **budget,
            'stdout':_stream_diagnostic(output.get('stdout')),
            'stderr':_stream_diagnostic(output.get('stderr'))}


def _capture_initialize(child,cg,identity,server,deadline):
    output=None
    partial={}
    try:
        output=native._capture(child,deadline,failure_output=partial)
        native._validate_initialize(output['stdout'])
        if output['stderr']:
            raise RuntimeError('unexpected native initialization stderr')
        return output
    except (ValueError,RuntimeError,OSError,TypeError,KeyError,RecursionError):
        error=sys.exc_info()[1]
        observed=output if output is not None else (partial or None)
        try:
            print('EAA_NATIVE_OFFER_DIAGNOSTIC='+json.dumps(
                _initialize_diagnostic(child,cg,identity,server,observed,error)),flush=True)
        except Exception:
            pass  # an unavailable diagnostic must not replace the capture error
        raise


def _prompt_request(sid):
    if type(sid) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',sid):
        raise ValueError('invalid synthetic session identity')
    return {'jsonrpc':'2.0','id':3,'method':'session/prompt','params':{
        'sessionId':sid,'prompt':[{'type':'text','text':PROMPT}]}}


def _validate_completion(raw,sid):
    if type(raw) is not bytes or not 1<=len(raw)<=native.MAX_OUTPUT or not raw.endswith(b'\n'):
        raise ValueError('invalid mock ACP capture')
    frames=raw[:-1].split(b'\n')
    if not 2<=len(frames)<=16:
        raise ValueError('unexpected mock ACP frame count')
    text=[]
    response=False
    usage=False
    for line in frames:
        obj=_frame(line+b'\n')
        if 'id' in obj:
            result=_result(obj,3)
            if (response or set(result)-{'stopReason','usage','_meta'}
                    or result.get('stopReason')!='end_turn' or result.get('_meta',{})!={}):
                raise ValueError('unexpected mock ACP result')
            if 'usage' in result:
                counts=result['usage']
                if (type(counts) is not dict or set(counts)!={'inputTokens','outputTokens','totalTokens'}
                        or any(type(v) is not int or v<0 for v in counts.values())
                        or counts['inputTokens']+counts['outputTokens']!=counts['totalTokens']):
                    raise ValueError('invalid synthetic terminal usage')
            response=True
            continue
        if response or set(obj)!={'jsonrpc','method','params'} or obj['method']!='session/update':
            raise ValueError('unexpected mock ACP event')
        params=obj['params']
        if type(params) is not dict or set(params)!={'sessionId','update'} or params['sessionId']!=sid:
            raise ValueError('mock ACP session changed')
        update=params['update']
        if type(update) is not dict:
            raise ValueError('invalid mock ACP update')
        if update.get('sessionUpdate')=='agent_message_chunk':
            content=update.get('content')
            if (set(update)!={'sessionUpdate','content'} or type(content) is not dict
                    or set(content)!={'type','text'} or content['type']!='text'
                    or type(content['text']) is not str):
                raise ValueError('invalid mock ACP text')
            text.append(content['text'])
        elif update.get('sessionUpdate')=='usage_update':
            # This is optional synthetic protocol metadata, not real token use.
            if usage or set(update)!={'sessionUpdate','used','size','cost'}:
                raise ValueError('unexpected mock ACP usage')
            cost=update['cost']
            if (type(update['used']) is not int or update['used']<0 or type(update['size']) is not int
                    or not 0<update['size']<=8192 or type(cost) is not dict
                    or cost!={'amount':0,'currency':'USD'} or type(cost['amount']) not in (int,float)):
                raise ValueError('invalid mock ACP usage')
            usage=True
        else:
            raise ValueError('unexpected mock ACP tool, config, or other event')
    if not response or ''.join(text)!=DONE:
        raise ValueError('mock completion text mismatch')


def run_native_offer():
    require_offer_guest()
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
        config.write_text(json.dumps(_offer_config(server.port)),encoding='utf-8')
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
            output=_capture_initialize(child,cg,identity,server,deadline)
            tree,handles=native._pin_native_tree(cg,child,identity,runtime_key)
            sid,session=native._exchange_session(child,cg,identity,runtime_key,tree,handles,output,work,deadline)
            write_scope.verify_canaries(str(runtime),str(root),str(outside))
            server.arm()  # any earlier HTTP connection invalidates result
            wire=_wire(_prompt_request(sid))
            if time.monotonic()>=deadline or child.stdin.write(wire)!=len(wire):
                raise RuntimeError('fixed synthetic prompt failed')
            capture=native._capture(child,deadline,3,
                native.MAX_OUTPUT-len(output['stdout'])-len(session['stdout']))
            if capture['stderr']:
                raise RuntimeError('unexpected mock ACP stderr')
            _validate_completion(capture['stdout'],sid)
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
        receipt=_checked_listener_receipt(server)
        return {'scope':'native_offline_synthetic_offer_only','decision':'HOLD',
                'dispatch_allowed':False,'release_evidence':False,'tool_permissions_verified':False,
                'provider_requests_verified':False,'actual_model_calls':0,'tool_calls':0,
                'provider_request_budget':project_request_budget(request_limit=1),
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


class OfferControllerTests(unittest.TestCase):
    def test_guard_before_files_runtime_or_listener(self):
        with patched_environment({OPT_IN:''}), patch(__name__+'._SyntheticListener') as listener, \
                patch.object(native,'_check_private_runtime') as runtime, patch.object(Path,'mkdir') as mkdir:
            with self.assertRaises(RuntimeError):
                run_native_offer()
            listener.assert_not_called(); runtime.assert_not_called(); mkdir.assert_not_called()
        with patched_environment({OPT_IN:MARKER,write_scope.OPT_IN:write_scope.MARKER,
                                   native.NATIVE_OPT_IN:'',native.SESSION_OPT_IN:''}), \
                patch.object(native,'require_guest',side_effect=RuntimeError('not guest')), \
                patch.object(socket,'socket') as listener:
            with self.assertRaisesRegex(RuntimeError,'not guest'):
                _SyntheticListener()
            listener.assert_not_called()

    def test_fixed_config_and_prompt_have_no_upstream_or_tool_invocation(self):
        cfg=_offer_config(49152)
        p=cfg['providers']['fixture-local']
        self.assertEqual(p['settings']['baseURL'],'http://127.0.0.1:49152/v1')
        self.assertEqual(set(cfg['providers']),{'fixture-local'})
        self.assertEqual(p['models'][MODEL_ID]['limit']['output'],MAX_OUTPUT)
        self.assertEqual(_prompt_request('ses_fixture')['params']['prompt'],[{'type':'text','text':PROMPT}])
        with self.assertRaises(ValueError):
            _prompt_request('../unsafe')

    def test_http_parser_is_bounded_without_opening_socket(self):
        def parse(raw):
            sock=Mock()
            pending=bytearray(raw)
            def recv(bound):
                chunk=bytes(pending[:bound]); del pending[:bound]; return chunk
            sock.recv.side_effect=recv
            return _read_http(sock,time.monotonic()+1)
        self.assertEqual(parse(b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}'),
                         ('POST','/v1/chat/completions',(('Content-Length','2'),),b'{}'))
        for bad in (b'GET / HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}',
                    b'POST / HTTP/1.1\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}',
                    b'POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}junk',
                    b'POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n{}'):
            with self.assertRaises((ValueError,TimeoutError)):
                parse(bad)

    def test_startup_hints_redact_paths_and_separate_categories(self):
        raw=(b"EACCES: permission denied, open '/dev/null'\n"
             b"EXDEV rename '/tmp/eaa-acp-0123456789abcdef/xdg-cache/private-value'\n"
             b"path: '/tmp/unknown-secret'; '/dev/shm/private-token'\n"
             b"at /$bunfs/root/opencode; '/dev/nullish'; /private/secret-key\n")
        result=_stream_diagnostic(raw)['startup_hints']
        self.assertEqual(result,{'scope':'message_mentions_only',
            'errno_mentions':['EACCES','EXDEV'], 'operation_mentions':['open','rename'],
            'path_categories':['bun_virtual_fs','dev_null','dev_shm','fixture_cache',
                               'other_absolute','other_dev','other_tmp']})
        report=json.dumps(result)
        for secret in ('0123456789abcdef','private-value','unknown-secret','private-token','secret-key','/dev/null'):
            self.assertNotIn(secret,report)
        self.assertIsNone(_startup_hints(b'x'*(native.MAX_OUTPUT+1)))
        self.assertIsNone(_startup_hints(None))
        self.assertEqual(_startup_hints(b'not disclosed\n'),{'scope':'message_mentions_only',
            'errno_mentions':[], 'operation_mentions':[], 'path_categories':[]})
        self.assertEqual(_startup_hints(b'openat EACCESfoo /dev/nullish')['errno_mentions'],[])
        self.assertEqual(_startup_hints(b'openat EACCESfoo /dev/nullish')['operation_mentions'],['openat'])
        self.assertEqual(_startup_hints(b'openat EACCESfoo /dev/nullish')['path_categories'],['other_dev'])

    def test_initialize_failure_diagnostic_is_bounded_and_never_licenses_retry(self):
        # Fake private bytes must never appear in the diagnostic, even if they
        # look like credentials, paths, or exception messages.
        private=b'Permission denied /private/secret-key-value EACCES\n'
        self.assertEqual(_stream_diagnostic(None),{'available':False})
        self.assertTrue(_stream_diagnostic(b'x'*(native.MAX_OUTPUT+1))['over_limit'])
        self.assertEqual(_stream_diagnostic(b'')['bytes'],0)
        child=Mock(pid=42)
        child.poll.return_value=1
        server=Mock(_lock=threading.Lock(),_connections=0,_failed=False)
        with patch.object(native,'_capture',return_value={'stdout':b'', 'stderr':private}), \
                patch.object(native,'_members',return_value=set()), \
                patch(__name__+'._peak_diagnostic',return_value=2048), \
                patch(__name__+'._counter_diagnostic',return_value=None), \
                patch('builtins.print') as printed:
            with self.assertRaisesRegex(ValueError,'invalid ACP frame'):
                _capture_initialize(child,Path('unused'),None,server,time.monotonic()+1)
            marker=printed.call_args.args[0]
            self.assertTrue(marker.startswith('EAA_NATIVE_OFFER_DIAGNOSTIC='))
            self.assertNotIn('secret-key-value',marker)
            self.assertNotIn('/private',marker)
            receipt=json.loads(marker.split('=',1)[1])
            self.assertEqual(receipt['returncode'],1)
            self.assertEqual(receipt['member_count'],0)
            self.assertEqual(receipt['stdout']['bytes'],0)
            self.assertEqual(receipt['stderr']['sha256'],hashlib.sha256(private).hexdigest())
            self.assertEqual(receipt['stderr']['error_tags'],['permission_denied'])
            self.assertFalse(receipt['dispatch_allowed'])
            self.assertIsNone(receipt['provider_request_budget']['observed_provider_attempts'])
            self.assertIsNone(receipt['synthetic_wire_budget'])
        with patch.object(native,'_capture',side_effect=TimeoutError('secret-key-value')), \
                patch.object(native,'_members',return_value={42}), \
                patch(__name__+'._peak_diagnostic',return_value=2048), \
                patch(__name__+'._counter_diagnostic',return_value=None), \
                patch('builtins.print') as printed:
            with self.assertRaises(TimeoutError):
                _capture_initialize(child,Path('unused'),None,server,time.monotonic()+1)
            receipt=json.loads(printed.call_args.args[0].split('=',1)[1])
            self.assertEqual(receipt['stdout'],{'available':False})
            self.assertEqual(receipt['error_kind'],'TimeoutError')
            self.assertNotIn('secret-key-value',printed.call_args.args[0])

    def test_extra_connection_diagnostic_does_not_claim_provider_attempt_count(self):
        child=Mock(pid=42)
        child.poll.return_value=1
        server=Mock(_lock=threading.Lock(),_connections=2,_failed=True,
                    wire=OfferOnlyMockWire(49152))
        with patch.object(native,'_members',return_value=set()), \
                patch(__name__+'._peak_diagnostic',return_value=None), \
                patch(__name__+'._counter_diagnostic',return_value=None):
            data=_initialize_diagnostic(child,Path('unused'),None,server,{},RuntimeError())
        self.assertEqual(data['synthetic_connection_budget_status'],'EXTRA_CONNECTION')
        self.assertEqual(data['synthetic_wire_budget']['synthetic_wire_attempts'],0)
        self.assertIsNone(data['provider_request_budget']['observed_provider_attempts'])
        self.assertFalse(data['dispatch_allowed'])

    def test_late_extra_request_retains_budget_diagnostic(self):
        server=Mock(_lock=threading.Lock(),_connections=2,_failed=True,
                    wire=OfferOnlyMockWire(49152))
        primary=RuntimeError('private-do-not-retain')
        server.receipt.side_effect=primary
        with patch('builtins.print') as printed:
            with self.assertRaises(RuntimeError) as failure:
                _checked_listener_receipt(server)
        self.assertIs(failure.exception,primary)
        message=printed.call_args.args[0]
        self.assertNotIn('private-do-not-retain',message)
        data=json.loads(message.split('=',1)[1])
        self.assertEqual(data['synthetic_connection_budget_status'],'EXTRA_CONNECTION')
        self.assertFalse(data['dispatch_allowed'])
        self.assertIsNone(data['provider_request_budget']['observed_provider_attempts'])

    def test_actual_capture_rejection_retains_only_bounded_diagnostic(self):
        # Exercise the actual _capture loop, not a mocked successful return.
        # A complete invalid JSON-RPC line is rejected in its generator before
        # _capture returns; the already-read streams must still be observable.
        bad=b'{"jsonrpc":"1.0","private":"secret-key-value"}\n'
        stderr=b'Permission denied /private/secret-key-value EACCES\n'
        child=Mock(pid=42)
        child.poll.return_value=1
        child.stdout.fileno.return_value=11
        child.stderr.fileno.return_value=12
        server=Mock(_lock=threading.Lock(),_connections=0,_failed=False)
        selector=MagicMock()
        selector.__enter__.return_value=selector
        selector.get_map.return_value={11:True,12:True}
        selector.select.return_value=[
            (Mock(fileobj=child.stdout,data='stdout'),native.selectors.EVENT_READ),
            (Mock(fileobj=child.stderr,data='stderr'),native.selectors.EVENT_READ)]
        with patch.object(native.selectors,'DefaultSelector',return_value=selector), \
                patch.object(native.os,'set_blocking'), \
                patch.object(native.os,'read',side_effect=[bad,stderr]) as read, \
                patch.object(native,'_members',return_value=set()), \
                patch(__name__+'._peak_diagnostic',return_value=2048), \
                patch(__name__+'._counter_diagnostic',return_value=None), \
                patch('builtins.print') as printed:
            with self.assertRaisesRegex(ValueError,'^invalid ACP JSON-RPC$') as failure:
                _capture_initialize(child,Path('unused'),None,server,time.monotonic()+1)
            self.assertIs(type(failure.exception),ValueError)
            self.assertEqual(read.call_count,2)
            marker=printed.call_args.args[0]
            self.assertTrue(marker.startswith('EAA_NATIVE_OFFER_DIAGNOSTIC='))
            self.assertNotIn('secret-key-value',marker)
            self.assertNotIn('/private',marker)
            observed=json.loads(marker.split('=',1)[1])
            self.assertEqual(observed['error_kind'],'ValueError')
            self.assertEqual(observed['decision'],'HOLD')
            self.assertFalse(observed['dispatch_allowed'])
            self.assertFalse(observed['release_evidence'])
            self.assertEqual(observed['peak_cgroup_bytes'],2048)
            self.assertEqual(observed['stdout']['sha256'],hashlib.sha256(bad).hexdigest())
            self.assertEqual(observed['stdout']['bytes'],len(bad))
            self.assertEqual(observed['stderr']['sha256'],hashlib.sha256(stderr).hexdigest())
            self.assertEqual(observed['stderr']['error_tags'],['permission_denied'])

        # Positive capture behavior is unchanged: a valid complete response
        # and quiet window return bytes, without populating the failure sink.
        good=b'{"jsonrpc":"2.0","id":1,"result":{}}\n'
        selector.select.side_effect=[
            [(Mock(fileobj=child.stdout,data='stdout'),native.selectors.EVENT_READ)], []]
        partial={}
        with patch.object(native.selectors,'DefaultSelector',return_value=selector), \
                patch.object(native.os,'set_blocking'), \
                patch.object(native.os,'read',return_value=good):
            self.assertEqual(native._capture(child,time.monotonic()+1,failure_output=partial),
                             {'stdout':good,'stderr':b''})
        self.assertEqual(partial,{})
        # Even failing diagnostic emission must retain the exact primary error.
        primary=ValueError('fixed primary capture rejection')
        with patch.object(native,'_capture',side_effect=primary), \
                patch(__name__+'._initialize_diagnostic',side_effect=RuntimeError('diagnostic unavailable')):
            with self.assertRaises(ValueError) as failure:
                _capture_initialize(child,Path('unused'),None,server,time.monotonic()+1)
            self.assertIs(failure.exception,primary)

    def test_peak_diagnostic_is_bounded_and_unknown_is_not_zero(self):
        for raw,expected in ((b'2048\n',2048),(b'0\n',0),(b'18446744073709551615\n',2**64-1),
                             (b'',None),(b'unknown',None),(b'18446744073709551616\n',None),
                             (b'1'*100,None),(b'12\n34\n',None)):
            with self.subTest(raw=raw):
                stream=io.BytesIO(raw)
                with patch.object(Path,'open',return_value=stream):
                    self.assertEqual(_peak_diagnostic(Path('unused')),expected)
        with patch.object(Path,'open',side_effect=OSError('unavailable')):
            self.assertIsNone(_peak_diagnostic(Path('unused')))
    def test_completion_rejects_tool_and_permission_events(self):
        sid='ses_fixture'
        def update(event):
            return {'jsonrpc':'2.0','method':'session/update','params':{'sessionId':sid,'update':event}}
        text=update({'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':DONE}})
        end={'jsonrpc':'2.0','id':3,'result':{'stopReason':'end_turn'}}
        _validate_completion(_wire(text)+_wire(end),sid)
        for extra in ('tool_call','tool_call_update','config_option_update','session_info_update'):
            with self.assertRaises(ValueError):
                _validate_completion(_wire(text)+_wire(update({'sessionUpdate':extra}))+_wire(end),sid)
        with self.assertRaises(ValueError):
            _validate_completion(_wire(text)+_wire({'jsonrpc':'2.0','id':9,'method':'session/request_permission'})+_wire(end),sid)
        with self.assertRaises(ValueError):
            _validate_completion(_wire(end)+_wire(text),sid)


@unittest.skipUnless(os.environ.get(OPT_IN)==MARKER,'requires separately authorized offline offer-only guest')
class NativeOfferFixture(unittest.TestCase):
    def test_offer_only(self):
        receipt=run_native_offer()
        print('EAA_NATIVE_OFFER='+json.dumps(receipt),flush=True)
        self.assertEqual(receipt['wire']['synthetic_request_count'],1)
        self.assertFalse(receipt['dispatch_allowed'])
