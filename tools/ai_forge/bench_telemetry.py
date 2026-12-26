"""Offline-testable Windows telemetry and explicit loopback model probe."""
import ctypes
from ctypes import wintypes
import json
import math
import subprocess
import threading
import time
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def probe_inference_ready(base_url: str, expected_model_id: str, timeout: float=15.0):
    try:
        parsed=urlsplit(base_url)
        if (parsed.scheme!="http" or parsed.hostname!="127.0.0.1"
            or parsed.port not in (8081,12349) or parsed.path not in ("","/")
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or not expected_model_id or timeout<=0):
            return False,"invalid loopback endpoint or model"
        payload=dict(model=expected_model_id,max_tokens=1,stream=False,
                     messages=[dict(role="user",content="Reply with OK.")])
        req=Request(base_url.rstrip("/")+"/v1/chat/completions",
                    data=json.dumps(payload).encode(),headers={"Content-Type":"application/json"})
        opener=build_opener(ProxyHandler({}),_NoRedirect())
        with opener.open(req,timeout=timeout) as response:
            if response.status!=200:
                return False,f"HTTP {response.status}"
            raw=response.read(65537)
        if len(raw)>65536:
            return False,"oversize probe"
        data=json.loads(raw)
        if data.get("model")!=expected_model_id:
            return False,"model mismatch or missing identity"
        content=data["choices"][0]["message"]["content"]
        if not isinstance(content,str) or not content.strip():
            return False,"empty or malformed content"
        return True,"exact model returned nonempty completion"
    except (Exception,) as exc:
        return False,f"probe failed: {type(exc).__name__}"

class _MemoryStatus(ctypes.Structure):
    _fields_=[("dwLength",wintypes.DWORD),("dwMemoryLoad",wintypes.DWORD)]+[
        (name,ctypes.c_ulonglong) for name in (
            "ullTotalPhys","ullAvailPhys","ullTotalPageFile","ullAvailPageFile",
            "ullTotalVirtual","ullAvailVirtual","ullAvailExtendedVirtual")]

class WindowsResourceMonitor:
    def __init__(self,ram_ceiling_mb=13500.0,vram_ceiling_mb=5300.0,interval=0.15):
        if not 0<ram_ceiling_mb<=13500 or not 0<vram_ceiling_mb<=5300 or interval<=0:
            raise ValueError("invalid ceilings or interval")
        self.ram_ceiling_mb=ram_ceiling_mb
        self.vram_ceiling_mb=vram_ceiling_mb
        self.interval=interval
        self.abort_requested=threading.Event()
        self._stop=threading.Event()
        self._thread=None
        self._samples=[]
        self.memory_ceiling_breached=False

    def _query_windows_memory(self):
        try:
            status=_MemoryStatus()
            status.dwLength=ctypes.sizeof(status)
            fn=ctypes.windll.kernel32.GlobalMemoryStatusEx
            fn.argtypes=[ctypes.POINTER(_MemoryStatus)]
            fn.restype=wintypes.BOOL
            if not fn(ctypes.byref(status)) or not (0<=status.ullAvailPhys<=status.ullTotalPhys):
                return None
            if status.ullTotalPhys==0:
                return None
            return (status.ullTotalPhys-status.ullAvailPhys)/1048576
        except Exception:
            return None

    def sample_ram(self):
        return self._query_windows_memory()

    def sample_gpu(self):
        try:
            raw=subprocess.check_output(
                ["nvidia-smi","--query-gpu=index,name,memory.used,utilization.gpu",
                 "--format=csv,noheader,nounits"],stderr=subprocess.DEVNULL,timeout=1.0)
            rows=[line.split(",") for line in raw.decode().strip().splitlines()]
            matches=[r for r in rows if len(r)==4 and "RTX 3060" in r[1]]
            if len(matches)!=1:
                return None,None
            vram,util=map(float,matches[0][2:])
            if not math.isfinite(vram) or not math.isfinite(util) or vram<0 or not 0<=util<=100:
                return None,None
            return vram,util
        except Exception:
            return None,None

    def _record_sample(self):
        try:
            ram=self.sample_ram()
            vram,util=self.sample_gpu()
        except Exception:
            ram=vram=util=None
        stamp=time.perf_counter()
        self._samples.append((stamp,ram,vram,util))
        if (ram is not None and ram>self.ram_ceiling_mb) or (vram is not None and vram>self.vram_ceiling_mb):
            self.memory_ceiling_breached=True
            self.abort_requested.set()
        if any(v is None for v in (ram,vram,util)):
            self.abort_requested.set()

    def _loop(self):
        while not self._stop.wait(self.interval):
            self._record_sample()

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("monitor already active")
        self._samples=[]
        self._stop.clear()
        self.abort_requested.clear()
        self.memory_ceiling_breached=False
        self._start_time=time.perf_counter()
        self._record_sample()
        self._thread=threading.Thread(target=self._loop,daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            if self._thread.is_alive():
                self.abort_requested.set()
                return self._invalid()
        self._record_sample()
        self._thread=None
        rows=list(self._samples)
        if not rows or any(any(v is None for v in row[1:]) for row in rows):
            return self._invalid()
        # A long gap cannot establish continuous evidence.
        if len(rows)<2 or any(b[0]-a[0]>max(0.75,3*self.interval) for a,b in zip(rows,rows[1:])):
            return self._invalid()
        duration=rows[-1][0]-rows[0][0]
        active=sum((b[0]-a[0])*(a[3]+b[3])/200 for a,b in zip(rows,rows[1:]))
        return dict(peak_ram_mb=max(r[1] for r in rows),peak_vram_mb=max(r[2] for r in rows),
                    avg_gpu_util_pct=100*active/duration if duration>0 else None,
                    gpu_active_seconds=active,telemetry_complete=duration>0,
                    memory_ceiling_breached=self.memory_ceiling_breached,
                    abort_requested=self.abort_requested.is_set())

    def _invalid(self):
        self.abort_requested.set()
        return dict(peak_ram_mb=None,peak_vram_mb=None,avg_gpu_util_pct=None,
                    gpu_active_seconds=None,telemetry_complete=False,
                    memory_ceiling_breached=self.memory_ceiling_breached,abort_requested=True)
