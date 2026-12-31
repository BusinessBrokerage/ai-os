"""Protected-store storage contract rehearsal; no native broker or dispatch.

Only a future protected Windows service may supply actual authenticated pins
and observations. This source accepts synthetic callbacks for tests and can
NEVER authorize work or release real resources. Fresh schema v4 only; do not
migrate v3 fixtures or wire this module to existing preview/dispatch handlers.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import stat
import time

from .governor import Snapshot, _number
from .governor_inventory import SOURCES, _compare, _compare_owner_pins, _identity
from .governor_managed import (ShadowManagedStore, _APP_ID, _check_owner,
                               _inventory_rows, _owner_from_row, _budget_hold_reason,
                               _initialize_managed_schema)
from .governor_jobs import ProcessIdentity

_HEX32 = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CLAIMS = """CREATE TABLE protected_claims (
    job_id TEXT PRIMARY KEY REFERENCES managed_jobs(job_id),
    generation TEXT NOT NULL, source TEXT NOT NULL, request_sha256 TEXT UNIQUE NOT NULL,
    binding_id TEXT UNIQUE, request_consumed INTEGER NOT NULL CHECK(request_consumed IN (0,1)))"""
_TERMINAL = """CREATE TABLE released_jobs (
    job_id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, request_sha256 TEXT UNIQUE NOT NULL, payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL)"""
_ROUNDS = """CREATE TABLE collector_round_claims (
    round_sha256 TEXT PRIMARY KEY, generation TEXT UNIQUE NOT NULL, job_id TEXT UNIQUE NOT NULL, request_sha256 TEXT UNIQUE NOT NULL)"""
_NO_REPLAY = """CREATE TRIGGER reject_released_reuse BEFORE INSERT ON managed_jobs
WHEN EXISTS(SELECT 1 FROM released_jobs WHERE job_id=NEW.job_id OR token=NEW.token)
BEGIN SELECT RAISE(ABORT,'released identity'); END"""
_NO_REQUEST_REPLAY = """CREATE TRIGGER reject_released_request BEFORE INSERT ON protected_claims
WHEN EXISTS(SELECT 1 FROM released_jobs WHERE request_sha256=NEW.request_sha256)
BEGIN SELECT RAISE(ABORT,'released request'); END"""


def _hex(value, pattern=_HEX32):
    return type(value) is str and pattern.fullmatch(value) is not None


def _json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _hash(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _hold(reason):
    return {"decision": "HOLD", "reason": reason, "authorizes_dispatch": False,
            "releases_resources": False, "inventory_verified": False}


def _result(decision):
    return {**_hold("fixture storage only"), "decision": decision}


def _check(ok):
    if not ok:
        raise sqlite3.DatabaseError("protected rehearsal evidence mismatch")


# Internal restart evidence, never returned as a receipt (tokens and request
# pins remain in memory). Caller owns one validated SQLite transaction. Existing
# semantic inventory and v4 table bounds are checked before collecting rows;
# terminal content is independently checked by _check_store, so retain its
# digest rather than a second potentially 64 MiB payload copy.
def _restart_snapshot(db):
    _inventory_rows(db)
    queries = (
        """SELECT job_id,token,state,ram_mib,vram_mib,gpu,platform,pid,epoch,birth,
            owner_platform,owner_pid,owner_epoch,owner_birth,created,updated
            FROM managed_jobs ORDER BY job_id""",
        "SELECT job_id,generation,source,request_sha256,binding_id,request_consumed FROM protected_claims ORDER BY job_id",
        "SELECT round_sha256,generation,job_id,request_sha256 FROM collector_round_claims ORDER BY round_sha256",
        "SELECT job_id,token,request_sha256,payload_sha256 FROM released_jobs ORDER BY job_id",
        "SELECT id,job_id,state,reason,ts FROM events ORDER BY id",
    )
    return tuple(tuple(db.execute(sql)) for sql in queries)


def _restart_conservation(before, after):
    """Allow only PENDING/OBSERVED -> UNCERTAIN and exact appended events."""
    old_jobs, old_claims, old_rounds, old_terminal, old_events = before
    jobs, claims, rounds, terminal, events = after
    _check(len(jobs)==len(old_jobs) and (claims,rounds,terminal)==(old_claims,old_rounds,old_terminal)
           and events[:len(old_events)]==old_events)
    appended=[]; result=[]
    for old,new in zip(old_jobs,jobs):
        # Only state (index 2) and updated timestamp (last field) may change.
        _check(old[0:2]==new[0:2] and old[3:-1]==new[3:-1] and new[2]=="UNCERTAIN")
        if old[2]=="UNCERTAIN":
            _check(old==new)
        else:
            _check(old[2] in ("PENDING","OBSERVED") and _number(new[-1]) and new[-1]>=old[-1])
            appended.append((new[0],"UNCERTAIN","restart_or_identity_unverified",new[-1]))
        result.append({"job_id":new[0],"state":"UNCERTAIN","authorizes_dispatch":False,"releases_resources":False})
    tail=events[len(old_events):]
    _check(tuple(row[1:] for row in tail)==tuple(appended))
    previous=old_events[-1][0] if old_events else 0
    for row in tail:
        _check(type(row[0]) is int and row[0]>previous)
        previous=row[0]
    return result


@dataclass(frozen=True)
class InventoryEvidence:
    # Controller-collected immutable inputs, never request JSON. Native
    # provenance is a separate boundary; this dataclass cannot establish it.
    generation: str
    started_at: float
    reports: tuple
    scan: object
    snapshot: Snapshot
    source_pins: dict
    source_owner_pins: dict


@dataclass(frozen=True)
class WorkerBinding:
    identity: ProcessIdentity
    generation: str
    binding_id: str  # opaque, broker-issued retained-job-object pin
    suspended: bool
    contained: bool


@dataclass(frozen=True)
class WorkerReady:
    identity: ProcessIdentity
    generation: str
    binding_id: str
    runtime_ready: bool
    contained: bool
    no_request_in_flight: bool


@dataclass(frozen=True)
class WorkerExit:
    identity: ProcessIdentity
    generation: str
    binding_id: str
    captured_at: float
    retained_handle_signaled: bool
    job_empty: bool
    runtime_idle: bool
    no_resident_gpu_model: bool


class ProtectedClaimRehearsal(ShadowManagedStore):
    """Fresh v4 shadow DB; active rows retain indivisible reservations.

    This is storage only. Protected file/sidecar ownership, exclusive broker
    lock, authenticated peer, generation pinning and actual handle-backed
    observers must be implemented and independently proven before native use.
    """

    def __init__(self, path: Path, *, expected_store_id: str):
        if not _hex(expected_store_id):
            raise ValueError("explicit protected rehearsal store pin required")
        super().__init__(path, expected_store_id=expected_store_id)
        with closing(self._connect()):
            pass

    @classmethod
    def create_fixture(cls, path: Path):
        raise ValueError("use fresh v4 create_rehearsal; no v3 adoption")

    @staticmethod
    def _read_store_id(db):
        _check(db.execute("PRAGMA application_id").fetchone()[0] == _APP_ID and
               db.execute("PRAGMA user_version").fetchone()[0] == 4)
        rows = db.execute("SELECT singleton,store_id FROM fixture_identity LIMIT 2").fetchall()
        _check(len(rows) == 1 and rows[0][0] == 1 and _hex(rows[0][1]))
        return rows[0][1]

    @classmethod
    def create_rehearsal(cls, path: Path):
        # Only a new fixture path; no migration or adoption of existing stores.
        original = ShadowManagedStore.create_fixture(path)
        with closing(original._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                _check(not db.execute("SELECT 1 FROM managed_jobs LIMIT 1").fetchone())
                db.execute(_CLAIMS)
                db.execute(_TERMINAL)
                db.execute(_ROUNDS)
                db.execute(_NO_REPLAY)
                db.execute(_NO_REQUEST_REPLAY)
                db.execute("PRAGMA user_version=4")
                db.commit()
            except BaseException:
                db.rollback()
                raise
        return cls(path, expected_store_id=original.store_id)

    @classmethod
    def _initialize_pinned_empty_rehearsal(cls, path, *, expected_store_id, expected_file_id, observe_lease):
        """Private fresh initialization only. Synthetic callbacks are not native proof.

        The future protected service must keep its exclusive lock and retained
        root/DB handles throughout, supply independent stat identity, prove the
        named object at every callback, and reject journal/sidecars pre-open.
        Never creates or replaces the file, migrates, recovers or dispatches.
        A failure after commit preserves evidence and is not retryable here.
        """
        _check(_hex(expected_store_id) and expected_store_id != "0" * 32 and
               type(expected_file_id) is tuple and len(expected_file_id) == 2 and
               all(type(n) is int and n >= 0 for n in expected_file_id) and expected_file_id[1] > 0 and
               callable(observe_lease))
        path = Path(path).absolute()
        _check(path == path.resolve())

        def verify(phase, *, empty=False):
            # Match the existing retained-restart observation discipline.
            # These native-looking fields are still only disposable stat facts;
            # they cannot establish protected handle provenance.
            def direct_stat(info):
                _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                       info.st_ino > 0 and not (getattr(info, "st_file_attributes", 0) & 0x400))
                return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                        getattr(info, "st_birthtime_ns", None))

            def path_check():
                info = direct_stat(path.lstat())
                _check(info[:2] == expected_file_id and (not empty or info[2] == 0))
                dirty = phase == "dirty_precommit"
                journal = None
                for suffix in ("-journal", "-wal", "-shm"):
                    try:
                        sidecar = Path(str(path) + suffix).lstat()
                    except FileNotFoundError:
                        _check(suffix != "-journal" or not dirty)
                    else:
                        _check(suffix == "-journal" and dirty)
                        journal = direct_stat(sidecar)
                        _check(journal[0] == info[0] and journal[1] != info[1] and journal[2] > 0)
                return info, journal

            before = path_check()
            _check(observe_lease(phase) is True)
            _check(path_check() == before)

        verify("preopen", empty=True)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                     timeout=1, isolation_level=None)) as db:
            verify("opened_empty", empty=True)
            _check(db.execute("PRAGMA journal_mode").fetchone()[0] == "delete")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            try:
                _check(db.execute("PRAGMA application_id").fetchone()[0] == 0 and
                       db.execute("PRAGMA user_version").fetchone()[0] == 0 and
                       not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone())
                _initialize_managed_schema(db, expected_store_id)
                for sql in (_CLAIMS, _TERMINAL, _ROUNDS, _NO_REPLAY, _NO_REQUEST_REPLAY):
                    db.execute(sql)
                db.execute("PRAGMA user_version=4")
                _check(cls._read_store_id(db) == expected_store_id and
                       db.execute("PRAGMA integrity_check").fetchall() == [("ok",)] and
                       not db.execute("PRAGMA foreign_key_check").fetchone())
                verify("dirty_precommit")
                db.commit()
            except BaseException:
                db.rollback()
                raise
        verify("committed_clean")
        # Readback through the existing v4 fixture checks, never retry on failure.
        store = cls(path, expected_store_id=expected_store_id)
        _check(store._file_id == expected_file_id)
        verify("readback_clean")
        return store

    def _check_store(self, db):
        super()._check_store(db)
        expected = {"protected_claims": _CLAIMS, "released_jobs": _TERMINAL,
                    "reject_released_reuse": _NO_REPLAY,"reject_released_request":_NO_REQUEST_REPLAY,
                    "collector_round_claims":_ROUNDS}
        actual = dict(db.execute("SELECT name,sql FROM sqlite_master WHERE name IN (?,?,?,?,?)", tuple(expected)))
        _check(actual == expected)
        triggers=dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger' LIMIT 3"))
        _check(triggers=={"reject_released_reuse":_NO_REPLAY,"reject_released_request":_NO_REQUEST_REPLAY})
        _check(not db.execute("SELECT 1 FROM protected_claims LIMIT 1 OFFSET 4096").fetchone() and
               not db.execute("SELECT 1 FROM released_jobs LIMIT 1 OFFSET 4096").fetchone() and
               not db.execute("SELECT 1 FROM collector_round_claims LIMIT 1 OFFSET 4096").fetchone())
        active = db.execute("""SELECT j.job_id,j.state,c.generation,c.source,c.request_sha256,c.binding_id,c.request_consumed
            FROM managed_jobs j LEFT JOIN protected_claims c ON c.job_id=j.job_id LIMIT 4097""").fetchall()
        _check(len(active) <= 4096 and len(active) == db.execute("SELECT COUNT(*) FROM protected_claims").fetchone()[0])
        generations={}
        for job, state, generation, source, digest, binding, consumed in active:
            generations[generation]=generations.get(generation,0)+1
            _check(_hex(generation) and source in SOURCES and _hex(digest, _HEX64) and
                   (binding is None or _hex(binding)) and
                   type(consumed) is int and consumed in (0,1) and (not consumed or binding is not None) and
                   (state != "PENDING" or (binding is None and not consumed)) and (state != "OBSERVED" or binding is not None))
        _check(not db.execute("""SELECT 1 FROM managed_jobs j JOIN released_jobs r
            ON j.job_id=r.job_id OR j.token=r.token LIMIT 1""").fetchone())
        _check(not db.execute("""SELECT 1 FROM protected_claims c JOIN released_jobs r
            ON c.request_sha256=r.request_sha256 LIMIT 1""").fetchone())
        for job, token, request, body, digest in db.execute("SELECT job_id,token,request_sha256,payload,payload_sha256 FROM released_jobs"):
            _check(type(job) is str and 0 < len(job) <= 200 and _hex(token) and _hex(request,_HEX64) and
                   type(body) is str and 0 < len(body) <= 16384 and body.isascii() and _hash(body) == digest)
            row = json.loads(body)
            _check(type(row) is dict and set(row) == {"job", "claim", "events", "exit"} and
                   row["job"][0] == job and row["job"][1] == token and row["job"][2] == "OBSERVED" and row["claim"][2]==request and _hex(row["claim"][0]))
            generation=row["claim"][0]
            generations[generation]=generations.get(generation,0)+1
        for digest,generation,job,request in db.execute("SELECT round_sha256,generation,job_id,request_sha256 FROM collector_round_claims"):
            _check(_hex(digest,_HEX64) and _hex(generation) and generation!="0"*32 and
                   _hex(request,_HEX64) and type(job) is str and 0<len(job)<=200 and generations.get(generation)==1)
            active=db.execute("SELECT generation,request_sha256 FROM protected_claims WHERE job_id=?",(job,)).fetchall()
            terminal=db.execute("SELECT request_sha256,payload FROM released_jobs WHERE job_id=?",(job,)).fetchall()
            _check(len(active)+len(terminal)==1)
            if active: _check(active==[(generation,request)])
            else: _check(terminal[0][0]==request and json.loads(terminal[0][1])["claim"][0]==generation)
        self._check_path()

    # Do NOT expose these inherited methods as IPC endpoints. Reject direct
    # v3 operations on v4; all mutations require immutable request/token pins.
    def begin_fixture(self, **kwargs):
        return _hold("v4 requires closed claim contract")

    def begin_inventory_fixture(self, **kwargs):
        return _hold("v4 requires closed claim contract")

    def bind_fixture(self, *args, **kwargs):
        return _hold("v4 requires token-bound worker observation")

    def _check_expected(self, expected_store_id, generation, owner):
        _check(type(expected_store_id) is str and expected_store_id == self.store_id and _hex(generation) and generation!="0"*32 and
               _identity(owner) and owner.platform == "windows")

    @staticmethod
    def _inventory_check(rows, evidence, now, source, owner):
        reason = _compare(rows, evidence.reports, evidence.scan, evidence.snapshot,
                          evidence.generation, evidence.started_at, now, evidence.source_pins)
        return reason or _compare_owner_pins(evidence.reports, evidence.source_owner_pins, source, owner)

    @staticmethod
    def _freeze(evidence):
        _check(type(evidence) is InventoryEvidence and type(evidence.source_pins) is dict and
               len(evidence.source_pins) <= 4096 and type(evidence.source_owner_pins) is dict and
               len(evidence.source_owner_pins) == len(SOURCES))
        return InventoryEvidence(evidence.generation, evidence.started_at, evidence.reports,
                                 evidence.scan, evidence.snapshot, evidence.source_pins.copy(),
                                 evidence.source_owner_pins.copy())

    def claim_round_rehearsal(self, *, expected_store_id, job_id, generation, source, request_sha256,
                              owner, verify_owner, round_evidence, expected_round_sha256, ram_mib, vram_mib, gpu):
        """Consume a pinned retained collector rehearsal exactly once; no real authority."""
        from .governor_collectors import FixtureRound
        try:
            _check(type(round_evidence) is FixtureRound and _hex(expected_round_sha256,_HEX64)
                   and round_evidence.digest()==expected_round_sha256
                   and round_evidence.store_id==expected_store_id and round_evidence.generation==generation
                   and _number(round_evidence.deadline) and time.monotonic()<round_evidence.deadline)
            facts=InventoryEvidence(generation,round_evidence.started_at,round_evidence.reports,
                round_evidence.scan,round_evidence.snapshot,dict(round_evidence.source_pins),
                dict(round_evidence.source_owner_pins))
            _check(tuple(s for s,_,_ in round_evidence.frame_pins)==SOURCES and
                   len({nonce for _,nonce,_ in round_evidence.frame_pins})==len(SOURCES) and
                   all(_hex(nonce) and _hex(digest,_HEX64) for _,nonce,digest in round_evidence.frame_pins))
            return self._claim_rehearsal(expected_store_id=expected_store_id,job_id=job_id,generation=generation,
                source=source,request_sha256=request_sha256,owner=owner,verify_owner=verify_owner,evidence=facts,
                ram_mib=ram_mib,vram_mib=vram_mib,gpu=gpu,round_pin=(expected_round_sha256,round_evidence.deadline))
        except (sqlite3.Error,OSError,ValueError,TypeError,OverflowError,RuntimeError,LookupError,AttributeError):
            return _hold("round rejected")

    def claim_rehearsal(self, *, expected_store_id, job_id, generation, source, request_sha256,
                        owner, verify_owner, evidence, ram_mib, vram_mib, gpu):
        return self._claim_rehearsal(expected_store_id=expected_store_id,job_id=job_id,generation=generation,
            source=source,request_sha256=request_sha256,owner=owner,verify_owner=verify_owner,evidence=evidence,
            ram_mib=ram_mib,vram_mib=vram_mib,gpu=gpu,round_pin=None)

    def _claim_rehearsal(self, *, expected_store_id, job_id, generation, source, request_sha256,
                        owner, verify_owner, evidence, ram_mib, vram_mib, gpu, round_pin):
        try:
            self._check_expected(expected_store_id, generation, owner)
            _check(source in SOURCES and _hex(request_sha256, _HEX64) and callable(verify_owner))
            facts = self._freeze(evidence)
            _check(facts.generation == generation)
            def check_inventory(rows, snap, now):
                if round_pin is not None and time.monotonic()>=round_pin[1]:
                    return "expired collector round"
                return self._inventory_check(rows,facts,now,source,owner)

            def record_claim(db):
                # Legacy-to-legacy rehearsal remains compatible. A retained
                # generation cannot mix with legacy claims or any other round.
                _check(not db.execute("SELECT 1 FROM collector_round_claims WHERE generation=?",(generation,)).fetchone())
                if round_pin is not None:
                    _check(not db.execute("SELECT 1 FROM protected_claims WHERE generation=? LIMIT 1",(generation,)).fetchone())
                    for (body,) in db.execute("SELECT payload FROM released_jobs"):
                        _check(json.loads(body)["claim"][0]!=generation)
                    _check(time.monotonic()<round_pin[1])
                claim=(job_id,generation,source,request_sha256,None,0)
                db.execute("INSERT INTO protected_claims VALUES(?,?,?,?,NULL,0)",claim[:4])
                _check(db.execute("SELECT job_id,generation,source,request_sha256,binding_id,request_consumed FROM protected_claims WHERE job_id=?",(job_id,)).fetchone()==claim)
                if round_pin is not None:
                    pin=(round_pin[0],generation,job_id,request_sha256)
                    db.execute("INSERT INTO collector_round_claims VALUES(?,?,?,?)",pin)
                    _check(db.execute("SELECT round_sha256,generation,job_id,request_sha256 FROM collector_round_claims WHERE round_sha256=?",(round_pin[0],)).fetchone()==pin)

            def check_final_round_deadline():
                _check(time.monotonic()<round_pin[1])

            result = self._begin_fixture(job_id=job_id, ram_mib=ram_mib, vram_mib=vram_mib, gpu=gpu,
                sample=lambda: facts.snapshot, owner=owner, verify_owner=verify_owner,
                inventory_check=check_inventory,record_claim=record_claim,
                before_commit=check_final_round_deadline if round_pin is not None else None)
            return {**result, "authorizes_dispatch": False, "releases_resources": False, "inventory_verified": False}
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError, RuntimeError, LookupError, AttributeError):
            return _hold("claim rejected")

    def _pinned(self, db, job_id, token, generation, request_sha256, owner, state):
        _check(type(job_id) is str and 0 < len(job_id) <= 200 and _hex(token) and _hex(request_sha256, _HEX64))
        row = db.execute("""SELECT job_id,token,state,ram_mib,vram_mib,gpu,platform,pid,epoch,birth,
            created,updated,owner_platform,owner_pid,owner_epoch,owner_birth FROM managed_jobs WHERE job_id=?""", (job_id,)).fetchone()
        claim = db.execute("SELECT generation,source,request_sha256,binding_id,request_consumed FROM protected_claims WHERE job_id=?", (job_id,)).fetchone()
        _check(row is not None and claim is not None and row[1]==token and row[2]==state and
               _owner_from_row(row[12:])==owner and claim[0]==generation and claim[2]==request_sha256)
        return row, claim

    def bind_rehearsal(self, *, expected_store_id, job_id, token, generation, request_sha256,
                       owner, verify_owner, observe_worker):
        try:
            self._check_expected(expected_store_id,generation,owner)
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    self._check_store(db); _inventory_rows(db)
                    self._pinned(db,job_id,token,generation,request_sha256,owner,"PENDING")
                    _check_owner(owner,verify_owner)
                    pin=observe_worker()
                    _check(type(pin) is WorkerBinding and _identity(pin.identity) and pin.identity.platform=="windows" and
                           pin.identity.pid!=owner.pid and pin.generation==generation and _hex(pin.binding_id) and
                           pin.suspended is True and pin.contained is True and observe_worker()==pin)
                    _check(not db.execute("SELECT 1 FROM managed_jobs WHERE pid=? LIMIT 1",(pin.identity.pid,)).fetchone())
                    now=time.time(); w=pin.identity
                    _check(db.execute("UPDATE managed_jobs SET state='OBSERVED',platform=?,pid=?,epoch=?,birth=?,updated=? WHERE job_id=? AND state='PENDING'",
                                      (w.platform,w.pid,w.epoch,w.birth,now,job_id)).rowcount==1)
                    _check(db.execute("UPDATE protected_claims SET binding_id=? WHERE job_id=? AND binding_id IS NULL",(pin.binding_id,job_id)).rowcount==1)
                    db.execute("INSERT INTO events(job_id,state,reason,ts) VALUES(?,'OBSERVED','identity_observed',?)",(job_id,now))
                    _check_owner(owner,verify_owner); _check(observe_worker()==pin); self._check_store(db); _inventory_rows(db)
                    db.commit(); return _result("SHADOW_BOUND")
                except BaseException:
                    db.rollback(); raise
        except (sqlite3.Error,OSError,ValueError,TypeError,OverflowError,RuntimeError,LookupError,AttributeError):
            return _hold("bind rejected; pending remains reserved")

    def consume_request_rehearsal(self, *, expected_store_id, job_id, token, generation, request_sha256,
                                  owner, verify_owner, observe_ready, evidence):
        """One durable request consumption rehearsal, AFTER runtime readiness.

        The native broker must not send a prompt from this result. A future
        authenticated service must use its own separately reviewed live path.
        A crash after commit is nonreplayable even if no request was sent.
        """
        try:
            self._check_expected(expected_store_id,generation,owner); facts=self._freeze(evidence)
            _check(facts.generation==generation)
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    self._check_store(db); rows=_inventory_rows(db)
                    row,claim=self._pinned(db,job_id,token,generation,request_sha256,owner,"OBSERVED")
                    _check(claim[4]==0); _check_owner(owner,verify_owner); worker=ProcessIdentity(*row[6:10])
                    ready=observe_ready()
                    _check(type(ready) is WorkerReady and ready.identity==worker and ready.generation==generation and
                           ready.binding_id==claim[3] and ready.runtime_ready is True and ready.contained is True and ready.no_request_in_flight is True)
                    ram,vram=db.execute("SELECT COALESCE(SUM(ram_mib),0),COALESCE(SUM(vram_mib),0) FROM managed_jobs").fetchone()
                    def observe_budget(now):
                        _check(not self._inventory_check(rows,facts,now,claim[1],owner) and
                               not _budget_hold_reason(facts.snapshot,ram=ram,vram=vram,gpu=False,reserved_gpu=0,now=now))
                    observe_budget(time.time())
                    _check(db.execute("UPDATE protected_claims SET request_consumed=1 WHERE job_id=? AND request_consumed=0",(job_id,)).rowcount==1)
                    _check_owner(owner,verify_owner); _check(observe_ready()==ready); observe_budget(time.time())
                    self._check_store(db); _inventory_rows(db)
                    # No observation renewal: revalidate retained facts after
                    # final storage verification, immediately before commit.
                    observe_budget(time.time())
                    db.commit(); return _result("SHADOW_REQUEST_CONSUMED")
                except BaseException:
                    db.rollback(); raise
        except (sqlite3.Error,OSError,ValueError,TypeError,OverflowError,RuntimeError,LookupError,AttributeError):
            return _hold("request consumption rejected; no dispatch")

    @staticmethod
    def _exit_ok(fact, worker, generation, binding, gpu, now):
        return (type(fact) is WorkerExit and fact.identity==worker and fact.generation==generation and
            fact.binding_id==binding and fact.retained_handle_signaled is True and fact.job_empty is True and
            fact.runtime_idle is True and type(fact.no_resident_gpu_model) is bool and
            (not gpu or fact.no_resident_gpu_model is True) and
            _number(fact.captured_at) and 0<=now-fact.captured_at<=5)

    def release_rehearsal(self, *, expected_store_id, job_id, token, generation, request_sha256,
                          owner, verify_owner, observe_exit, evidence):
        try:
            self._check_expected(expected_store_id,generation,owner); facts=self._freeze(evidence)
            _check(facts.generation==generation)
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    self._check_store(db); rows=_inventory_rows(db)
                    row,claim=self._pinned(db,job_id,token,generation,request_sha256,owner,"OBSERVED")
                    _check_owner(owner,verify_owner); worker=ProcessIdentity(*row[6:10]); first=observe_exit()
                    _check(self._exit_ok(first,worker,generation,claim[3],bool(row[5]),time.time()))
                    remaining=[r for r in rows if r[0]!=job_id]; _check(len(remaining)==len(rows)-1)
                    _check(not self._inventory_check(remaining,facts,time.time(),claim[1],owner))
                    events=db.execute("SELECT state,reason,ts FROM events WHERE job_id=? ORDER BY id",(job_id,)).fetchall()
                    body=_json({"job":row,"claim":claim,"events":events,"exit":[first.identity.platform,first.identity.pid,
                        first.identity.epoch,first.identity.birth,first.generation,first.binding_id,first.captured_at,
                        first.retained_handle_signaled,first.job_empty,first.runtime_idle,first.no_resident_gpu_model]})
                    _check(len(body)<=16384)
                    db.execute("INSERT INTO released_jobs VALUES(?,?,?,?,?)",(job_id,token,request_sha256,body,_hash(body)))
                    _check(db.execute("DELETE FROM events WHERE job_id=?",(job_id,)).rowcount==len(events))
                    _check(db.execute("DELETE FROM protected_claims WHERE job_id=?",(job_id,)).rowcount==1)
                    _check(db.execute("DELETE FROM managed_jobs WHERE job_id=? AND state='OBSERVED'",(job_id,)).rowcount==1)
                    _check_owner(owner,verify_owner); last=observe_exit(); now=time.time()
                    _check(self._exit_ok(last,worker,generation,claim[3],bool(row[5]),now) and last.identity==first.identity)
                    _check(not self._inventory_check(remaining,facts,now,claim[1],owner))
                    self._check_store(db); _inventory_rows(db)
                    final_now=time.time()
                    _check(self._exit_ok(first,worker,generation,claim[3],bool(row[5]),final_now) and
                           self._exit_ok(last,worker,generation,claim[3],bool(row[5]),final_now) and
                           not self._inventory_check(remaining,facts,final_now,claim[1],owner))
                    db.commit(); return _result("SHADOW_RELEASED")
                except BaseException:
                    db.rollback(); raise
        except (sqlite3.Error,OSError,ValueError,TypeError,OverflowError,RuntimeError,LookupError,AttributeError):
            return _hold("release rejected; reservation retained")

    @classmethod
    def _reconcile_retained_rehearsal(cls, path, *, expected_store_id,
                                      expected_file_id, expected_lease_ids, observe_lease):
        """Private clean-restart rehearsal under a retained lease-shaped observer.

        This checks callback consistency, not native provenance. There is no
        service wiring or authority, and an existing hot journal is never
        opened. A failed postcommit readback cannot undo committed uncertainty;
        callers must preserve evidence, not retry or release capacity.
        """
        from .governor_windows_store_lease import LeaseObservation, _identity

        path = Path(path).absolute()
        _check(path.resolve(strict=True) == path and _hex(expected_store_id) and
               type(expected_file_id) is tuple and len(expected_file_id) == 2 and
               all(type(n) is int and n >= 0 for n in expected_file_id) and expected_file_id[1] > 0 and
               type(expected_lease_ids) is tuple and len(expected_lease_ids) == 3 and
               len(set(expected_lease_ids)) == 3 and all(_identity(i) for i in expected_lease_ids) and
               len({i.split(":")[0] for i in expected_lease_ids}) == 1 and callable(observe_lease))

        def direct_stat(info):
            _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0 and
                   info.st_ino > 0 and not (getattr(info,"st_file_attributes",0) & 0x400))
            return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,
                    getattr(info,"st_birthtime_ns",None))

        def path_check(dirty):
            info = direct_stat(path.lstat())
            _check(info[:2] == expected_file_id)
            journal = None
            for suffix in ("-wal", "-shm", "-journal"):
                try:
                    sidecar = Path(str(path) + suffix).lstat()
                except FileNotFoundError:
                    _check(suffix != "-journal" or not dirty)
                else:
                    _check(suffix == "-journal" and dirty)
                    journal = direct_stat(sidecar)
                    _check(journal[0] == info[0] and journal[1] != info[1])
            return info,journal

        def verify(phase):
            dirty = phase == "dirty"
            before = path_check(dirty)
            obs = observe_lease(phase)
            _check(type(obs) is LeaseObservation and obs.phase == phase and obs.store_id == expected_store_id and
                   (obs.root_id, obs.database_id, obs.lock_id) == expected_lease_ids and
                   all(getattr(obs,k) is False for k in ("database_store_id_verified","journal_contents_verified",
                       "native_recovery_verified","authorizes_dispatch","releases_resources","inventory_verified")))
            _check((dirty and _identity(obs.journal_id) and obs.journal_id not in expected_lease_ids and
                    obs.journal_id.split(":")[0] == expected_lease_ids[0].split(":")[0]) or
                   (not dirty and obs.journal_id is None))
            _check(path_check(dirty) == before)

        verify("preopen")  # Before constructor or SQLite can encounter hot journal.
        store = cls(path, expected_store_id=expected_store_id)
        _check(store._file_id == expected_file_id)
        verify("preopen")
        with closing(store._connect()) as db:
            _check(db.execute("PRAGMA journal_mode").fetchone()[0] == "delete")
            verify("preopen")
            db.execute("BEGIN IMMEDIATE")
            try:
                store._check_store(db)
                before = _restart_snapshot(db)
                dirty = any(row[2] != "UNCERTAIN" for row in before[0])
                reported = store._reconcile_rows(db, lambda _: None)
                store._check_store(db)
                committed = _restart_snapshot(db)
                result = _restart_conservation(before, committed)
                _check(reported == result)
                verify("dirty" if dirty else "clean")
                # A fixture callback must not perform an unobserved rewrite
                # between the conservation check and commit.
                store._check_store(db)
                _check(_restart_snapshot(db) == committed)
                db.commit()
            except BaseException:
                db.rollback()
                raise
        verify("clean")
        # Independent read-only re-open, no token or worker authority returned.
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1,
                                     isolation_level=None)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            store._check_store(db)
            _check(_restart_snapshot(db) == committed)
            store._check_store(db)
        verify("clean")
        return [{**row, "inventory_verified": False} for row in result]

    def reconcile_fixture(self, *, probe=None):
        # Crash/restart destroys retained broker-owned process/job handles.
        # Even a live matching PID is not sufficient to resume or release work.
        return [{**row, "inventory_verified": False}
                for row in super().reconcile_fixture(probe=lambda _: None)]
