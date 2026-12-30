"""Pure synthetic stage frame reference. No transport, telemetry, identity or dispatch."""
import re

PHASES = ("RECOVERY-ROOT", "ACCOUNT-CREATE", "STAGE-CREATE", "STAGE-EVIDENCE",
          "STAGE-REMOVE", "ACCOUNT-ARCHIVE", "STAGE-EVIDENCE-FINALIZE", "FINAL-VERIFY")
U64 = (1 << 64) - 1
PREFIX = "STAGE-SAMPLE-"


class FrameRejected(ValueError):
    pass


def require(condition):
    if not condition:
        raise FrameRejected("stage frame rejected; HOLD")


def number(token, maximum=U64):
    require(re.fullmatch(r"0|[1-9][0-9]{0,19}", token) is not None)
    value = int(token)
    require(value <= maximum)
    return value


def hexpin(token, width):
    require(re.fullmatch(r"[0-9a-f]{%d}" % width, token) is not None)
    require(any(ch != "0" for ch in token))
    return token


def binding(tokens):
    require(len(tokens) == 8)
    hexpin(tokens[0], 32)
    hexpin(tokens[1], 64)
    pids = [number(tokens[i], (1 << 32) - 1) for i in (2, 4, 6)]
    births = [number(tokens[i]) for i in (3, 5, 7)]
    require(all(pids) and len(set(pids)) == 3 and all(births))
    require(births[0] <= min(births[1:]))
    return tuple(tokens)


def tokenize(frame):
    require(type(frame) is bytes and 2 <= len(frame) <= 512 and frame[-1] == 10)
    require(all(32 <= ch <= 126 for ch in frame[:-1]))
    tokens = frame[:-1].decode("ascii").split(" ")
    require(all(tokens))
    return tokens


def canonical(tokens):
    return (" ".join(tokens) + "\n").encode("ascii")


class StageFrameSession:
    """Synthetic receiver transcript only. Request origin high; response origin actor.
    Medium relay must preserve exact bytes. No transport/identity authority.
    """
    authenticated_transport = native_evidence = authorizes_dispatch = complete_inventory = False

    def __init__(self, expected_binding):
        self._binding = binding(expected_binding)
        self._state = "CHALLENGE"
        self._nonces = set()
        self._nonce = None
        self._phase = 0
        self._previous = None
        self._request = self._accepted = self._remaining = None
        self._first_tick = self._last_tick = None
        self.failed = False
        self._checked_current = False
        self._synthetic_high_final_verified = False

    @property
    def shape_complete(self):
        return not self.failed and self._state == "COMPLETE" and self._checked_current

    def _clock(self, now):
        require(type(now) is int and 0 <= now <= U64)
        if self._first_tick is None:
            self._first_tick = now
        require(self._last_tick is None or now >= self._last_tick)
        require(now - self._first_tick < 240000)
        self._last_tick = now

    def _new_nonce(self, value):
        hexpin(value, 64)
        require(value not in self._nonces)
        self._nonces.add(value)
        self._nonce = value

    def _fresh_reply(self, age, now):
        require(self._request is not None)
        require(0 <= now-self._request < 5000)
        transfer = now - self._request
        require(0 <= age < 5000-transfer)
        self._accepted, self._remaining = now, 5000 - age - transfer

    def _metrics(self, values):
        ram, vram, avail, commit = values
        require(ram <= 12732 and vram <= 4800 and avail >= 768 and commit >= 768)
        if self._previous is not None:
            pr, pv, pa, pc = self._previous[-4:]
            require(ram >= pr and vram >= pv and avail <= pa and commit <= pc)

    def require_current(self, now, direct_ram):
        """Synthetic same-receipt check; direct_ram=(tick, used, available, commit)."""
        try:
            require(not self.failed)
            self._clock(now)
            require(self._state in ("GET", "STOP", "COMPLETE"))
            require(self._accepted is not None and 0 <= now-self._accepted < self._remaining)
            require(type(direct_ram) is tuple and len(direct_ram) == 4)
            require(all(type(v) is int and 0 <= v <= U64 for v in direct_ram))
            tick, used, available, commit = direct_ram
            require(tick == now and used <= 12732 and available >= 768 and commit >= 768)
            self._checked_current = True
            self._current_checked_at = now
        except Exception:
            self.failed = True
            raise FrameRejected("stage receipt expired or invalid; HOLD") from None

    def assert_synthetic_high_final_verified(self, now, assertion):
        """Explicit test assertion only; no actual stage/evidence verification."""
        try:
            require(not self.failed and self._state == "STOP" and self._phase == 8)
            require(self._checked_current and assertion is True)
            self._clock(now)
            require(self._current_checked_at == now and 0 <= now-self._accepted < self._remaining)
            self._synthetic_high_final_verified = True
        except Exception:
            self.failed = True
            raise FrameRejected("missing synthetic high final verification; HOLD") from None

    def accept(self, frame, now):
        """Validate one frame in order; return canonical same bytes or latch HOLD."""
        try:
            require(not self.failed)
            self._clock(now)
            t = tokenize(frame)
            require(len(t) >= 10 and t[0] == PREFIX + self._state)
            require(binding(t[1:9]) == self._binding)
            args = t[9:]
            s = self._state
            if s == "CHALLENGE":
                require(len(args) == 1)
                self._new_nonce(args[0])
                self._request = now
                self._state = "READY"
            elif s == "READY":
                # Payload echo: binding and nonce, not the differing verb.
                require(args == [self._nonce] and 0 <= now-self._request < 5000)
                self._state = "GET"
            elif s == "GET":
                require(len(args) == 4 and self._phase < 8)
                require(self._phase == 0 or (self._checked_current and
                        self._accepted is not None and 0 <= now-self._accepted < self._remaining))
                self._checked_current = False
                self._phase += 1
                require(args[:2] == [PHASES[self._phase-1], str(self._phase)])
                prev = self._previous[0] if self._previous else 0
                require(number(args[3], 241) == prev)
                self._new_nonce(args[2])
                self._request = now
                self._state = "LIVE"
            elif s == "LIVE":
                require(len(args) == 15 and args[:3] == [PHASES[self._phase-1], str(self._phase), self._nonce])
                require(args[-3:] == ["HOLD", "0", "0"])
                seq, cut, start, elapsed, age, *metrics = map(number, args[3:-3])
                require(1 <= seq <= 241 and cut <= start <= elapsed < 240000 and age == elapsed-start)
                if self._previous:
                    pseq, pstart, pelapsed = self._previous[:3]
                    require(seq > pseq and cut >= pelapsed and start > pstart and elapsed >= pelapsed)
                self._metrics(metrics)
                self._fresh_reply(age, now)
                self._previous = (seq, start, elapsed, *metrics)
                self._state = "GET" if self._phase < 8 else "STOP"
            elif s == "STOP":
                require(self._checked_current and self._synthetic_high_final_verified)
                require(self._accepted is not None and 0 <= now-self._accepted < self._remaining)
                require(len(args) == 3 and args[0] == "9" and number(args[2], 241) == self._previous[0])
                self._new_nonce(args[1])
                self._request = now
                self._checked_current = False
                self._state = "FINAL"
            elif s == "FINAL":
                require(len(args) == 16 and args[:2] == ["9", self._nonce])
                require(args[-6:] == ["1", "1", "0", "HOLD", "0", "0"])
                samples, seq, elapsed, age, *metrics = map(number, args[2:-6])
                pseq, pstart, pelapsed = self._previous[:3]
                require(samples == seq and 8 <= seq <= 241 and seq >= pseq)
                require(pelapsed <= elapsed < 240000 and age <= elapsed and elapsed-age >= pstart)
                self._metrics(metrics)
                self._fresh_reply(age, now)
                self._state = "COMPLETE"
            else:
                require(False)
            require(canonical(t) == frame)
            return canonical(t)
        except Exception:
            self.failed = True
            raise FrameRejected("stage frame rejected; HOLD") from None
