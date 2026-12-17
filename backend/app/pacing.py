"""Target pacing - a per-pentest NOISE PROFILE that keeps agent traffic low and slow.

A production or WAF-protected target punishes bursts: an IP ban or a tripped rate limiter ends the engagement
early and a flood of 503s looks like a finding that isn't one. The operator picks a profile per pentest
(``noise_profile``: off | quiet | balanced | aggressive); with ``off`` (the default) nothing here does anything.

Two halves:

* **Enforced pacing** for the traffic sonata itself sends (``http_request``, ``raw_http_request`` and an
  operator replay of recorded evidence): per target host:port there is a minimum interval between request
  starts (with random jitter), a cap on requests in flight, and a back-off window after the target answers
  429 / 503 (honouring ``Retry-After`` up to the profile's ceiling). Throttling is reported back to the model
  as a short note, never retried silently - the evidence of every request stays exactly what was sent.
* **Prompt guidance** for roles that can run a shell: the scanners an agent launches itself are outside
  sonata's reach, so the system prompt names concrete rate flags for the common tools.

Pure module state (no FastAPI). The clock, sleep and random source are module attributes so tests can drive
time deterministically.
"""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any

from .scope import endpoint_from_url

__all__ = ["PROFILES", "Profile", "profile_for", "paced", "prompt_block", "reset"]

THROTTLE_STATUSES = frozenset({429, 503})


@dataclass(frozen=True)
class Profile:
    name: str
    rate: float          # request starts per second, per target host:port
    in_flight: int       # concurrent requests per target host:port
    jitter: float        # extra random delay, as a fraction of the base interval (0.3 = up to +30 %)
    backoff_s: float     # first back-off after a 429/503 without Retry-After (doubles on each repeat)
    backoff_max_s: float  # ceiling for any back-off, including a server-supplied Retry-After

    @property
    def interval(self) -> float:
        return 1.0 / self.rate if self.rate > 0 else 0.0


PROFILES: dict[str, Profile] = {
    "quiet": Profile("quiet", rate=1.0, in_flight=1, jitter=0.6, backoff_s=10.0, backoff_max_s=180.0),
    "balanced": Profile("balanced", rate=4.0, in_flight=2, jitter=0.3, backoff_s=4.0, backoff_max_s=90.0),
    "aggressive": Profile("aggressive", rate=12.0, in_flight=4, jitter=0.1, backoff_s=2.0, backoff_max_s=30.0),
}

# Test seams.
_clock = time.monotonic
_sleep = asyncio.sleep
_random = random.random


def profile_for(pentest: dict | None) -> Profile | None:
    """The pentest's active profile, or None when pacing is off / unset / unknown."""
    name = str((pentest or {}).get("noise_profile") or "off").strip().lower()
    return PROFILES.get(name)


@dataclass
class _HostState:
    next_start: float = 0.0
    backoff_until: float = 0.0
    throttled: int = 0  # consecutive 429/503 answers
    sem: asyncio.Semaphore | None = None
    sem_size: int = 0
    loop: Any = None


_STATE: dict[tuple[str, str], _HostState] = {}


def reset() -> None:
    """Forget all per-host state (tests; also safe at any time - it only drops pacing history)."""
    _STATE.clear()


def host_key(target: str) -> str:
    """``host:port`` for a URL or a bare ``host[:port]`` (lower-cased; '' when nothing parses)."""
    t = (target or "").strip()
    if not t:
        return ""
    ep = endpoint_from_url(t if "://" in t else f"http://{t}")
    if ep is None:
        return t.lower()
    return f"{ep.host}:{ep.port}" if ep.port is not None else ep.host


def _state(pid: str, key: str, prof: Profile) -> _HostState:
    st = _STATE.setdefault((pid, key), _HostState())
    loop = asyncio.get_running_loop()
    # A semaphore is bound to the loop it is first used on; recreate it for a new loop or a changed profile.
    if st.sem is None or st.loop is not loop or st.sem_size != prof.in_flight:
        st.sem, st.sem_size, st.loop = asyncio.Semaphore(max(1, prof.in_flight)), prof.in_flight, loop
    return st


def retry_after_seconds(value: str | None, now_wall: float | None = None) -> float | None:
    """Parse a Retry-After header (delta seconds or an HTTP date). None when absent or unparsable."""
    v = (value or "").strip()
    if not v:
        return None
    try:
        return max(0.0, float(v))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(v)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    return max(0.0, dt.timestamp() - (time.time() if now_wall is None else now_wall))


class paced:  # noqa: N801 - used as ``async with paced(...)``, reads like a function
    """Async context manager around ONE request to a target.

    ``async with paced(pentest, url) as p: ...; p.observe(status, retry_after)``. With pacing off it is a
    no-op. ``p.note`` is a model-facing sentence when the request was delayed or the target throttled us."""

    def __init__(self, pentest: dict | None, target: str) -> None:
        self.profile = profile_for(pentest)
        self.pid = str((pentest or {}).get("id") or "")
        self.key = host_key(target)
        self.waited = 0.0
        self.note = ""
        self._st: _HostState | None = None

    @property
    def active(self) -> bool:
        """True when a profile applies to this request (callers skip ``observe`` otherwise)."""
        return self.profile is not None and bool(self.key)

    async def __aenter__(self) -> "paced":
        prof = self.profile
        if prof is None or not self.key:
            return self
        st = self._st = _state(self.pid, self.key, prof)
        assert st.sem is not None
        await st.sem.acquire()
        try:
            now = _clock()
            start_at = max(now, st.next_start, st.backoff_until)
            # Reserve the slot before sleeping so concurrent callers queue behind each other.
            st.next_start = start_at + prof.interval * (1.0 + prof.jitter * _random())
            wait = start_at - now
            if wait > 0:
                self.waited = wait
                await _sleep(wait)
        except BaseException:
            st.sem.release()
            self._st = None
            raise
        return self

    def observe(self, status: int | None, retry_after: str | None = None) -> None:
        """Feed the target's answer back: a 429/503 opens a back-off window for this host."""
        prof, st = self.profile, self._st
        if prof is None or st is None:
            return
        if status in THROTTLE_STATUSES:
            st.throttled += 1
            hinted = retry_after_seconds(retry_after)
            delay = hinted if hinted is not None else prof.backoff_s * (2 ** (st.throttled - 1))
            delay = min(delay, prof.backoff_max_s)
            st.backoff_until = max(st.backoff_until, _clock() + delay)
            self.note = (f"PACING: the target answered {status} (throttled). Noise profile '{prof.name}' holds the "
                         f"next request to {self.key} for {delay:.0f}s - slow down and prefer fewer, targeted "
                         "requests; a 429/503 here is rate limiting, not a vulnerability.")
        elif status is not None:
            st.throttled = 0

    async def __aexit__(self, *exc: object) -> None:
        st, self._st = self._st, None
        if st is not None and st.sem is not None:
            st.sem.release()
        if self.waited >= 1.0 and not self.note and self.profile is not None:
            self.note = (f"PACING: this request waited {self.waited:.1f}s (noise profile '{self.profile.name}' "
                         f"for {self.key}).")


def prompt_block(pentest: dict | None, role_def: Any = None) -> str:
    """System-prompt guidance for a shell-capable role ('' when pacing is off or the role has no shell)."""
    prof = profile_for(pentest)
    if prof is None:
        return ""
    if role_def is not None:
        from .confinement import role_confinement
        if not role_confinement(role_def)["shell"]:
            return ""
    rate = max(1, int(prof.rate))
    conc = max(1, prof.in_flight)
    delay_ms = int(1000 / prof.rate) if prof.rate > 0 else 0
    timing = {"quiet": "-T2", "balanced": "-T3", "aggressive": "-T4"}[prof.name]
    return (
        f"\n\nTARGET NOISE PROFILE: {prof.name} (an operator setting). Keep every tool at or below {rate} "
        f"request(s) per second per host, at most {conc} in flight, about {delay_ms} ms apart. Rate flags for "
        f"common tools: nmap {timing} --max-rate {rate}; ffuf -rate {rate} -t {conc}; feroxbuster --rate-limit "
        f"{rate} -t {conc}; gobuster --delay {delay_ms}ms -t {conc}; nuclei -rl {rate} -c {conc}; sqlmap "
        f"--delay={1 / prof.rate:.2f} --threads=1; hydra -t {conc} -W 1. For anything else use the tool's own "
        "rate/delay option. Scan one host at a time; on HTTP 429 or 503 stop and back off instead of retrying "
        "harder. http_request / raw_http_request are paced for you; shell tools are not.\n"
    )
