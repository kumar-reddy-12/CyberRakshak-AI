"""Bounded, opt-in shared demo access. No credentials or evidence are stored here."""
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Lock
from .sarvam import SarvamError

SESSION_LIMITS = {"chat": 3, "tts": 1, "stt": 1}
SERVER_LIMIT = 50
MAX_IN_FLIGHT = 2
_FEATURES = {
    "/v2/chat/completions": "chat",
    "/text-to-speech": "tts",
    "/speech-to-text": "stt",
}


class DemoLimitError(SarvamError):
    """A safe quota message; no credential or provider details."""


@dataclass
class SessionBudget:
    used: dict = field(default_factory=lambda: {name: 0 for name in SESSION_LIMITS})


class DemoBudget:
    """One instance per running app process; counters reset on a process restart.

    All allowance checks and reservations share one lock. A reservation counts
    every attempted request, including network failures. No automatic refund.
    The lock is released before calling the network.
    """

    def __init__(self):
        self._lock = Lock()
        self._total = 0
        self._in_flight = 0

    def remaining(self, session):
        with self._lock:
            return (
                max(0, SERVER_LIMIT - self._total),
                {name: max(0, cap - session.used.get(name, 0))
                 for name, cap in SESSION_LIMITS.items()},
            )

    @contextmanager
    def reserve(self, path, session):
        feature = _FEATURES.get(path)
        if feature is None:
            raise DemoLimitError("This endpoint is not available in public demo mode.")
        with self._lock:
            if self._total >= SERVER_LIMIT:
                raise DemoLimitError("The shared demo allowance is exhausted. Use local analysis or your own API key.")
            if session.used.get(feature, 0) >= SESSION_LIMITS[feature]:
                raise DemoLimitError("This session's demo allowance for that feature is exhausted. Use local analysis or your own API key.")
            if self._in_flight >= MAX_IN_FLIGHT:
                raise DemoLimitError("The public demo is busy. Please try again shortly.")
            self._total += 1
            session.used[feature] = session.used.get(feature, 0) + 1
            self._in_flight += 1
        try:
            yield
        finally:
            with self._lock:
                self._in_flight -= 1


# Module-level singleton survives Streamlit script reruns and UI cache clearing.
# A process restart or module reload resets it; this is not durable storage.
GLOBAL_DEMO_BUDGET = DemoBudget()


def demo_configuration(environ):
    """Never fall back to a personal or legacy local API key."""
    enabled = str(environ.get("CYBERRAKSHAK_PUBLIC_DEMO", "")).strip().lower() == "true"
    raw_key = environ.get("CYBERRAKSHAK_DEMO_API_KEY", "")
    key = raw_key.strip() if isinstance(raw_key, str) else ""
    valid = bool(key and key.isascii() and not any(c.isspace() for c in key))
    return key if enabled and valid else ""
