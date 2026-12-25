"""Explicit opt-in live diagnostics using only project-owned synthetic material."""
from datetime import datetime, timezone
from time import monotonic
from .engine import assess
from .sarvam import SarvamError, CHAT_MODEL, STT_MODEL, TTS_MODEL, validate_wav

SYNTHETIC_MESSAGE = "Your bank account will be suspended immediately. Share your OTP to update KYC. http://bank-review.example"
SYNTHETIC_SPEECH = "Always verify unexpected requests."
def run_diagnostics(client):
    """Each attempted check consumes credits. Do not call automatically.

    API output is not stored. Only model, status, latency and sanitized status text
    appear in the returned report. The STT call uses newly generated speech.
    """
    rows = []
    def check(feature, model, operation):
        start = monotonic()
        try:
            result = operation()
            rows.append({"service": feature, "model": model, "status": "PASSED",
                         "latency_ms": round((monotonic() - start)*1000),
                         "details": "Valid response received."})
            return result
        except (SarvamError, ValueError):
            # A sanitized status avoids leaking third-party error response bodies.
            rows.append({"service": feature, "model": model, "status": "FAILED",
                         "latency_ms": round((monotonic() - start)*1000),
                         "details": "Request or response validation failed. Check API key, credits, model access and network."})
            return None

    a = assess(SYNTHETIC_MESSAGE)
    check("Sarvam 105B", CHAT_MODEL, lambda: client.analyze(a.redacted_text, a.report(), "English"))
    def synthesize():
        data = client.speak(SYNTHETIC_SPEECH, "en-IN")
        validate_wav(data)
        return data
    audio = check("Bulbul", TTS_MODEL, synthesize)
    if audio:
        check("Saaras", STT_MODEL, lambda: client.transcribe(audio))
    else:
        rows.append({"service": "Saaras", "model": STT_MODEL, "status": "BLOCKED",
                     "latency_ms": None, "details": "Synthetic audio generation failed; test Saaras manually with a short non-sensitive recording."})
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "test_type": "Live API connectivity and response format check; synthetic data only",
        "passed": sum(row["status"] == "PASSED" for row in rows),
        "failed": sum(row["status"] == "FAILED" for row in rows),
        "blocked": sum(row["status"] == "BLOCKED" for row in rows),
        "checks": rows,
        "limitations": "A pass confirms a usable API response, not detection accuracy, language quality, or real-world security."
    }
