# CyberRakshak AI v2 prototype test report

Environment: Python 3.12.16, Streamlit 1.69.0, Linux cloud workspace.

| Test category | Result |
|---|---|
| Original local rules and mocked API contract checks | 32 passed |
| New diagnostic, response format and credential tests | 7 passed |
| Local Streamlit UI integration workflows | 2 passed |
| Total automated tests | 41 passed |
| Python source compilation | Passed |
| Streamlit server startup, localhost health endpoint and HTML response | Passed (cloud workspace, not the user's laptop) |
| Live Sarvam 105B | Not executed |
| Live Bulbul | Not executed |
| Live Saaras | Not executed |
| Windows execution of v2 | Not independently verified |

Reproduce the automated suite with:
```
python -m unittest discover -s tests -v
```

## Live checks

Use the API health check inside the app or `python test_sarvam.py`. Both require explicit consent and a valid key, and use synthetic text and newly synthesized audio only. Report timings are per-request observations and not comprehensive benchmarks. The diagnostic's three checks are counted as live passes only if the corresponding calls succeed. The automated mock results must not be described as live model validation.

The 41 tests do not establish fraud classification accuracy, multilingual quality, or production readiness. The local risk thresholds are heuristic. The app does not detect fraud definitively or inspect website reputation.

## User-reported live API results (25 December 2026)

The project operator reported the following successful live tests from the Windows laptop. These are user-provided observations, not independently executed in the cloud workspace.

| Service | Response check | Latency |
|---|---|---:|
| Sarvam 105B | PASSED | 4,683 ms |
| Bulbul | PASSED | 1,203 ms |
| Saaras | PASSED | 778 ms |

Total: 3 passed, 0 failed, 0 blocked. A separate user-provided report was validated as JSON with Telugu safety guidance, no API key or original message, and an unverified risk status. Full manual microphone/playback and high-risk UI acceptance have not been independently verified.
