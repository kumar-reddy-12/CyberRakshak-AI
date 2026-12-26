# CyberRakshak AI v3 – detection and session hardening

This release expands the local educational rules. Scores remain deterministic, use a cap of 100 and are **not calibrated probabilities**. No suspicious URLs are fetched. User-provided text remains untrusted evidence.

## Five regression scenarios
All examples are fictional. The v2 observations came from the hosted prototype; the v3 scores below were reproduced in local automated tests.

| Synthetic scenario | v2 heuristic | v3 heuristic |
|---|---:|---:|
| Advance fee and no-interview internship offer | 15 | 70 |
| Parcel fee, urgency and HTTP URL | 40 | 85 |
| Telugu bank-account threat and secret-code request | 15 | 70 |
| Genuine warning not to share credentials | 0 | 0 |
| Prize claim asking for UPI PIN | 45 | 80 |

- Credential requests now carry 40 points rather than 30; payment requests carry 30 rather than 15.
- A job, parcel or prize phrase is not a risk indicator by itself. Additional context such as a payment request, credential request or suspicious URL is required.
- More Telugu, Tamil and Hindi tokens and common inflections, Unicode normalization, Latin word boundaries and contrast/negation handling.
- A discrepancy between a low local score and a possible AI scam category displays a caution without rewriting the heuristic score.
- Clear session explicitly clears the message and manually entered API key, resets the language, clears results and rotates the voice recording widget. It does not delete information previously transmitted to a provider.
- Sidebar displays the current diagnostic response-check count instead of an unchanged "not verified" caption.
- The Sarvam response schema now includes a reward-scam category.

## Code review follow-up
The initial automated review raised seven medium and two low findings. Targeted regression tests now cover compatibility-character OTP/password redaction (including the mock outbound API payload), independent positive requests after warnings, related split fee requests, unrelated payment and category mentions, Hindi negation, prize-linked suspicious URLs and plural credentials. The demo guide and architecture now agree with the 95/100 example and score cap. Compatibility normalization may change formatting in redacted previews. These fixes are heuristic; arbitrary secrets and intent cannot be guaranteed to be detected.

## Verification
Local environment: Python 3.12.16, Streamlit 1.69.0. 66 unittest methods passed (including a subtest sweep of 27 synthetic fixtures and three UI workflows). Sarvam network calls in automated tests are mocked. The prior v2 hosted diagnostic observed all three live response checks pass (Sarvam 105B: 1339 ms; Bulbul: 1663 ms; Saaras: 1430 ms); these are not v3 live results or benchmarks. A fresh hosted v3 retest is required after deployment. An actual microphone capture remains to be verified manually.

The examples are curated regression cases rather than an independent, representative evaluation corpus. Rules can still miss threats, over-score innocuous text, and miss unfamiliar vocabulary or intent. Independently verify messages, even with a low score. No production-readiness or detection-accuracy claims are made.
