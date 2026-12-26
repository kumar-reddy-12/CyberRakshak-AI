# Architecture

## Data flow
1. User enters a message/URL or optionally records a short WAV.
2. For voice only, the user consents to Saaras transcription, then reviews the transcript.
3. Python checks a bounded text input using deterministic indicators. URL inspection parses string components; no DNS lookup or remote request.
4. Redaction removes common email addresses, phone-like numbers, OTP values, UPI-like identifiers, token assignments and URL credentials/path/query/fragment. The outbound redacted preview normalizes compatibility characters when masking is needed, so formatting may change; the original input remains unchanged. It is best effort, not guaranteed anonymity.
5. Risk score = sum of unique matched indicator weights, capped at 100. Thresholds: >=70 HIGH; >=40 MODERATE; otherwise FEW INDICATORS. These numbers are uncalibrated and do not represent probability.
6. Optional consent-gated Sarvam 105B call sends redacted evidence and indicator report, then parses only an allowed category and explanation. The model cannot change score or trigger actions.
7. Localized fixed guidance is shown; optional consent-gated Bulbul call renders the guidance as speech.
8. Report export excludes original content, recordings and AI explanatory free text.

## Risks and mitigations
- Prompt injection: label message untrusted, no tools or action execution, fixed category allowlist; residual manipulation/hallucination risk.
- API key exposure: .env ignored; never in report; optional password field; no redirects; fixed endpoint allowlist.
- Privacy: no durable storage in application; consent; redaction preview; audio sent before redaction; memory not guaranteed erased immediately by framework.
- Resource usage: 5,000-character inputs, WAV size and duration caps, response size and time limits. No cross-session rate limiting; public anonymous deployment with a shared API key is not supported.
- False positives/negatives: no safe/genuine claim; results are heuristic; user verifies independently.
- Untrusted links: no visiting, automated redirect or reputation claims.
- API unavailable: local analysis remains operational.
