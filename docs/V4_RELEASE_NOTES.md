# CyberRakshak AI v4 — limited public demo access

The owner must explicitly enable public demo mode and configure a dedicated server-side credential. By default, neither a shared key nor anonymous live API access is enabled. The local analysis and personal-key workflows are retained; a legacy SARVAM_API_KEY variable is used only by the optional local CLI diagnostic, not by the public UI.

## Limits
| Limit | Value |
|---|---:|
| Explanation requests per guest session | 3 |
| Spoken-advice requests per guest session | 1 |
| Speech-transcription requests per guest session | 1 |
| Shared attempts per running server process | 50 |
| Concurrent shared attempts | 2 |

The client reserves an allowance at the fixed-host HTTP boundary before sending. A thread-safe reservation counts each attempted network request, including provider failures; concurrency is released on completion or error. Invalid local inputs or blocked reservations do not reach Sarvam. The multi-call API diagnostic requires a personal key. The guest session quota survives Clear session and access-mode changes, while personal inputs, key and consent are cleared.

A new session may receive a fresh session allowance; the global cap remains in effect in the same process. Process restart, module reload or additional worker instances reset or duplicate the process-local allowance. It is not a durable request budget, identity-based anti-abuse system or hard monetary spending cap. Guest access can be disabled by removing the secret and flag; monitor provider credits and avoid unrestricted public exposure. Use dedicated credentials, not a key copied from chat or source control.

## Local verification
80 unittest methods passed (66 prior + 14 new). New tests cover opt-in configuration, per-feature caps, global exhaustion across sessions, two concurrent calls, concurrent reservation race for the final call, failed attempts, supported endpoint enforcement, validation before reservation, independent personal-key calls, disabled-by-default UI, shared-key rejection in personal mode, guest allowances after clearing/switching, and local fallback. All network operations in automated tests use fictional keys and mocked responses. Live guest activation requires the owner to supply a valid key privately and a hosted smoke test.

The historical v3 hosted checks demonstrated three Sarvam API responses, English and Telugu explanations, spoken Telugu advice playback and downloadable report. Actual microphone capture has not yet been independently verified. No real-world detection-accuracy or production security claim is made.
