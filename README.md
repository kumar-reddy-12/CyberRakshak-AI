# CyberRakshak AI v3

**Multilingual cyber fraud awareness assistant** — Sarvam AI Year-End Hackathon 2026, Open Initiative.

CyberRakshak helps people examine suspicious messages, links and short voice descriptions, identify observable warning signs, and receive accessible safety guidance in English, Telugu, Tamil or Hindi.

## v3 improvements

- Context-aware job, delivery and prize indicators; stronger credentials and advance-payment weights, with a score capped at 100.
- Expanded Telugu, Tamil and Hindi indicators, Unicode normalization and negation handling.
- Review follow-up: redact full-width credential values before outbound analysis; scope requests and category context to related clauses, including explicit adjacent fee references.
- A caution when the AI flags a possible scam despite few local indicators; AI never changes the deterministic score.
- Explicit session reset of input, manually entered API key and recording state, and an accurate diagnostic status.
- 66 automated test methods passed locally, including checks over 27 synthetic fixtures and targeted review regressions. Live v3 service verification remains a separate task. See [v3 release notes](docs/V3_RELEASE_NOTES.md).

## v2 improvements (retained)

- One-click API diagnostic in the web app: Chat Completions → short synthetic TTS audio → speech-to-text. Requires consent; does not upload your own messages or recordings. It may consume three API calls' worth of credits.
- Optional command-line `python test_sarvam.py` prompts securely for your key (or reads `.env`) and writes a privacy-minimized connectivity report.
- Sarvam 105B now requests a documented strict JSON schema, disables unnecessary reasoning for the concise explanation, and validates the returned fields again locally.
- Clearing/changing the manually entered key clears prior API results; diagnostics are consent-gated. Invalid whitespace in keys is rejected.
- 41 automated checks pass with mocked API responses and a local UI workflow. Live responses still require your key and network.

### Upgrade from an earlier version

Stop the existing Streamlit server with Ctrl+C. Extract v3 into a **separate folder** to preserve your original project. Open the new folder until `app.py`, `test_sarvam.py` and `requirements.txt` are visible. Open Command Prompt from the address bar using `cmd`. Follow the Windows setup below. Never copy a key from chat or commit it. A fresh key can be entered directly in the app's sidebar.

### Run live API diagnostics

In the running website, expand **API health check · test all three Sarvam services**, configure your key in the sidebar, check consent, and click **Run live API diagnostic**. Download the report if you need to share results. For a terminal-only alternative:

```cmd
python test_sarvam.py
```

Type YES to explicitly start the test and enter the key at the hidden prompt. The diagnostic reports PASS, FAIL or BLOCKED per service, plus call latency (not a formal benchmark). Its pass status assesses response usability, not accuracy or production readiness. If Bulbul fails, the round-trip Saaras test is blocked; test Saaras separately with a short non-sensitive recording from the app.

## What works

- Local text and URL-structure analysis, with explainable heuristic points and no suspicious-link fetching.
- Privacy-minimized JSON security report.
- Consent-gated API integrations for **Sarvam 105B** (contextual explanation), **Saaras v4** (speech transcription), **Bulbul v4 Flash** (spoken curated recommendations).
- Four language choices, built-in synthetic examples, and local-only operation if no API key is configured.
- No database, no automatic external website access, and no automatic decision or payment.
- Unit and UI integration tests. API calls in tests are mocked; live inference requires your own Sarvam key.

This is a prototype, not a verified fraud detector or calibrated probability model. The heuristic rules can miss fraud and flag innocent content. Native-language matching is expanded but remains limited to curated example phrases; it is not a semantic multilingual classifier. Verify independently before acting. An absence of warnings does not prove safety.

## Start on Windows (Antigravity / PowerShell)

1. Extract this project and open its folder in Antigravity.
2. Ensure Python 3.10+ is installed and run from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest discover -s tests
python -m streamlit run app.py
```

If Windows blocks activation, use the venv Python executable directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

The app normally opens at http://localhost:8501. Linux/macOS: use `source .venv/bin/activate`.

## Enable live Sarvam AI

1. Sign in to [Indus](https://indus.sarvam.ai/key-management).
2. Generate your API key and confirm credits.
3. In the app sidebar, paste the key in its password input, or for **local development only**, copy `.env.example` to `.env` and fill in `SARVAM_API_KEY`.
4. Load the built-in suspicious example. Click **Inspect locally** (should return 95/100).
5. Review the redacted input, give consent and click **Explain with Sarvam 105B**.
6. Select Telugu, Tamil, Hindi or English. Click the consent checkbox, then **Listen with Bulbul**.
7. Record a short, synthetic voice description (30 seconds maximum), consent to audio transmission, then **Transcribe with Saaras**. Review/edit the transcript before analysing.
8. Check the dashboard credit consumption. Do not share your key in GitHub, chat, video or screenshots.

Never upload sensitive records for the demonstration. Audio is transmitted before transcription and redaction; only use your own non-sensitive description and verify the service's privacy terms. Text redaction does not catch all private data, so review the redacted preview. The app sends data only to fixed Sarvam HTTPS endpoints; the official cybercrime portal link is user-initiated.

## Sarvam integrations

| Feature | Endpoint | Model |
|---|---|---|
| Explain risk | `POST /v2/chat/completions` | `sarvam-105b` |
| Transcribe short audio | `POST /speech-to-text` | `saaras:v4` |
| Speak curated advice | `POST /text-to-speech` | `bulbul:v4-flash` |

- [Chat Completions](https://docs.sarvam.ai/api/token-factory/chat-completions)
- [Speech to text](https://docs.sarvam.ai/api/api-guides-tutorials/speech-to-text/rest-api)
- [Text to speech](https://docs.sarvam.ai/api/api-guides-tutorials/text-to-speech/rest-api)
- [Authentication](https://docs.sarvam.ai/api-reference/authentication)

The key remains on the Python server or in its temporary browser session. The AI's output is treated as untrusted, parsed against a narrow format and shown as plain text. Fixed safety recommendations are separated from generated commentary. No AI tools, URL visits, or external actions are enabled.

## Structure

```
app.py                     Streamlit UI
cyberrakshak/engine.py      local rules, redaction, curated advice
cyberrakshak/sarvam.py      fixed-host Sarvam client, audio and JSON validation
tests/test_core.py         unit and mocked API-contract checks
tests/test_ui.py           local UI workflow verification
cyberrakshak/diagnostics.py live synthetic API health check
test_sarvam.py             optional interactive live test
tests/test_diagnostics.py  mocked diagnostic checks
data/synthetic_examples.json
docs/ARCHITECTURE.md
docs/TEST_REPORT.md          historical v2 test report
docs/V3_RELEASE_NOTES.md     v3 changes and regression evidence
docs/HACKATHON_DEMO.md
.streamlit/config.toml
.env.example
requirements.txt
```

## GitHub and deployment

Create an empty repository named `CyberRakshak-AI`. Inspect the files before pushing. Only add your own identity and attribution. Ensure `.env`, real keys, recordings, personal messages and venv files are excluded.

```powershell
git init
git add .
git status
git commit -m "feat: initial CyberRakshak AI prototype"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/CyberRakshak-AI.git
git push -u origin main
```

For an optional demo deployment, do not configure a shared API key in an unrestricted public app. Use the local-only experience with a synthetic demo, or let authenticated/trusted testers enter their own key into the password field. Before any wide public deployment, implement robust identity/rate limits, security review, privacy controls, provider terms compliance, and abuse monitoring. Do not advertise the prototype as production-ready. A recorded local demonstration is the safest immediate submission option.

## Further development

Improve phrase coverage using reviewed multilingual examples, evaluate against a labeled representative dataset, measure false positives/negatives and latency, improve redaction, verify translation quality with native speakers, add authentication and server-side rate limits, and investigate safe evidence-handling workflows. Screenshots, QR codes and threat intelligence are outside this MVP.

Report status for Indian cyber financial fraud: [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/) — financial cyber fraud helpline 1930. The tool does not submit reports automatically.

## User-reported live connectivity results (v2)

On 25 December 2026, the operator reported 3/3 successful live API diagnostics (Sarvam 105B, Bulbul and Saaras). See docs/TEST_REPORT.md for timings, provenance, and remaining limitations. These checks establish connectivity and valid responses, not real-world fraud detection accuracy.

## Public prototype

[CyberRakshak AI on Streamlit Community Cloud](https://cyberrakshak-ai-sarvam.streamlit.app/). Basic inspection does not require a key; optional API functionality requires a user's own key and consent. The hosted v2 prototype passed all three live response checks on 26 December 2026. See the v3 notes for the distinction between local and prior hosted results.
