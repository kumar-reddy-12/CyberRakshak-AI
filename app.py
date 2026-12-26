import json
import os
from dotenv import load_dotenv
import streamlit as st
from cyberrakshak.engine import assess, ACTIONS, LANGUAGES, MAX_TEXT
from cyberrakshak.sarvam import SarvamClient, SarvamError
from cyberrakshak.diagnostics import run_diagnostics

load_dotenv()
st.set_page_config(page_title="CyberRakshak AI", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
.block-container {max-width: 1060px; padding-top: 2.2rem;}
[data-testid="stSidebar"] {border-right: 1px solid #68758533;}
div[data-testid="stMetric"] {background:#64748b12; border:1px solid #64748b33;
padding:1rem; border-radius:12px;}
h1 {letter-spacing:-.05em;}
</style>
""", unsafe_allow_html=True)

def clear_session():
    # Run as a widget callback, before Streamlit rebuilds the widgets.
    # Explicitly blank text/password fields; rotate the recording widget identity.
    generation = st.session_state.get("recording_generation", 0) + 1
    st.session_state.clear()
    st.session_state["message"] = ""
    st.session_state["api_key_input"] = ""
    st.session_state["advice_language"] = "English"
    st.session_state["recording_generation"] = generation

with st.sidebar:
    st.title("🛡️ CyberRakshak")
    st.caption("AI-powered cyber fraud awareness")
    language = st.selectbox("Advice language", list(LANGUAGES), key="advice_language")
    code = LANGUAGES[language]
    key = os.getenv("SARVAM_API_KEY", "")
    # Public deployments should not use a shared key for anonymous visitors.
    if not key:
        def reset_live_results():
            for name in ("diagnostics", "diagnostics_consent", "ai_result", "advice_audio", "text_consent", "tts_consent"):
                st.session_state.pop(name, None)
        key = st.text_input("Your Sarvam API key (optional)", type="password", key="api_key_input",
                            on_change=reset_live_results,
                            help="Only used to send API requests in this session. Never included in reports.")
    diagnostic_status = st.session_state.get("diagnostics")
    if not key:
        st.caption("Local analysis mode — no AI key")
    elif diagnostic_status:
        st.caption(f'API health check: {diagnostic_status["passed"]}/3 response checks passed')
    else:
        st.caption("API key configured — health check not yet run")
    st.link_button("Create an API key", "https://indus.sarvam.ai/key-management")
    st.divider()
    st.markdown("**Privacy**")
    st.caption("Do not enter real OTPs, passwords, full account numbers or private conversations. Local analysis sends nothing to Sarvam. Live features require your approval.")
    st.button("Clear session", use_container_width=True, on_click=clear_session)
    st.caption("Clears this app session, not data already sent to Sarvam.")

st.title("Think before you click.")
st.write("Inspect a suspicious message, link or voice note. Understand warning signs and what to do next.")
st.info("This prototype provides educational risk indicators, not verified fraud detection. A low score does not mean a message is safe.")

with st.expander("API health check · test all three Sarvam services"):
    st.caption("Runs an optional 3-call diagnostic on synthetic content. No microphone or personal input is needed. This may consume API credits.")
    diagnostics_consent = st.checkbox("I agree to run the live API diagnostic using synthetic data.", key="diagnostics_consent")
    if st.button("Run live API diagnostic", disabled=not (key and diagnostics_consent), use_container_width=True):
        st.session_state.pop("diagnostics", None)
        try:
            with st.spinner("Checking Sarvam 105B, Bulbul and Saaras..."):
                st.session_state["diagnostics"] = run_diagnostics(SarvamClient(key))
            st.rerun()
        except SarvamError as exc:
            st.error(str(exc))
    diagnostic = st.session_state.get("diagnostics")
    if diagnostic:
        if diagnostic["passed"] == 3:
            st.success("All 3 API response checks passed.")
        else:
            st.warning(f'{diagnostic["passed"]}/3 checks passed. Review the failed or blocked checks.')
        for row in diagnostic["checks"]:
            st.write(f'**{row["service"]}** — {row["status"]} · {row["latency_ms"] if row["latency_ms"] is not None else "—"} ms')
            st.caption(row["details"])
        st.download_button("Download API test report", json.dumps(diagnostic, indent=2),
                           "live_api_test_report.json", "application/json", use_container_width=True,
                           key="download_diagnostic")
        st.caption(diagnostic["limitations"])

with st.expander("🎙️ Describe a suspicious conversation by voice"):
    st.caption("Record up to 30 seconds of your own description. Avoid other people's conversations or secrets. Audio is sent to Sarvam before the transcript can be redacted.")
    audio = st.audio_input("Record a short description", key=f"recording_{st.session_state.get('recording_generation', 0)}")
    consent_audio = st.checkbox("I consent to sending this recording to Sarvam for transcription.", key="audio_consent")
    if st.button("Transcribe with Saaras", disabled=not (key and audio and consent_audio), use_container_width=True):
        try:
            with st.spinner("Transcribing..."):
                transcript = SarvamClient(key).transcribe(audio.getvalue())
            st.session_state["message"] = transcript
            st.session_state.pop("assessment", None)
            st.session_state.pop("ai_result", None)
            st.session_state.pop("advice_audio", None)
            st.session_state.pop("text_consent", None)
            st.session_state.pop("tts_consent", None)
            st.success("Review and edit the transcript below before analysis.")
        except (SarvamError, ValueError) as e:
            st.error(str(e))

examples = {
    "Suspicious example": "Your bank account will be suspended immediately. Share your OTP to update KYC. http://bank-review.example",
    "Ordinary example": "Hi, the library study group meets tomorrow at 3 pm.",
}
c1, c2, _ = st.columns([1,1,2])
with c1:
    if st.button("Load suspicious example", use_container_width=True):
        st.session_state["message"] = examples["Suspicious example"]
        for k in ("assessment", "ai_result", "advice_audio", "text_consent", "tts_consent"): st.session_state.pop(k, None)
with c2:
    if st.button("Load ordinary example", use_container_width=True):
        st.session_state["message"] = examples["Ordinary example"]
        for k in ("assessment", "ai_result", "advice_audio", "text_consent", "tts_consent"): st.session_state.pop(k, None)

def clear_assessment():
    for k in ("assessment", "ai_result", "advice_audio", "text_consent", "tts_consent"):
        st.session_state.pop(k, None)

message = st.text_area("Message or URL", key="message", height=160, max_chars=MAX_TEXT, on_change=clear_assessment,
                       placeholder="Paste a message or a suspicious link. Do not include private details.")
if st.button("Inspect locally", type="primary", use_container_width=True):
    for k in ("assessment", "ai_result", "advice_audio", "text_consent", "tts_consent"): st.session_state.pop(k, None)
    try:
        st.session_state["assessment"] = assess(message)
    except ValueError as e:
        st.error(str(e))

result = st.session_state.get("assessment")
if result:
    st.divider()
    st.subheader("Risk assessment")
    x, y = st.columns(2)
    x.metric("Heuristic score", f"{result.score}/100")
    y.metric("Detected indicators", len(result.indicators))
    if result.level == "HIGH":
        st.error("High risk indicators")
    elif result.level == "MODERATE":
        st.warning("Moderate risk indicators")
    else:
        st.info("Few detected indicators — authenticity unknown")
    st.progress(result.score / 100)
    st.caption("Risk score is an illustrative heuristic (capped at 100), not a probability or independent verification.")
    if result.indicators:
        for i in result.indicators:
            st.write(f"• {i.label} (+{i.points})")
    else:
        st.write("No configured warning signs matched. Always verify unexpected requests independently.")
    if result.url_notes:
        st.markdown("**URL structure findings**")
        for note in result.url_notes:
            st.write("• " + note)
        st.caption("URLs are analysed as strings only. They are never visited or checked for live reputation.")

    with st.expander("Review redacted content before optional AI analysis"):
        st.text(result.redacted_text)
        st.caption("Redaction is best effort and cannot catch every personal detail. Remove remaining secrets from the original input and inspect again before using AI.")
    consent_text = st.checkbox("I reviewed the redacted content and consent to sending it to Sarvam.", key="text_consent")
    if st.button("Explain with Sarvam 105B", disabled=not (key and consent_text), use_container_width=True):
        st.session_state.pop("ai_result", None)
        try:
            with st.spinner("Generating explanation..."):
                output = SarvamClient(key).analyze(result.redacted_text, result.report(), language)
            st.session_state["ai_result"] = (language, output)
        except SarvamError as e:
            st.error(str(e))

    ai_saved = st.session_state.get("ai_result")
    ai = ai_saved[1] if ai_saved and ai_saved[0] == language else None
    if ai:
        st.subheader("AI explanation")
        st.caption("Possible category: " + ai["category"] + " · Unverified AI suggestion")
        # Plain text, not rendered HTML/Markdown; no auto-links or model actions.
        st.text(ai["explanation"])
        if result.score < 40 and ai["category"] not in {"other", "unclear"}:
            st.warning("AI suggests a possible scam despite few local indicators. Verify independently; the heuristic score has not changed.")
    st.subheader("Recommended safety actions")
    for i, action in enumerate(ACTIONS[code], 1):
        st.text(f"{i}. {action}")
    st.caption("Reporting: India's National Cyber Crime Reporting Portal")
    st.link_button("Open cybercrime.gov.in", "https://cybercrime.gov.in/")
    st.caption("The audio feature speaks curated advice, not untrusted model-generated instructions.")
    consent_tts = st.checkbox("I consent to sending the displayed safety advice to Sarvam for audio.", key="tts_consent")
    if st.button("Listen with Bulbul", disabled=not (key and consent_tts), use_container_width=True):
        try:
            with st.spinner("Generating spoken advice..."):
                st.session_state["advice_audio"] = (code, SarvamClient(key).speak(" ".join(ACTIONS[code]), code))
        except (SarvamError, ValueError) as e:
            st.error(str(e))
    recorded = st.session_state.get("advice_audio")
    if recorded and recorded[0] == code:
        st.audio(recorded[1], format="audio/wav")
    report = result.report()
    report["advice_language"] = language
    report["safety_actions"] = ACTIONS[code]
    if ai:
        report["ai_category"] = ai["category"]
        # No raw evidence or AI explanation in downloadable JSON.
    st.download_button("Download privacy-minimized report (JSON)", json.dumps(report, ensure_ascii=False, indent=2),
                       "cyberrakshak_report.json", "application/json", use_container_width=True)

st.divider()
st.caption("CyberRakshak AI v3 · Cybersecurity education prototype · Sarvam 105B, Saaras v4 and Bulbul v4 Flash")
