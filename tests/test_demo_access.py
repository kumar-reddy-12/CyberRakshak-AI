"""Offline tests of shared guest quotas and HTTP-boundary enforcement."""
import base64
import io
import json
import os
import threading
import unittest
import wave
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from cyberrakshak.demo_access import DemoBudget, DemoLimitError, SessionBudget, demo_configuration
from cyberrakshak.sarvam import SarvamClient, SarvamError

CHAT = "/v2/chat/completions"
TTS = "/text-to-speech"
STT = "/speech-to-text"
DUMMY_GUEST = "fictional-demo-key"

def valid_audio():
    buf = io.BytesIO()
    with wave.open(buf, "wb") as f:
        f.setnchannels(1)
        f.setsampwidth(2)
        f.setframerate(8000)
        f.writeframes(b"\0\0" * 8000)
    return buf.getvalue()

def fake_response(req):
    if req.full_url.endswith(CHAT):
        return {"choices":[{"message":{"content":json.dumps(
            {"category":"banking phishing","explanation":"Unverified warning signs."})}}]}
    if req.full_url.endswith(TTS):
        return {"audios":[base64.b64encode(valid_audio()).decode()]}
    if req.full_url.endswith(STT):
        return {"transcript":"A fictional suspicious message."}
    raise AssertionError("Unexpected mock endpoint")

class DemoTests(unittest.TestCase):
    def setUp(self):
        self.budget = DemoBudget()
        self.session = SessionBudget()
    def use(self, path, session=None):
        with self.budget.reserve(path, session or self.session):
            pass
    def test_opt_in_required(self):
        self.assertEqual(demo_configuration({"CYBERRAKSHAK_DEMO_API_KEY":DUMMY_GUEST}), "")
        self.assertEqual(demo_configuration({"CYBERRAKSHAK_PUBLIC_DEMO":"true"}), "")
        self.assertEqual(demo_configuration({"CYBERRAKSHAK_PUBLIC_DEMO":"true","SARVAM_API_KEY":"legacy-local"}), "")
        self.assertEqual(demo_configuration({"CYBERRAKSHAK_PUBLIC_DEMO":"false","CYBERRAKSHAK_DEMO_API_KEY":DUMMY_GUEST}), "")
        self.assertEqual(demo_configuration({"CYBERRAKSHAK_PUBLIC_DEMO":"true","CYBERRAKSHAK_DEMO_API_KEY":"bad key"}), "")
        self.assertEqual(demo_configuration({"CYBERRAKSHAK_PUBLIC_DEMO":True,"CYBERRAKSHAK_DEMO_API_KEY":DUMMY_GUEST}), DUMMY_GUEST)
    def test_per_feature_limits(self):
        for path, count in ((CHAT,3),(TTS,1),(STT,1)):
            for _ in range(count):
                self.use(path)
            with self.assertRaises(DemoLimitError):
                self.use(path)
        self.assertEqual(self.budget.remaining(self.session), (45, {"chat":0,"tts":0,"stt":0}))
    def test_server_limit_survives_new_sessions(self):
        for _ in range(50):
            self.use(CHAT, SessionBudget())
        with self.assertRaisesRegex(DemoLimitError, "shared demo allowance"):
            self.use(TTS, SessionBudget())
        self.assertEqual(self.budget.remaining(SessionBudget())[0], 0)
    def test_failure_counts_and_releases_slot(self):
        with self.assertRaises(RuntimeError):
            with self.budget.reserve(TTS, self.session):
                raise RuntimeError("fictional failure")
        self.assertEqual(self.budget.remaining(self.session), (49, {"chat":3,"tts":0,"stt":1}))
        with self.assertRaises(DemoLimitError):
            self.use(TTS)
        self.use(CHAT)
    def test_busy_denied_without_consuming(self):
        with self.budget.reserve(CHAT, SessionBudget()):
            with self.budget.reserve(CHAT, SessionBudget()):
                with self.assertRaisesRegex(DemoLimitError,"busy"):
                    self.use(CHAT)
        self.assertEqual(self.budget.remaining(self.session), (48, {"chat":3,"tts":1,"stt":1}))
        self.use(CHAT)
    def test_concurrent_reservation_never_overruns(self):
        # Force contention while the first reservation checks its last slot.
        for _ in range(49):
            self.use(CHAT, SessionBudget())
        checking = threading.Event()
        contending = threading.Event()
        testcase = self

        class TrackingLock:
            def __init__(self):
                self.lock = threading.Lock()
                self.local = threading.local()

            def __enter__(self):
                if checking.is_set():
                    contending.set()
                self.lock.acquire()
                self.local.token = object()
                return self

            def __exit__(self, *_):
                self.local.token = None
                self.lock.release()

        lock = TrackingLock()
        self.budget._lock = lock

        class CheckedCounter(int):
            def __ge__(self, other):
                self.checked_under = getattr(lock.local, "token", None)
                testcase.assertIsNotNone(self.checked_under)
                checking.set()
                testcase.assertTrue(contending.wait(5), "Second reservation did not contend")
                return int(self) >= other

            def __add__(self, other):
                testcase.assertIs(getattr(lock.local, "token", None), self.checked_under)
                return int(self) + other

        self.budget._total = CheckedCounter(49)

        def attempt(wait_for_first=False):
            if wait_for_first:
                self.assertTrue(checking.wait(5), "First reservation did not reach its check")
            try:
                self.use(CHAT, SessionBudget())
                return 1
            except DemoLimitError:
                return 0

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(attempt)
            second = pool.submit(attempt, True)
            self.assertEqual(first.result(timeout=10) + second.result(timeout=10), 1)
        self.assertEqual(self.budget.remaining(self.session)[0], 0)

    def test_guard_counts_real_endpoint_attempts(self):
        requests = []
        def transport(req):
            requests.append(req.full_url)
            return fake_response(req)
        client = SarvamClient(DUMMY_GUEST, transport=transport,
                              request_guard=lambda path:self.budget.reserve(path,self.session))
        for _ in range(3):
            client.analyze("fictional", {}, "English")
        with self.assertRaises(DemoLimitError):
            client.analyze("fictional", {}, "English")
        client.speak("fictional", "en-IN")
        with self.assertRaises(DemoLimitError):
            client.speak("fictional", "en-IN")
        client.transcribe(valid_audio())
        with self.assertRaises(DemoLimitError):
            client.transcribe(valid_audio())
        self.assertEqual(len(requests),5)
        self.assertEqual(self.budget.remaining(self.session)[0],45)
    def test_provider_failure_counts(self):
        def transport(req):
            raise HTTPError(req.full_url,402,"fictional sensitive provider response",{},None)
        client = SarvamClient(DUMMY_GUEST,transport=transport,
                              request_guard=lambda path:self.budget.reserve(path,self.session))
        with self.assertRaisesRegex(SarvamError,"credits are exhausted"):
            client.analyze("fictional",{},"English")
        self.assertEqual(self.budget.remaining(self.session)[0],49)
    def test_invalid_audio_no_network_attempt(self):
        client = SarvamClient(DUMMY_GUEST,transport=lambda req:self.fail("unexpected transport"),
                              request_guard=lambda path:self.budget.reserve(path,self.session))
        with self.assertRaises(ValueError):
            client.transcribe(b"invalid")
        self.assertEqual(self.budget.remaining(self.session)[0],50)
    def test_unsupported_endpoint_no_charge(self):
        with self.assertRaises(DemoLimitError):
            self.use("/other")
        self.assertEqual(self.budget.remaining(self.session)[0],50)
    def test_personal_client_independent(self):
        client = SarvamClient("fictional-own-key",transport=fake_response)
        for _ in range(6):
            client.analyze("fictional",{},"English")
        self.assertEqual(self.budget.remaining(self.session)[0],50)

try:
    from streamlit.testing.v1 import AppTest
except ImportError:
    AppTest = None

@unittest.skipIf(AppTest is None,"Install Streamlit for UI tests")
class DemoUITests(unittest.TestCase):
    def test_guest_flow_exhaustion_clear_session_and_mode_switch(self):
        budget=DemoBudget()
        requests=[]
        original_init=SarvamClient.__init__
        def init(client,key,*args,**kwargs):
            def transport(req):
                requests.append((key, req.full_url))
                return fake_response(req)
            kwargs["transport"]=transport
            original_init(client,key,*args,**kwargs)
        with patch.dict(os.environ,{"CYBERRAKSHAK_PUBLIC_DEMO":"true","CYBERRAKSHAK_DEMO_API_KEY":DUMMY_GUEST}), patch(
            "cyberrakshak.demo_access.GLOBAL_DEMO_BUDGET",budget), patch.object(SarvamClient,"__init__",init):
            a=AppTest.from_file(str(Path(__file__).resolve().parents[1]/"app.py"),default_timeout=15).run()
            def button(name):
                return next(b for b in a.button if b.label==name)
            def click(name):
                button(name).click().run()
                self.assertFalse(a.exception)
            self.assertFalse(a.exception)
            self.assertEqual(a.radio(key="access_mode").value,"Limited public demo")
            self.assertEqual(len(a.text_input),0)
            a.checkbox(key="diagnostics_consent").check().run()
            self.assertTrue(button("Run live API diagnostic").disabled)
            click("Load suspicious example")
            click("Inspect locally")
            self.assertEqual(a.metric[0].value,"95/100")
            self.assertTrue(button("Explain with Sarvam 105B").disabled)
            a.checkbox(key="text_consent").check().run()
            for _ in range(3):
                click("Explain with Sarvam 105B")
            self.assertTrue(button("Explain with Sarvam 105B").disabled)
            self.assertTrue(any("0 AI" in c.value for c in a.caption))
            a.checkbox(key="tts_consent").check().run()
            click("Listen with Bulbul")
            self.assertTrue(button("Listen with Bulbul").disabled)
            self.assertEqual(len(requests),4)
            click("Clear session")
            self.assertEqual(a.text_area(key="message").value,"")
            click("Load suspicious example")
            click("Inspect locally")
            a.checkbox(key="text_consent").check().run()
            self.assertTrue(button("Explain with Sarvam 105B").disabled)
            a.radio(key="access_mode").set_value("Local analysis / own key").run()
            a.text_input(key="api_key_input").set_value("fictional-personal-key").run()
            a.checkbox(key="text_consent").check().run()
            click("Explain with Sarvam 105B")
            self.assertEqual(requests[-1][0],"fictional-personal-key")
            self.assertEqual(budget.remaining(a.session_state["demo_usage"])[0],46)
            a.radio(key="access_mode").set_value("Limited public demo").run()
            self.assertFalse(a.exception)
            self.assertEqual(len(a.text_input),0)
            a.checkbox(key="text_consent").check().run()
            self.assertTrue(button("Explain with Sarvam 105B").disabled)
            self.assertEqual(len(requests),5)
    def test_exhausted_server_ui_and_same_key_rejection(self):
        budget=DemoBudget()
        for _ in range(50):
            with budget.reserve(CHAT, SessionBudget()):
                pass
        with patch.dict(os.environ,{"CYBERRAKSHAK_PUBLIC_DEMO":"true","CYBERRAKSHAK_DEMO_API_KEY":DUMMY_GUEST}), patch(
            "cyberrakshak.demo_access.GLOBAL_DEMO_BUDGET",budget), patch.object(
            SarvamClient, "_post", side_effect=AssertionError("No network should occur")) as mock:
            a=AppTest.from_file(str(Path(__file__).resolve().parents[1]/"app.py"),default_timeout=15).run()
            self.assertFalse(a.exception)
            self.assertTrue(any("server: 0 calls" in c.value for c in a.caption))
            next(b for b in a.button if b.label=="Load suspicious example").click().run()
            next(b for b in a.button if b.label=="Inspect locally").click().run()
            self.assertEqual(a.metric[0].value,"95/100")
            a.checkbox(key="text_consent").check().run()
            self.assertTrue(next(b for b in a.button if b.label=="Explain with Sarvam 105B").disabled)
            a.radio(key="access_mode").set_value("Local analysis / own key").run()
            a.text_input(key="api_key_input").set_value(DUMMY_GUEST).run()
            a.checkbox(key="text_consent").check().run()
            self.assertTrue(next(b for b in a.button if b.label=="Explain with Sarvam 105B").disabled)
            self.assertTrue(any("shared demo credential" in w.value for w in a.warning))
            mock.assert_not_called()
    def test_disabled_by_default_and_legacy_key_not_used(self):
        with patch.dict(os.environ,{"CYBERRAKSHAK_PUBLIC_DEMO":"false","CYBERRAKSHAK_DEMO_API_KEY":DUMMY_GUEST,"SARVAM_API_KEY":"legacy-local"}):
            a=AppTest.from_file(str(Path(__file__).resolve().parents[1]/"app.py"),default_timeout=15).run()
            self.assertFalse(a.exception)
            self.assertEqual(len(a.radio),0)
            self.assertEqual(a.text_input(key="api_key_input").value,"")
            self.assertTrue(any("Local analysis mode" in c.value for c in a.caption))

if __name__ == "__main__":
    unittest.main()
