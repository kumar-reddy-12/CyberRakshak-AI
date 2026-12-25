import json
import unittest
from cyberrakshak.diagnostics import run_diagnostics
from cyberrakshak.sarvam import SarvamError, SarvamClient
from test_core import wav_fixture

class FakeClient:
    def analyze(self, text, report, language):
        return {"category": "banking phishing", "explanation": "Unverified."}
    def speak(self, text, code):
        return wav_fixture()
    def transcribe(self, audio):
        return "Always verify unexpected requests."

class DiagnosticTests(unittest.TestCase):
    def test_three_checks_pass(self):
        r = run_diagnostics(FakeClient())
        self.assertEqual(r["passed"], 3)
        self.assertEqual(r["failed"], 0)
        self.assertEqual(r["blocked"], 0)
    def test_no_raw_content(self):
        r = json.dumps(run_diagnostics(FakeClient()))
        self.assertNotIn("Always verify unexpected requests.", r)
        self.assertNotIn("bank-review.example", r)
    def test_bulbul_failure_blocks_stt(self):
        class F(FakeClient):
            def speak(self, text, code):
                raise SarvamError("Secret response body")
            def transcribe(self, audio):
                raise AssertionError("Should not be called")
        r = run_diagnostics(F())
        self.assertEqual(r["passed"], 1)
        self.assertEqual(r["failed"], 1)
        self.assertEqual(r["blocked"], 1)
        self.assertNotIn("Secret response body", json.dumps(r))
    def test_chat_failure_does_not_block_audio(self):
        class F(FakeClient):
            def analyze(self, *args):
                raise SarvamError("failed")
        r = run_diagnostics(F())
        self.assertEqual(r["passed"], 2)
    def test_chat_schema_is_strict(self):
        def transport(req):
            p = json.loads(req.data)
            self.assertIsNone(p["reasoning_effort"])
            self.assertEqual(p["response_format"]["type"], "json_schema")
            schema = p["response_format"]["json_schema"]
            self.assertTrue(schema["strict"])
            self.assertFalse(schema["schema"]["additionalProperties"])
            return {"choices":[{"message":{"content":'{"category":"unclear","explanation":"Unverified."}'}}]}
        SarvamClient("dummy", transport=transport).analyze("test",{},"English")
    def test_extra_ai_response_fields_rejected(self):
        def transport(req):
            return {"choices":[{"message":{"content":'{"category":"unclear","explanation":"Unverified.", "action":"execute"}'}}]}
        with self.assertRaises(SarvamError):
            SarvamClient("dummy", transport=transport).analyze("test",{},"English")
    def test_key_newline_rejected(self):
        with self.assertRaises(SarvamError): SarvamClient("key\nmore")
