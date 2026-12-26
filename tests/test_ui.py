"""Local UI integration check; no API calls."""
import unittest
from pathlib import Path
try:
    from streamlit.testing.v1 import AppTest
except ImportError:
    AppTest = None

@unittest.skipIf(AppTest is None, "Install requirements to run Streamlit tests")
class UITests(unittest.TestCase):
    def test_local_workflow(self):
        from unittest.mock import patch
        import os
        # Force local-only mode even if tester has a real key.
        with patch.dict(os.environ, {"SARVAM_API_KEY": ""}):
            a = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
            self.assertFalse(a.exception)
            def press(label):
                next(b for b in a.button if b.label == label).click().run()
                self.assertFalse(a.exception)
            press("Load suspicious example")
            press("Inspect locally")
            self.assertEqual(a.metric[0].value, "95/100")
            self.assertTrue(next(b for b in a.button if b.label=="Explain with Sarvam 105B").disabled)
            a.text_area(key="message").set_value("See you tomorrow.").run()
            self.assertFalse(a.exception)
            self.assertEqual(len(a.metric), 0)
            press("Inspect locally")
            self.assertEqual(a.metric[0].value, "0/100")
            a.selectbox[0].select("Telugu").run()
            self.assertFalse(a.exception)
            press("Clear session")
            self.assertEqual(len(a.metric), 0)
            self.assertEqual(a.text_area(key="message").value, "")
            self.assertEqual(a.text_input(key="api_key_input").value, "")
            self.assertEqual(a.selectbox[0].value, "English")

    def test_diagnostic_consent_and_mocked_result(self):
        from unittest.mock import patch
        import os
        report = {"passed":3,"failed":0,"blocked":0,"limitations":"Mocked test only",
                  "checks":[{"service": name, "status":"PASSED","latency_ms":42,"details":"Mocked"}
                            for name in ("Sarvam 105B", "Bulbul", "Saaras")]}
        with patch.dict(os.environ, {"SARVAM_API_KEY": ""}), patch("cyberrakshak.diagnostics.run_diagnostics", return_value=report) as mock:
            a = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
            def diagnostic_button():
                return next(b for b in a.button if b.label == "Run live API diagnostic")
            self.assertTrue(diagnostic_button().disabled)
            a.text_input(key="api_key_input").set_value("mock-key").run()
            self.assertFalse(a.exception)
            self.assertTrue(diagnostic_button().disabled)
            a.checkbox(key="diagnostics_consent").check().run()
            self.assertFalse(diagnostic_button().disabled)
            diagnostic_button().click().run()
            self.assertFalse(a.exception)
            self.assertTrue(any("All 3 API response checks passed" in x.value for x in a.success))
            mock.assert_called_once()
            self.assertTrue(any("3/3 response checks passed" in x.value for x in a.caption))
            a.text_input(key="api_key_input").set_value("other-mock-key").run()
            self.assertFalse(a.exception)
            self.assertTrue(diagnostic_button().disabled)
            self.assertFalse(any("All 3 API response checks passed" in x.value for x in a.success))
            next(b for b in a.button if b.label == "Clear session").click().run()
            self.assertFalse(a.exception)
            self.assertEqual(a.text_input(key="api_key_input").value, "")
            self.assertTrue(diagnostic_button().disabled)

    def test_ai_disagreement_keeps_local_score(self):
        import os
        from unittest.mock import patch
        with patch.dict(os.environ, {"SARVAM_API_KEY": ""}), patch(
            "cyberrakshak.sarvam.SarvamClient.analyze", return_value={"category":"job scam","explanation":"Possible scam; verify independently."}
        ) as mock:
            a = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
            a.text_input(key="api_key_input").set_value("mock-key").run()
            a.text_area(key="message").set_value("A job offer from an unknown contact.").run()
            next(b for b in a.button if b.label == "Inspect locally").click().run()
            self.assertEqual(a.metric[0].value, "0/100")
            a.checkbox(key="text_consent").check().run()
            next(b for b in a.button if b.label == "Explain with Sarvam 105B").click().run()
            self.assertFalse(a.exception)
            self.assertEqual(a.metric[0].value, "0/100")
            self.assertTrue(any("AI suggests a possible scam" in x.value for x in a.warning))
            mock.assert_called_once()

