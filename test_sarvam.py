"""Optional interactive live API smoke test. Run explicitly, never in automated tests."""
import getpass
import json
import os
from pathlib import Path
from dotenv import load_dotenv
from cyberrakshak.diagnostics import run_diagnostics
from cyberrakshak.sarvam import SarvamClient, SarvamError

def main():
    load_dotenv()
    print("CyberRakshak AI | LIVE Sarvam test")
    print("This may consume credits. It uses only synthetic text/audio, no personal messages.")
    if input("Run three live API checks? Type YES to continue: ").strip() != "YES":
        print("Cancelled. No calls made.")
        return 0
    key = os.getenv("SARVAM_API_KEY") or getpass.getpass("Sarvam API key (hidden): ")
    try:
        report = run_diagnostics(SarvamClient(key))
    except SarvamError as exc:
        print(str(exc))
        return 1
    for row in report["checks"]:
        print(f'{row["service"]}: {row["status"]} | {row["latency_ms"]} ms | {row["details"]}')
    print(f'Passed: {report["passed"]}/3, failed: {report["failed"]}, blocked: {report["blocked"]}')
    # Do not include a key, request content, transcript, or audio.
    path = Path("live_api_test_report.json")
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved privacy-minimized diagnostic report: {path}")
    return 0 if report["passed"] == 3 else 1

if __name__ == "__main__":
    raise SystemExit(main())
