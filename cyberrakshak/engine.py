"""Local, deterministic indicators; never contacts suspicious URLs."""
from dataclasses import dataclass
import re
import ipaddress
from urllib.parse import urlsplit

MAX_TEXT = 5000
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
OTP_VALUE = re.compile(r"(?i)(\b(?:otp|pin|passcode|verification code|cvv)\b\s*(?:is|:|=)?\s*)\d{3,8}\b")
LONG_NUMBER = re.compile(r"(?<!\w)(?:\+?\d[\s-]?){7,19}(?!\w)")
UPI = re.compile(r"(?i)\b[\w.+-]+@[\w.-]+\b")
SECRET = re.compile(r"(?i)(\b(?:password|passwd|api[_ -]?key|token)\s*[:=]\s*)\S+")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly"}

@dataclass(frozen=True)
class Indicator:
    code: str
    label: str
    points: int

INDICATORS = {
    "credential": Indicator("credential", "Possible request for credentials, OTP or PIN", 30),
    "url": Indicator("url", "Potentially suspicious URL structure", 25),
    "urgency": Indicator("urgency", "Pressure, urgent deadline or threat", 15),
    "impersonation": Indicator("impersonation", "Claim of trusted or official identity", 15),
    "payment": Indicator("payment", "Unusual or advance payment request", 15),
}
LANGUAGES = {"English": "en-IN", "Telugu": "te-IN", "Tamil": "ta-IN", "Hindi": "hi-IN"}

ACTIONS = {
    "en-IN": ["Do not share OTPs, passwords, PINs or bank details.", "Avoid opening links or transferring money until you independently verify the sender.", "Use the official app, website or a known contact number to verify the request.", "If money was lost, contact your bank immediately and report financial cyber fraud at 1930 or cybercrime.gov.in."],
    "te-IN": ["OTP, పాస్‌వర్డ్, PIN లేదా బ్యాంకు వివరాలు పంచుకోవద్దు.", "పంపినవారిని స్వతంత్రంగా ధృవీకరించే వరకు లింకులు తెరవవద్దు, డబ్బు పంపవద్దు.", "అధికారిక యాప్, వెబ్‌సైట్ లేదా తెలిసిన ఫోన్ నంబర్ ద్వారా నిర్ధారించుకోండి.", "డబ్బు పోయినట్లయితే వెంటనే బ్యాంకును సంప్రదించి 1930 లేదా cybercrime.gov.in ద్వారా ఫిర్యాదు చేయండి."],
    "ta-IN": ["OTP, கடவுச்சொல், PIN அல்லது வங்கி விவரங்களைப் பகிர வேண்டாம்.", "அனுப்பியவரைத் தனியாகச் சரிபார்க்கும் வரை இணைப்பைத் திறக்கவோ பணம் அனுப்பவோ வேண்டாம்.", "அதிகாரப்பூர்வ செயலி, இணையதளம் அல்லது அறிந்த தொலைபேசி எண்ணைப் பயன்படுத்திச் சரிபார்க்கவும்.", "பணம் இழந்தால் உடனே வங்கியை அணுகி 1930 அல்லது cybercrime.gov.in மூலம் புகாரளிக்கவும்."],
    "hi-IN": ["OTP, पासवर्ड, PIN या बैंक की जानकारी साझा न करें।", "भेजने वाले की स्वतंत्र पुष्टि करने तक लिंक न खोलें और पैसे न भेजें।", "आधिकारिक ऐप, वेबसाइट या ज्ञात नंबर से अनुरोध की पुष्टि करें।", "पैसे का नुकसान हो तो तुरंत बैंक से संपर्क करें और 1930 या cybercrime.gov.in पर रिपोर्ट करें।"],
}

@dataclass(frozen=True)
class Assessment:
    score: int
    level: str
    indicators: tuple[Indicator, ...]
    url_notes: tuple[str, ...]
    sensitive_redacted: bool
    redacted_text: str
    def report(self):
        return {
            "heuristic_score": self.score,
            "risk_level": self.level,
            "indicators": [{"code": i.code, "description": i.label, "points": i.points} for i in self.indicators],
            "url_notes": list(self.url_notes),
            "sensitive_data_redacted": self.sensitive_redacted,
            "verification_status": "UNVERIFIED",
            "limitations": "Heuristic warning indicators; not a fraud probability or verification of authenticity."
        }

def _safe_url(match):
    try:
        raw = match.group(0)
        u = urlsplit(raw if not raw.lower().startswith("www.") else "https://" + raw)
        host = u.hostname
        if not host:
            return "[URL REDACTED]"
        # Keep only host; strip all userinfo, path, query and fragment.
        host = LONG_NUMBER.sub("[NUMBER]", host)
        return "[URL HOST: " + host[:200] + "]"
    except ValueError:
        return "[URL REDACTED]"

def redact(text):
    text = URL_RE.sub(_safe_url, text)
    text = OTP_VALUE.sub(r"\1[REDACTED]", text)
    text = SECRET.sub(r"\1[REDACTED]", text)
    text = EMAIL.sub("[EMAIL REDACTED]", text)
    text = UPI.sub("[IDENTIFIER REDACTED]", text)
    return LONG_NUMBER.sub("[NUMBER REDACTED]", text)

def inspect_urls(text):
    notes = set()
    for raw in URL_RE.findall(text):
        raw = raw.rstrip(".,;!?)\u0964")
        try:
            u = urlsplit(raw if not raw.lower().startswith("www.") else "https://" + raw)
            host = (u.hostname or "").rstrip(".").lower()
            if not host:
                notes.add("Malformed or missing hostname")
                continue
            if u.scheme == "http":
                notes.add("Unencrypted HTTP scheme")
            if u.username is not None or u.password is not None:
                notes.add("URL contains user-information before hostname")
            if host in SHORTENERS:
                notes.add("Known URL shortening service; destination is hidden")
            if any(part.startswith("xn--") for part in host.split(".")):
                notes.add("Internationalized hostname encoded in Punycode; inspect carefully")
            try:
                ipaddress.ip_address(host)
                notes.add("Numeric IP address used instead of a domain")
            except ValueError:
                pass
        except ValueError:
            notes.add("Malformed URL")
    return tuple(sorted(notes))

def any_match(text, tokens):
    return any(token in text for token in tokens)

def assess(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Please enter a message or transcript.")
    if len(text) > MAX_TEXT:
        raise ValueError(f"Maximum input is {MAX_TEXT} characters.")
    t = text.casefold()
    hits = set()
    # Clause-level detection avoids counting common safety advice as solicitation.
    clauses = re.split(r"[.!?;\n।]+", t)
    cred = ("otp", "password", "pin", "cvv", "verification code", "ఓటీపీ", "పాస్‌వర్డ్", "கடவுச்சொல்", "ओटीपी", "पासवर्ड")
    ask = ("share", "send", "provide", "enter", "submit", "tell", "reply", "give", "verify", "update", "పంపండి", "ఇవ్వండి", "சொல்லுங்கள்", "அனுப்பவும்", "बताएं", "भेजें", "दें")
    neg = ("never share", "do not share", "don't share", "do not give", "not share", "పంచుకోవద్దు", "பகிர வேண்டாம்", "साझा न करें")
    if any(any_match(c, cred) and any_match(c, ask) and not any_match(c, neg) for c in clauses):
        hits.add("credential")
    if any_match(t, ("immediately", "urgent", "last chance", "suspended", "blocked", "within 24 hours", "final warning", "వెంటనే", "తక్షణం", "உடனே", "तुरंत", "अभी नहीं")):
        hits.add("urgency")
    if any_match(t, ("bank support", "official bank", "your bank", "police officer", "government office", "customer support", "kyc department", "బ్యాంకు అధికారి", "வங்கி அதிகாரி", "बैंक अधिकारी")):
        hits.add("impersonation")
    if any_match(t, ("advance fee", "processing fee", "registration fee", "pay to receive", "pay a deposit", "transfer immediately", "ముందస్తు చెల్లింపు", "முன்பணம்", "अग्रिम भुगतान")):
        hits.add("payment")
    url_notes = inspect_urls(text)
    if url_notes:
        hits.add("url")
    ordered = tuple(item for code, item in INDICATORS.items() if code in hits)
    score = sum(i.points for i in ordered)
    # No low risk / safe classification: lack of indicators is not proof of safety.
    level = "HIGH" if score >= 70 else "MODERATE" if score >= 40 else "FEW INDICATORS"
    redacted = redact(text)
    return Assessment(score, level, ordered, url_notes, redacted != text, redacted)
