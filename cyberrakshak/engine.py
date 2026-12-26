"""Local, deterministic indicators; never contacts suspicious URLs."""
from dataclasses import dataclass
import re
import ipaddress
import unicodedata
from urllib.parse import urlsplit

MAX_TEXT = 5000
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
OTP_VALUE = re.compile(
    r"(?i)(?<![a-z0-9_])((?:otp|pin|passcode|verification code|security code|cvv|"
    r"ఓటీపీ|ఓటిపి|పిన్|రహస్య కోడ్|ధృవీకరణ కోడ్|ஓடிபி|பின் எண்|"
    r"சரிபார்ப்பு குறியீடு|ओटीपी|पिन|सत्यापन कोड|सुरक्षा कोड)"
    r"(?![a-z0-9_])\s*(?:is|:|=|-)?\s*)\d{3,8}(?!\d)"
)
LONG_NUMBER = re.compile(r"(?<!\w)(?:\+?\d[\s-]?){7,19}(?!\w)")
UPI = re.compile(r"(?i)\b[\w.+-]+@[\w.-]+\b")
SECRET = re.compile(r"(?i)(\b(?:password|passwd|api[_ -]?key|token|पासवर्ड|పాస్‌వర్డ్|పాస్వర్డ్|கடவுச்சொல்)\s*[:=]\s*)\S+")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly"}

@dataclass(frozen=True)
class Indicator:
    code: str
    label: str
    points: int

INDICATORS = {
    "credential": Indicator("credential", "Possible request for credentials, OTP or PIN", 40),
    "url": Indicator("url", "Potentially suspicious URL structure", 25),
    "urgency": Indicator("urgency", "Pressure, urgent deadline or threat", 15),
    "impersonation": Indicator("impersonation", "Claim of trusted or official identity", 15),
    "payment": Indicator("payment", "Unusual or advance payment request", 30),
    "job": Indicator("job", "Employment offer with an advance-fee or other suspicious condition", 25),
    "delivery": Indicator("delivery", "Delivery claim with a suspicious payment or link", 15),
    "reward": Indicator("reward", "Prize or reward tied to a suspicious requirement", 25),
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
            "limitations": "Heuristic warning indicators; score capped at 100, not a fraud probability or verification of authenticity."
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
    original = text
    # Normalize only the outbound preview, retaining the original user input.
    # Compatibility characters must not bypass the secret and URL patterns.
    text = unicodedata.normalize("NFKC", text)
    text = text.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\ufeff", "")
    normalized = text
    text = URL_RE.sub(_safe_url, text)
    text = OTP_VALUE.sub(r"\1[REDACTED]", text)
    text = SECRET.sub(r"\1[REDACTED]", text)
    text = EMAIL.sub("[EMAIL REDACTED]", text)
    text = UPI.sub("[IDENTIFIER REDACTED]", text)
    text = LONG_NUMBER.sub("[NUMBER REDACTED]", text)
    return original if text == normalized else text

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

# Words and phrases in the original script. Match Latin words at word boundaries
# (so PIN does not match "shopping"); script-specific forms allow common inflections.
def normalize_for_matching(text):
    t = unicodedata.normalize("NFKC", text).casefold()
    t = t.replace("\u200c", "").replace("\u200d", "")
    t = t.replace("’", "'").replace("–", "-").replace("—", "-")
    return re.sub(r"\s+", " ", t)

def any_match(text, tokens):
    for token in tokens:
        token = normalize_for_matching(token)
        if token.isascii():
            if re.search(r"(?<![a-z0-9_])" + re.escape(token) + r"(?![a-z0-9_])", text):
                return True
        elif token in text:
            return True
    return False

CREDENTIALS = (
    "otp", "otps", "password", "passwords", "pin", "pins", "cvv", "cvvs", "verification code", "verification codes", "security code", "security codes",
    "passcode", "passcodes", "recovery code", "recovery codes", "secret code", "secret codes",
    "ఓటీపీ", "ఓటిపి", "పాస్‌వర్డ్", "పాస్వర్డ్", "పిన్", "రహస్య సంకేత", "రహస్య కోడ్", "ధృవీకరణ కోడ్",
    "கடவுச்சொல்", "ஓடிபி", "ரகசிய குறியீ", "சரிபார்ப்பு குறியீ", "பின் எண்", "பின் கோடு",
    "ओटीपी", "पासवर्ड", "पिन", "गुप्त कोड", "सत्यापन कोड", "सुरक्षा कोड",
)
REQUESTS = (
    "share", "send", "provide", "enter", "submit", "tell", "reply", "give", "verify", "update",
    "పంపండి", "ఇవ్వండి", "పంచుకోండి", "నమోదు చేయండి", "తెలియజేయండి",
    "சொல்லுங்கள்", "அனுப்பவும்", "பகிரவும்", "உள்ளிடவும்", "கொடுங்கள்",
    "बताएं", "बताइए", "भेजें", "दें", "साझा करें", "दर्ज करें",
)
NEGATIVE_REQUESTS = (
    "never share", "never send", "never give", "never provide", "never enter",
    "do not share", "don't share", "do not give", "don't give", "not share", "do not send",
    "don't send", "do not enter", "don't enter", "do not provide", "never ask",
    "never disclose", "do not disclose", "don't disclose", "never tell", "do not tell",
    "never submit", "do not submit", "don't submit", "never reply", "do not reply",
    "don't reply", "never verify", "do not verify", "don't verify", "don't provide",
    "పంచుకోవద్దు", "పంపవద్దు", "ఇవ్వవద్దు", "చెప్పవద్దు", "నమోదు చేయవద్దు",
    "பகிர வேண்டாம்", "அனுப்ப வேண்டாம்", "சொல்ல வேண்டாம்", "உள்ளிட வேண்டாம்", "கொடுக்க வேண்டாம்",
    "साझा न करें", "साझा मत करें", "साझा नहीं करें", "न भेजें", "मत भेजें", "नहीं भेजें", "न दें", "मत दें", "नहीं दें", "न बताएं", "मत बताएं", "नहीं बताएं", "दर्ज न करें", "दर्ज नहीं करें",
)
URGENCY = (
    "immediately", "urgent", "last chance", "suspended", "blocked", "within 24 hours",
    "final warning", "account will be closed", "expires today", "account on hold",
    "వెంటనే", "తక్షణం", "నిలిపివేయ", "మూసివేయ", "చివరి అవకాశం",
    "உடனே", "உடனடியாக", "முடக்கப்படும்", "கடைசி வாய்ப்பு",
    "तुरंत", "तत्काल", "बंद कर दिया जाएगा", "खाता बंद", "अंतिम मौका",
)
TIME_PRESSURE = ("today", "now", "within 1 hour", "ఈరోజే", "ఇప్పుడే", "இன்றே", "இப்போதே", "आज ही", "अभी")
IDENTITY = (
    "bank support", "official bank", "your bank", "police officer", "government office",
    "customer support", "kyc department", "బ్యాంకు అధికారి", "మీ బ్యాంకు ఖాతా", "మీ బ్యాంక్ ఖాతా",
    "வங்கி அதிகாரி", "உங்கள் வங்கி கணக்கு", "உங்கள் வங்கிக் கணக்கு",
    "बैंक अधिकारी", "आपका बैंक खाता", "आपके बैंक खाते",
)
PAY_ACTIONS = (
    "pay", "transfer", "deposit", "send money", "make payment", "payment required",
    "చెల్లించండి", "చెల్లించాలి", "డబ్బు పంపండి", "జమ చేయండి",
    "செலுத்தவும்", "செலுத்துங்கள்", "பணம் அனுப்பவும்", "கட்ட வேண்டும்",
    "भुगतान करें", "पैसे भेजें", "जमा करें", "भरें", "चुकाएं",
)
FEE_TERMS = (
    "advance fee", "processing fee", "registration fee", "joining fee", "security deposit",
    "refundable fee", "refundable registration fee", "delivery fee", "redelivery fee",
    "pay to receive", "pay a deposit", "transfer immediately", "activation fee",
    "ముందస్తు చెల్లింపు", "రిజిస్ట్రేషన్ ఫీజు", "నమోదు రుసుము", "రుసుము", "డిపాజిట్", "డెలివరీ ఫీజు",
    "முன்பணம்", "பதிவு கட்டணம்", "முன்பதிவு கட்டணம்", "விநியோக கட்டணம்", "கட்டணம்",
    "अग्रिम भुगतान", "पंजीकरण शुल्क", "रजिस्ट्रेशन फीस", "प्रोसेसिंग फीस", "डिलीवरी शुल्क", "शुल्क",
)
NO_PAYMENT = (
    "no fee", "no registration fee", "free registration", "free to register",
    "do not pay", "don't pay", "never pay", "not pay", "no payment", "no charge",
    "fee waived", "fee is waived", "will never charge", "do not charge", "don't charge", "without paying",
    "చెల్లించవద్దు", "రుసుము లేదు", "ఫీజు లేదు", "ఉచిత నమోదు",
    "கட்டணம் இல்லை", "செலுத்த வேண்டாம்", "இலவச பதிவு",
    "कोई शुल्क नहीं", "भुगतान न करें", "पैसे न दें", "निःशुल्क पंजीकरण",
)
JOB = (
    "job", "internship", "employment", "recruitment", "offer letter", "selected for",
    "ఉద్యోగ", "ఇంటర్న్‌షిప్", "నియామక", "வேலை", "பயிற்சிப்பணி", "இன்டர்ன்ஷிப்",
    "नौकरी", "इंटर्नशिप", "भर्ती", "रोजगार",
)
JOB_BAIT = ("without an interview", "without interview", "guaranteed job", "guaranteed internship",
            "no interview", "ఇంటర్వ్యూ లేకుండా", "நேர்காணல் இல்லாமல்", "बिना इंटरव्यू", "बिना साक्षात्कार")
DELIVERY = ("parcel", "delivery", "package", "courier", "shipment", "పార్సెల్", "డెలివరీ", "கூரியர்", "பார்சல்", "पार्सल", "डिलीवरी", "कूरियर")
REWARD = ("won a prize", "won a", "winner", "lottery", "claim your prize", "claim your reward", "prize",
          "cash prize", "reward", "లాటరీ", "బహుమతి", "పురస్కారం", "பரிசு", "லாட்டரி", "लॉटरी", "इनाम", "पुरस्कार")
SUSPICIOUS_AMOUNT = re.compile(r"(?:₹|rs\.?\s*|inr\s*)\s*\d", re.I)

# Negated phrases are removed from the *action* evidence rather than treating
# any warning in the whole message as a veto. Strong boundaries and a new
# imperative after comma/and keep distinct requests separate.
def _without_phrases(text, phrases):
    for phrase in sorted(phrases, key=len, reverse=True):
        token = normalize_for_matching(phrase)
        pattern = re.escape(token)
        if token.isascii():
            pattern = r"(?<![a-z0-9_])" + pattern + r"(?![a-z0-9_])"
        text = re.sub(pattern, " ", text)
    return text

_NEW_REQUEST = r"(?:please\s+)?(?:send|share|provide|enter|submit|tell|reply|give|verify|update|pay|transfer|deposit|make payment|do not|don't|never)\b"
_CLAUSE_BOUNDARY = re.compile(
    r"[.!?;\n।]+|\b(?:but|however|yet)\b|కానీ|ஆனால்|लेकिन|"
    r"[,，]\s*(?=" + _NEW_REQUEST + r")|\band\s+(?=" + _NEW_REQUEST + r")",
    re.I,
)
# These references explicitly link a new action or fee description to the
# immediately preceding/following sentence. Do not carry general context
# from every sentence into an unrelated payment.
_FEE_REFERENCE = (
    "the amount", "this amount", "the fee", "this fee", "the payment", "this payment",
    "required amount", "required fee", "registration fee", "joining fee",
    "confirm your seat", "secure your seat", "secure your internship",
)
_LINK_REFERENCE = ("claim", "to claim", "to receive", "click here", "open this link",
                   "follow this link", "track your parcel", "release it")
_JOB_FEE_LINK = ("registration fee", "joining fee", "secure your seat", "confirm your seat",
                 "secure your internship", "offer letter", "నమోదు రుసుము", "பதிவு கட்டணம்",
                 "पंजीकरण शुल्क")

def _url_marker(match):
    raw = match.group(0)
    candidate = raw.rstrip(".,;!?)\u0964")
    return (" [suspicious_url] " if inspect_urls(candidate) else " [url] ") + raw[len(candidate):]

def assess(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Please enter a message or transcript.")
    if len(text) > MAX_TEXT:
        raise ValueError(f"Maximum input is {MAX_TEXT} characters.")
    # Replace URLs with local markers before splitting so hostname dots and
    # URL-query text do not become separate evidence clauses.
    normalized = unicodedata.normalize("NFKC", text)
    masked = URL_RE.sub(_url_marker, normalized)
    clauses = [normalize_for_matching(c) for c in _CLAUSE_BOUNDARY.split(masked) if c.strip()]
    t = normalize_for_matching(masked)
    url_notes = inspect_urls(normalized)
    hits = {"url"} if url_notes else set()
    contexts = (("job", JOB), ("delivery", DELIVERY), ("reward", REWARD))
    for index, clause in enumerate(clauses):
        prev = clauses[index - 1] if index else ""
        following = clauses[index + 1] if index + 1 < len(clauses) else ""
        cred_action = _without_phrases(clause, NEGATIVE_REQUESTS)
        pay_action = _without_phrases(clause, NO_PAYMENT)
        credential = any_match(cred_action, CREDENTIALS) and any_match(cred_action, REQUESTS)
        # A warning with no positive action is not a fee solicitation.
        # Adjacent fee descriptions are joined only when they explicitly refer
        # to this amount/fee and are not themselves a no-fee warning.
        linked_fee = any_match(following, _FEE_REFERENCE) and any_match(following, FEE_TERMS) and not any_match(following, NO_PAYMENT)
        preceding_fee = any_match(clause, _FEE_REFERENCE) and any_match(prev, FEE_TERMS) and not any_match(prev, NO_PAYMENT)
        local_context = any(any_match(clause, terms) for _, terms in contexts)
        payment = any_match(pay_action, PAY_ACTIONS) and (
            any_match(pay_action, FEE_TERMS) or linked_fee or preceding_fee or
            (SUSPICIOUS_AMOUNT.search(pay_action) and local_context)
        )
        suspicious_url = "[suspicious_url]" in clause
        if credential:
            hits.add("credential")
        if payment:
            hits.add("payment")
        for category, terms in contexts:
            related = any_match(clause, terms)
            # A job advertisement immediately followed by a registration/joining
            # fee demand belongs together; an unrelated lunch payment does not.
            if category == "job" and payment and any_match(clause, _JOB_FEE_LINK):
                related = related or any_match(prev, terms)
            # Explicit references can tie a following suspicious URL or
            # credential solicitation to the preceding claim.
            if any_match(clause, _LINK_REFERENCE) or (
                (credential or payment or suspicious_url) and any_match(prev, ("to claim", "to receive"))
            ):
                related = related or any_match(prev, terms)
            if related and (payment or credential or (
                suspicious_url and (category != "job" or any_match(clause + " " + prev, JOB_BAIT))
            )):
                hits.add(category)
    if any_match(t, URGENCY) or (
        ("credential" in hits or "payment" in hits) and any_match(t, TIME_PRESSURE)
    ):
        hits.add("urgency")
    if any_match(t, IDENTITY) and hits.intersection({"credential", "urgency", "payment", "url"}):
        hits.add("impersonation")
    ordered = tuple(item for code, item in INDICATORS.items() if code in hits)
    score = min(100, sum(i.points for i in ordered))
    level = "HIGH" if score >= 70 else "MODERATE" if score >= 40 else "FEW INDICATORS"
    redacted = redact(text)
    return Assessment(score, level, ordered, url_notes, redacted != text, redacted)
