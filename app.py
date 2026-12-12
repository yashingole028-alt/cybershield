from contextlib import contextmanager
from datetime import datetime, timezone
import csv
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
from urllib.parse import urlparse
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    _LIMITER_AVAILABLE = True
except ImportError:
    _LIMITER_AVAILABLE = False

from qr_svg import generate_qr_svg

app = Flask(__name__)
app.json.sort_keys = False
app.config["LISTEN_HOST"] = "127.0.0.1"
# Render and Vercel sit behind a proxy and send the public host in forwarded headers.
if os.environ.get("RENDER") or os.environ.get("VERCEL") or os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
# Vercel's filesystem is read-only except /tmp, and that directory is wiped between invocations.
if os.environ.get("VERCEL"):
    DB_PATH = Path("/tmp/cybershield.db")
else:
    DB_PATH = Path(os.environ.get("CYBERSHIELD_DB") or Path(__file__).with_name("cybershield.db"))

# ---------- Rate limiter (requires flask-limiter; degrades gracefully if absent) ----------
if _LIMITER_AVAILABLE:
    limiter = Limiter(
        get_remote_address,
        app=app,
        default_limits=[],
        storage_uri="memory://",
        enabled=os.environ.get("RATELIMIT_ENABLED", "1") != "0",
    )
else:
    class _NoopLimiter:
        def limit(self, *args, **kwargs):
            def decorator(f):
                return f
            return decorator
    limiter = _NoopLimiter()

QUIZ_QUESTIONS = [
    {
        "question": "A caller says they are from your bank and asks for your OTP. What should you do?",
        "question_mr": "एक कॉलर तुमच्या बँकेतून बोलत असल्याचे सांगून तुमचा OTP मागतो. तुम्ही काय कराल?",
        "question_hi": "एक caller आपके bank से बात कर रहा है और OTP माँग रहा है। आप क्या करेंगे?",
        "options": [
            "Share it if they know your name",
            "Never share it and end the call",
            "Send it over WhatsApp",
            "Ask them to call later",
        ],
        "options_mr": [
            "त्यांना तुमचे नाव माहित असल्यास OTP सांगावा",
            "OTP कधीही शेअर करू नका आणि कॉल बंद करा",
            "WhatsApp वर पाठवावा",
            "नंतर कॉल करायला सांगावे",
        ],
        "options_hi": [
            "Share करो अगर वो आपका नाम जानते हैं",
            "कभी share मत करो और call काट दो",
            "WhatsApp पर भेज दो",
            "बाद में call करने को कहो",
        ],
        "answer": 1,
        "explanation": "Banks and legitimate support staff never ask you to disclose your OTP.",
        "explanation_mr": "बँक किंवा कोणतीही खरी सेवा कधीही फोनवर OTP विचारत नाही.",
        "explanation_hi": "Bank या कोई भी असली service कभी phone पर OTP नहीं माँगती।",
    },
    {
        "question": "You receive a UPI collect request you were not expecting. What is safest?",
        "question_mr": "तुम्हाला अनपेक्षित UPI पैसे मागणारी (collect) विनंती आली. सर्वात सुरक्षित काय?",
        "question_hi": "आपको unexpectedly एक UPI collect request आई। सबसे safe क्या है?",
        "options": [
            "Approve it to receive money",
            "Enter your UPI PIN to check it",
            "Decline it and verify independently",
            "Forward it to friends",
        ],
        "options_mr": [
            "पैसे मिळण्यासाठी ती मंजूर करा",
            "तपासण्यासाठी UPI PIN टाका",
            "विनंती नाकारा (Decline) आणि स्वतंत्रपणे खात्री करा",
            "मित्रांना फॉरवर्ड करा",
        ],
        "options_hi": [
            "पैसे receive करने के लिए approve कर दो",
            "Check करने के लिए UPI PIN डालो",
            "Decline करो और अलग से verify करो",
            "दोस्तों को forward करो",
        ],
        "answer": 2,
        "explanation": "Approving a collect request and entering your UPI PIN authorises a payment out of your account.",
        "explanation_mr": "UPI PIN टाकून विनंती मंजूर केल्यास तुमच्या खात्यातून पैसे पाठवले जातात.",
        "explanation_hi": "UPI PIN डालकर collect request approve करने से आपके account से पैसे जाते हैं।",
    },
    {
        "question": "Which is the safest way to open your bank's website?",
        "question_mr": "तुमच्या बँकेची वेबसाइट उघडण्याचा सर्वात सुरक्षित मार्ग कोणता?",
        "question_hi": "अपने bank की website खोलने का सबसे safe तरीका कौन सा है?",
        "options": [
            "Tap a random SMS link",
            "Use the official app or type the known address yourself",
            "Use a link from an unknown caller",
            "Search and click the first advertisement",
        ],
        "options_mr": [
            "अनोळखी SMS मधील लिंकवर क्लिक करा",
            "अधिकृत अ‍ॅप वापरा किंवा स्वतः अचूक पत्ता टाइप करा",
            "अनोळखी कॉलरने पाठवलेली लिंक उघडा",
            "सर्च करून पहिल्या जाहिरातीवर क्लिक करा",
        ],
        "options_hi": [
            "किसी random SMS link पर tap करो",
            "Official app use करो या खुद address type करो",
            "किसी unknown caller की link खोलो",
            "Search करके पहले advertisement पर click करो",
        ],
        "answer": 1,
        "explanation": "Use the official app or type the verified address yourself. Search ads and SMS links can be lookalikes.",
        "explanation_mr": "नेहमी अधिकृत अ‍ॅप वापरा किंवा खरा पत्ता स्वतः टाइप करा; SMS लिंक किंवा जाहिराती बनावट असू शकतात.",
        "explanation_hi": "हमेशा official app use करो या सही address खुद type करो; SMS links या ads नकली हो सकते हैं।",
    },
    {
        "question": "Someone asks you to scan a QR code to receive a ₹5,000 refund. What should you remember?",
        "question_mr": "कोणीतरी तुम्हाला ₹5,000 रिफंड मिळवण्यासाठी QR कोड स्कॅन करायला सांगतो. काय लक्षात ठेवावे?",
        "question_hi": "कोई ₹5,000 refund लेने के लिए QR code scan करने को कहता है। आपको क्या याद रखना चाहिए?",
        "options": [
            "Scanning always means money comes in",
            "A UPI PIN is needed to receive every refund",
            "Do not scan unknown codes or enter your PIN to receive money",
            "Send them your card details",
        ],
        "options_mr": [
            "स्कॅन केल्याने नेहमी पैसे मिळतात",
            "प्रत्येक रिफंडसाठी UPI PIN आवश्यक असतो",
            "पैसे मिळवण्यासाठी कधीही QR स्कॅन करू नका किंवा PIN टाकू नका",
            "त्यांना कार्डची माहिती पाठवा",
        ],
        "options_hi": [
            "Scan करने से हमेशा पैसे आते हैं",
            "हर refund के लिए UPI PIN चाहिए",
            "पैसे लेने के लिए कभी QR scan मत करो या PIN मत डालो",
            "उन्हें card details भेज दो",
        ],
        "answer": 2,
        "explanation": "Scanning a QR code can initiate an outgoing payment. You never enter a UPI PIN to receive money.",
        "explanation_mr": "QR कोड स्कॅन केल्याने पैसे देण्याची प्रक्रिया सुरू होते. पैसे मिळवण्यासाठी PIN लागत नाही.",
        "explanation_hi": "QR code scan करने से पैसे जाने की process शुरू होती है। पैसे receive करने के लिए PIN की ज़रूरत नहीं होती।",
    },
    {
        "question": "What should you do if you suspect you have lost money to online financial fraud in India?",
        "question_mr": "भारतात ऑनलाइन आर्थिक फसवणूक झाल्यास तुम्ही तात्काळ काय करावे?",
        "question_hi": "अगर आपको लगे कि India में online financial fraud हो गया है, तो तुरंत क्या करें?",
        "options": [
            "Wait a week to see if it returns",
            "Delete all messages and chats",
            "Call 1930 promptly and report at cybercrime.gov.in",
            "Post your bank details publicly",
        ],
        "options_mr": [
            "पैसे परत येतील म्हणून एक आठवडा थांबा",
            "सर्व मेसेज डिलीट करा",
            "तात्काळ 1930 वर कॉल करा आणि cybercrime.gov.in वर तक्रार नोंदवा",
            "बँक तपशील सोशल मीडियावर टाका",
        ],
        "options_hi": [
            "एक हफ्ता रुको कि शायद पैसे वापस आएं",
            "सारे messages delete करो",
            "तुरंत 1930 पर call करो और cybercrime.gov.in पर report करो",
            "Bank details publicly post करो",
        ],
        "answer": 2,
        "explanation": "Every minute matters: call helpline 1930 immediately and report at cybercrime.gov.in while keeping evidence.",
        "explanation_mr": "प्रत्येक मिनिट महत्त्वाचा आहे: ताबडतोब 1930 वर कॉल करा, cybercrime.gov.in वर तक्रार करा आणि पुरावे जपून ठेवा.",
        "explanation_hi": "हर minute मायने रखता है: तुरंत 1930 पर call करो, cybercrime.gov.in पर report करो और सबूत संभाल कर रखो।",
    },
    {
        "question": "A 'customer care' caller tells you to install AnyDesk or a screen-sharing app to fix a KYC block. What should you do?",
        "question_mr": "'कस्टमर केअर' कॉलर KYC साठी AnyDesk किंवा स्क्रीन-शेअरिंग अ‍ॅप इन्स्टॉल करायला सांगतो. तुम्ही काय कराल?",
        "question_hi": "'Customer care' caller KYC fix करने के लिए AnyDesk या screen-sharing app install करने को कहता है। आप क्या करेंगे?",
        "options": [
            "Install it quickly so your account stays active",
            "Refuse, hang up, and check the official app or website yourself",
            "Share your screen only for 2 minutes",
            "Ask them to send the APK file on WhatsApp",
        ],
        "options_mr": [
            "खाते सुरू राहण्यासाठी लगेच अ‍ॅप इन्स्टॉल करा",
            "नकार द्या, कॉल बंद करा आणि स्वतः अधिकृत अ‍ॅप तपासा",
            "फक्त २ मिनिटांसाठी स्क्रीन शेअर करा",
            "WhatsApp वर APK फाइल पाठवायला सांगा",
        ],
        "options_hi": [
            "Account active रखने के लिए जल्दी install करो",
            "Refuse करो, call काटो, और खुद official app check करो",
            "सिर्फ 2 minutes के लिए screen share करो",
            "WhatsApp पर APK file भेजने को कहो",
        ],
        "answer": 1,
        "explanation": "Scammers use remote-access and screen-sharing apps to watch your OTPs, PINs, and banking sessions.",
        "explanation_mr": "स्क्रीन-शेअरिंग अ‍ॅप्सद्वारे फसवणूक करणारे तुमचे OTP, PIN आणि बँकिंग स्क्रीन पाहू शकतात.",
        "explanation_hi": "Scammers screen-sharing apps से आपके OTP, PIN और banking screen देख सकते हैं।",
    },
    {
        "question": "An unknown number with your friend's profile photo messages on WhatsApp: 'Stuck somewhere, send ₹5,000 urgently, no phone call!' What is safest?",
        "question_mr": "मित्राचा फोटो असलेल्या अनोळखी WhatsApp नंबरवरून 'अडकलो आहे, तातडीने ₹5,000 पाठव, कॉल करू नको' असा मेसेज आला. सुरक्षित उपाय काय?",
        "question_hi": "दोस्त की profile photo वाले unknown WhatsApp number से message आया: 'फंस गया हूं, ₹5,000 भेजो, call मत करना!' सबसे safe क्या है?",
        "options": [
            "Send ₹5,000 immediately because the photo matches",
            "Call your friend on the phone number you already saved",
            "Reply asking for their UPI PIN",
            "Share your own bank login to help",
        ],
        "options_mr": [
            "फोटो मित्राचा असल्याने लगेच ₹5,000 पाठवा",
            "तुमच्याकडे आधीपासून सेव्ह असलेल्या नंबरवर मित्राला कॉल करून खात्री करा",
            "त्यांचा UPI PIN विचारा",
            "तुमचा बँक लॉगिन शेअर करा",
        ],
        "options_hi": [
            "Photo match करती है तो तुरंत ₹5,000 भेज दो",
            "अपने saved number पर दोस्त को call करके confirm करो",
            "उनका UPI PIN पूछो",
            "मदद के लिए अपना bank login share करो",
        ],
        "answer": 1,
        "explanation": "Verify urgent money requests through a different channel-call the person on a known number before sending money.",
        "explanation_mr": "पैसे पाठवण्यापूर्वी तुमच्याकडे आधीपासून असलेल्या नंबरवर कॉल करून खात्री करून घ्या.",
        "explanation_hi": "पैसे भेजने से पहले किसी दूसरे channel से verify करो — अपने saved number पर call करो।",
    },
    {
        "question": "An online job offer promises ₹50,000/month if you pay a ₹999 registration fee today. What is this?",
        "question_mr": "एक ऑनलाइन नोकरी ₹999 नोंदणी शुल्क भरल्यास दरमहा ₹50,000 पगाराचे आश्वासन देते. हे काय आहे?",
        "question_hi": "एक online job offer ₹999 registration fee देने पर ₹50,000/month का वादा करती है। यह क्या है?",
        "options": [
            "A normal verification charge",
            "A major warning sign of a 'too good to be true' job scam",
            "A guaranteed government placement",
            "Safe as long as they accept UPI",
        ],
        "options_mr": [
            "सामान्य पडताळणी शुल्क",
            "आगाऊ पैसे मागणाऱ्या बनावट नोकरीच्या फसवणुकीचा मोठा धोका",
            "खात्रीशीर सरकारी नोकरी",
            "UPI घेत असल्यामुळे सुरक्षित",
        ],
        "options_hi": [
            "एक normal verification charge",
            "'Too good to be true' job scam की बड़ी warning sign",
            "Guaranteed government placement",
            "Safe है क्योंकि वो UPI accept करते हैं",
        ],
        "answer": 1,
        "explanation": "Advance payment demands, guaranteed returns, and pressure to act immediately are classic warning signs of fake job and investment scams.",
        "explanation_mr": "आगाऊ फी मागणे, अवास्तव कमाईचे आश्वासन आणि घाई करणे ही बनावट नोकरी किंवा गुंतवणूक फसवणुकीची लक्षणे आहेत.",
        "explanation_hi": "Advance fee माँगना, guaranteed returns और तुरंत action का pressure — ये सब fake job और investment scam की classic signs हैं।",
    },
]

RISKY_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq",
    "buzz", "work", "loan", "shop", "icu", "vip", "site",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "ow.ly", "goo.gl", "t.ly", "tiny.cc", "rebrand.ly",
}
SUSPICIOUS_URL_WORDS = {
    "login", "verify", "verification", "secure", "account", "update", "wallet",
    "banking", "otp", "kyc", "claim", "reward", "prize", "free", "urgent", "refund",
    "support", "helpline", "unlock", "suspend",
}
BRAND_KEYWORDS = {
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bob", "canara",
    "paytm", "phonepe", "gpay", "bhim", "npci", "uidai", "aadhaar",
    "epfo", "irctc", "bescom", "mahavitaran",
}
OFFICIAL_DOMAINS = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "pnbindia.in", "bankofbaroda.in",
    "canarabank.com", "paytm.com", "phonepe.com", "pay.google.com",
    "bhimupi.org.in", "npci.org.in", "uidai.gov.in", "epfindia.gov.in",
    "irctc.co.in", "cybercrime.gov.in",
}
TWO_PART_PUBLIC_SUFFIXES = {"co", "gov", "nic", "ac", "org", "net", "edu"}

MESSAGE_RULES = [
    {
        "id": "urgency",
        "number": 1,
        "points": 18,
        "short": "Urgency",
        "short_mr": "तातडीचा दबाव",
        "short_hi": "Urgency",
        "title": "Artificial Urgency",
        "detail": "Pressures you to act immediately so you do not stop to verify.",
        "title_mr": "तातडीचा दबाव",
        "detail_mr": "थांबून खात्री करू नये म्हणून लगेच कृती करायला भाग पाडतो.",
        "title_hi": "जबरदस्त urgency",
        "detail_hi": "आपको verify करने से रोकने के लिए तुरंत action लेने का pressure डालता है।",
        "patterns": [
            r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\bright now\b", r"\btoday only\b",
            r"\bwithin \d+\s*(?:min|minute|minutes|hr|hour|hours)\b", r"\blimited time\b",
            r"\bact now\b", r"\bwill be blocked today\b", r"\bexpir(?:e|ed|ing)\b",
            r"तात्काळ", r"तातडीने", r"आजच", r"लगेच",
            r"\babhi\b", r"\bturant\b", r"\bfauran\b", r"अभी", r"तुरंत", r"फ़ौरन",
        ],
    },
    {
        "id": "fear",
        "number": 2,
        "points": 20,
        "short": "Fear / Threat",
        "short_mr": "भीती / धमकी",
        "short_hi": "डर / धमकी",
        "title": "Fear or Account Threat",
        "detail": "Threatens account suspension, disconnection, or penalties to trigger panic.",
        "title_mr": "भीती किंवा खाते बंद होण्याची धमकी",
        "detail_mr": "खाते बंद होईल, वीज तोडली जाईल किंवा दंड लागेल अशी भीती दाखवून घाबरवतो.",
        "title_hi": "डर या account बंद होने की धमकी",
        "detail_hi": "Account block, light cut या penalty की धमकी देकर घबराहट पैदा करता है।",
        "patterns": [
            r"\baccount\s+(?:will be|has been|is)\s+(?:blocked|suspended|frozen|closed|deactivated)\b",
            r"\bkyc\s+(?:has\s+)?(?:expired|pending|incomplete)\b", r"\bupdate\s+(?:your\s+)?kyc\b",
            r"\bdisconnected\b", r"\blegal\s+action\b", r"\bpenalty\b",
            r"\bcompromised\b", r"\bdelivery\s+failed\b",
            r"खाते\s*बंद", r"केवायसी", r"वीज\s*पुरवठा\s*बंद", r"ब्लॉक",
            r"account\s*band", r"block\s*ho\s*jayega", r"खाता\s*बंद",
        ],
    },
    {
        "id": "credentials",
        "number": 3,
        "points": 25,
        "short": "Asks OTP / PIN",
        "short_mr": "OTP / PIN मागणी",
        "short_hi": "OTP / PIN माँगना",
        "title": "Requests OTP, PIN, or Password",
        "detail": "Genuine banks and services never ask you to share OTPs, UPI PINs, or passwords.",
        "title_mr": "OTP, PIN किंवा पासवर्डची मागणी",
        "detail_mr": "खऱ्या बँका आणि सेवा कधीही OTP, UPI PIN किंवा पासवर्ड विचारत नाहीत.",
        "title_hi": "OTP, PIN या Password माँगना",
        "detail_hi": "असली bank या service कभी OTP, UPI PIN या password नहीं माँगते।",
        "skip_warnings": True,
        "patterns": [
            r"\b(?:share|send|tell|give|provide|forward|read\s+out|enter|submit|type)\b[^.\n]{0,40}?\b(?:otp|upi\s*pin|atm\s*pin|pin|password|cvv|passcode)\b",
            r"\b(?:otp|upi\s*pin|pin|password|cvv)\b[^.\n]{0,20}?\b(?:is\s+required|required|needed)\b",
            r"\bcard\s+(?:number|details)\b", r"\bbank\s+(?:account\s+)?details\b",
            r"ओटीपी\s*(?:शेअर|सांगा|पाठवा|द्या|टाका)", r"पिन\s*टाका", r"पासवर्ड\s*(?:सांगा|शेअर|पाठवा|द्या|टाका)",
            r"otp\s*(?:batao|bhejo|do|share)", r"pin\s*(?:batao|bhejo|do)",
        ],
    },
    {
        "id": "link_or_apk",
        "number": 4,
        "points": 18,
        "short": "Unknown Link / APK",
        "short_mr": "अनोळखी लिंक / APK",
        "short_hi": "अनजान Link / APK",
        "title": "Embedded Link or Unknown APK",
        "detail": "Contains a clickable web link or app file (.apk) instead of using the official app.",
        "title_mr": "अनोळखी लिंक किंवा APK फाइल",
        "detail_mr": "अधिकृत अ‍ॅप वापरण्याऐवजी वेब लिंक किंवा .apk फाइल उघडायला सांगतो.",
        "title_hi": "अनजान link या APK file",
        "detail_hi": "Official app की जगह web link या .apk file खोलने को कहता है।",
        "patterns": [
            r"https?://[^\s<>\"']+", r"\bwww\.[^\s<>\"']+", r"\b[a-z0-9-]+\.(?:xyz|top|tk|ml|ga|cf|click)(?:/[^\s<>\"']*)?\b",
            r"\.apk\b", r"\bclick\s+here\b", r"\bdownload\s+(?:this|the)?\s*app\b",
            r"लिंकवर\s*क्लिक", r"लिंक\s*उघडा",
            r"link\s*(?:pe|par)\s*(?:click|tap)", r"app\s*(?:download|install)\s*(?:karo|kijiye)",
        ],
    },
    {
        "id": "remote_access",
        "number": 5,
        "points": 25,
        "short": "Remote Access",
        "short_mr": "स्क्रीन शेअर अ‍ॅप",
        "short_hi": "Remote Access",
        "title": "Remote Access / Screen-Sharing Request",
        "detail": "Asks you to install screen-sharing software that exposes your banking apps.",
        "title_mr": "स्क्रीन शेअरिंग अ‍ॅपची मागणी",
        "detail_mr": "तुमचे बँकिंग अ‍ॅप दिसू शकतील असे स्क्रीन शेअरिंग सॉफ्टवेअर इन्स्टॉल करायला सांगतो.",
        "title_hi": "Remote access / Screen-sharing request",
        "detail_hi": "Screen-sharing software install करने को कहता है जिससे आपके banking apps दिख सकते हैं।",
        "skip_warnings": True,
        "patterns": [
            r"\banydesk\b", r"\bteamviewer\b", r"\bquicksupport\b", r"\brustdesk\b",
            r"\bscreen[\s-]?shar(?:e|ing)\b", r"\bremote\s+access\b", r"\binstall\s+(?:this|the)\s+app\b",
            r"स्क्रीन\s*शेअर",
            r"screen\s*share\s*(?:karo|kijiye)", r"remote\s*(?:karo|le\s*lo)",
        ],
    },
    {
        "id": "payment_trick",
        "number": 6,
        "points": 22,
        "short": "QR / Urgent Money",
        "short_mr": "QR / तातडीचे पैसे",
        "short_hi": "QR / जल्दी पैसे",
        "title": "QR Code / Refund / Urgent Money Trick",
        "detail": "Claims you must scan a QR code, approve a collect request, or send urgent cash without a voice check.",
        "title_mr": "QR कोड, रिफंड किंवा तातडीच्या पैशांची युक्ती",
        "detail_mr": "QR स्कॅन करा, कलेक्ट रिक्वेस्ट मंजूर करा किंवा आवाज न ऐकवता तातडीने पैसे पाठवा असे सांगतो.",
        "title_hi": "QR Code / Refund / जल्दी पैसे की चाल",
        "detail_hi": "QR scan करो, collect request approve करो, या बिना call किए जल्दी पैसे भेजो ऐसा कहता है।",
        "skip_warnings": True,
        "patterns": [
            r"\bscan\s+(?:this\s+|the\s+)?qr\b", r"\bqr\s+code\b", r"\breceive\s+(?:money|refund|₹|rs\.?)\b",
            r"\bcollect\s+request\b", r"\bsend\s+(?:money|₹|rs\.?)\b", r"\bstuck\s+somewhere\b",
            r"\bno\s+phone\b", r"क्यूआर\s*कोड", r"पैसे\s*पाठवा",
            r"qr\s*(?:scan|bhejo)", r"paise\s*(?:bhejo|transfer)", r"paisa\s*(?:bhejo|de\s*do)",
        ],
    },
    {
        "id": "too_good",
        "number": 7,
        "points": 20,
        "short": "Too-Good Offer",
        "short_mr": "अवास्तव आमिष",
        "short_hi": "झूठा लालच",
        "title": "Too-Good-To-Be-True Offer",
        "detail": "Promises prizes, guaranteed returns, huge discounts, or jobs requiring an advance fee.",
        "title_mr": "अवास्तव आमिष",
        "detail_mr": "बक्षीस, हमखास परतावा, मोठी सूट किंवा आगाऊ फी भरून मिळणारी नोकरी असे आमिष दाखवतो.",
        "title_hi": "बहुत अच्छा offer (लालच)",
        "detail_hi": "Prize, guaranteed returns, बड़ी discount, या advance fee माँगने वाली job का लालच देता है।",
        "patterns": [
            r"\bwon\s+(?:a\s+)?prize\b", r"\bclaim\s+(?:₹|rs\.?|reward|prize)\b", r"\bguaranteed\b",
            r"\bregistration\s+fee\b", r"\badvance\s+(?:fee|payment)\b", r"\blottery\b",
            r"\bdouble\s+your\s+money\b", r"\bwork\s+from\s+home\b",
            r"बक्षीस", r"लॉटरी", r"नोंदणी\s*शुल्क",
            r"\binaam\b", r"\blotto\b", r"इनाम", r"lottery\s*(?:jeeti|lagi)", r"ghar\s*se\s*kaam",
        ],
    },
    # ---- New scam types ----
    {
        "id": "digital_arrest",
        "number": 8,
        "points": 30,
        "short": "Digital Arrest Threat",
        "short_mr": "डिजिटल अटक धमकी",
        "short_hi": "Digital Arrest धमकी",
        "title": "Fake Digital Arrest / Law Enforcement Impersonation",
        "detail": "Fake CBI, ED, police or customs officer claims you are under 'digital arrest' and demands money to clear your name.",
        "title_mr": "बनावट डिजिटल अटक / कायद्याच्या यंत्रणेची नक्कल",
        "detail_mr": "बनावट CBI, ED, पोलीस किंवा सीमाशुल्क अधिकारी 'डिजिटल अटक' केल्याचा दावा करून नाव साफ करण्यासाठी पैसे मागतो.",
        "title_hi": "नकली Digital Arrest / कानून प्रवर्तन का नाटक",
        "detail_hi": "नकली CBI, ED, police या customs officer 'digital arrest' का दावा करके नाम साफ करने के लिए पैसे माँगता है।",
        "skip_warnings": False,
        "patterns": [
            r"\bdigital\s+arrest\b",
            r"\b(?:cbi|ed|ncb|narcotics|enforcement\s+directorate)\b[^.\n]{0,60}?\b(?:case|notice|warrant|investigation)\b",
            r"\b(?:case|fir|warrant|arrest)\b[^.\n]{0,40}?\b(?:registered|filed|issued)\b",
            r"\bnarcotics?\s+(?:found|detected|involved)\b",
            r"\bmoney\s+laundering\b",
            r"\bdo\s+not\s+(?:leave|move|tell\s+anyone)\b",
            r"\bstay\s+(?:on\s+)?(?:video\s+)?call\b",
            r"डिजिटल\s*अटक", r"सीबीआय", r"ईडी\b", r"वॉरंट",
            r"digital\s*arrest", r"cbi\s*(?:notice|case)", r"arrest\s*(?:hoga|ho\s*jayega)",
            r"girftaar", r"गिरफ़्तार", r"वारंट",
        ],
    },
    {
        "id": "fake_courier",
        "number": 9,
        "points": 22,
        "short": "Fake Courier / Customs",
        "short_mr": "बनावट कुरिअर / सीमाशुल्क",
        "short_hi": "नकली Courier / Customs",
        "title": "Fake Courier, Parcel or Customs Demand",
        "detail": "Claims a parcel is held at customs or delivery has failed, then asks for a fee to release or reschedule it.",
        "title_mr": "बनावट कुरिअर, पार्सल किंवा सीमाशुल्काची मागणी",
        "detail_mr": "पार्सल सीमाशुल्कात अडले आहे किंवा डिलिव्हरी अयशस्वी झाली असे सांगून सोडवण्यासाठी किंवा पुन्हा शेड्यूल करण्यासाठी शुल्क मागतो.",
        "title_hi": "नकली Courier, Parcel या Customs demand",
        "detail_hi": "Parcel customs में रुका है या delivery fail हुई ऐसा कहकर fee माँगता है।",
        "skip_warnings": False,
        "patterns": [
            r"\bparcel\b[^.\n]{0,50}?\b(?:held|seized|blocked|stuck|stopped|detained)\b",
            r"\bcustoms\s+(?:duty|fee|charge|clearance)\b",
            r"\bdelivery\s+(?:failed|attempt|rescheduled|on\s+hold)\b",
            r"\b(?:fedex|dhl|bluedart|dtdc|ecom\s*express|india\s*post)\b[^.\n]{0,60}?\b(?:fee|charge|payment|update)\b",
            r"\bpackage\s+(?:held|seized|confiscated)\b",
            r"\bshipment\s+(?:blocked|on\s+hold|suspended)\b",
            r"पार्सल\s*(?:अडले|जप्त|थांबले)", r"सीमाशुल्क\s*शुल्क",
            r"parcel\s*(?:ruka|atka|band)", r"customs\s*fee\s*(?:do|bharo|jama)",
            r"delivery\s*fail", r"courier\s*charge",
        ],
    },
    {
        "id": "loan_threat",
        "number": 10,
        "points": 25,
        "short": "Loan App Threat",
        "short_mr": "कर्ज अ‍ॅप धमकी",
        "short_hi": "Loan App धमकी",
        "title": "Loan App Harassment or Recovery Threat",
        "detail": "Fake loan recovery agent threatens to contact your friends or post your photos unless you pay an inflated amount.",
        "title_mr": "कर्ज अ‍ॅप त्रास किंवा वसुली धमकी",
        "detail_mr": "बनावट कर्ज वसुली एजंट जास्त रक्कम भरेपर्यंत तुमच्या ओळखीच्या लोकांना संपर्क करण्याची किंवा फोटो पोस्ट करण्याची धमकी देतो.",
        "title_hi": "Loan app harassment या recovery धमकी",
        "detail_hi": "नकली loan recovery agent पैसे न देने पर contacts को message करने या photos post करने की धमकी देता है।",
        "skip_warnings": False,
        "patterns": [
            r"\bloan\s+(?:app|recovery|overdue|outstanding|pending)\b",
            r"\brecovery\s+(?:agent|team|notice)\b",
            r"\boverdue\s+(?:amount|payment|loan)\b",
            r"\bcontacts?\s+(?:will\s+be|are\s+going\s+to\s+be)\s+(?:informed|notified|messaged)\b",
            r"\bblacklist(?:ed)?\b",
            r"\bcriminal\s+complaint\b",
            r"\bpay\s+(?:immediately|now|today)\s+(?:or|else|otherwise)\b",
            r"कर्ज\s*(?:थकबाकी|परत)", r"वसुली\s*एजंट",
            r"loan\s*(?:baki|overdue|chukao)", r"recovery\s*agent",
            r"contacts\s*ko\s*(?:message|inform)", r"photo\s*(?:viral|post)\s*(?:karunga|karengi)",
        ],
    },
    {
        "id": "fake_investment",
        "number": 11,
        "points": 25,
        "short": "Fake Investment Group",
        "short_mr": "बनावट गुंतवणूक गट",
        "short_hi": "नकली Investment Group",
        "title": "Fake Investment / Trading Group",
        "detail": "Lures you into a WhatsApp or Telegram group promising guaranteed stock returns or crypto profits, then disappears with your money.",
        "title_mr": "बनावट गुंतवणूक / ट्रेडिंग गट",
        "detail_mr": "हमखास शेअर बाजार परतावा किंवा क्रिप्टो नफ्याचे आश्वासन देणाऱ्या WhatsApp किंवा Telegram गटात सामील करतो, नंतर पैसे घेऊन गायब होतो.",
        "title_hi": "नकली Investment / Trading Group",
        "detail_hi": "Guaranteed stock returns या crypto profit का वादा करने वाले WhatsApp/Telegram group में बुलाता है, फिर पैसे लेकर गायब हो जाता है।",
        "skip_warnings": False,
        "patterns": [
            r"\b(?:whatsapp|telegram)\s+(?:group|channel)\b[^.\n]{0,60}?\b(?:profit|return|invest|stock|trading)\b",
            r"\bguaranteed\s+(?:profit|return|income|earning)\b",
            r"\bstock\s+(?:tip|signal|call|recommendation)\b",
            r"\bcrypto\s+(?:profit|return|invest|trading)\b",
            r"\bdouble\s+(?:your\s+)?(?:money|investment)\b",
            r"\b(?:join|joining)\s+(?:our|this|the)\s+(?:vip|premium|private|exclusive)\s+(?:group|channel)\b",
            r"\btrading\s+(?:signal|tip|group|bot)\b",
            r"\bसेबी\s*(?:नोंदणी|मंजूर)", r"शेअर\s*टिप्स",
            r"guaranteed\s*(?:profit|return)", r"trading\s*group\s*(?:join|me\s*aao)",
            r"invest\s*(?:karo|kijiye)", r"double\s*(?:hoga|karenge)",
        ],
    },
]


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS quiz_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                score INTEGER NOT NULL,
                total INTEGER NOT NULL,
                session_phase TEXT NOT NULL DEFAULT 'general',
                answers_json TEXT,
                anon_code TEXT,
                session_code TEXT,
                created_at TEXT NOT NULL
            )
        """)
        # Migrate existing tables that are missing new columns
        existing_cols = {row["name"] for row in conn.execute("PRAGMA table_info(quiz_results)").fetchall()}  # noqa: E501
        for col, definition in [
            ("session_phase", "TEXT NOT NULL DEFAULT 'general'"),
            ("answers_json", "TEXT"),
            ("anon_code", "TEXT"),
            ("session_code", "TEXT"),
        ]:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE quiz_results ADD COLUMN {col} {definition}")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS community_pledges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_code TEXT,
                created_at TEXT NOT NULL
            )
        """)
        pledge_cols = {row["name"] for row in conn.execute("PRAGMA table_info(community_pledges)").fetchall()}
        if "session_code" not in pledge_cols:
            conn.execute("ALTER TABLE community_pledges ADD COLUMN session_code TEXT")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_code TEXT UNIQUE NOT NULL,
                pin_hash TEXT NOT NULL,
                label TEXT,
                created_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scam_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                language TEXT NOT NULL DEFAULT 'en',
                session_code TEXT,
                created_at TEXT NOT NULL
            )
        """)


def split_hostname(host):
    """Split a hostname into (subdomain, registered_domain, tld) without external deps."""
    try:
        ipaddress.ip_address(host)
        return "", host, ""
    except ValueError:
        pass

    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and parts[-2] in TWO_PART_PUBLIC_SUFFIXES and len(parts[-1]) == 2:
        tld = f"{parts[-2]}.{parts[-1]}"
        domain = f"{parts[-3]}.{tld}"
        subdomain = ".".join(parts[:-3])
        return subdomain, domain, tld
    if len(parts) >= 2:
        tld = parts[-1]
        domain = f"{parts[-2]}.{parts[-1]}"
        subdomain = ".".join(parts[:-2])
        return subdomain, domain, tld
    return "", host, ""


LEVEL_TEXT = {
    ("url", "high"): (
        "High caution",
        "Several warning signs were detected. Do not enter personal or payment information.",
        "उच्च सावधगिरी",
        "अनेक इशारे आढळले. वैयक्तिक किंवा पेमेंट माहिती टाकू नका.",
        "उच्च सावधानी",
        "कई चेतावनी संकेत मिले। व्यक्तिगत या भुगतान की जानकारी न डालें।",
    ),
    ("url", "medium"): (
        "Use caution",
        "Some warning signs were detected. Verify the destination independently before proceeding.",
        "सावध राहा",
        "काही इशारे आढळले. पुढे जाण्याआधी पत्त्याची स्वतंत्रपणे खात्री करा.",
        "सावधानी रखें",
        "कुछ चेतावनी संकेत मिले। आगे बढ़ने से पहले पते की अलग से जाँच करें।",
    ),
    ("url", "low"): (
        "No major flags detected",
        "Few or no warning signs were detected by this basic check. It is not a safety guarantee.",
        "मोठे इशारे आढळले नाहीत",
        "या मूलभूत तपासणीत फार कमी किंवा कोणतेही इशारे आढळले नाहीत. ही सुरक्षिततेची हमी नाही.",
        "कोई बड़ा संकेत नहीं मिला",
        "इस बुनियादी जाँच में बहुत कम या कोई चेतावनी संकेत नहीं मिला। यह सुरक्षा की गारंटी नहीं है।",
    ),
    ("message", "high"): (
        "High scam risk",
        "Multiple scam red flags were detected. Do not reply, click links, scan QR codes, or share any PIN/OTP.",
        "उच्च फसवणूक धोका",
        "अनेक फसवणुकीचे इशारे आढळले. उत्तर देऊ नका, लिंकवर क्लिक करू नका, QR स्कॅन करू नका आणि OTP किंवा PIN सांगू नका.",
        "उच्च scam जोखिम",
        "कई scam संकेत मिले। जवाब न दें, लिंक न खोलें, QR स्कैन न करें और OTP या PIN न बताएं।",
    ),
    ("message", "medium"): (
        "Suspicious message",
        "Some warning signs were found. Verify independently via an official app or known phone number.",
        "संशयास्पद मेसेज",
        "काही इशारे आढळले. अधिकृत अ‍ॅप किंवा तुमच्याकडे असलेल्या ओळखीच्या नंबरवरून स्वतंत्रपणे खात्री करा.",
        "संदिग्ध संदेश",
        "कुछ संकेत मिले। आधिकारिक ऐप या पहले से ज्ञात नंबर से अलग जाँच करें।",
    ),
    ("message", "low"): (
        "No major red flags detected",
        "Common scam phrases were not detected, but always verify unexpected requests before acting.",
        "मोठे इशारे आढळले नाहीत",
        "सामान्य फसवणुकीचे शब्द आढळले नाहीत, तरीही अनपेक्षित विनंतीवर कृती करण्याआधी खात्री करा.",
        "कोई बड़ा संकेत नहीं मिला",
        "आम scam वाक्य नहीं मिले, फिर भी अप्रत्याशित अनुरोध पर कार्रवाई से पहले जाँच करें।",
    ),
}


def score_to_level(score, high_threshold=45, medium_threshold=20, kind="url"):
    capped = min(score, 100)
    if capped >= high_threshold:
        level = "high"
    elif capped >= medium_threshold:
        level = "medium"
    else:
        level = "low"
    label, summary, label_mr, summary_mr, label_hi, summary_hi = LEVEL_TEXT[(kind, level)]
    return (
        capped,
        level,
        {"en": label, "mr": label_mr, "hi": label_hi},
        {"en": summary, "mr": summary_mr, "hi": summary_hi},
    )


def is_official_host(host):
    """True when the host is, or is a subdomain of, a known official domain."""
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS)


def _phishtank_check(url):
    """Optional live PhishTank lookup. Returns a finding dict or None.

    Requires PHISHTANK_API_KEY env var. Skipped silently when absent or on
    any network error, so the tool degrades gracefully offline.
    """
    api_key = os.environ.get("PHISHTANK_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        import urllib.request
        import urllib.parse as _up
        payload = _up.urlencode({"url": url, "app_key": api_key, "format": "json"}).encode()
        req = urllib.request.Request(
            "https://checkurl.phishtank.com/checkurl/",
            data=payload,
            headers={"User-Agent": "CyberShield/1.0"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
        if data.get("results", {}).get("in_database") and data["results"].get("valid"):
            return {
                "id": "phishtank",
                "points": 40,
                "title": "Listed in PhishTank threat database",
                "detail": "This URL was confirmed as a phishing site by the PhishTank community. Do not visit it.",
                "title_mr": "PhishTank धमकी डेटाबेसमध्ये नोंदवलेली",
                "detail_mr": "PhishTank समुदायाने ही URL फिशिंग साइट म्हणून पुष्टी केली आहे. ती उघडू नका.",
                "title_hi": "PhishTank खतरा डेटाबेस में दर्ज",
                "detail_hi": "PhishTank समुदाय ने इस URL को phishing साइट माना है। इसे न खोलें।",
                "source": "PhishTank (live feed)",
            }
    except Exception:
        pass
    return None


def analyse_url(raw_url):
    """Heuristic URL review only. This function does not visit or fetch the URL."""
    value = raw_url.strip() if isinstance(raw_url, str) else ""
    if not value:
        return {"error": "Please enter a URL."}, 400
    if len(value) > 2048:
        return {"error": "URL is too long. Please enter a shorter URL."}, 400
    if any(ch.isspace() for ch in value):
        return {"error": "The URL contains spaces. Check the address and try again."}, 400

    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value))
    candidate = value if has_explicit_scheme else "https://" + value
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname
        if parsed.scheme.lower() not in ("http", "https") or not host:
            raise ValueError()
        _ = parsed.port
    except Exception:
        return {"error": "That does not look like a valid HTTP or HTTPS URL."}, 400

    host = host.lower().rstrip(".")
    if "." not in host and host != "localhost":
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return {"error": "Please include a full domain name (for example, example.com)."}, 400

    subdomain, registered_domain, tld = split_hostname(host)
    raw_score = 0
    findings = []
    passed = []

    def flag(fid, points, title, detail, title_mr, detail_mr, title_hi="", detail_hi=""):
        nonlocal raw_score
        raw_score += points
        findings.append({
            "id": fid, "points": points,
            "title": title, "detail": detail,
            "title_mr": title_mr, "detail_mr": detail_mr,
            "title_hi": title_hi, "detail_hi": detail_hi,
        })

    if parsed.scheme.lower() != "https":
        flag(
            "no_https", 15, "No HTTPS encryption",
            "Uses unencrypted HTTP. Never enter logins, KYC, or banking details on HTTP.",
            "HTTPS एन्क्रिप्शन नाही",
            "असुरक्षित HTTP वापरते. HTTP वर लॉगिन, KYC किंवा बँक माहिती कधीही टाकू नका.",
            "HTTPS एन्क्रिप्शन नहीं",
            "असुरक्षित HTTP इस्तेमाल होता है। HTTP पर लॉगिन, KYC या बैंक जानकारी कभी न डालें।",
        )
    elif has_explicit_scheme:
        passed.append({
            "text": "Uses HTTPS transport",
            "text_mr": "HTTPS वापरते",
            "text_hi": "HTTPS इस्तेमाल होता है",
        })

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
        flag(
            "raw_ip", 25, "Raw IP address used as host",
            "Legitimate services use a recognizable domain name rather than a raw IP address.",
            "होस्ट म्हणून थेट IP पत्ता",
            "खऱ्या सेवा ओळखीचे डोमेन नाव वापरतात, थेट IP पत्ता नाही.",
            "होस्ट के रूप में सीधा IP पता",
            "असली सेवाएँ पहचानने योग्य डोमेन नाम इस्तेमाल करती हैं, सीधा IP पता नहीं।",
        )
    except ValueError:
        passed.append({
            "text": "Uses a domain name, not a raw IP",
            "text_mr": "थेट IP नाही, डोमेन नाव वापरते",
            "text_hi": "सीधा IP नहीं, डोमेन नाम इस्तेमाल होता है",
        })

    if "@" in parsed.netloc:
        flag(
            "at_sign", 25, "At-sign (@) trick in address",
            "An @ symbol in the authority section can disguise the actual destination host.",
            "पत्त्यात @ चिन्हाची युक्ती",
            "पत्त्यातील @ चिन्हामुळे खरे ठिकाण लपवले जाऊ शकते.",
            "पते में @ चिह्न की चाल",
            "पते में @ चिह्न असली जगह छिपा सकता है।",
        )
    if "xn--" in host:
        flag(
            "punycode", 25, "Punycode lookalike domain",
            "The domain uses xn-- encoding, often abused to mimic letters from another alphabet.",
            "Punycode ने बनवलेले बनावट डोमेन",
            "xn-- कोडिंग वापरून दुसऱ्या लिपीतील अक्षरांची नक्कल केली जाऊ शकते.",
            "Punycode से बना नकली डोमेन",
            "xn-- कोडिंग से दूसरी लिपि के अक्षरों की नकल हो सकती है।",
        )

    leaf_tld = tld.split(".")[-1] if tld else ""
    if leaf_tld in RISKY_TLDS:
        flag(
            "risky_tld", 15, f"High-abuse top-level domain (.{leaf_tld})",
            f"The .{leaf_tld} extension is commonly used in disposable phishing links.",
            f"जास्त गैरवापर होणारा शेवट (.{leaf_tld})",
            f".{leaf_tld} हा शेवट तात्पुरत्या फिशिंग लिंकमध्ये वारंवार वापरला जातो.",
            f"ज्यादा दुरुपयोग वाला अंत (.{leaf_tld})",
            f".{leaf_tld} अंत अस्थायी phishing लिंक में अक्सर इस्तेमाल होता है।",
        )

    if len(host) > 45:
        flag(
            "long_host", 10, "Unusually long hostname",
            "Overly long domains can hide the real registered domain on phone screens.",
            "खूप लांब होस्टनाव",
            "फोनच्या लहान स्क्रीनवर खरे डोमेन लपवण्यासाठी लांब नावे वापरली जातात.",
            "बहुत लंबा होस्टनाम",
            "लंबे नाम फोन की छोटी स्क्रीन पर असली डोमेन छिपा सकते हैं।",
        )
    if host.count("-") >= 2:
        flag(
            "hyphens", 10, "Multiple hyphens in domain",
            "Multiple hyphens are common in lookalike domains (e.g. bank-kyc-update).",
            "डोमेनमध्ये अनेक हायफन",
            "bank-kyc-update सारख्या बनावट डोमेनमध्ये अनेक हायफन असतात.",
            "डोमेन में कई हाइफन",
            "bank-kyc-update जैसे नकली डोमेन में कई हाइफन होते हैं।",
        )
    if not is_ip and host.count(".") >= 4:
        flag(
            "deep_subdomain", 10, "Deep subdomain nesting",
            "Several subdomain levels can make a fake host imitate an official service.",
            "खूप सबडोमेन",
            "अनेक सबडोमेनमुळे बनावट पत्ता अधिकृत सेवेसारखा दिसू शकतो.",
            "बहुत सारे सबडोमेन",
            "कई सबडोमेन नकली पते को आधिकारिक सेवा जैसा दिखा सकते हैं।",
        )
    if len(parsed.path) > 75:
        flag(
            "long_path", 5, "Long URL path",
            "The path is unusually long. Inspect parameters carefully before opening.",
            "लांब URL पाथ",
            "पाथ असामान्यपणे लांब आहे. उघडण्याआधी नीट तपासा.",
            "लंबा URL पथ",
            "पथ असामान्य रूप से लंबा है। खोलने से पहले ध्यान से देखें।",
        )

    if host in URL_SHORTENERS or registered_domain in URL_SHORTENERS:
        flag(
            "shortener", 20, "Hidden behind URL shortener",
            "Shortened links conceal the final destination until opened.",
            "URL शॉर्टनरमागे लपलेला",
            "छोट्या लिंक उघडेपर्यंत खरे ठिकाण दिसत नाही.",
            "URL शॉर्टनर के पीछे छिपा",
            "छोटी लिंक खुलने तक असली जगह नहीं दिखती।",
        )

    host_tokens = set(re.findall(r"[a-zA-Z0-9]{2,}", host))
    brand_hits = sorted(
        brand for brand in BRAND_KEYWORDS
        if brand in host_tokens or (len(brand) >= 4 and any(brand in token for token in host_tokens))
    )
    is_gov_in = registered_domain.endswith(".gov.in") or registered_domain.endswith(".nic.in")
    if brand_hits and not is_official_host(host) and not is_gov_in:
        names = ", ".join(brand_hits)
        flag(
            "brand", 25, "Possible brand or bank impersonation",
            f"Mentions trusted name ({names}) on an unverified domain ({registered_domain}).",
            "बँक किंवा ब्रँडची नक्कल",
            f"विश्वासू नाव ({names}) पडताळणी न झालेल्या डोमेनवर ({registered_domain}) वापरले आहे.",
            "बैंक या ब्रांड की नकल",
            f"भरोसेमंद नाम ({names}) बिना जाँच वाले डोमेन ({registered_domain}) पर इस्तेमाल हुआ है।",
        )

    pieces = set(re.findall(r"[a-zA-Z]{3,}", (host + " " + parsed.path + " " + parsed.query).lower()))
    matches = sorted(pieces.intersection(SUSPICIOUS_URL_WORDS))
    if matches:
        words = ", ".join(matches[:6])
        flag(
            "lure_words", min(15, 5 + 2 * len(matches)),
            "Sensitive or urgent lure keywords",
            f"Address contains common phishing terms: {words}.",
            "संवेदनशील किंवा तातडीचे शब्द",
            f"पत्त्यात फिशिंगमध्ये वापरले जाणारे शब्द आहेत: {words}.",
            "संवेदनशील या जल्दी वाले शब्द",
            f"पते में phishing में इस्तेमाल होने वाले शब्द हैं: {words}.",
        )

    # Optional live PhishTank check (only when API key is configured)
    phishtank_finding = _phishtank_check(candidate)
    if phishtank_finding:
        raw_score += phishtank_finding["points"]
        findings.append(phishtank_finding)

    if not findings:
        findings.append({
            "id": "none",
            "points": 0,
            "title": "No obvious heuristic flags",
            "detail": "This offline check did not find common phishing indicators, but a clean score never proves a website is safe.",
            "title_mr": "स्पष्ट इशारे आढळले नाहीत",
            "detail_mr": "या ऑफलाइन तपासणीत नेहमीचे फिशिंगचे संकेत आढळले नाहीत, पण स्वच्छ निकाल म्हणजे वेबसाइट सुरक्षित असे नाही.",
            "title_hi": "कोई स्पष्ट संकेत नहीं मिला",
            "detail_hi": "इस ऑफलाइन जाँच में आम phishing संकेत नहीं मिले, लेकिन साफ नतीजा वेबसाइट के सुरक्षित होने की गारंटी नहीं है।",
        })

    score, level, label, summary = score_to_level(raw_score, kind="url")
    live_check = bool(phishtank_finding)
    return {
        "input": value,
        "normalized_url": candidate,
        "hostname": host,
        "anatomy": {
            "scheme": parsed.scheme.lower(),
            "scheme_assumed": not has_explicit_scheme,
            "subdomain": subdomain,
            "domain": registered_domain,
            "tld": tld,
            "path": (parsed.path or "/") + (("?" + parsed.query) if parsed.query else ""),
        },
        "score": score,
        "raw_score": raw_score,
        "level": level,
        "label": label["en"],
        "label_mr": label["mr"],
        "label_hi": label["hi"],
        "summary": summary["en"],
        "summary_mr": summary["mr"],
        "summary_hi": summary["hi"],
        "findings": findings,
        "passed": passed,
        "live_check": live_check,
        "disclaimer": "Offline heuristic analysis only. CyberShield never fetches the URL, checks live threat feeds, or guarantees safety."
            + (" A live PhishTank check was also performed." if live_check else ""),
        "disclaimer_mr": "ही फक्त ऑफलाइन अंदाजावर आधारित तपासणी आहे. CyberShield लिंक उघडत नाही, लाइव्ह धोका-यादी तपासत नाही आणि सुरक्षिततेची हमी देत नाही.",
        "disclaimer_hi": "यह केवल ऑफलाइन अनुमान पर आधारित जाँच है। CyberShield लिंक नहीं खोलता, लाइव खतरा सूची नहीं देखता और सुरक्षा की गारंटी नहीं देता।"
            + (" PhishTank की लाइव जाँच भी हुई।" if live_check else ""),
    }, 200


def extract_urls_from_text(text):
    """Extract http(s) URLs and bare risky/shortener links while stripping trailing punctuation."""
    raw_urls = re.findall(r"https?://[^\s<>\"']+", text, flags=re.IGNORECASE)
    cleaned = [u.rstrip(".,;:!?)\"'") for u in raw_urls]

    bare_candidates = re.findall(
        r"\b(?:www\.[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s<>\"']*)?|[a-z0-9.-]+\.(?:xyz|top|click|tk|ml|ga|cf|ly|gd|gy)(?:/[^\s<>\"']*)?)\b",
        text,
        flags=re.IGNORECASE,
    )
    for item in bare_candidates:
        trimmed = item.rstrip(".,;:!?)\"'")
        if not any(trimmed in existing for existing in cleaned):
            cleaned.append(trimmed)
    return list(dict.fromkeys(cleaned))


def _merge_highlight_spans(spans):
    """Sort and remove overlapping character highlight spans while keeping the earlier/wider match."""
    ordered = sorted(spans, key=lambda s: (s["start"], -(s["end"] - s["start"])))
    merged = []
    last_end = -1
    for span in ordered:
        if span["start"] >= last_end:
            merged.append(span)
            last_end = span["end"]
    return merged


def _utf16_offset(text, index):
    """Browsers index strings in UTF-16 units; Python indexes code points. Emoji need two units."""
    return len(text[:index].encode("utf-16-le")) // 2


_NEG_BEFORE = re.compile(r"(?:\bnot|\bnever|n't|\bdont|\bavoid)\s+(?:\w+\s+){0,2}$", re.IGNORECASE)
_NEG_AFTER = re.compile(r"\s*(?:करू\s*नका|नका|करू\s*नये|mat\s+karo|nahi\s+dena)")


def _is_warning_not_request(text, start, end):
    """True when a match sits inside advice such as 'never share your OTP'."""
    before = text[max(0, start - 28):start]
    after = text[end:end + 25]
    return bool(_NEG_BEFORE.search(before) or _NEG_AFTER.match(after))


def analyse_message(raw_text):
    """Heuristic analysis of an SMS, WhatsApp, or email message against scam red flags."""
    text = raw_text.strip() if isinstance(raw_text, str) else ""
    if not text:
        return {"error": "Please paste a message to inspect."}, 400
    if len(text) > 4000:
        return {"error": "Message is too long. Please keep it under 4,000 characters."}, 400

    raw_score = 0
    findings = []
    flag_matrix = []
    raw_spans = []

    for rule in MESSAGE_RULES:
        matched_phrases = []
        for pattern in rule["patterns"]:
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                phrase = match.group(0).strip()
                if not phrase:
                    continue
                if rule.get("skip_warnings") and _is_warning_not_request(text, match.start(), match.end()):
                    continue
                raw_spans.append({
                    "start": match.start(),
                    "end": match.end(),
                    "rule_id": rule["id"],
                    "number": rule["number"],
                    "title": rule["title"],
                    "title_mr": rule["title_mr"],
                    "title_hi": rule.get("title_hi", ""),
                    "reason": rule["detail"],
                    "reason_mr": rule["detail_mr"],
                    "reason_hi": rule.get("detail_hi", ""),
                })
                if phrase.lower() not in [m.lower() for m in matched_phrases] and len(matched_phrases) < 4:
                    matched_phrases.append(phrase)

        triggered = bool(matched_phrases)
        matched_str = ", ".join(matched_phrases)[:120]
        flag_matrix.append({
            "id": rule["id"],
            "number": rule["number"],
            "short": rule["short"],
            "short_mr": rule["short_mr"],
            "title": rule["title"],
            "title_mr": rule["title_mr"],
            "title_hi": rule.get("title_hi", ""),
            "short_hi": rule.get("short_hi", ""),
            "triggered": triggered,
            "matched": matched_str,
        })
        if triggered:
            raw_score += rule["points"]
            findings.append({
                "id": rule["id"],
                "number": rule["number"],
                "points": rule["points"],
                "title": rule["title"],
                "title_mr": rule["title_mr"],
                "title_hi": rule.get("title_hi", ""),
                "detail": rule["detail"],
                "detail_mr": rule["detail_mr"],
                "detail_hi": rule.get("detail_hi", ""),
                "matched": matched_str,
            })

    extracted_urls = extract_urls_from_text(text)
    for url in extracted_urls[:3]:
        url_report, status = analyse_url(url)
        if status == 200 and url_report["score"] >= 20:
            raw_score += 15
            findings.append({
                "id": "url_risk",
                "number": None,
                "points": 15,
                "title": f"Risky link: {url_report['hostname']}",
                "title_mr": f"धोकादायक लिंक: {url_report['hostname']}",
                "title_hi": f"जोखिम भरी लिंक: {url_report['hostname']}",
                "detail": url_report["summary"],
                "detail_mr": url_report["summary_mr"],
                "detail_hi": url_report["summary_hi"],
                "matched": url,
            })

    score, level, label, summary = score_to_level(raw_score, high_threshold=40, medium_threshold=18, kind="message")

    highlights = _merge_highlight_spans(raw_spans)
    for span in highlights:
        span["start"] = _utf16_offset(text, span["start"])
        span["end"] = _utf16_offset(text, span["end"])

    return {
        "text": text,
        "score": score,
        "raw_score": raw_score,
        "level": level,
        "label": label["en"],
        "label_mr": label["mr"],
        "label_hi": label["hi"],
        "summary": summary["en"],
        "summary_mr": summary["mr"],
        "summary_hi": summary["hi"],
        "findings": findings,
        "flag_matrix": flag_matrix,
        "highlights": highlights,
        "extracted_urls": extracted_urls,
        "disclaimer": "Educational red-flag scanner only. Real-looking messages can still be scams. When in doubt, Stop, Verify, and Report (1930).",
        "disclaimer_mr": "ही फक्त शिकण्यासाठीची तपासणी आहे. खऱ्यासारखे दिसणारे मेसेजही फसवणूक असू शकतात. शंका असल्यास थांबा, खात्री करा आणि 1930 वर कळवा.",
        "disclaimer_hi": "यह केवल सीखने के लिए जाँच है। असली लगने वाले संदेश भी scam हो सकते हैं। शक हो तो रुकें, जाँच करें और 1930 पर रिपोर्ट करें।",
    }, 200


def _json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def guess_lan_ip():
    """Best-effort LAN address of this machine. Opening a UDP socket sends no packets."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("10.255.255.255", 1))
        ip = probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()
    return None if ip.startswith("127.") else ip


def _hash_pin(pin):
    return hashlib.sha256(pin.encode()).hexdigest()


def _verify_session(session_code, pin):
    """Return True if the session_code exists and the PIN matches."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT pin_hash FROM sessions WHERE session_code = ?", (session_code,)
        ).fetchone()
    if not row:
        return False
    return row["pin_hash"] == _hash_pin(pin)


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/privacy")
def privacy():
    return render_template("privacy.html")


@app.route("/terms")
def terms():
    return render_template("terms.html")


@app.route("/favicon.ico")
def favicon():
    return app.send_static_file("favicon.svg")


@app.get("/service-worker.js")
def service_worker():
    """Serve the worker from the site root so its default scope is the whole app.

    A script under /static/ cannot control / unless the response allows a wider scope.
    """
    response = app.send_static_file("service-worker.js")
    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.post("/api/check-url")
def check_url():
    result, status = analyse_url(_json_body().get("url"))
    return jsonify(result), status


@app.post("/api/check-message")
def check_message():
    result, status = analyse_message(_json_body().get("message"))
    return jsonify(result), status


@app.get("/api/quiz")
def get_quiz():
    public_questions = [
        {
            "question": q["question"],
            "question_mr": q["question_mr"],
            "question_hi": q["question_hi"],
            "options": q["options"],
            "options_mr": q["options_mr"],
            "options_hi": q["options_hi"],
            "answer": q["answer"],
            "explanation": q["explanation"],
            "explanation_mr": q["explanation_mr"],
            "explanation_hi": q["explanation_hi"],
        }
        for q in QUIZ_QUESTIONS
    ]
    return jsonify({"questions": public_questions})


@app.post("/api/quiz/submit")
@limiter.limit("30 per hour")
def submit_quiz():
    init_db()
    data = _json_body()
    answers = data.get("answers")
    phase = str(data.get("session_phase", "general")).lower().strip()
    anon_code = str(data.get("anon_code", "")).strip() or None
    session_code = str(data.get("session_code", "")).strip() or None

    if phase not in ("pre", "post", "general"):
        return jsonify({"error": "Invalid session phase."}), 400
    if not isinstance(answers, list) or len(answers) != len(QUIZ_QUESTIONS):
        return jsonify({"error": "Please answer all quiz questions."}), 400
    if any(not isinstance(a, int) or isinstance(a, bool) or a < 0 or a >= 4 for a in answers):
        return jsonify({"error": "One or more answers are invalid."}), 400

    # Validate session_code exists when supplied
    if session_code:
        with get_db() as conn:
            row = conn.execute(
                "SELECT id FROM sessions WHERE session_code = ?", (session_code,)
            ).fetchone()
        if not row:
            return jsonify({"error": "Session code not found."}), 400

    score = sum(1 for i, answer in enumerate(answers) if answer == QUIZ_QUESTIONS[i]["answer"])
    review = [
        {
            "question": q["question"],
            "question_mr": q["question_mr"],
            "question_hi": q["question_hi"],
            "selected": answers[i],
            "correct": q["answer"],
            "is_correct": answers[i] == q["answer"],
            "explanation": q["explanation"],
            "explanation_mr": q["explanation_mr"],
            "explanation_hi": q["explanation_hi"],
        }
        for i, q in enumerate(QUIZ_QUESTIONS)
    ]

    with get_db() as conn:
        conn.execute(
            """INSERT INTO quiz_results
               (score, total, session_phase, answers_json, anon_code, session_code, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                score,
                len(QUIZ_QUESTIONS),
                phase,
                json.dumps(answers),
                anon_code,
                session_code,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
    return jsonify({
        "score": score,
        "total": len(QUIZ_QUESTIONS),
        "session_phase": phase,
        "review": review,
    })


@app.post("/api/pledge")
@limiter.limit("10 per hour")
def take_pledge():
    init_db()
    session_code = _json_body().get("session_code") or None
    if session_code:
        session_code = str(session_code).strip() or None
    with get_db() as conn:
        conn.execute(
            "INSERT INTO community_pledges (session_code, created_at) VALUES (?, ?)",
            (session_code, datetime.now(timezone.utc).isoformat()),
        )
        total_pledges = conn.execute("SELECT COUNT(*) AS total FROM community_pledges").fetchone()["total"]
    return jsonify({
        "pledges": total_pledges,
        "pledge": "I will verify before I click, pay, or share.",
    })


def _build_stats(session_code=None):
    """Compute stats for a session_code scope (or globally when None)."""
    # Build filter fragments carefully so we never produce "WHERE x WHERE y"
    if session_code:
        where_clause = "WHERE session_code = ?"       # for queries with no other WHERE
        and_clause = "AND session_code = ?"           # for queries that already have WHERE
        args = (session_code,)
    else:
        where_clause = ""
        and_clause = ""
        args = ()

    with get_db() as conn:
        row = conn.execute(
            f"SELECT COUNT(*) AS attempts, COALESCE(AVG(score * 100.0 / total), 0) AS average FROM quiz_results {where_clause}",
            args,
        ).fetchone()
        best = conn.execute(
            f"SELECT COALESCE(MAX(score), 0) AS best, COALESCE(MAX(total), 0) AS total FROM quiz_results {where_clause}",
            args,
        ).fetchone()
        phase_rows = conn.execute(
            f"SELECT session_phase, COUNT(*) AS cnt, COALESCE(AVG(score * 100.0 / total), 0) AS avg_pct FROM quiz_results {where_clause} GROUP BY session_phase",
            args,
        ).fetchall()
        recent_rows = conn.execute(
            f"SELECT score, total, session_phase FROM quiz_results {where_clause} ORDER BY id DESC LIMIT 12",
            args,
        ).fetchall()
        dist_rows = conn.execute(
            f"""SELECT
                SUM(CASE WHEN (score * 100.0 / total) < 50 THEN 1 ELSE 0 END) AS band_low,
                SUM(CASE WHEN (score * 100.0 / total) >= 50 AND (score * 100.0 / total) < 75 THEN 1 ELSE 0 END) AS band_mid,
                SUM(CASE WHEN (score * 100.0 / total) >= 75 THEN 1 ELSE 0 END) AS band_high
            FROM quiz_results {where_clause}""",
            args,
        ).fetchone()

        # Per-question breakdown — answers_json filter uses AND because we already have WHERE
        all_answers = conn.execute(
            f"SELECT answers_json FROM quiz_results WHERE answers_json IS NOT NULL {and_clause}",
            args,
        ).fetchall()

        # Pledges
        pledge_where = "WHERE session_code = ?" if session_code else ""
        pledges = conn.execute(
            f"SELECT COUNT(*) AS total FROM community_pledges {pledge_where}",
            args if session_code else (),
        ).fetchone()["total"]

    # Aggregate per-question correct rates
    question_stats = []
    n_q = len(QUIZ_QUESTIONS)
    correct_counts = [0] * n_q
    total_rows = 0
    for row_a in all_answers:
        try:
            submitted = json.loads(row_a["answers_json"])
            if isinstance(submitted, list) and len(submitted) == n_q:
                total_rows += 1
                for qi, ans in enumerate(submitted):
                    if ans == QUIZ_QUESTIONS[qi]["answer"]:
                        correct_counts[qi] += 1
        except (json.JSONDecodeError, TypeError):
            pass
    for qi, q in enumerate(QUIZ_QUESTIONS):
        pct = round(correct_counts[qi] * 100.0 / total_rows, 1) if total_rows else None
        question_stats.append({
            "index": qi,
            "question": q["question"],
            "correct_count": correct_counts[qi],
            "attempts": total_rows,
            "correct_pct": pct,
        })

    # Paired pre/post delta (anon_code matching)
    paired_deltas = []
    if not session_code:
        anon_where = "WHERE anon_code IS NOT NULL"
        anon_args = ()
    else:
        anon_where = "WHERE anon_code IS NOT NULL AND session_code = ?"
        anon_args = (session_code,)
    with get_db() as conn:
        paired_rows = conn.execute(
            f"""SELECT anon_code,
                       MAX(CASE WHEN session_phase='pre' THEN score * 100.0 / total END) AS pre_pct,
                       MAX(CASE WHEN session_phase='post' THEN score * 100.0 / total END) AS post_pct
                FROM quiz_results {anon_where}
                GROUP BY anon_code
                HAVING pre_pct IS NOT NULL AND post_pct IS NOT NULL""",
            anon_args,
        ).fetchall()
    for pr in paired_rows:
        paired_deltas.append(round(pr["post_pct"] - pr["pre_pct"], 1))
    paired_improvement = round(sum(paired_deltas) / len(paired_deltas), 1) if paired_deltas else None

    phases = {r["session_phase"]: {"count": r["cnt"], "average": round(r["avg_pct"], 1)} for r in phase_rows}
    pre_avg = phases.get("pre", {}).get("average", 0.0)
    post_avg = phases.get("post", {}).get("average", 0.0)
    pre_cnt = phases.get("pre", {}).get("count", 0)
    post_cnt = phases.get("post", {}).get("count", 0)
    general_cnt = phases.get("general", {}).get("count", 0)
    delta = round(post_avg - pre_avg, 1) if (pre_cnt > 0 and post_cnt > 0) else None

    return {
        "attempts": row["attempts"],
        "average_percentage": round(row["average"], 1),
        "best_score": best["best"],
        "quiz_total": best["total"] or len(QUIZ_QUESTIONS),
        "pledges": pledges,
        "pre_attempts": pre_cnt,
        "pre_average": pre_avg,
        "post_attempts": post_cnt,
        "post_average": post_avg,
        "general_attempts": general_cnt,
        "improvement_delta": delta,
        "paired_improvement": paired_improvement,
        "paired_count": len(paired_deltas),
        "question_stats": question_stats,
        "recent_scores": [
            {
                "percentage": round((r["score"] * 100.0) / r["total"]),
                "phase": r["session_phase"],
            }
            for r in reversed(recent_rows)
        ],
        "distribution": {
            "low": dist_rows["band_low"] or 0,
            "medium": dist_rows["band_mid"] or 0,
            "high": dist_rows["band_high"] or 0,
        },
    }


@app.get("/api/stats")
def stats():
    init_db()
    session_code = request.args.get("session_code", "").strip() or None
    return jsonify(_build_stats(session_code))


# ---------- Teacher session management ----------

@app.post("/api/session/create")
def create_session():
    """Create a named session with a PIN. Returns the session_code."""
    init_db()
    data = _json_body()
    pin = str(data.get("pin", "")).strip()
    label = str(data.get("label", "")).strip()[:80]
    if len(pin) < 4:
        return jsonify({"error": "PIN must be at least 4 characters."}), 400
    session_code = secrets.token_urlsafe(8)
    with get_db() as conn:
        conn.execute(
            "INSERT INTO sessions (session_code, pin_hash, label, created_at) VALUES (?, ?, ?, ?)",
            (session_code, _hash_pin(pin), label or None, datetime.now(timezone.utc).isoformat()),
        )
    return jsonify({"session_code": session_code, "label": label})


@app.post("/api/session/reset")
def reset_session():
    """Delete all quiz results and pledges for a session. Requires PIN."""
    init_db()
    data = _json_body()
    session_code = str(data.get("session_code", "")).strip()
    pin = str(data.get("pin", "")).strip()
    if not session_code or not pin:
        return jsonify({"error": "session_code and pin are required."}), 400
    if not _verify_session(session_code, pin):
        return jsonify({"error": "Invalid session code or PIN."}), 403
    with get_db() as conn:
        conn.execute("DELETE FROM quiz_results WHERE session_code = ?", (session_code,))
        conn.execute("DELETE FROM community_pledges WHERE session_code = ?", (session_code,))
    return jsonify({"reset": True, "session_code": session_code})


@app.get("/api/session/stats")
def session_stats():
    """Stats scoped to a session. PIN required."""
    init_db()
    session_code = request.args.get("session_code", "").strip()
    pin = request.args.get("pin", "").strip()
    if not session_code or not pin:
        return jsonify({"error": "session_code and pin are required."}), 400
    if not _verify_session(session_code, pin):
        return jsonify({"error": "Invalid session code or PIN."}), 403
    return jsonify(_build_stats(session_code))


# ---------- Community scam report ----------

REPORT_CATEGORIES = {
    "digital_arrest", "fake_courier", "loan_threat", "fake_investment",
    "kyc_fraud", "job_scam", "qr_refund", "remote_access", "other",
}


@app.post("/api/report-scam")
@limiter.limit("5 per hour")
def report_scam():
    """Submit an anonymised scam message description to the community log."""
    init_db()
    data = _json_body()
    category = str(data.get("category", "other")).strip().lower()
    description = str(data.get("description", "")).strip()
    language = str(data.get("language", "en")).strip().lower()
    session_code = str(data.get("session_code", "")).strip() or None

    if category not in REPORT_CATEGORIES:
        category = "other"
    if not description:
        return jsonify({"error": "Please describe the scam message."}), 400
    if len(description) > 2000:
        return jsonify({"error": "Description too long (max 2,000 characters)."}), 400
    if language not in ("en", "mr", "hi"):
        language = "en"

    with get_db() as conn:
        conn.execute(
            "INSERT INTO scam_reports (category, description, language, session_code, created_at) VALUES (?, ?, ?, ?, ?)",
            (category, description, language, session_code, datetime.now(timezone.utc).isoformat()),
        )
        total = conn.execute("SELECT COUNT(*) AS n FROM scam_reports").fetchone()["n"]
    return jsonify({"submitted": True, "total_reports": total})


@app.get("/api/reports")
def get_reports():
    """Return recent anonymised scam reports (most recent 50)."""
    init_db()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, category, description, language, created_at FROM scam_reports ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return jsonify({
        "reports": [dict(r) for r in rows],
        "total": len(rows),
    })


# ---------- CSV export ----------

@app.get("/api/export/csv")
def export_csv():
    """Export quiz results for a session as CSV. Requires session_code and PIN."""
    init_db()
    session_code = request.args.get("session_code", "").strip()
    pin = request.args.get("pin", "").strip()
    if not session_code or not pin:
        return jsonify({"error": "session_code and pin are required."}), 400
    if not _verify_session(session_code, pin):
        return jsonify({"error": "Invalid session code or PIN."}), 403

    with get_db() as conn:
        rows = conn.execute(
            """SELECT id, score, total, session_phase, anon_code, answers_json, created_at
               FROM quiz_results WHERE session_code = ? ORDER BY id""",
            (session_code,),
        ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    # Header
    q_headers = [f"Q{i + 1}_correct" for i in range(len(QUIZ_QUESTIONS))]
    writer.writerow(["id", "anon_code", "phase", "score", "total", "pct", "timestamp"] + q_headers)
    for r in rows:
        pct = round(r["score"] * 100.0 / r["total"], 1) if r["total"] else 0
        try:
            answers_list = json.loads(r["answers_json"]) if r["answers_json"] else []
        except (json.JSONDecodeError, TypeError):
            answers_list = []
        per_q = []
        for qi, q in enumerate(QUIZ_QUESTIONS):
            if qi < len(answers_list):
                per_q.append(1 if answers_list[qi] == q["answer"] else 0)
            else:
                per_q.append("")
        writer.writerow([r["id"], r["anon_code"] or "", r["session_phase"], r["score"], r["total"], pct, r["created_at"]] + per_q)

    csv_bytes = output.getvalue().encode("utf-8-sig")  # UTF-8 BOM for Excel compatibility
    return Response(
        csv_bytes,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="cybershield_{session_code}.csv"'},
    )


@app.get("/api/qr")
def qr_code():
    target = (request.args.get("url") or request.url_root).strip()
    if len(target) > 106:
        return jsonify({"error": "URL is too long for campaign QR code (max 106 characters)."}), 400
    try:
        svg = generate_qr_svg(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return Response(svg, mimetype="image/svg+xml")


@app.get("/api/network")
def network_info():
    """Tell the QR poster which address phones on the same Wi-Fi could use."""
    host = app.config.get("LISTEN_HOST", "127.0.0.1")
    port = request.environ.get("SERVER_PORT", "5000")
    lan_ip = guess_lan_ip()
    return jsonify({
        "lan_url": f"http://{lan_ip}:{port}/" if lan_ip else None,
        "listening_on_network": host not in ("127.0.0.1", "localhost", "::1"),
    })


@app.errorhandler(404)
def handle_404(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "API endpoint not found."}), 404
    return render_template("index.html"), 404


@app.errorhandler(405)
def handle_405(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Method not allowed."}), 405
    return "Method Not Allowed", 405


init_db()


if __name__ == "__main__":
    listen_host = os.environ.get("HOST", "127.0.0.1")
    app.config["LISTEN_HOST"] = listen_host
    app.run(
        host=listen_host,
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG") == "1",
    )
