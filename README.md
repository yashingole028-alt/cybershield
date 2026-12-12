# CyberShield

Online fraud checker and community awareness toolkit. A Community Engagement Project (CEP) built with Python, Flask, HTML, CSS, JavaScript and SQLite. Works in English and Marathi.

## What it does

1. **Message checker** (`/api/check-message`): paste an SMS, WhatsApp message or email. Risky phrases are highlighted and numbered, and each number is explained. It checks the 7 red flags: urgency, fear or account threats, requests for OTP/PIN/password, unknown links or APKs, remote access apps, QR or urgent money tricks, and too-good-to-be-true offers. Genuine warnings such as "Do not share your OTP" are not flagged.
2. **Scam simulator**: four real-life scenarios where the user chooses what to do, with feedback and a shortcut into the message checker.
3. **Link checker** (`/api/check-url`): shows how a web address is built (which part is the real domain) and a point-by-point score. The link is never opened.
4. **Password lab**: runs only in the browser. Nothing typed is sent to the server.
5. **Safety quiz** (`/api/quiz`, `/api/quiz/submit`): 8 questions with an explanation after each answer. Answers lock once chosen. Results are anonymous and tagged Before the session, After the session or Practice.
6. **Fraud guide**: 5-step emergency plan (1930 and cybercrime.gov.in), 7 red flags, 10 rules, a checklist, a printable handout and a community pledge (`/api/pledge`).
7. **Results and poster** (`/api/stats`, `/api/qr`, `/api/network`): before and after comparison, score bands, recent scores, and a printable bilingual QR poster.

## Run it

```powershell
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

### Let phones open the site (QR poster)

Phones on the same Wi-Fi can only connect if the server listens on the network:

```powershell
$env:HOST = "0.0.0.0"
python app.py
```

Allow Python through the Windows firewall if asked, then open the Results and poster page. The QR code will use this computer's network address.

Other settings: `PORT` (default 5000), `CYBERSHIELD_DB` (path of the SQLite file), and `FLASK_DEBUG=1` for debug mode. Debug mode is off by default because it exposes a console to anyone who can reach the server.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Project layout

```text
app.py              Flask app, detection rules, API
qr_svg.py           Dependency-free QR code generator
templates/          base, index, privacy, terms
static/css/         style.css
static/js/          app.js, i18n.js (all English and Marathi text)
static/fonts/       Self-hosted fonts (no internet needed)
tests/test_app.py
```

## Limits

- Educational use only. Do not enter real passwords, OTPs, bank details or private links.
- The checkers use fixed pattern rules. They do not open links or query threat databases. A low score is not a guarantee of safety.
- Before and After quiz scores are anonymous group averages, not matched to individuals.
- If money is lost: call 1930 and report at cybercrime.gov.in.
