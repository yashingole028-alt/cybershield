import csv
import io
import os
import tempfile
import unittest
from pathlib import Path

# Disable rate limiting before importing app so the Limiter is built with enabled=False
os.environ.setdefault("RATELIMIT_ENABLED", "0")

import app as cybershield


class CyberShieldTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = cybershield.DB_PATH
        cybershield.DB_PATH = Path(self.temp_dir.name) / "test_cybershield.db"
        cybershield.init_db()
        cybershield.app.config["TESTING"] = True
        # Reset in-memory rate-limit counters so tests don't bleed into each other
        if cybershield._LIMITER_AVAILABLE:
            try:
                cybershield.limiter.reset()
            except Exception:
                pass
        self.client = cybershield.app.test_client()

    def tearDown(self):
        cybershield.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    # ── convenience helpers ──────────────────────────────────────────────────

    def check_message(self, text):
        res = self.client.post("/api/check-message", json={"message": text})
        self.assertEqual(res.status_code, 200)
        return res.get_json()

    def _correct_answers(self):
        return [q["answer"] for q in cybershield.QUIZ_QUESTIONS]

    def _submit_quiz(self, answers=None, phase="general", anon_code=None, session_code=None):
        if answers is None:
            answers = self._correct_answers()
        payload = {"answers": answers, "session_phase": phase}
        if anon_code:
            payload["anon_code"] = anon_code
        if session_code:
            payload["session_code"] = session_code
        return self.client.post("/api/quiz/submit", json=payload)

    def _create_session(self, pin="test1234", label="Test session"):
        return self.client.post("/api/session/create", json={"pin": pin, "label": label}).get_json()

    # ── pages ────────────────────────────────────────────────────────────────

    def test_pages_render(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        for needle in (b"CyberShield", b"Check a suspicious message", b"Check a web link", b"1930"):
            self.assertIn(needle, home.data)
        self.assertNotIn("\u2014".encode(), home.data)  # no em dashes in page copy

        for path, needle in (("/privacy", b"What is saved"), ("/terms", b"Terms of use")):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            self.assertIn(needle, res.data)

        for path in ("/favicon.ico", "/static/favicon.svg"):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            res.close()

    def test_home_contains_new_ui_anchors(self):
        """New sections added in this sprint must exist in the rendered page."""
        home = self.client.get("/")
        for needle in (
            b"anon-code-input", b"session-code-input",
            b"report-scam-form", b"teacher-create-form",
            b"chart-questions",
        ):
            self.assertIn(needle, home.data, f"Missing: {needle}")

    def test_security_headers_and_api_not_cached(self):
        res = self.client.get("/api/quiz")
        self.assertEqual(res.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(res.headers["X-Frame-Options"], "DENY")
        self.assertEqual(res.headers["Cache-Control"], "no-store")

    # ── PWA static files ─────────────────────────────────────────────────────

    def test_pwa_manifest_served(self):
        res = self.client.get("/static/manifest.json")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["name"], "CyberShield – Scam Safety")
        self.assertEqual(data["display"], "standalone")
        res.close()

    def test_service_worker_served(self):
        res = self.client.get("/static/service-worker.js")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"CACHE_VERSION", res.data)
        res.close()
        # The worker must also be available at the site root, or the browser
        # refuses a scope that covers the whole app.
        root = self.client.get("/service-worker.js")
        self.assertEqual(root.status_code, 200)
        self.assertIn(b"CACHE_VERSION", root.data)
        self.assertEqual(root.headers.get("Service-Worker-Allowed"), "/")
        root.close()

    # ── URL checker ──────────────────────────────────────────────────────────

    def test_url_checker_anatomy_brand_and_validation(self):
        safe = self.client.post("/api/check-url", json={"url": "https://example.com"})
        self.assertEqual(safe.status_code, 200)
        safe_data = safe.get_json()
        self.assertEqual(safe_data["level"], "low")
        self.assertEqual(safe_data["anatomy"]["domain"], "example.com")
        self.assertFalse(safe_data["anatomy"]["scheme_assumed"])

        official_sbi = self.client.post("/api/check-url", json={"url": "https://sbi.co.in"})
        self.assertEqual(official_sbi.get_json()["level"], "low")
        self.assertEqual(official_sbi.get_json()["anatomy"]["tld"], "co.in")

        spoof = self.client.post("/api/check-url", json={"url": "https://sbi-kyc.verify-account.xyz/otp"})
        spoof_data = spoof.get_json()
        self.assertEqual(spoof_data["level"], "high")
        self.assertIn("impersonation", " ".join(f["title"] for f in spoof_data["findings"]).lower())
        self.assertTrue(all(f["title_mr"] and f["detail_mr"] for f in spoof_data["findings"]))
        # live_check field is present and false (no PHISHTANK_API_KEY in test env)
        self.assertIn("live_check", spoof_data)
        self.assertFalse(spoof_data["live_check"])

        self.assertEqual(self.client.post("/api/check-url", json={"url": "notadomain"}).status_code, 400)
        self.assertEqual(self.client.post("/api/check-url", json={"url": ""}).status_code, 400)

    def test_official_subdomain_is_not_flagged_as_impersonation(self):
        res = self.client.post("/api/check-url", json={"url": "https://netbanking.hdfcbank.com/login"}).get_json()
        self.assertNotIn("brand", [f["id"] for f in res["findings"]])
        fake = self.client.post("/api/check-url", json={"url": "https://hdfcbank.com.verify-now.xyz"}).get_json()
        self.assertIn("brand", [f["id"] for f in fake["findings"]])

    def test_malformed_json_bodies_return_400_not_500(self):
        for payload in ([1, 2], {"url": 123}, {"url": None}, {"url": ["x"]}):
            self.assertEqual(self.client.post("/api/check-url", json=payload).status_code, 400, payload)
        for payload in ([1], {"message": 5}, {"message": {"a": 1}}):
            self.assertEqual(self.client.post("/api/check-message", json=payload).status_code, 400, payload)
        self.assertEqual(self.client.post("/api/check-message", data="not json").status_code, 400)
        self.assertEqual(self.client.post("/api/quiz/submit", json=[1, 2, 3]).status_code, 400)

    # ── Message checker: original 7 rules ───────────────────────────────────

    def test_message_checker_matrix_has_11_rules(self):
        """flag_matrix must now contain all 11 rules."""
        result = self.check_message(
            "URGENT: Your bank account will be blocked today. Update KYC here: (http://bank-kyc-update.xyz/login)."
        )
        self.assertEqual(result["level"], "high")
        self.assertEqual(len(result["flag_matrix"]), len(cybershield.MESSAGE_RULES))
        self.assertEqual(len(result["flag_matrix"]), 11)
        self.assertIn("http://bank-kyc-update.xyz/login", result["extracted_urls"])
        triggered = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertTrue({"urgency", "fear", "link_or_apk"} <= triggered)
        self.assertTrue(result["label_mr"] and result["summary_mr"])

    def test_remote_access_and_credentials_still_detected(self):
        result = self.check_message("Install AnyDesk screen sharing app and tell me the OTP you received.")
        ids = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertTrue({"remote_access", "credentials"} <= ids)

    def test_benign_message_is_low(self):
        self.assertEqual(self.check_message("Hey, let's meet at the library at 4 PM.")["level"], "low")

    def test_empty_message_is_400(self):
        self.assertEqual(self.client.post("/api/check-message", json={"message": "   "}).status_code, 400)

    def test_genuine_otp_and_warning_messages_are_not_flagged(self):
        genuine = self.check_message(
            "Your OTP for the transaction of Rs 1,250 is 482913. Do not share this OTP with anyone. -Your Bank"
        )
        self.assertEqual(genuine["level"], "low")
        self.assertEqual(self.check_message("Never share your OTP, PIN or password with anyone.")["level"], "low")
        self.assertEqual(self.check_message("कोणालाही ओटीपी शेअर करू नका.")["level"], "low")
        ask = self.check_message("Please share your OTP now to keep your account active")
        self.assertIn("credentials", {f["id"] for f in ask["flag_matrix"] if f["triggered"]})

    def test_marathi_scam_message_is_detected(self):
        res = self.check_message(
            "तुमचे बँक खाते आज बंद होईल! तात्काळ केवायसी पूर्ण करण्यासाठी लिंक उघडा आणि ओटीपी शेअर करा: http://bank-kyc-update.xyz/login"
        )
        self.assertEqual(res["level"], "high")

    def test_highlight_offsets_use_utf16_so_emoji_do_not_shift_marks(self):
        text = "\U0001F389\U0001F389 You won a prize! Claim now: http://win-prize.xyz"
        res = self.check_message(text)
        utf16 = text.encode("utf-16-le")
        for span in res["highlights"]:
            snippet = utf16[span["start"] * 2:span["end"] * 2].decode("utf-16-le")
            self.assertTrue(snippet.strip(), span)
            self.assertIn(snippet.lower(), text.lower())
        self.assertTrue(any(
            utf16[s["start"] * 2:s["end"] * 2].decode("utf-16-le").lower() == "won a prize" for s in res["highlights"]
        ))

    # ── Message checker: new scam rule types ────────────────────────────────

    def test_digital_arrest_scam_is_detected(self):
        """'Digital arrest' messages must trigger the digital_arrest rule.
        A richer message that also hits urgency crosses the high threshold."""
        result = self.check_message(
            "This is CBI officer speaking. A case of money laundering has been registered against you. "
            "You are under digital arrest. Do not leave your home or tell anyone. Stay on this video call. "
            "This is URGENT. You must comply immediately or you will be arrested."
        )
        ids = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertIn("digital_arrest", ids, f"digital_arrest not in triggered rules: {ids}")
        self.assertEqual(result["level"], "high", f"Expected high, got {result['level']} (score={result['score']})")
        # Rule must carry both English and Marathi translations
        rule = next(f for f in result["flag_matrix"] if f["id"] == "digital_arrest")
        self.assertTrue(rule["title_mr"])

    def test_fake_courier_scam_is_detected(self):
        result = self.check_message(
            "FedEx Alert: Your parcel has been detained at customs. "
            "Pay ₹499 customs duty immediately to release it: http://fedex-customs-pay.xyz/release"
        )
        self.assertEqual(result["level"], "high")
        ids = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertIn("fake_courier", ids)

    def test_loan_app_harassment_is_detected(self):
        result = self.check_message(
            "Your loan is overdue. Pay immediately or our recovery agent will inform all your contacts "
            "and post your photos online."
        )
        ids = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertIn("loan_threat", ids)
        self.assertGreaterEqual(result["score"], 18)

    def test_fake_investment_group_is_detected(self):
        result = self.check_message(
            "Join our exclusive WhatsApp group for guaranteed stock tips and guaranteed profit every week. "
            "Double your money in 30 days."
        )
        ids = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertIn("fake_investment", ids)

    def test_hinglish_scam_is_detected(self):
        """Hinglish urgency and credentials patterns must be caught."""
        result = self.check_message(
            "Aapka bank account band ho jayega! Abhi OTP batao apna account bachane ke liye."
        )
        ids = {f["id"] for f in result["flag_matrix"] if f["triggered"]}
        self.assertTrue({"urgency", "fear"} & ids, f"Expected urgency/fear in {ids}")

    # ── Quiz: answers_json persistence and per-question stats ───────────────

    def test_quiz_stores_answers_json_and_question_stats_appear_in_stats(self):
        correct = self._correct_answers()
        res = self._submit_quiz(correct)
        self.assertEqual(res.status_code, 200)

        stats = self.client.get("/api/stats").get_json()
        self.assertIn("question_stats", stats)
        q_stats = stats["question_stats"]
        self.assertEqual(len(q_stats), len(cybershield.QUIZ_QUESTIONS))

        # All answers were correct so every question should show 100 %
        for qs in q_stats:
            self.assertEqual(qs["correct_pct"], 100.0, f"Q{qs['index']+1} pct wrong: {qs}")
            self.assertEqual(qs["correct_count"], 1)
            self.assertEqual(qs["attempts"], 1)

    def test_per_question_stats_identify_weak_questions(self):
        """Submit answers where odd questions are wrong; even questions correct."""
        n = len(cybershield.QUIZ_QUESTIONS)
        correct = self._correct_answers()
        mixed = [(a + 1) % 4 if i % 2 == 0 else a for i, a in enumerate(correct)]

        # Two participants: one mixed, one all-correct
        self._submit_quiz(mixed)
        self._submit_quiz(correct)

        stats = self.client.get("/api/stats").get_json()
        q_stats = stats["question_stats"]
        # Even-indexed questions (0, 2, …) were answered wrong by participant 1 → 50 %
        # Odd-indexed (1, 3, …) were correct for both → 100 %
        for qs in q_stats:
            expected = 50.0 if qs["index"] % 2 == 0 else 100.0
            self.assertEqual(qs["correct_pct"], expected, f"Q{qs['index']+1}: expected {expected}%")

    # ── Paired pre/post scoring with anon_code ───────────────────────────────

    def test_paired_improvement_computed_from_anon_codes(self):
        n = len(cybershield.QUIZ_QUESTIONS)
        correct = self._correct_answers()
        # Half-wrong pre attempt
        wrong_half = [(a + 1) % 4 if i % 2 == 0 else a for i, a in enumerate(correct)]
        pre_res = self._submit_quiz(wrong_half, phase="pre", anon_code="DELTA1")
        self.assertEqual(pre_res.status_code, 200)
        post_res = self._submit_quiz(correct, phase="post", anon_code="DELTA1")
        self.assertEqual(post_res.status_code, 200)

        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["paired_count"], 1)
        self.assertIsNotNone(stats["paired_improvement"])
        # Pre was 50 %, post was 100 %, delta = +50
        self.assertEqual(stats["paired_improvement"], 50.0)

    def test_unmatched_codes_do_not_create_pairs(self):
        correct = self._correct_answers()
        self._submit_quiz(correct, phase="pre", anon_code="ALICE1")
        self._submit_quiz(correct, phase="post", anon_code="BOB99")
        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["paired_count"], 0)
        self.assertIsNone(stats["paired_improvement"])

    def test_quiz_submit_accepts_anon_and_session_codes(self):
        sess = self._create_session()
        code = sess["session_code"]
        correct = self._correct_answers()
        res = self._submit_quiz(correct, phase="pre", anon_code="TEST01", session_code=code)
        self.assertEqual(res.status_code, 200)

    def test_quiz_submit_rejects_unknown_session_code(self):
        correct = self._correct_answers()
        res = self._submit_quiz(correct, session_code="NONEXISTENT")
        self.assertEqual(res.status_code, 400)
        self.assertIn("not found", res.get_json()["error"].lower())

    # ── Teacher session management ───────────────────────────────────────────

    def test_create_session_returns_code(self):
        res = self.client.post("/api/session/create", json={"pin": "mypin1", "label": "Ward 5"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("session_code", data)
        self.assertTrue(len(data["session_code"]) >= 8)
        self.assertEqual(data["label"], "Ward 5")

    def test_create_session_rejects_short_pin(self):
        res = self.client.post("/api/session/create", json={"pin": "abc"})
        self.assertEqual(res.status_code, 400)

    def test_session_stats_requires_correct_pin(self):
        sess = self._create_session(pin="securepin")
        code = sess["session_code"]
        # Wrong PIN
        bad = self.client.get(f"/api/session/stats?session_code={code}&pin=wrong")
        self.assertEqual(bad.status_code, 403)
        # Correct PIN
        ok = self.client.get(f"/api/session/stats?session_code={code}&pin=securepin")
        self.assertEqual(ok.status_code, 200)
        self.assertIn("attempts", ok.get_json())

    def test_session_stats_missing_params_returns_400(self):
        self.assertEqual(self.client.get("/api/session/stats").status_code, 400)
        self.assertEqual(self.client.get("/api/session/stats?session_code=abc").status_code, 400)

    def test_session_stats_scoped_to_session(self):
        """Scores submitted with a session_code appear in session stats but not in another session."""
        sess_a = self._create_session(pin="pinA")
        sess_b = self._create_session(pin="pinB")
        code_a = sess_a["session_code"]
        code_b = sess_b["session_code"]
        correct = self._correct_answers()

        self._submit_quiz(correct, session_code=code_a)
        self._submit_quiz(correct, session_code=code_a)  # 2 attempts for A

        stats_a = self.client.get(f"/api/session/stats?session_code={code_a}&pin=pinA").get_json()
        stats_b = self.client.get(f"/api/session/stats?session_code={code_b}&pin=pinB").get_json()

        self.assertEqual(stats_a["attempts"], 2)
        self.assertEqual(stats_b["attempts"], 0)
        # Global stats includes both
        global_stats = self.client.get("/api/stats").get_json()
        self.assertEqual(global_stats["attempts"], 2)

    def test_session_reset_clears_data(self):
        sess = self._create_session(pin="resetpin")
        code = sess["session_code"]
        correct = self._correct_answers()
        self._submit_quiz(correct, session_code=code)

        stats_before = self.client.get(f"/api/session/stats?session_code={code}&pin=resetpin").get_json()
        self.assertEqual(stats_before["attempts"], 1)

        reset = self.client.post("/api/session/reset", json={"session_code": code, "pin": "resetpin"})
        self.assertEqual(reset.status_code, 200)
        self.assertTrue(reset.get_json()["reset"])

        stats_after = self.client.get(f"/api/session/stats?session_code={code}&pin=resetpin").get_json()
        self.assertEqual(stats_after["attempts"], 0)

    def test_session_reset_rejects_wrong_pin(self):
        sess = self._create_session(pin="rightpin")
        code = sess["session_code"]
        res = self.client.post("/api/session/reset", json={"session_code": code, "pin": "wrongpin"})
        self.assertEqual(res.status_code, 403)

    def test_session_reset_requires_both_fields(self):
        res = self.client.post("/api/session/reset", json={"session_code": "abc"})
        self.assertEqual(res.status_code, 400)
        res2 = self.client.post("/api/session/reset", json={"pin": "1234"})
        self.assertEqual(res2.status_code, 400)

    # ── CSV export ───────────────────────────────────────────────────────────

    def test_csv_export_requires_pin(self):
        sess = self._create_session(pin="csvpin")
        code = sess["session_code"]
        # No pin
        self.assertEqual(self.client.get(f"/api/export/csv?session_code={code}").status_code, 400)
        # Wrong pin
        self.assertEqual(self.client.get(f"/api/export/csv?session_code={code}&pin=wrong").status_code, 403)

    def test_csv_export_content(self):
        sess = self._create_session(pin="csvpin2")
        code = sess["session_code"]
        correct = self._correct_answers()

        self._submit_quiz(correct, phase="pre", anon_code="P1", session_code=code)
        self._submit_quiz(correct, phase="post", anon_code="P1", session_code=code)

        res = self.client.get(f"/api/export/csv?session_code={code}&pin=csvpin2")
        self.assertEqual(res.status_code, 200)
        self.assertIn("text/csv", res.content_type)
        self.assertIn(b"attachment", res.headers.get("Content-Disposition", "").encode())

        # Strip UTF-8 BOM if present and parse CSV
        raw = res.data.lstrip(b"\xef\xbb\xbf").decode("utf-8")
        reader = list(csv.reader(io.StringIO(raw)))
        header = reader[0]
        self.assertIn("anon_code", header)
        self.assertIn("phase", header)
        self.assertIn("score", header)
        self.assertIn("pct", header)
        self.assertIn("Q1_correct", header)

        # Two rows: one pre, one post
        data_rows = reader[1:]
        self.assertEqual(len(data_rows), 2)
        phases = {r[header.index("phase")] for r in data_rows}
        self.assertEqual(phases, {"pre", "post"})

        # All correct → every Q column is "1"
        q1_col = header.index("Q1_correct")
        for row in data_rows:
            self.assertEqual(row[q1_col], "1")

        # Anon code preserved
        anon_col = header.index("anon_code")
        for row in data_rows:
            self.assertEqual(row[anon_col], "P1")

    def test_csv_export_empty_session_produces_header_only(self):
        sess = self._create_session(pin="emptypin")
        code = sess["session_code"]
        res = self.client.get(f"/api/export/csv?session_code={code}&pin=emptypin")
        self.assertEqual(res.status_code, 200)
        raw = res.data.lstrip(b"\xef\xbb\xbf").decode("utf-8")
        rows = list(csv.reader(io.StringIO(raw)))
        self.assertEqual(len(rows), 1)  # header only

    # ── Community scam reports ───────────────────────────────────────────────

    def test_report_scam_submit_and_retrieve(self):
        payload = {
            "category": "digital_arrest",
            "description": "Got a call from someone claiming to be CBI officer.",
            "language": "en",
        }
        res = self.client.post("/api/report-scam", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["submitted"])
        self.assertEqual(data["total_reports"], 1)

        reports = self.client.get("/api/reports").get_json()
        self.assertEqual(reports["total"], 1)
        self.assertEqual(reports["reports"][0]["category"], "digital_arrest")
        self.assertEqual(reports["reports"][0]["language"], "en")
        # Description is preserved
        self.assertIn("CBI officer", reports["reports"][0]["description"])

    def test_report_scam_rejects_empty_description(self):
        res = self.client.post("/api/report-scam", json={"category": "other", "description": ""})
        self.assertEqual(res.status_code, 400)

    def test_report_scam_rejects_too_long_description(self):
        res = self.client.post("/api/report-scam", json={"category": "other", "description": "x" * 2001})
        self.assertEqual(res.status_code, 400)

    def test_report_scam_normalises_unknown_category(self):
        res = self.client.post("/api/report-scam", json={"category": "not_a_real_cat", "description": "test scam"})
        self.assertEqual(res.status_code, 200)
        reports = self.client.get("/api/reports").get_json()
        self.assertEqual(reports["reports"][0]["category"], "other")

    def test_reports_limited_to_50(self):
        for i in range(55):
            self.client.post("/api/report-scam", json={"category": "other", "description": f"scam {i}"})
        reports = self.client.get("/api/reports").get_json()
        self.assertEqual(len(reports["reports"]), 50)

    def test_report_scam_with_session_code(self):
        sess = self._create_session()
        code = sess["session_code"]
        res = self.client.post("/api/report-scam", json={
            "category": "loan_threat",
            "description": "Recovery agent threatened me.",
            "session_code": code,
        })
        self.assertEqual(res.status_code, 200)

    def test_report_marathi_language(self):
        res = self.client.post("/api/report-scam", json={
            "category": "fake_courier",
            "description": "पार्सल सीमाशुल्कात अडले आहे असा कॉल आला.",
            "language": "mr",
        })
        self.assertEqual(res.status_code, 200)
        report = self.client.get("/api/reports").get_json()["reports"][0]
        self.assertEqual(report["language"], "mr")

    # ── Quiz, stats, pledge (original tests updated for new shape) ───────────

    def test_quiz_stats_pledge_and_error_handlers(self):
        questions = self.client.get("/api/quiz").get_json()["questions"]
        self.assertEqual(len(questions), len(cybershield.QUIZ_QUESTIONS))

        # Verify Hindi fields are served
        self.assertIn("question_hi", questions[0])
        self.assertIn("options_hi", questions[0])
        self.assertIn("explanation_hi", questions[0])
        self.assertTrue(questions[0]["question_hi"])

        self.assertEqual(
            self.client.post("/api/quiz/submit", json={"answers": [True] * len(questions)}).status_code, 400
        )
        self.assertEqual(
            self.client.post("/api/quiz/submit", json={"answers": [0] * len(questions), "session_phase": "bogus"}).status_code, 400
        )

        correct = self._correct_answers()
        submit = self.client.post("/api/quiz/submit", json={"answers": correct})
        self.assertEqual(submit.status_code, 200)
        self.assertEqual(submit.get_json()["score"], len(correct))

        # Hindi review fields present
        review = submit.get_json()["review"]
        self.assertIn("question_hi", review[0])
        self.assertIn("explanation_hi", review[0])

        self.assertEqual(self.client.post("/api/pledge", json={}).get_json()["pledges"], 1)

        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["attempts"], 1)
        self.assertEqual(stats["average_percentage"], 100.0)
        self.assertEqual(stats["pledges"], 1)
        self.assertEqual(stats["general_attempts"], 1)
        self.assertIsNone(stats["improvement_delta"])
        self.assertIn("question_stats", stats)
        self.assertIn("paired_improvement", stats)

        missing = self.client.get("/api/does-not-exist")
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.get_json()["error"], "API endpoint not found.")

    def test_pre_post_improvement_is_computed(self):
        correct = self._correct_answers()
        wrong_half = [(a + 1) % 4 if i % 2 == 0 else a for i, a in enumerate(correct)]
        self.client.post("/api/quiz/submit", json={"answers": wrong_half, "session_phase": "pre"})
        self.client.post("/api/quiz/submit", json={"answers": correct, "session_phase": "post"})
        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["pre_attempts"], 1)
        self.assertEqual(stats["post_attempts"], 1)
        self.assertEqual(stats["pre_average"], 50.0)
        self.assertEqual(stats["post_average"], 100.0)
        self.assertEqual(stats["improvement_delta"], 50.0)

    # ── QR and network ────────────────────────────────────────────────────────

    def test_qr_endpoint(self):
        ok = self.client.get("/api/qr?url=http://192.168.1.20:5000/")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.mimetype, "image/svg+xml")
        self.assertIn(b"<svg", ok.data)
        too_long = self.client.get("/api/qr?url=" + "a" * 107)
        self.assertEqual(too_long.status_code, 400)

    def test_network_endpoint_shape(self):
        info = self.client.get("/api/network").get_json()
        self.assertIn("lan_url", info)
        self.assertIn("listening_on_network", info)

    # ── DB migration: existing DB without new columns ────────────────────────

    def test_db_migration_adds_missing_columns(self):
        """init_db() must upgrade a DB that is missing the new columns."""
        import sqlite3
        old_db = Path(self.temp_dir.name) / "old.db"
        conn = sqlite3.connect(old_db)
        conn.execute("""
            CREATE TABLE quiz_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                score INTEGER NOT NULL,
                total INTEGER NOT NULL,
                session_phase TEXT NOT NULL DEFAULT 'general',
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("CREATE TABLE community_pledges (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL)")
        conn.commit()
        conn.close()

        original = cybershield.DB_PATH
        cybershield.DB_PATH = old_db
        try:
            cybershield.init_db()
            conn2 = sqlite3.connect(old_db)
            cols = {r[1] for r in conn2.execute("PRAGMA table_info(quiz_results)").fetchall()}
            conn2.close()
            for col in ("answers_json", "anon_code", "session_code"):
                self.assertIn(col, cols, f"Missing column after migration: {col}")
        finally:
            cybershield.DB_PATH = original

    # ── i18n completeness (key parity across languages) ──────────────────────

    def test_all_string_keys_present_in_mr_and_hi(self):
        """Placeholder — the actual parity check runs in test_i18n_key_parity below."""
        pass

    def test_i18n_key_parity(self):
        """Parse i18n.js with a lightweight regex and assert all EN string keys exist in MR and HI."""
        import re
        i18n_path = Path(__file__).parent.parent / "static" / "js" / "i18n.js"
        source = i18n_path.read_text(encoding="utf-8")

        def extract_keys(lang_block):
            # Grab simple `key: "..."` or `key: '...'` entries (not arrays/objects)
            return set(re.findall(r"^\s{4}(\w+):\s+['\"]", lang_block, re.MULTILINE))

        en_match = re.search(r"en:\s*\{(.+?)^\  \}", source, re.DOTALL | re.MULTILINE)
        mr_match = re.search(r"mr:\s*\{(.+?)^\  \}", source, re.DOTALL | re.MULTILINE)
        hi_match = re.search(r"hi:\s*\{(.+?)^\  \}", source, re.DOTALL | re.MULTILINE)

        self.assertIsNotNone(en_match, "EN block not found in i18n.js")
        self.assertIsNotNone(mr_match, "MR block not found in i18n.js")
        self.assertIsNotNone(hi_match, "HI block not found in i18n.js")

        en_keys = extract_keys(en_match.group(1))
        mr_keys = extract_keys(mr_match.group(1))
        hi_keys = extract_keys(hi_match.group(1))

        self.assertTrue(len(en_keys) > 50, "EN key extraction looks wrong")

        missing_mr = en_keys - mr_keys
        missing_hi = en_keys - hi_keys
        self.assertFalse(missing_mr, f"Keys present in EN but missing in MR: {missing_mr}")
        self.assertFalse(missing_hi, f"Keys present in EN but missing in HI: {missing_hi}")


if __name__ == "__main__":
    unittest.main()
