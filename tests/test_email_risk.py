import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import app


class EmailRiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.original_db = app.DB
        app.DB = Path(cls.temp_dir.name) / "test.db"
        app.init_db()
        cls.client = app.app.test_client()

    @classmethod
    def tearDownClass(cls):
        app.DB = cls.original_db
        cls.temp_dir.cleanup()

    def setUp(self):
        with closing(app.get_db()) as conn:
            conn.execute("DELETE FROM checks")
            conn.commit()

    def check_email(self, value):
        return self.client.post(
            "/api/check",
            json={
                "type": "email",
                "value": value,
                "extra": "",
                "certificate_text": "",
                "ocr_confidence": 100,
            },
        )

    def test_malformed_email_returns_high_risk_result(self):
        response = self.check_email("sara @.com")

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["verdict"], "HIGH RISK")
        self.assertIn("The email address format is invalid.", result["reasons"])
        with closing(app.get_db()) as conn:
            saved_check = conn.execute(
                "SELECT score, verdict FROM checks WHERE type = 'email'"
            ).fetchone()
        self.assertEqual((saved_check["score"], saved_check["verdict"]), (100, "HIGH RISK"))

    def test_valid_email_still_uses_normal_scoring(self):
        response = self.check_email("person@example.com")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["score"], 0)

    def test_empty_email_is_still_rejected(self):
        response = self.check_email("")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "Enter an email address.")


if __name__ == "__main__":
    unittest.main()
