import tempfile
import unittest
from pathlib import Path

import app


class OfficialUrlComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.original_db = app.DB
        app.DB = Path(cls.temp_dir.name) / "url-checks.db"
        app.init_db()
        cls.client = app.app.test_client()

    @classmethod
    def tearDownClass(cls):
        app.DB = cls.original_db
        cls.temp_dir.cleanup()

    def check_url(self, url, official_url=""):
        return app.check_url(url, official_url)

    def test_hostname_match_accepts_official_domain_and_subdomains(self):
        score, reasons = self.check_url(
            "https://careers.example.com/jobs",
            "https://www.example.com",
        )

        self.assertEqual(score, 0)
        self.assertTrue(any(reason.startswith("Official domain match:") for reason in reasons))

    def test_hostname_mismatch_is_high_risk(self):
        score, reasons = self.check_url(
            "https://example.com.attacker.test/login",
            "https://example.com",
        )

        self.assertGreaterEqual(score, 70)
        self.assertEqual(app.verdict_from_score(score), "HIGH RISK")
        self.assertTrue(
            any(reason.startswith("Official domain mismatch:") for reason in reasons)
        )

    def test_official_url_is_validated_by_the_api(self):
        invalid_url = self.client.post(
            "/api/check",
            json={
                "type": "url",
                "value": "https://example.test",
                "official_url": "not-a-valid-domain",
            },
        )
        self.assertEqual(invalid_url.status_code, 400)

        wrong_check_type = self.client.post(
            "/api/check",
            json={
                "type": "email",
                "value": "person@example.com",
                "official_url": "https://example.com",
            },
        )
        self.assertEqual(wrong_check_type.status_code, 400)

    def test_result_explains_that_the_site_is_not_contacted(self):
        response = self.client.post(
            "/api/check",
            json={
                "type": "url",
                "value": "https://shop.example.com",
                "official_url": "https://example.com",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("website is not contacted", response.get_json()["notice"])

    def test_scanner_page_has_optional_official_url_input(self):
        response = self.client.get("/check")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="officialUrl"', response.data)
        self.assertIn(b"compares hostnames only", response.data)


if __name__ == "__main__":
    unittest.main()
