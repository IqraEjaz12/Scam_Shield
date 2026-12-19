import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import app


class CertificateImageRiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.original_db = app.DB
        app.DB = Path(cls.temp_dir.name) / "certificate-checks.db"
        app.init_db()
        cls.client = app.app.test_client()

    @classmethod
    def tearDownClass(cls):
        app.DB = cls.original_db
        cls.temp_dir.cleanup()

    def setUp(self):
        with closing(app.get_db()) as conn:
            conn.execute("DELETE FROM checks")
            conn.execute("DELETE FROM certificates")
            conn.commit()

    def scan_image_text(self, text, confidence=95, value="", extra=""):
        return self.client.post(
            "/api/check",
            json={
                "type": "certificate",
                "value": value,
                "extra": extra,
                "certificate_text": text,
                "ocr_confidence": confidence,
                "certificate_image_uploaded": True,
            },
        )

    def test_confident_unrelated_document_is_high_risk(self):
        response = self.scan_image_text("INVOICE\nPayment due immediately")

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["verdict"], "HIGH RISK")
        self.assertTrue(
            any("does not appear to be an internship certificate" in reason
                for reason in result["reasons"])
        )
        self.assertEqual(
            result["findings"][0]["title"],
            "Image does not look like an internship certificate",
        )

    def test_known_internship_certificate_is_scored_against_its_record(self):
        certificate_id = "CERT-2025-1048"
        with closing(app.get_db()) as conn:
            conn.execute(
                "INSERT INTO certificates (cert_id, student_name, company) "
                "VALUES (?, ?, ?)",
                (certificate_id, "Amina Khan", "Example Company"),
            )
            conn.commit()

        response = self.scan_image_text(
            "CERTIFICATE OF INTERNSHIP\n"
            "This certifies that Amina Khan completed an internship.\n"
            "Certificate ID: CERT-2025-1048"
        )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["verdict"], "LOW RISK")
        self.assertEqual(result["extracted_id"], certificate_id)

    def test_internship_certificate_without_local_record_needs_review(self):
        response = self.scan_image_text(
            "CERTIFICATE OF INTERNSHIP\n"
            "This certifies completion of a summer internship."
        )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["score"], 45)
        self.assertEqual(result["verdict"], "REVIEW")
        self.assertEqual(result["extracted_id"], "")

    def test_certificate_id_mismatch_is_high_risk(self):
        stored_id = "CERT-LOCAL-2025"
        with closing(app.get_db()) as conn:
            conn.execute(
                "INSERT INTO certificates (cert_id, student_name, company) "
                "VALUES (?, ?, ?)",
                (stored_id, "Amina Khan", "Example Company"),
            )
            conn.commit()

        response = self.scan_image_text(
            "CERTIFICATE OF INTERNSHIP\n"
            "This certifies completion of an internship.\n"
            "Certificate ID: CERT-IMAGE-2025",
            value=stored_id,
        )

        self.assertEqual(response.get_json()["score"], 70)
        self.assertEqual(response.get_json()["verdict"], "HIGH RISK")

    def test_student_name_mismatch_is_high_risk(self):
        certificate_id = "CERT-LOCAL-2025"
        with closing(app.get_db()) as conn:
            conn.execute(
                "INSERT INTO certificates (cert_id, student_name, company) "
                "VALUES (?, ?, ?)",
                (certificate_id, "Amina Khan", "Example Company"),
            )
            conn.commit()

        response = self.scan_image_text(
            "CERTIFICATE OF INTERNSHIP\n"
            "This certifies that a different person completed an internship.\n"
            "Certificate ID: CERT-LOCAL-2025",
            value=certificate_id,
            extra="Different Person",
        )

        self.assertEqual(response.get_json()["score"], 70)
        self.assertEqual(response.get_json()["verdict"], "HIGH RISK")

    def test_explicit_fee_and_job_promises_are_high_risk(self):
        certificate_id = "CERT-LOCAL-2025"
        with closing(app.get_db()) as conn:
            conn.execute(
                "INSERT INTO certificates (cert_id, student_name, company) "
                "VALUES (?, ?, ?)",
                (certificate_id, "Amina Khan", "Example Company"),
            )
            conn.commit()

        response = self.scan_image_text(
            "CERTIFICATE OF INTERNSHIP\n"
            "This certifies the internship. Pay a processing fee for a guaranteed job.\n"
            "Certificate ID: CERT-LOCAL-2025",
            value=certificate_id,
        )

        self.assertGreaterEqual(response.get_json()["score"], 60)
        self.assertEqual(response.get_json()["verdict"], "HIGH RISK")

    def test_unreadable_or_ambiguous_image_is_review_not_high_risk(self):
        unreadable = self.scan_image_text("", confidence=0)
        self.assertEqual(unreadable.status_code, 200)
        self.assertEqual(unreadable.get_json()["score"], 45)
        self.assertEqual(unreadable.get_json()["verdict"], "REVIEW")
        self.assertEqual(
            unreadable.get_json()["findings"][0]["title"],
            "Certificate image could not be verified",
        )

        ambiguous = self.scan_image_text("Internship at Example Company")
        self.assertEqual(ambiguous.status_code, 200)
        self.assertEqual(ambiguous.get_json()["score"], 45)
        self.assertEqual(ambiguous.get_json()["verdict"], "REVIEW")

    def test_internship_words_are_not_mistaken_for_certificate_ids(self):
        self.assertEqual(app.extract_certificate_id("INTERNSHIP CERTIFICATE"), "")
        self.assertEqual(
            app.extract_certificate_id("Certificate of Completion for Internship"),
            "",
        )
        self.assertEqual(
            app.extract_certificate_id("Certificate ID: CERT-2025-1048"),
            "CERT-2025-1048",
        )

    def test_image_without_readable_text_can_be_scanned_without_manual_id(self):
        response = self.scan_image_text("", confidence=0)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["input_value"], "Certificate image scan")
        self.assertIn(
            "Could not read text from uploaded certificate image: "
            "no readable document text was detected.",
            response.get_json()["reasons"],
        )

    def test_manual_id_without_image_or_ocr_still_requires_input(self):
        response = self.client.post(
            "/api/check",
            json={
                "type": "certificate",
                "value": "",
                "extra": "",
                "certificate_text": "",
                "ocr_confidence": 100,
            },
        )

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
