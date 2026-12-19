import sqlite3
import struct
import tempfile
import unittest
import zlib
from contextlib import closing
from io import BytesIO
from pathlib import Path

import app


def png_chunk(chunk_type, data):
    chunk = chunk_type + data
    return (
        struct.pack(">I", len(data))
        + chunk
        + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)
    )


def one_pixel_png():
    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    pixel = zlib.compress(b"\x00\xff\x00\x00")
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", header)
        + png_chunk(b"IDAT", pixel)
        + png_chunk(b"IEND", b"")
    )


class ReportImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.original_db = app.DB
        app.DB = Path(cls.temp_dir.name) / "reports.db"
        app.init_db()
        cls.client = app.app.test_client()

    @classmethod
    def tearDownClass(cls):
        app.DB = cls.original_db
        cls.temp_dir.cleanup()

    def setUp(self):
        with closing(app.get_db()) as conn:
            conn.execute("DELETE FROM reports")
            conn.commit()

    def submit_certificate(
        self, image=None, filename="certificate.png", value="CERT-TEST-123"
    ):
        form_data = {
            "type": "certificate",
            "value": value,
            "description": "Suspicious certificate sample",
        }
        if image is not None:
            form_data["certificate_image"] = (BytesIO(image), filename)
        return self.client.post(
            "/reports",
            data=form_data,
            content_type="multipart/form-data",
        )

    def test_certificate_image_is_saved_and_publicly_displayed(self):
        image_data = one_pixel_png()
        response = self.submit_certificate(image_data)

        self.assertEqual(response.status_code, 302)
        with closing(app.get_db()) as conn:
            report = conn.execute(
                "SELECT id, certificate_image, certificate_image_mimetype "
                "FROM reports"
            ).fetchone()
        self.assertEqual(report["certificate_image"], image_data)
        self.assertEqual(report["certificate_image_mimetype"], "image/png")

        page = self.client.get("/reports")
        self.assertIn(f"/reports/{report['id']}/image".encode(), page.data)
        image_response = self.client.get(f"/reports/{report['id']}/image")
        self.assertEqual(image_response.status_code, 200)
        self.assertEqual(image_response.mimetype, "image/png")
        self.assertEqual(image_response.data, image_data)
        self.assertEqual(image_response.headers["X-Content-Type-Options"], "nosniff")

    def test_jpeg_png_and_webp_signatures_are_supported(self):
        self.assertEqual(app.certificate_image_mimetype(b"\xff\xd8\xffdata"), "image/jpeg")
        self.assertEqual(
            app.certificate_image_mimetype(b"\x89PNG\r\n\x1a\ndata"),
            "image/png",
        )
        self.assertEqual(
            app.certificate_image_mimetype(b"RIFFxxxxWEBPdata"),
            "image/webp",
        )

    def test_certificate_image_is_optional(self):
        response = self.submit_certificate()

        self.assertEqual(response.status_code, 302)
        with closing(app.get_db()) as conn:
            report = conn.execute(
                "SELECT certificate_image FROM reports"
            ).fetchone()
        self.assertIsNone(report["certificate_image"])

    def test_image_can_be_reported_without_entering_certificate_id(self):
        response = self.submit_certificate(one_pixel_png(), value="")

        self.assertEqual(response.status_code, 302)
        with closing(app.get_db()) as conn:
            report = conn.execute(
                "SELECT value, certificate_image FROM reports"
            ).fetchone()
        self.assertEqual(report["value"], "certificate image")
        self.assertEqual(report["certificate_image"], one_pixel_png())

    def test_invalid_images_and_non_certificate_attachments_are_rejected(self):
        invalid_image = self.submit_certificate(b"not an image")
        self.assertEqual(invalid_image.status_code, 200)
        self.assertIn(b"Choose a valid JPG, PNG, or WebP certificate image.", invalid_image.data)

        non_certificate = self.client.post(
            "/reports",
            data={
                "type": "url",
                "value": "example.com",
                "description": "",
                "certificate_image": (BytesIO(one_pixel_png()), "certificate.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(non_certificate.status_code, 200)
        self.assertIn(
            b"Certificate images can only be attached to certificate reports.",
            non_certificate.data,
        )
        with closing(app.get_db()) as conn:
            report_count = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        self.assertEqual(report_count, 0)

    def test_upload_size_limit_is_enforced(self):
        oversized_image = b"\x89PNG\r\n\x1a\n" + b"x" * app.MAX_REPORT_IMAGE_BYTES
        response = self.submit_certificate(oversized_image)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Certificate images must be 8 MB or smaller.", response.data)
        with closing(app.get_db()) as conn:
            report_count = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        self.assertEqual(report_count, 0)

    def test_existing_reports_table_is_migrated(self):
        legacy_db = Path(self.temp_dir.name) / "legacy.db"
        previous_db = app.DB
        app.DB = legacy_db
        try:
            with closing(sqlite3.connect(legacy_db)) as conn:
                conn.execute(
                    "CREATE TABLE reports ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "type TEXT NOT NULL, value TEXT NOT NULL, "
                    "description TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
                )
                conn.commit()

            app.init_db()
            with closing(app.get_db()) as conn:
                columns = {
                    row["name"] for row in conn.execute("PRAGMA table_info(reports)")
                }
            self.assertIn("certificate_image", columns)
            self.assertIn("certificate_image_mimetype", columns)
        finally:
            app.DB = previous_db


if __name__ == "__main__":
    unittest.main()
