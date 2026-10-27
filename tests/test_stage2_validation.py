"""
tests/test_stage2_validation.py
================================
Automated test suite for Stage 2 improvements:
1. CSV header normalization (case-insensitivity, ambiguity rejection).
2. Conflicting duplicate report image detection (AMBIGUOUS_IMAGE).
3. Blank row handling & CSV encodings (UTF-8 BOM, cp1252 fallback, malformed CSV).
4. Windows path traversal & ZIP safety checks.
"""

import io
import os
import sys
import unittest
import zipfile

# Add project root to sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import app, is_safe_path, safe_dispatch_whatsapp, UPLOAD_FOLDER, EXTRACT_FOLDER


def make_test_zip(file_dict):
    """Creates an in-memory zip bytes buffer from a dictionary of filenames to contents."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in file_dict.items():
            if isinstance(content, str):
                z.writestr(name, content.encode("utf-8"))
            else:
                z.writestr(name, content)
    buf.seek(0)
    return buf


class TestStage2Validation(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    # ========================================================================
    # 1. CSV HEADER NORMALIZATION & AMBIGUITY REJECTION
    # ========================================================================

    def test_case_insensitive_headers_accepted(self):
        """Case-variant headers like 'usn,Phone' or 'USN,PHONE' must be accepted."""
        zip_buf = make_test_zip({
            "ff.csv": "usn,pHone\nTEST001,+15550000001\n",
            "TEST001.jpg": b"fake_image_bytes"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["summary"]["matched"], 1)

    def test_missing_usn_header_rejected(self):
        """Missing USN column must return HTTP 400 with a clear error."""
        zip_buf = make_test_zip({
            "ff.csv": "RollNo,Phone\nTEST001,+15550000001\n",
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("missing required 'USN' column", res.get_json()["error"])

    def test_missing_phone_header_rejected(self):
        """Missing Phone column must return HTTP 400 with a clear error."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,MobileNumber\nTEST001,+15550000001\n",
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("missing required 'Phone' column", res.get_json()["error"])

    def test_ambiguous_duplicate_usn_header_rejected(self):
        """Two columns that both map to USN ('USN' and 'usn') must be rejected as ambiguous."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,usn,Phone\nTEST001,TEST001,+15550000001\n",
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Ambiguous or duplicate USN column", res.get_json()["error"])

    def test_ambiguous_duplicate_phone_header_rejected(self):
        """Two columns that both map to Phone ('Phone' and 'PHONE') must be rejected as ambiguous."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone,PHONE\nTEST001,+15550000001,+15550000001\n",
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Ambiguous or duplicate Phone column", res.get_json()["error"])

    # ========================================================================
    # 2. DUPLICATE REPORT IMAGE DETECTION (AMBIGUOUS_IMAGE)
    # ========================================================================

    def test_conflicting_duplicate_images_flagged_as_ambiguous(self):
        """When multiple images share the same USN stem across folders, flag as AMBIGUOUS_IMAGE."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "folderA/TEST001.jpg": b"fake_1",
            "folderB/test001.png": b"fake_2"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        student = data["students"][0]
        self.assertEqual(student["status"], "AMBIGUOUS_IMAGE")
        self.assertIsNone(student["report_file"])
        self.assertIn("Multiple conflicting report images", student["details"])
        self.assertEqual(data["summary"]["ambiguous"], 1)
        self.assertEqual(data["summary"]["matched"], 0)

    # ========================================================================
    # 3. BLANK ROWS & CSV ENCODINGS
    # ========================================================================

    def test_blank_rows_ignored(self):
        """Completely blank or whitespace-only rows must be skipped and not inflate invalid counts."""
        csv_with_blanks = (
            "USN,Phone\n"
            "TEST001,+15550000001\n"
            ",\n"
            "   ,   \n"
            "\n"
        )
        zip_buf = make_test_zip({
            "ff.csv": csv_with_blanks,
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        summary = data["summary"]
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["matched"], 1)
        self.assertEqual(summary["invalid"], 0)

    def test_single_field_blank_validated_normally(self):
        """Row with missing USN (but valid Phone) must NOT be ignored; it must be flagged INVALID_USN."""
        csv_data = "USN,Phone\n,+15550000001\n"
        zip_buf = make_test_zip({"ff.csv": csv_data})
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["summary"]["invalid"], 1)
        self.assertEqual(data["students"][0]["status"], "INVALID_USN")

    def test_utf8_bom_encoding_supported(self):
        """CSV exported with UTF-8 BOM must decode cleanly."""
        bom_csv = "\ufeffUSN,Phone\nTEST001,+15550000001\n".encode("utf-8")
        zip_buf = make_test_zip({
            "ff.csv": bom_csv,
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["summary"]["matched"], 1)

    def test_cp1252_encoding_fallback_supported(self):
        """CSV exported with Windows-1252 encoding must decode cleanly via fallback."""
        cp1252_csv = "USN,Phone\nTEST001,+15550000001\n".encode("cp1252")
        zip_buf = make_test_zip({
            "ff.csv": cp1252_csv,
            "TEST001.jpg": b"fake"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["summary"]["matched"], 1)

    def test_empty_csv_rejected(self):
        """Completely empty 0-byte CSV must return HTTP 400."""
        zip_buf = make_test_zip({"ff.csv": ""})
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("empty", res.get_json()["error"].lower())

    def test_malformed_csv_rejected(self):
        """CSV with severe parsing error (e.g. mismatched quotes) must return HTTP 400."""
        malformed = 'USN,Phone\nTEST001,"unclosed quote\n'
        zip_buf = make_test_zip({"ff.csv": malformed})
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)

    # ========================================================================
    # 4. WINDOWS-SPECIFIC PATH TRAVERSAL & SAFETY CHECKS
    # ========================================================================

    def test_is_safe_path_blocks_windows_drive_paths(self):
        """Absolute Windows drive paths must be rejected by is_safe_path."""
        self.assertFalse(is_safe_path(r"C:\safe\extract", r"C:\Windows\System32\cmd.exe"))
        self.assertFalse(is_safe_path(r"C:\safe\extract", r"D:\evil.bat"))

    def test_is_safe_path_blocks_windows_alternate_data_streams(self):
        """NTFS Alternate Data Streams (file:stream) must be rejected."""
        self.assertFalse(is_safe_path(r"C:\safe\extract", "test.jpg:hidden_stream"))

    def test_is_safe_path_blocks_reserved_devices(self):
        """Windows reserved device names (CON, PRN, AUX, NUL, COM1) must be rejected."""
        self.assertFalse(is_safe_path(r"C:\safe\extract", "con.jpg"))
        self.assertFalse(is_safe_path(r"C:\safe\extract", "sub/prn.png"))
        self.assertFalse(is_safe_path(r"C:\safe\extract", "aux.csv"))

    def test_is_safe_path_blocks_unc_shares(self):
        """UNC network paths (\\\\server\\share) must be rejected."""
        self.assertFalse(is_safe_path(r"C:\safe\extract", r"\\evil_server\share\file.jpg"))

    def test_is_safe_path_blocks_null_bytes(self):
        """Null bytes inside filenames must be rejected."""
        self.assertFalse(is_safe_path(r"C:\safe\extract", "report.jpg\0../../evil.sh"))

    def test_is_safe_path_blocks_double_dot_traversal(self):
        """Path segments with '..' must be rejected."""
        self.assertFalse(is_safe_path(r"C:\safe\extract", "sub/../../evil.jpg"))
        self.assertFalse(is_safe_path(r"C:\safe\extract", "..\\evil.jpg"))

    def test_cleanup_after_failed_upload(self):
        """Failed upload must clean up all temporary files in uploads/ and extracted_reports/."""
        # Initial file counts
        initial_uploads = len(os.listdir(UPLOAD_FOLDER))
        initial_extracts = len(os.listdir(EXTRACT_FOLDER))

        # Upload a corrupted / rejected zip (missing ff.csv)
        bad_zip = make_test_zip({"only_image.jpg": b"fake_data"})
        res = self.client.post("/upload", data={"file": (bad_zip, "bad.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)

        # Verify no orphan files remain in uploads/ or extracted_reports/
        current_uploads = len(os.listdir(UPLOAD_FOLDER))
        current_extracts = len(os.listdir(EXTRACT_FOLDER))
        self.assertEqual(current_uploads, initial_uploads)
        self.assertEqual(current_extracts, initial_extracts)

    def test_safe_dispatch_whatsapp_simulation(self):
        """safe_dispatch_whatsapp must return a simulated response and never call pywhatkit when SAFE_TEST_MODE is True."""
        self.assertTrue(app.config["SAFE_TEST_MODE"])
        result = safe_dispatch_whatsapp("+15550000001", "TEST001.jpg", "TEST001")
        self.assertTrue(result["success"])
        self.assertTrue(result["simulated"])
        self.assertEqual(result["masked_phone"], "***-***-0001")
        self.assertIn("[SAFE MODE]", result["message"])


if __name__ == "__main__":
    unittest.main()

