"""
tests/test_stage2_validation.py
================================
Comprehensive automated test suite for Student Report Sender:
1. CSV header normalization (case-insensitivity, ambiguity rejection).
2. Conflicting duplicate report image detection (AMBIGUOUS_IMAGE).
3. Blank row handling & CSV encodings (UTF-8 BOM, cp1252 fallback, malformed CSV).
4. Windows path traversal & ZIP safety checks.
5. Complete upload workflow: valid ZIP matching (root and subfolder).
6. Invalid ZIP rejections (disallowed extensions, non-zip, empty zip, entry limits).
7. Comprehensive cleanup after failed uploads.
"""

import io
import os
import shutil
import sys
import unittest
import zipfile

# Add project root to sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import app, is_safe_path, safe_dispatch_whatsapp, get_db_connection, UPLOAD_FOLDER, EXTRACT_FOLDER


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


class TestReportSenderWorkflow(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self._clear_test_folders()
        # Set authenticated faculty session so existing workflow tests continue running seamlessly
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"
            sess["faculty_name"] = "Dr. Demo Faculty"

    def tearDown(self):
        self._clear_test_folders()

    def _clear_test_folders(self):
        """Helper to ensure upload, extraction, and database tables are kept clean."""
        for folder in [UPLOAD_FOLDER, EXTRACT_FOLDER]:
            if os.path.exists(folder):
                for item in os.listdir(folder):
                    p = os.path.join(folder, item)
                    if os.path.isdir(p):
                        shutil.rmtree(p, ignore_errors=True)
                    elif os.path.isfile(p):
                        try:
                            os.remove(p)
                        except OSError:
                            pass
        try:
            with get_db_connection() as conn:
                conn.execute("DELETE FROM student_records")
                conn.execute("DELETE FROM batches")
                conn.commit()
        except Exception:
            pass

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

    def test_safe_dispatch_whatsapp_simulation(self):
        """safe_dispatch_whatsapp must return a simulated response and never call pywhatkit when SAFE_TEST_MODE is True."""
        self.assertTrue(app.config["SAFE_TEST_MODE"])
        result = safe_dispatch_whatsapp("+15550000001", "TEST001.jpg", "TEST001")
        self.assertTrue(result["success"])
        self.assertTrue(result["simulated"])
        self.assertEqual(result["masked_phone"], "***-***-0001")
        self.assertIn("[SAFE MODE]", result["message"])

    # ========================================================================
    # 5. COMPLETE UPLOAD WORKFLOW (VALID ZIP MATCHING)
    # ========================================================================

    def test_complete_valid_zip_workflow(self):
        """End-to-end test with multiple students, images in subfolders, masked phones, and summary."""
        csv_content = (
            "USN,Phone\n"
            "TEST001,+15550000001\n"
            "TEST002,+15550000002\n"
            "TEST003,+15550000003\n"
        )
        zip_buf = make_test_zip({
            "reports_folder/ff.csv": csv_content,
            "reports_folder/images/test001.jpg": b"img_1",
            "reports_folder/TEST002.png": b"img_2"
            # TEST003 has no image -> MISSING_REPORT
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "reports.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertTrue(data["success"])
        self.assertIn("batch_", data["batch_id"])
        self.assertIn("ff.csv", data["csv_path"])

        summary = data["summary"]
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["matched"], 2)
        self.assertEqual(summary["missing"], 1)
        self.assertEqual(summary["invalid"], 0)
        self.assertEqual(summary["ambiguous"], 0)

        students = data["students"]
        self.assertEqual(len(students), 3)

        # TEST001 matched
        self.assertEqual(students[0]["usn"], "TEST001")
        self.assertEqual(students[0]["status"], "MATCHED")
        self.assertEqual(students[0]["masked_phone"], "***-***-0001")
        self.assertIn("test001.jpg", students[0]["report_file"])

        # TEST002 matched
        self.assertEqual(students[1]["usn"], "TEST002")
        self.assertEqual(students[1]["status"], "MATCHED")
        self.assertEqual(students[1]["masked_phone"], "***-***-0002")
        self.assertIn("TEST002.png", students[1]["report_file"])

        # TEST003 missing image
        self.assertEqual(students[2]["usn"], "TEST003")
        self.assertEqual(students[2]["status"], "MISSING_REPORT")
        self.assertEqual(students[2]["masked_phone"], "***-***-0003")
        self.assertIsNone(students[2]["report_file"])

    # ========================================================================
    # 6. INVALID ZIP REJECTION & REQUEST VALIDATION
    # ========================================================================

    def test_non_zip_extension_rejected(self):
        """Uploads with extensions other than .zip must be rejected with HTTP 400."""
        text_data = (io.BytesIO(b"Hello world"), "notes.txt")
        res = self.client.post("/upload", data={"file": text_data}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Only .zip archives are allowed", res.get_json()["error"])

    def test_no_file_selected_rejected(self):
        """Uploading without selecting a file must be rejected with HTTP 400."""
        res = self.client.post("/upload", data={}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("No file field found", res.get_json()["error"])

    def test_empty_zip_archive_rejected(self):
        """A ZIP archive containing 0 entries must be rejected with HTTP 400."""
        empty_buf = make_test_zip({})
        res = self.client.post("/upload", data={"file": (empty_buf, "empty.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("contains no files", res.get_json()["error"])

    def test_disallowed_inner_file_rejected(self):
        """A ZIP archive containing forbidden files (e.g. .py or .exe) must be rejected."""
        bad_zip = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "exploit.py": "print('malicious')"
        })
        res = self.client.post("/upload", data={"file": (bad_zip, "bad_files.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Forbidden file", res.get_json()["error"])

    def test_too_many_entries_limit_rejected(self):
        """A ZIP containing more than MAX_ZIP_ENTRIES (200) entries must be rejected."""
        large_dict = {"ff.csv": "USN,Phone\nTEST001,+15550000001\n"}
        for i in range(205):
            large_dict[f"report_{i}.jpg"] = b"img"
        bomb_zip = make_test_zip(large_dict)
        res = self.client.post("/upload", data={"file": (bomb_zip, "bomb.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("exceeds the safety limit", res.get_json()["error"])

    # ========================================================================
    # 7. CLEANUP AFTER FAILED UPLOADS
    # ========================================================================

    def test_cleanup_after_missing_csv_failure(self):
        """ZIP with neither ff.csv nor images must fail with HTTP 400 and leave 0 orphan files."""
        bad_zip = make_test_zip({"readme.txt": b"no_images_or_csv"})
        res = self.client.post("/upload", data={"file": (bad_zip, "no_csv.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(len(os.listdir(UPLOAD_FOLDER)), 0)
        self.assertEqual(len(os.listdir(EXTRACT_FOLDER)), 0)

    def test_cleanup_after_fake_zip_failure(self):
        """Corrupted/fake ZIP upload must leave 0 orphan files in uploads/ and extracted_reports/."""
        fake_zip = (io.BytesIO(b"This is not a zip"), "corrupt.zip")
        res = self.client.post("/upload", data={"file": fake_zip}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(len(os.listdir(UPLOAD_FOLDER)), 0)
        self.assertEqual(len(os.listdir(EXTRACT_FOLDER)), 0)

    def test_cleanup_after_disallowed_file_failure(self):
        """Forbidden file in ZIP must clean up all temporary files."""
        bad_zip = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "evil.exe": b"\x4d\x5a"
        })
        res = self.client.post("/upload", data={"file": (bad_zip, "disallowed.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(len(os.listdir(UPLOAD_FOLDER)), 0)
        self.assertEqual(len(os.listdir(EXTRACT_FOLDER)), 0)

    # ========================================================================
    # 8. SQLITE PROCESSING HISTORY & PRIVACY ASSURANCE
    # ========================================================================

    def test_sqlite_batch_and_student_records_saved(self):
        """Uploading a batch must persist summary metrics and student records into SQLite."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\nTEST002,+15550000002\n",
            "TEST001.jpg": b"img_1"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        batch_id = res.get_json()["batch_id"]

        with get_db_connection() as conn:
            # Verify batch was saved
            b_row = conn.execute("SELECT * FROM batches WHERE batch_id = ?", (batch_id,)).fetchone()
            self.assertIsNotNone(b_row)
            self.assertEqual(b_row["total_count"], 2)
            self.assertEqual(b_row["matched_count"], 1)
            self.assertEqual(b_row["missing_count"], 1)

            # Verify student records were saved
            s_rows = conn.execute("SELECT * FROM student_records WHERE batch_id = ? ORDER BY usn ASC", (batch_id,)).fetchall()
            self.assertEqual(len(s_rows), 2)
            self.assertEqual(s_rows[0]["usn"], "TEST001")
            self.assertEqual(s_rows[0]["status"], "MATCHED")
            self.assertEqual(s_rows[1]["usn"], "TEST002")
            self.assertEqual(s_rows[1]["status"], "MISSING_REPORT")

    def test_sqlite_privacy_never_stores_raw_phones_or_images(self):
        """Privacy test: Raw phone numbers (+1555...) and image bytes must NEVER be stored in SQLite."""
        raw_phone = "+15550000001"
        zip_buf = make_test_zip({
            "ff.csv": f"USN,Phone\nTEST001,{raw_phone}\n",
            "TEST001.jpg": b"unique_binary_data_header_bytes"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        with get_db_connection() as conn:
            cursor = conn.cursor()
            # Inspect every value in student_records
            rows = cursor.execute("SELECT * FROM student_records").fetchall()
            self.assertTrue(len(rows) > 0)

            for row in rows:
                row_dict = dict(row)
                # Confirm raw unmasked phone is NOT stored in any field
                for key, val in row_dict.items():
                    val_str = str(val) if val is not None else ""
                    self.assertNotIn(raw_phone, val_str, f"Privacy violation: raw phone found in column '{key}'")
                    self.assertNotIn("unique_binary_data", val_str, "Privacy violation: image binary found in DB")

                # Confirm masked phone IS stored
                self.assertEqual(row_dict["masked_phone"], "***-***-0001")

    def test_history_web_and_api_endpoints(self):
        """GET /history and GET /api/history must return HTTP 200 and display recorded batches."""
        # 1. Empty state
        res_empty = self.client.get("/history")
        self.assertEqual(res_empty.status_code, 200)
        self.assertIn(b"No upload history found", res_empty.data)

        # 2. Upload a test batch
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "TEST001.jpg": b"fake"
        })
        upload_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        batch_id = upload_res.get_json()["batch_id"]

        # 3. Test HTML history page with batch
        res_history = self.client.get("/history")
        self.assertEqual(res_history.status_code, 200)
        self.assertIn(batch_id.encode("utf-8"), res_history.data)
        self.assertIn(b"TEST001", res_history.data)

        # 4. Test history page with specific batch_id query parameter
        res_batch_detail = self.client.get(f"/history?batch_id={batch_id}")
        self.assertEqual(res_batch_detail.status_code, 200)
        self.assertIn(batch_id.encode("utf-8"), res_batch_detail.data)

        # 5. Test JSON API endpoint
        res_api = self.client.get("/api/history")
        self.assertEqual(res_api.status_code, 200)
        api_data = res_api.get_json()
        self.assertTrue(api_data["success"])
        self.assertEqual(len(api_data["batches"]), 1)
        self.assertEqual(api_data["batches"][0]["batch_id"], batch_id)

    # ========================================================================
    # 9. SAFE RETRY WORKFLOW & DUPLICATE SAFEGUARDS
    # ========================================================================

    def test_retry_eligible_failed_record(self):
        """Eligible failed records can be queued for retry safely, updating retry_count and timestamp."""
        # 1. Upload a batch with a missing image (MISSING_REPORT)
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n"
            # No image uploaded for TEST001 -> status = MISSING_REPORT
        })
        upload_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        self.assertEqual(upload_res.status_code, 200)

        # Get the record ID from DB
        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM student_records WHERE usn = 'TEST001'").fetchone()
            rec_id = row["id"]
            self.assertEqual(row["status"], "MISSING_REPORT")
            self.assertEqual(row["retry_count"], 0)

        # 2. Queue retry via POST /api/retry
        retry_res = self.client.post("/api/retry", json={"record_ids": [rec_id]})
        self.assertEqual(retry_res.status_code, 200)
        data = retry_res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["retried_count"], 1)
        self.assertEqual(data["skipped_count"], 0)
        self.assertEqual(data["retried"][0]["status"], "RETRY_QUEUED")
        self.assertEqual(data["retried"][0]["retry_count"], 1)

        # 3. Verify in database
        with get_db_connection() as conn:
            updated = conn.execute("SELECT * FROM student_records WHERE id = ?", (rec_id,)).fetchone()
            self.assertEqual(updated["status"], "RETRY_QUEUED")
            self.assertEqual(updated["retry_count"], 1)
            self.assertIsNotNone(updated["last_retry_at"])
            self.assertIn("Retry #1 queued", updated["details"])

    def test_safeguards_prevent_duplicate_and_matched_retries(self):
        """Safeguards prevent duplicate retries on already queued records and reject retrying matched records."""
        # Upload batch with 1 matched and 1 missing image
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\nTEST002,+15550000002\n",
            "TEST001.jpg": b"img"
        })
        self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")

        with get_db_connection() as conn:
            matched_row = conn.execute("SELECT * FROM student_records WHERE usn = 'TEST001'").fetchone()
            failed_row = conn.execute("SELECT * FROM student_records WHERE usn = 'TEST002'").fetchone()
            matched_id = matched_row["id"]
            failed_id = failed_row["id"]

        # Safeguard A: Cannot retry a MATCHED record
        res_matched = self.client.post("/api/retry", json={"record_ids": [matched_id]})
        self.assertEqual(res_matched.status_code, 200)
        data_matched = res_matched.get_json()
        self.assertEqual(data_matched["retried_count"], 0)
        self.assertEqual(data_matched["skipped_count"], 1)
        self.assertIn("already MATCHED", data_matched["skipped"][0]["reason"])

        # Queue the failed record first time -> success
        res_first = self.client.post("/api/retry", json={"record_ids": [failed_id]})
        self.assertEqual(res_first.get_json()["retried_count"], 1)

        # Safeguard B: Duplicate retry on already RETRY_QUEUED record must be blocked
        res_dup = self.client.post("/api/retry", json={"record_ids": [failed_id]})
        self.assertEqual(res_dup.status_code, 200)
        data_dup = res_dup.get_json()
        self.assertEqual(data_dup["retried_count"], 0)
        self.assertEqual(data_dup["skipped_count"], 1)
        self.assertIn("already queued", data_dup["skipped"][0]["reason"])

    def test_retry_all_failed_in_batch(self):
        """Setting record_ids='all' with batch_id retries all eligible failed records at once."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\nTEST002,+15550000002\nTEST003,invalid_phone\n",
            "TEST001.jpg": b"img"
        })
        upload_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        batch_id = upload_res.get_json()["batch_id"]

        res_all = self.client.post("/api/retry", json={"record_ids": "all", "batch_id": batch_id})
        self.assertEqual(res_all.status_code, 200)
        data = res_all.get_json()
        # TEST002 (missing image) and TEST003 (invalid phone) are retried; TEST001 is matched so untouched
        self.assertEqual(data["retried_count"], 2)

    def test_retry_request_validation(self):
        """Invalid requests (non-JSON or empty IDs) must be rejected with HTTP 400."""
        # Non-JSON
        res1 = self.client.post("/api/retry", data="not json", content_type="text/plain")
        self.assertEqual(res1.status_code, 400)

        # Empty IDs
        res2 = self.client.post("/api/retry", json={"record_ids": []})
        self.assertEqual(res2.status_code, 400)

    # ========================================================================
    # 10. PREVIEW & CONFIRM DISPATCH WORKFLOW & DUPLICATE SEND SAFEGUARDS
    # ========================================================================

    def test_send_preview_filters_eligible_and_ineligible(self):
        """Preview endpoint groups records into eligible and ineligible with sample messages."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\nTEST002,+15550000002\n",
            "TEST001.jpg": b"report_1"
            # TEST002 has no image -> MISSING_REPORT
        })
        up_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        batch_id = up_res.get_json()["batch_id"]

        preview_res = self.client.post("/api/send/preview", json={"batch_id": batch_id})
        self.assertEqual(preview_res.status_code, 200)
        data = preview_res.get_json()

        self.assertTrue(data["success"])
        self.assertTrue(data["safe_mode"])
        self.assertEqual(data["eligible_count"], 1)
        self.assertEqual(data["ineligible_count"], 1)

        # Check eligible record preview
        el = data["eligible_records"][0]
        self.assertEqual(el["usn"], "TEST001")
        self.assertEqual(el["masked_phone"], "***-***-0001")
        self.assertIn("TEST001.jpg", el["report_file"])
        self.assertIn("TEST001", el["preview_message"])

        # Check ineligible record reason
        inel = data["ineligible_records"][0]
        self.assertEqual(inel["usn"], "TEST002")
        self.assertIn("Ineligible status", inel["reason"])

    def test_send_confirm_simulates_and_prevents_duplicate_sends(self):
        """Confirming dispatch marks records SENT_SIMULATED and blocks subsequent duplicate sends."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "TEST001.jpg": b"img"
        })
        up_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        batch_id = up_res.get_json()["batch_id"]

        # First confirm -> should dispatch 1 report in simulation mode
        confirm_res1 = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(confirm_res1.status_code, 200)
        data1 = confirm_res1.get_json()
        self.assertEqual(data1["dispatched_count"], 1)
        self.assertEqual(data1["skipped_count"], 0)
        self.assertEqual(data1["dispatched"][0]["status"], "SENT_SIMULATED")
        self.assertTrue(data1["dispatched"][0]["simulated"])

        # Verify database record status and sent_at timestamp
        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM student_records WHERE usn = 'TEST001'").fetchone()
            self.assertEqual(row["status"], "SENT_SIMULATED")
            self.assertIsNotNone(row["sent_at"])

        # Second confirm -> Safeguard against duplicate sends must trigger
        confirm_res2 = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(confirm_res2.status_code, 200)
        data2 = confirm_res2.get_json()
        self.assertEqual(data2["dispatched_count"], 0)
        self.assertEqual(data2["skipped_count"], 1)
        self.assertIn("Duplicate send blocked", data2["skipped"][0]["reason"])

    def test_send_confirm_rejects_ineligible_records(self):
        """Records with missing report images cannot be sent and are skipped."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n"
            # Missing image
        })
        up_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        batch_id = up_res.get_json()["batch_id"]

        confirm_res = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(confirm_res.status_code, 200)
        data = confirm_res.get_json()
        self.assertEqual(data["dispatched_count"], 0)
        self.assertEqual(data["skipped_count"], 1)
        self.assertIn("is ineligible with status", data["skipped"][0]["reason"])

    # ========================================================================
    # 11. STAGE 8 NAVIGATION & HISTORY POLISH
    # ========================================================================

    def test_history_batch_not_found_fallback(self):
        """Requesting a nonexistent batch_id falls back gracefully with 200 OK and alert."""
        res = self.client.get("/history?batch_id=batch_nonexistent_999")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn("batch_nonexistent_999", html)
        self.assertIn("was not found in the database", html)

    def test_history_selected_batch_renders_details_and_records(self):
        """Valid batch_id renders records table, action buttons, and modal elements."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "TEST001.jpg": b"img"
        })
        up_res = self.client.post("/upload", data={"file": (zip_buf, "test.zip")}, content_type="multipart/form-data")
        batch_id = up_res.get_json()["batch_id"]

        res = self.client.get(f"/history?batch_id={batch_id}")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn(batch_id, html)
        self.assertIn("TEST001", html)
        self.assertIn("***-***-0001", html)
        self.assertIn("Preview & Dispatch Eligible Reports", html)


if __name__ == "__main__":
    unittest.main()
