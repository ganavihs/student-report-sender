"""
tests/test_stage12_db_matching.py
==================================
Comprehensive automated test suite for Stage 12:
Database-Based Student Matching, CSV-Free Bulk Uploads, USN Image Extraction,
Registered Student Lookup, Unregistered / Missing / Ambiguous Handling,
and Compatibility with Existing Workflows.
"""

import io
import os
import shutil
import sys
import unittest
import zipfile

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import app, get_db_connection, UPLOAD_FOLDER, EXTRACT_FOLDER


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


class TestDatabaseBasedMatching(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

        # Set authenticated session by default
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"
            sess["faculty_name"] = "Dr. Demo Faculty"

        self._clear_test_data()

        # Isolate permanent students for matching tests, preserving any user-added students
        with get_db_connection() as conn:
            self._saved_students = [dict(r) for r in conn.execute("SELECT * FROM students").fetchall()]
            conn.execute("DELETE FROM students WHERE usn NOT IN ('TEST001', 'TEST002', 'TEST003')")
            conn.execute("""
                INSERT OR IGNORE INTO students (usn, name, semester_class, phone, created_at, updated_at)
                VALUES
                    ('TEST001', 'Aarav Sharma', '5th Sem - CSE', '+15550000001', '2026-11-15 10:00:00', '2026-11-15 10:00:00'),
                    ('TEST002', 'Ananya Rao', '5th Sem - CSE', '+15550000002', '2026-11-15 10:00:00', '2026-11-15 10:00:00'),
                    ('TEST003', 'Rohan Verma', '5th Sem - CSE', '+15550000003', '2026-11-15 10:00:00', '2026-11-15 10:00:00')
            """)
            conn.commit()

    def tearDown(self):
        self._clear_test_data()
        if hasattr(self, "_saved_students") and self._saved_students:
            with get_db_connection() as conn:
                for s in self._saved_students:
                    conn.execute("""
                        INSERT OR IGNORE INTO students (id, usn, name, semester_class, student_phone, parent_phone, phone, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        s["id"], s["usn"], s["name"], s["semester_class"],
                        s.get("student_phone", ""), s.get("parent_phone", ""),
                        s.get("phone", ""), s["created_at"], s["updated_at"]
                    ))
                conn.commit()

    def _clear_test_data(self):
        """Cleans upload/extraction folders and test batches/student records."""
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
    # 1. BULK UPLOAD WITHOUT CSV (DATABASE MATCHING)
    # ========================================================================

    def test_upload_without_csv_matches_registered_students(self):
        """Bulk ZIP upload without CSV matches images directly against students table."""
        # ZIP contains only images, zero CSV
        zip_buf = make_test_zip({
            "TEST001.jpg": b"fake_image_1",
            "TEST002.png": b"fake_image_2",
            "TEST003.jpeg": b"fake_image_3"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "marks_cards.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["matching_mode"], "database")
        self.assertEqual(data["csv_path"], "Database Directory")

        # Summary verification: 3 matched, 0 missing, 0 invalid
        s = data["summary"]
        self.assertEqual(s["matched"], 3)
        self.assertEqual(s["missing"], 0)
        self.assertEqual(s["invalid"], 0)
        self.assertEqual(s["total"], 3)

        # Check matched student parent phone numbers were retrieved from database and masked
        records = {st["usn"]: st for st in data["students"]}
        self.assertEqual(records["TEST001"]["status"], "MATCHED")
        self.assertEqual(records["TEST001"]["masked_phone"], "***-***-0001")
        self.assertIn("Aarav Sharma", records["TEST001"]["details"])

        self.assertEqual(records["TEST002"]["status"], "MATCHED")
        self.assertEqual(records["TEST002"]["masked_phone"], "***-***-0002")

    def test_database_matching_case_insensitive_usn_and_extensions(self):
        """USN extraction handles lowercase stems and uppercase extensions (test001.JPG)."""
        zip_buf = make_test_zip({
            "test001.JPG": b"fake_bytes",
            "Test002.PNG": b"fake_bytes"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "reports.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        records = {st["usn"]: st for st in data["students"]}
        self.assertEqual(records["TEST001"]["status"], "MATCHED")
        self.assertEqual(records["TEST002"]["status"], "MATCHED")

    # ========================================================================
    # 2. UNREGISTERED & MISSING STUDENT REPORT IDENTIFICATION
    # ========================================================================

    def test_database_matching_identifies_unregistered_student(self):
        """Image for a USN not present in the students table is flagged UNREGISTERED_STUDENT."""
        zip_buf = make_test_zip({
            "TEST001.jpg": b"img1",
            "UNKNOWN_USN_99.png": b"img_unregistered"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "reports.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        records = {st["usn"]: st for st in data["students"]}

        # UNKNOWN_USN_99 should be marked UNREGISTERED_STUDENT
        unregistered = records["UNKNOWN_USN_99"]
        self.assertEqual(unregistered["status"], "UNREGISTERED_STUDENT")
        self.assertIn("not registered in the student directory", unregistered["details"])
        self.assertEqual(unregistered["masked_phone"], "N/A")
        self.assertEqual(data["summary"]["invalid"], 1)

    def test_database_matching_identifies_missing_report_for_registered_students(self):
        """Registered students without an uploaded image in the ZIP are marked MISSING_REPORT."""
        # Only TEST001 uploaded; TEST002 and TEST003 are missing
        zip_buf = make_test_zip({
            "TEST001.jpg": b"img1"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "reports.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        self.assertEqual(data["summary"]["matched"], 1)
        self.assertEqual(data["summary"]["missing"], 2)

        records = {st["usn"]: st for st in data["students"]}
        self.assertEqual(records["TEST002"]["status"], "MISSING_REPORT")
        self.assertIn("No marks card image found", records["TEST002"]["details"])
        self.assertIsNone(records["TEST002"]["report_file"])
        self.assertEqual(records["TEST002"]["masked_phone"], "***-***-0002")

    # ========================================================================
    # 3. AMBIGUOUS IMAGES & SUBFOLDER DISCOVERY
    # ========================================================================

    def test_database_matching_detects_ambiguous_images_across_folders(self):
        """Multiple images with the same USN stem in different folders trigger AMBIGUOUS_IMAGE."""
        zip_buf = make_test_zip({
            "section_a/TEST001.jpg": b"img_a",
            "section_b/TEST001.png": b"img_b"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "conflicts.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        records = {st["usn"]: st for st in data["students"]}
        self.assertEqual(records["TEST001"]["status"], "AMBIGUOUS_IMAGE")
        self.assertIn("Multiple conflicting report images found", records["TEST001"]["details"])
        self.assertEqual(data["summary"]["ambiguous"], 1)

    def test_database_matching_discovers_nested_subfolder_images(self):
        """Images in deep nested subdirectories are discovered and matched."""
        zip_buf = make_test_zip({
            "cie_1/department/cse/TEST001.jpeg": b"nested_img"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "nested.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        records = {st["usn"]: st for st in data["students"]}
        self.assertEqual(records["TEST001"]["status"], "MATCHED")
        self.assertIn("TEST001.jpeg", records["TEST001"]["report_file"])

    # ========================================================================
    # 4. COMPATIBILITY: OPTIONAL CSV MODE PRESERVED
    # ========================================================================

    def test_csv_mode_still_works_when_ff_csv_is_present(self):
        """When ff.csv is present in the ZIP, system continues to use CSV-based matching."""
        zip_buf = make_test_zip({
            "ff.csv": "USN,Phone\nTEST001,+15550000001\n",
            "TEST001.jpg": b"image"
        })

        res = self.client.post("/upload", data={"file": (zip_buf, "with_csv.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

        data = res.get_json()
        self.assertEqual(data["matching_mode"], "csv")
        self.assertIn("ff.csv", data["csv_path"])
        self.assertEqual(data["summary"]["matched"], 1)

    # ========================================================================
    # 5. INTEGRATION: PREVIEW & CONFIRM DISPATCH WITH DATABASE MATCHED BATCH
    # ========================================================================

    def test_preview_and_confirm_simulation_with_database_matched_records(self):
        """Database-matched reports can be previewed and dispatched in simulated test mode."""
        zip_buf = make_test_zip({
            "TEST001.jpg": b"report_1"
        })

        upload_res = self.client.post("/upload", data={"file": (zip_buf, "db_batch.zip")}, content_type="multipart/form-data")
        self.assertEqual(upload_res.status_code, 200)
        batch_id = upload_res.get_json()["batch_id"]

        # Preview dispatch
        prev_res = self.client.post("/api/send/preview", json={"batch_id": batch_id})
        self.assertEqual(prev_res.status_code, 200)
        prev_data = prev_res.get_json()
        self.assertEqual(prev_data["eligible_count"], 1)
        self.assertEqual(prev_data["eligible_records"][0]["usn"], "TEST001")

        # Confirm dispatch in safe simulation mode
        conf_res = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(conf_res.status_code, 200)
        conf_data = conf_res.get_json()
        self.assertEqual(conf_data["dispatched_count"], 1)
        self.assertEqual(conf_data["dispatched"][0]["status"], "SENT_SIMULATED")

        # Duplicate send blocked on second confirm
        conf_res2 = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(conf_res2.get_json()["dispatched_count"], 0)
        # All 3 records in the batch are skipped: TEST001 (duplicate) + TEST002/TEST003 (missing report)
        self.assertEqual(conf_res2.get_json()["skipped_count"], 3)
        skipped = conf_res2.get_json()["skipped"]
        self.assertTrue(any(s["usn"] == "TEST001" and "Duplicate send blocked" in s.get("reason", "") for s in skipped))

    # ========================================================================
    # 6. ERROR HANDLING: NO CSV AND NO REPORT IMAGES
    # ========================================================================

    def test_zip_with_neither_csv_nor_images_rejected(self):
        """ZIP containing neither ff.csv nor valid report images returns HTTP 400."""
        # 1. Non-whitelisted extension triggers forbidden file error
        bad_zip = make_test_zip({
            "document.txt": b"some text file",
            "notes.md": b"markdown notes"
        })
        res = self.client.post("/upload", data={"file": (bad_zip, "empty_payload.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Forbidden file", res.get_json()["error"])

        # 2. Archive containing only folders (no CSV and no images) triggers missing content error
        folder_only_zip = io.BytesIO()
        with zipfile.ZipFile(folder_only_zip, "w") as zf:
            zf.writestr("empty_folder/", "")
        folder_only_zip.seek(0)
        res2 = self.client.post("/upload", data={"file": (folder_only_zip, "folder_only.zip")}, content_type="multipart/form-data")
        self.assertEqual(res2.status_code, 400)
        self.assertIn("neither 'ff.csv' nor report images", res2.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
