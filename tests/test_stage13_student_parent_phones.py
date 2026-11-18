"""
tests/test_stage13_student_parent_phones.py

Comprehensive test suite for Stage 13: Separate Student and Parent WhatsApp Numbers.
Verifies:
1. SQLite schema migration for separate student_phone and parent_phone columns.
2. Registration and collection of both contact numbers.
3. Phone number validation (E.164 with country code) for both fields.
4. Editing and updating both phone numbers.
5. Displaying both numbers in masked format (***-***-XXXX) on the student directory.
6. API endpoints (/api/students, /api/students/<id>) returning both phone fields.
7. Authentication protection ensuring only logged-in faculty can access student contact details.
8. Backwards compatibility for legacy single-phone inputs.
"""

import os
import unittest
from app import app, get_db_connection


class TestStage13StudentParentPhones(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        app.config["SAFE_TEST_MODE"] = True
        self.client = app.test_client()

        # Authenticate session as faculty
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"
            sess["faculty_name"] = "Dr. Demo Faculty"

        self._cleanup_test_students()

    def tearDown(self):
        self._cleanup_test_students()

    def _cleanup_test_students(self):
        with get_db_connection() as conn:
            conn.execute("DELETE FROM students WHERE usn LIKE 'STU13_%'")
            conn.commit()

    # ========================================================================
    # 1. DATABASE SCHEMA & MIGRATION VERIFICATION
    # ========================================================================

    def test_schema_has_separate_student_and_parent_phone_columns(self):
        """Verifies students table contains student_phone and parent_phone columns."""
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(students)")
            cols = {row["name"] for row in cursor.fetchall()}

        self.assertIn("student_phone", cols)
        self.assertIn("parent_phone", cols)

    # ========================================================================
    # 2. REGISTRATION OF BOTH NUMBERS
    # ========================================================================

    def test_add_student_with_both_numbers_success(self):
        """Authenticated faculty can register a student with separate student and parent WhatsApp numbers."""
        res = self.client.post("/students/add", json={
            "usn": "STU13_001",
            "name": "Kiran Kumar",
            "semester_class": "5th Sem - CSE",
            "student_phone": "+919876543210",
            "parent_phone": "+919876543211"
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertTrue(data["success"])

        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM students WHERE usn = 'STU13_001'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["student_phone"], "+919876543210")
            self.assertEqual(row["parent_phone"], "+919876543211")

    def test_add_student_form_submission_success(self):
        """Form POST to /students/add accepts both numbers and redirects to directory."""
        res = self.client.post("/students/add", data={
            "usn": "STU13_FORM",
            "name": "Pooja Hegde",
            "semester_class": "3rd Sem - ISE",
            "student_phone": "+15551112233",
            "parent_phone": "+15554445566"
        }, follow_redirects=False)

        self.assertEqual(res.status_code, 302)
        self.assertIn("/students", res.headers.get("Location", ""))

        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM students WHERE usn = 'STU13_FORM'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["student_phone"], "+15551112233")
            self.assertEqual(row["parent_phone"], "+15554445566")

    # ========================================================================
    # 3. VALIDATION OF BOTH PHONE NUMBERS
    # ========================================================================

    def test_validation_rejects_invalid_student_phone(self):
        """Registration fails if student_phone lacks country code or E.164 format."""
        res = self.client.post("/students/add", json={
            "usn": "STU13_BAD_S",
            "name": "Student Bad Phone",
            "semester_class": "5th Sem",
            "student_phone": "9876543210",  # missing '+'
            "parent_phone": "+919876543211"
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid student phone format", res.get_json()["error"])

    def test_validation_rejects_invalid_parent_phone(self):
        """Registration fails if parent_phone lacks country code or E.164 format."""
        res = self.client.post("/students/add", json={
            "usn": "STU13_BAD_P",
            "name": "Parent Bad Phone",
            "semester_class": "5th Sem",
            "student_phone": "+919876543210",
            "parent_phone": "+1"  # too short
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid parent phone format", res.get_json()["error"])

    # ========================================================================
    # 4. EDIT & UPDATE BOTH PHONE NUMBERS
    # ========================================================================

    def test_edit_student_updates_both_phones(self):
        """Editing an existing student successfully updates both contact numbers."""
        self.client.post("/students/add", json={
            "usn": "STU13_EDIT",
            "name": "Original Name",
            "semester_class": "5th Sem",
            "student_phone": "+919876540001",
            "parent_phone": "+919876540002"
        })

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'STU13_EDIT'").fetchone()["id"]

        res_edit = self.client.post(f"/students/edit/{stu_id}", json={
            "usn": "STU13_EDIT",
            "name": "Updated Name",
            "semester_class": "6th Sem",
            "student_phone": "+15559990001",
            "parent_phone": "+15559990002"
        })
        self.assertEqual(res_edit.status_code, 200)

        with get_db_connection() as conn:
            updated = conn.execute("SELECT * FROM students WHERE id = ?", (stu_id,)).fetchone()
            self.assertEqual(updated["student_phone"], "+15559990001")
            self.assertEqual(updated["parent_phone"], "+15559990002")
            self.assertEqual(updated["semester_class"], "6th Sem")

    def test_edit_rejects_invalid_student_or_parent_phone(self):
        """Edit route rejects invalid formats for either student or parent phone."""
        self.client.post("/students/add", json={
            "usn": "STU13_EDIT_BAD",
            "name": "Test Student",
            "semester_class": "5th Sem",
            "student_phone": "+919876540001",
            "parent_phone": "+919876540002"
        })

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'STU13_EDIT_BAD'").fetchone()["id"]

        # Bad student phone
        res1 = self.client.post(f"/students/edit/{stu_id}", json={
            "usn": "STU13_EDIT_BAD",
            "name": "Test Student",
            "semester_class": "5th Sem",
            "student_phone": "invalid_phone",
            "parent_phone": "+919876540002"
        })
        self.assertEqual(res1.status_code, 400)
        self.assertIn("Invalid student phone format", res1.get_json()["error"])

        # Bad parent phone
        res2 = self.client.post(f"/students/edit/{stu_id}", json={
            "usn": "STU13_EDIT_BAD",
            "name": "Test Student",
            "semester_class": "5th Sem",
            "student_phone": "+919876540001",
            "parent_phone": "invalid_phone"
        })
        self.assertEqual(res2.status_code, 400)
        self.assertIn("Invalid parent phone format", res2.get_json()["error"])

    # ========================================================================
    # 5. UI MASKING OF BOTH CONTACT NUMBERS
    # ========================================================================

    def test_directory_renders_both_phones_masked(self):
        """Student directory UI displays both student and parent numbers in masked format."""
        self.client.post("/students/add", json={
            "usn": "STU13_MASK_TEST",
            "name": "Masking Verification Student",
            "semester_class": "7th Sem - AIML",
            "student_phone": "+919876541111",
            "parent_phone": "+919876542222"
        })

        res = self.client.get("/students")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)

        self.assertIn("STU13_MASK_TEST", html)
        self.assertIn("Masking Verification Student", html)
        # Check masked formats
        self.assertIn("***-***-1111", html)
        self.assertIn("***-***-2222", html)
        # Check that unmasked numbers are NOT displayed in plaintext table cells
        self.assertNotIn("<td>+919876541111</td>", html)
        self.assertNotIn("<td>+919876542222</td>", html)

    # ========================================================================
    # 6. JSON APIS (/api/students & /api/students/<id>)
    # ========================================================================

    def test_api_students_returns_both_masked_phones(self):
        """GET /api/students includes masked representations of both phones."""
        self.client.post("/students/add", json={
            "usn": "STU13_API_LIST",
            "name": "API Student",
            "semester_class": "4th Sem - ISE",
            "student_phone": "+15550003333",
            "parent_phone": "+15550004444"
        })

        res = self.client.get("/api/students")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])

        matched = next((s for s in data["students"] if s["usn"] == "STU13_API_LIST"), None)
        self.assertIsNotNone(matched)
        self.assertEqual(matched["masked_student_phone"], "***-***-3333")
        self.assertEqual(matched["masked_parent_phone"], "***-***-4444")

    def test_api_student_detail_returns_both_phones(self):
        """GET /api/students/<id> returns both phone fields for modal pre-population."""
        self.client.post("/students/add", json={
            "usn": "STU13_API_DET",
            "name": "Detail Student",
            "semester_class": "4th Sem - ECE",
            "student_phone": "+15551235555",
            "parent_phone": "+15551236666"
        })

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'STU13_API_DET'").fetchone()["id"]

        res = self.client.get(f"/api/students/{stu_id}")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        student = data["student"]
        self.assertEqual(student["student_phone"], "+15551235555")
        self.assertEqual(student["parent_phone"], "+15551236666")
        self.assertEqual(student["masked_student_phone"], "***-***-5555")
        self.assertEqual(student["masked_parent_phone"], "***-***-6666")

    # ========================================================================
    # 7. ACCESS CONTROL: UNTOUCHED & PROTECTED
    # ========================================================================

    def test_unauthenticated_requests_are_denied(self):
        """Unauthenticated requests to student routes are strictly redirected or return 401."""
        guest_client = app.test_client()

        res_ui = guest_client.get("/students", follow_redirects=False)
        self.assertEqual(res_ui.status_code, 302)
        self.assertIn("/login", res_ui.headers.get("Location", ""))

        res_api = guest_client.get("/api/students")
        self.assertEqual(res_api.status_code, 401)

    # ========================================================================
    # 8. BACKWARDS COMPATIBILITY (LEGACY SINGLE-PHONE PAYLOAD)
    # ========================================================================

    def test_legacy_single_phone_payload_supported(self):
        """If a legacy request sends only 'phone', both student_phone and parent_phone are populated."""
        res = self.client.post("/students/add", json={
            "usn": "STU13_LEGACY",
            "name": "Legacy Payload Student",
            "semester_class": "5th Sem - MECH",
            "phone": "+919876547777"
        })
        self.assertEqual(res.status_code, 201)

        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM students WHERE usn = 'STU13_LEGACY'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["student_phone"], "+919876547777")
            self.assertEqual(row["parent_phone"], "+919876547777")


if __name__ == "__main__":
    unittest.main()

