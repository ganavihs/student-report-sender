"""
tests/test_stage11_students.py
===============================
Comprehensive automated test suite for Stage 11:
Student Master Directory, Registration, Uniqueness, Phone Validation,
Search, Update, Delete, Phone Masking, and Faculty Access Control.
"""

import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import app, get_db_connection


class TestStudentManagement(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        # Set authenticated session by default
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"
            sess["faculty_name"] = "Dr. Demo Faculty"

        # Clean up any test student records
        with get_db_connection() as conn:
            conn.execute("DELETE FROM students WHERE usn LIKE 'TEST_STU_%'")
            conn.commit()

    def tearDown(self):
        with get_db_connection() as conn:
            conn.execute("DELETE FROM students WHERE usn LIKE 'TEST_STU_%'")
            conn.commit()

    # ========================================================================
    # 1. ACCESS CONTROL TESTS
    # ========================================================================

    def test_unauthenticated_access_redirects_to_login(self):
        """Unauthenticated requests to /students redirect to /login."""
        guest_client = app.test_client()
        res = guest_client.get("/students", follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn("/login", res.headers.get("Location", ""))

    def test_unauthenticated_api_returns_401(self):
        """Unauthenticated requests to student APIs return HTTP 401."""
        guest_client = app.test_client()
        res = guest_client.get("/api/students")
        self.assertEqual(res.status_code, 401)
        data = res.get_json()
        self.assertFalse(data["success"])

    # ========================================================================
    # 2. STUDENT REGISTRATION & VALIDATION TESTS
    # ========================================================================

    def test_add_student_success(self):
        """Authenticated faculty can add a student with valid USN and phone."""
        res = self.client.post("/students/add", data={
            "usn": "test_stu_001",
            "name": "Kavya Ramesh",
            "semester_class": "5th Sem - CSE 'A'",
            "phone": "+919876543210"
        }, follow_redirects=False)

        self.assertEqual(res.status_code, 302)
        self.assertIn("/students", res.headers.get("Location", ""))

        # Verify record in database (USN must be uppercase normalized)
        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM students WHERE usn = 'TEST_STU_001'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["name"], "Kavya Ramesh")
            self.assertEqual(row["semester_class"], "5th Sem - CSE 'A'")
            self.assertEqual(row["phone"], "+919876543210")

    def test_add_student_json_api_success(self):
        """JSON POST to /students/add returns 201 Created."""
        res = self.client.post("/students/add", json={
            "usn": "test_stu_json",
            "name": "API Student",
            "semester_class": "6th Sem - ISE",
            "phone": "+15550000099"
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertTrue(data["success"])

    def test_add_student_rejects_duplicate_usn(self):
        """Attempting to add an existing USN returns an error."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_DUP",
            "name": "First Student",
            "semester_class": "5th Sem",
            "phone": "+919876543210"
        })

        # Duplicate USN attempt (even in lowercase)
        res = self.client.post("/students/add", json={
            "usn": "test_stu_dup",
            "name": "Second Student",
            "semester_class": "5th Sem",
            "phone": "+919876543211"
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("already registered", res.get_json()["error"])

    def test_add_student_rejects_invalid_phone_formats(self):
        """Phone numbers missing '+' country code or containing invalid characters are rejected."""
        # Missing '+'
        res1 = self.client.post("/students/add", json={
            "usn": "TEST_STU_P1",
            "name": "Student Bad Phone",
            "semester_class": "5th Sem",
            "phone": "9876543210"
        })
        self.assertEqual(res1.status_code, 400)
        self.assertIn("Invalid parent phone format", res1.get_json()["error"])

        # Too short
        res2 = self.client.post("/students/add", json={
            "usn": "TEST_STU_P2",
            "name": "Student Short Phone",
            "semester_class": "5th Sem",
            "phone": "+1555"
        })
        self.assertEqual(res2.status_code, 400)

    # ========================================================================
    # 3. LISTING, SEARCH & PHONE MASKING TESTS
    # ========================================================================

    def test_students_listing_and_phone_masking(self):
        """Student listing displays registered students with masked parent phone numbers."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_MASK",
            "name": "Privacy Student",
            "semester_class": "5th Sem - AIML",
            "phone": "+919876543210"
        })

        res = self.client.get("/students")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)

        self.assertIn("TEST_STU_MASK", html)
        self.assertIn("Privacy Student", html)
        # Verify phone number is masked (last 4 digits visible)
        self.assertIn("***-***-3210", html)
        # Raw phone should NOT appear in unmasked plain text in the table cell
        self.assertNotIn("<td>+919876543210</td>", html)

    def test_students_search_filtering(self):
        """Search query filters students across USN, Name, and Semester/Class."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_ALPHA",
            "name": "Divya Krishnan",
            "semester_class": "3rd Sem - CSE",
            "phone": "+15550000001"
        })
        self.client.post("/students/add", json={
            "usn": "TEST_STU_BETA",
            "name": "Karthik Nair",
            "semester_class": "7th Sem - MECH",
            "phone": "+15550000002"
        })

        # Search by USN
        res_usn = self.client.get("/students?q=ALPHA")
        self.assertIn("Divya Krishnan", res_usn.get_data(as_text=True))
        self.assertNotIn("Karthik Nair", res_usn.get_data(as_text=True))

        # Search by Name
        res_name = self.client.get("/students?q=Karthik")
        self.assertIn("Karthik Nair", res_name.get_data(as_text=True))
        self.assertNotIn("Divya Krishnan", res_name.get_data(as_text=True))

        # Search by Class
        res_class = self.client.get("/students?q=MECH")
        self.assertIn("Karthik Nair", res_class.get_data(as_text=True))

    # ========================================================================
    # 4. EDIT & UPDATE TESTS
    # ========================================================================

    def test_edit_student_success(self):
        """Updating student name, semester, or phone persists changes."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_EDIT",
            "name": "Old Name",
            "semester_class": "4th Sem",
            "phone": "+15550000001"
        })

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'TEST_STU_EDIT'").fetchone()["id"]

        # Update details
        res_edit = self.client.post(f"/students/edit/{stu_id}", json={
            "usn": "TEST_STU_EDIT",
            "name": "New Updated Name",
            "semester_class": "5th Sem - CSE 'A'",
            "phone": "+15550000099"
        })
        self.assertEqual(res_edit.status_code, 200)

        # Verify update in database
        with get_db_connection() as conn:
            updated = conn.execute("SELECT * FROM students WHERE id = ?", (stu_id,)).fetchone()
            self.assertEqual(updated["name"], "New Updated Name")
            self.assertEqual(updated["semester_class"], "5th Sem - CSE 'A'")
            self.assertEqual(updated["phone"], "+15550000099")

    def test_edit_student_rejects_collision_with_other_student_usn(self):
        """Updating USN to an already existing student's USN is blocked."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_EXISTS",
            "name": "Existing Student",
            "semester_class": "5th Sem",
            "phone": "+15550000001"
        })
        self.client.post("/students/add", json={
            "usn": "TEST_STU_OTHER",
            "name": "Other Student",
            "semester_class": "5th Sem",
            "phone": "+15550000002"
        })

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'TEST_STU_OTHER'").fetchone()["id"]

        # Try to change TEST_STU_OTHER's USN to TEST_STU_EXISTS
        res = self.client.post(f"/students/edit/{stu_id}", json={
            "usn": "TEST_STU_EXISTS",
            "name": "Other Student",
            "semester_class": "5th Sem",
            "phone": "+15550000002"
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("already registered", res.get_json()["error"])

    # ========================================================================
    # 5. DELETE TESTS
    # ========================================================================

    def test_delete_student_success(self):
        """Deleting a student removes their record from the directory."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_DEL",
            "name": "Delete Me",
            "semester_class": "5th Sem",
            "phone": "+15550000001"
        })

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'TEST_STU_DEL'").fetchone()["id"]

        res = self.client.post(f"/students/delete/{stu_id}", json={})
        self.assertEqual(res.status_code, 200)

        # Verify removed from database
        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM students WHERE id = ?", (stu_id,)).fetchone()
            self.assertIsNone(row)

    # ========================================================================
    # 6. JSON API ENDPOINT TESTS
    # ========================================================================

    def test_api_students_list_and_detail(self):
        """GET /api/students and GET /api/students/<id> return correct JSON structures."""
        self.client.post("/students/add", json={
            "usn": "TEST_STU_API",
            "name": "API Tester",
            "semester_class": "5th Sem",
            "phone": "+15550000055"
        })

        # List endpoint
        res_list = self.client.get("/api/students")
        self.assertEqual(res_list.status_code, 200)
        data = res_list.get_json()
        self.assertTrue(data["success"])
        self.assertGreater(data["count"], 0)

        with get_db_connection() as conn:
            stu_id = conn.execute("SELECT id FROM students WHERE usn = 'TEST_STU_API'").fetchone()["id"]

        # Detail endpoint
        res_detail = self.client.get(f"/api/students/{stu_id}")
        self.assertEqual(res_detail.status_code, 200)
        detail = res_detail.get_json()
        self.assertEqual(detail["student"]["usn"], "TEST_STU_API")
        self.assertEqual(detail["student"]["masked_phone"], "***-***-0055")


if __name__ == "__main__":
    unittest.main()

