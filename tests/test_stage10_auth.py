"""
tests/test_stage10_auth.py
===========================
Comprehensive automated test suite for Stage 10:
Faculty Registration, Login, Password Hashing, Session Management, and Access Control.
"""

import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from werkzeug.security import check_password_hash
from app import app, get_db_connection


class TestFacultyAuthentication(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        # Clean up any test faculty records created during tests
        with get_db_connection() as conn:
            conn.execute("DELETE FROM faculty WHERE username LIKE 'test_%'")
            conn.commit()

    def tearDown(self):
        with get_db_connection() as conn:
            conn.execute("DELETE FROM faculty WHERE username LIKE 'test_%'")
            conn.commit()

    # ========================================================================
    # 1. REGISTRATION TESTS & PASSWORD HASHING
    # ========================================================================

    def test_registration_success_and_password_hashing(self):
        """Registering a new faculty stores details and securely hashed password."""
        res = self.client.post("/register", data={
            "username": "test_fac01",
            "name": "Dr. Test Professor",
            "email": "test_fac01@college.edu",
            "department": "Computer Science",
            "password": "SecurePassword123!",
            "confirm_password": "SecurePassword123!"
        }, follow_redirects=False)

        # Should redirect to /login upon successful registration
        self.assertEqual(res.status_code, 302)
        self.assertIn("/login", res.headers.get("Location", ""))

        # Verify database contents
        with get_db_connection() as conn:
            row = conn.execute("SELECT * FROM faculty WHERE username = 'test_fac01'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["name"], "Dr. Test Professor")
            self.assertEqual(row["email"], "test_fac01@college.edu")
            self.assertEqual(row["department"], "Computer Science")

            # CRITICAL SECURITY CHECK: Plain-text password is NEVER stored!
            self.assertNotEqual(row["password_hash"], "SecurePassword123!")
            self.assertTrue(check_password_hash(row["password_hash"], "SecurePassword123!"))
            self.assertFalse(check_password_hash(row["password_hash"], "WrongPassword"))

    def test_registration_json_api_success(self):
        """JSON registration API returns 201 Created on success."""
        res = self.client.post("/register", json={
            "username": "test_fac_api",
            "name": "API Faculty",
            "email": "test_api@college.edu",
            "department": "IT",
            "password": "mypassword123",
            "confirm_password": "mypassword123"
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertTrue(data["success"])

    def test_registration_rejects_duplicate_username(self):
        """Attempting to register with an existing username returns an error."""
        self.client.post("/register", json={
            "username": "test_dup_user",
            "name": "First User",
            "email": "first@college.edu",
            "password": "password123",
            "confirm_password": "password123"
        })

        # Second attempt with same username
        res2 = self.client.post("/register", json={
            "username": "test_dup_user",
            "name": "Second User",
            "email": "second@college.edu",
            "password": "password123",
            "confirm_password": "password123"
        })
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already registered", res2.get_json()["error"])

    def test_registration_rejects_duplicate_email(self):
        """Attempting to register with an existing email returns an error."""
        self.client.post("/register", json={
            "username": "test_email1",
            "name": "First User",
            "email": "shared@college.edu",
            "password": "password123",
            "confirm_password": "password123"
        })

        # Second attempt with same email
        res2 = self.client.post("/register", json={
            "username": "test_email2",
            "name": "Second User",
            "email": "shared@college.edu",
            "password": "password123",
            "confirm_password": "password123"
        })
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already registered", res2.get_json()["error"])

    def test_registration_rejects_password_mismatch(self):
        """Registration fails if password and confirm_password do not match."""
        res = self.client.post("/register", json={
            "username": "test_mismatch",
            "name": "Mismatch User",
            "email": "mismatch@college.edu",
            "password": "Password1",
            "confirm_password": "Password2"
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("Passwords do not match", res.get_json()["error"])

    def test_registration_rejects_short_password(self):
        """Passwords shorter than 6 characters are rejected."""
        res = self.client.post("/register", json={
            "username": "test_short",
            "name": "Short User",
            "email": "short@college.edu",
            "password": "123",
            "confirm_password": "123"
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("at least 6 characters", res.get_json()["error"])

    # ========================================================================
    # 2. LOGIN & AUTHENTICATION TESTS
    # ========================================================================

    def test_login_success_with_username_and_session_creation(self):
        """Logging in with valid username sets session cookies and redirects to index."""
        # First register
        self.client.post("/register", json={
            "username": "test_login_user",
            "name": "Login Faculty",
            "email": "login_user@college.edu",
            "password": "validpassword123",
            "confirm_password": "validpassword123"
        })

        # Then log in via form POST
        res = self.client.post("/login", data={
            "username": "test_login_user",
            "password": "validpassword123"
        }, follow_redirects=False)

        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers.get("Location", ""), "/")

        # Verify session
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["faculty_username"], "test_login_user")
            self.assertEqual(sess["faculty_name"], "Login Faculty")
            self.assertIsNotNone(sess["faculty_id"])

    def test_login_success_with_email(self):
        """Faculty can also log in using their college email address."""
        self.client.post("/register", json={
            "username": "test_email_login",
            "name": "Email Faculty",
            "email": "email_fac@college.edu",
            "password": "validpassword123",
            "confirm_password": "validpassword123"
        })

        res = self.client.post("/login", json={
            "username": "email_fac@college.edu",
            "password": "validpassword123"
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["faculty"]["username"], "test_email_login")

    def test_login_rejects_wrong_password(self):
        """Logging in with an incorrect password returns 401 and an error."""
        self.client.post("/register", json={
            "username": "test_wrong_pw",
            "name": "Wrong PW Faculty",
            "email": "wrongpw@college.edu",
            "password": "correct_password",
            "confirm_password": "correct_password"
        })

        res = self.client.post("/login", json={
            "username": "test_wrong_pw",
            "password": "incorrect_password"
        })
        self.assertEqual(res.status_code, 401)
        self.assertIn("Invalid Faculty ID/Email or password", res.get_json()["error"])

    def test_login_rejects_nonexistent_user(self):
        """Logging in with an unknown user returns the same generic error (preventing enumeration)."""
        res = self.client.post("/login", json={
            "username": "nonexistent_faculty_999",
            "password": "any_password"
        })
        self.assertEqual(res.status_code, 401)
        self.assertIn("Invalid Faculty ID/Email or password", res.get_json()["error"])

    # ========================================================================
    # 3. ACCESS CONTROL & ROUTE PROTECTION TESTS
    # ========================================================================

    def test_unauthenticated_browser_access_redirects_to_login(self):
        """Visiting protected pages without logging in redirects to /login."""
        client_guest = app.test_client()

        # GET / (dashboard)
        res_index = client_guest.get("/", follow_redirects=False)
        self.assertEqual(res_index.status_code, 302)
        self.assertIn("/login", res_index.headers.get("Location", ""))

        # GET /history
        res_history = client_guest.get("/history", follow_redirects=False)
        self.assertEqual(res_history.status_code, 302)
        self.assertIn("/login", res_history.headers.get("Location", ""))

    def test_unauthenticated_api_request_returns_401(self):
        """Calling API or upload endpoints without login returns HTTP 401 JSON."""
        client_guest = app.test_client()

        # POST /upload without session
        res_up = client_guest.post("/upload")
        self.assertEqual(res_up.status_code, 401)
        self.assertFalse(res_up.get_json()["success"])
        self.assertIn("Authentication required", res_up.get_json()["error"])

        # POST /api/retry without session
        res_retry = client_guest.post("/api/retry", json={"record_ids": [1]})
        self.assertEqual(res_retry.status_code, 401)

        # POST /api/send/preview without session
        res_prev = client_guest.post("/api/send/preview", json={"batch_id": "b1"})
        self.assertEqual(res_prev.status_code, 401)

    def test_authenticated_access_to_dashboard(self):
        """Logged-in faculty can freely access dashboard and history."""
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"
            sess["faculty_name"] = "Dr. Demo Faculty"

        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn("Student Report Sender", html)
        self.assertIn("Dr. Demo Faculty", html)
        self.assertIn("Logout", html)

    def test_logout_clears_session_and_redirects(self):
        """Visiting /logout clears session variables and redirects to /login."""
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"

        res = self.client.get("/logout", follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn("/login", res.headers.get("Location", ""))

        # Verify session is empty
        with self.client.session_transaction() as sess:
            self.assertNotIn("faculty_id", sess)


if __name__ == "__main__":
    unittest.main()

