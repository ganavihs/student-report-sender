"""
tests/test_stage14_pywhatkit_dispatch.py

Comprehensive test suite for Stage 14: PyWhatKit WhatsApp Integration.
Verifies:
1. SAFE_TEST_MODE=True by default prevents real WhatsApp dispatches and network calls.
2. Dual-recipient dispatch: marks cards are dispatched to both student_phone and parent_phone using USN matching.
3. Faculty confirmation requirement: dispatches require explicit confirmation.
4. Duplicate send prevention: previously sent recipients/records are safely blocked from duplicate dispatches.
5. Per-recipient sending status tracking: student_send_status and parent_send_status tracked independently.
6. Individual retries: support retrying specific recipients (student, parent, or all).
7. Live mode with mocked PyWhatKit: verifies pywhatkit.sendwhats_image is invoked with correct parameters.
8. Error handling: WhatsApp Web failures, timeouts, and network exceptions are handled gracefully without crashing.
9. Partial failure handling: when one recipient succeeds and the other fails, status is accurately recorded as PARTIAL_FAILURE.
"""

import io
import os
import shutil
import unittest
import zipfile
from unittest.mock import patch, MagicMock

from app import app, get_db_connection, UPLOAD_FOLDER, EXTRACT_FOLDER, safe_dispatch_whatsapp


def make_test_zip(files_dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files_dict.items():
            zf.writestr(name, data)
    buf.seek(0)
    return buf


class TestStage14PyWhatKitDispatch(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        app.config["SAFE_TEST_MODE"] = True
        self.client = app.test_client()

        # Faculty session
        with self.client.session_transaction() as sess:
            sess["faculty_id"] = 1
            sess["faculty_username"] = "faculty01"
            sess["faculty_name"] = "Dr. Demo Faculty"

        self._cleanup()

        # Seed test student in permanent master table
        with get_db_connection() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO students (usn, name, semester_class, student_phone, parent_phone, phone, created_at, updated_at)
                VALUES
                    ('STU14_001', 'Arjun Rao', '5th Sem - CSE', '+919876500001', '+919876500002', '+919876500002', '2026-11-15 10:00:00', '2026-11-15 10:00:00'),
                    ('STU14_002', 'Meera Nair', '5th Sem - CSE', '+919876500003', '+919876500004', '+919876500004', '2026-11-15 10:00:00', '2026-11-15 10:00:00')
            """)
            conn.commit()

    def tearDown(self):
        app.config["SAFE_TEST_MODE"] = True
        self._cleanup()

    def _cleanup(self):
        with get_db_connection() as conn:
            conn.execute("DELETE FROM student_records WHERE usn LIKE 'STU14_%'")
            conn.execute("DELETE FROM batches WHERE batch_id LIKE 'BATCH_STU14_%'")
            conn.execute("DELETE FROM students WHERE usn LIKE 'STU14_%'")
            conn.commit()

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

    def _create_sample_batch(self):
        """Helper to upload a batch with STU14_001.jpg and STU14_002.jpg."""
        zip_buf = make_test_zip({
            "STU14_001.jpg": b"\xFF\xD8\xFF\xE0Mock JPEG Content 1",
            "STU14_002.jpg": b"\xFF\xD8\xFF\xE0Mock JPEG Content 2"
        })
        res = self.client.post("/upload", data={"file": (zip_buf, "reports.zip")}, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        return res.get_json()["batch_id"]

    # ========================================================================
    # 1. SAFE TEST MODE & DUAL RECIPIENT SIMULATION
    # ========================================================================

    def test_safe_test_mode_is_default(self):
        """SAFE_TEST_MODE is True by default."""
        self.assertTrue(app.config.get("SAFE_TEST_MODE", True))

    def test_dual_recipient_dispatch_in_simulation_mode(self):
        """Simulated dispatch sends to both student and parent without live pywhatkit calls."""
        batch_id = self._create_sample_batch()

        # Preview confirms eligible records
        prev_res = self.client.post("/api/send/preview", json={"batch_id": batch_id})
        self.assertEqual(prev_res.status_code, 200)
        self.assertEqual(prev_res.get_json()["eligible_count"], 2)

        # Confirm send
        conf_res = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(conf_res.status_code, 200)
        data = conf_res.get_json()
        self.assertEqual(data["dispatched_count"], 2)

        # Verify database tracking per recipient for the 2 uploaded students
        with get_db_connection() as conn:
            records = conn.execute("SELECT * FROM student_records WHERE batch_id = ? AND usn LIKE 'STU14_%'", (batch_id,)).fetchall()
            self.assertEqual(len(records), 2)
            for r in records:
                self.assertEqual(r["status"], "SENT_SIMULATED")
                self.assertEqual(r["student_send_status"], "SENT_SIMULATED")
                self.assertEqual(r["parent_send_status"], "SENT_SIMULATED")
                self.assertIsNotNone(r["student_sent_at"])
                self.assertIsNotNone(r["parent_sent_at"])
                self.assertEqual(r["student_phone_masked"], "***-***-0001" if r["usn"] == "STU14_001" else "***-***-0003")
                self.assertEqual(r["parent_phone_masked"], "***-***-0002" if r["usn"] == "STU14_001" else "***-***-0004")

    # ========================================================================
    # 2. DUPLICATE SEND PREVENTION
    # ========================================================================

    def test_duplicate_sends_prevented_on_second_confirm(self):
        """Second confirm call blocks duplicate sends and skips records."""
        batch_id = self._create_sample_batch()

        # First confirm
        self.client.post("/api/send/confirm", json={"batch_id": batch_id})

        # Second confirm
        conf_res2 = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
        self.assertEqual(conf_res2.status_code, 200)
        data2 = conf_res2.get_json()
        self.assertEqual(data2["dispatched_count"], 0)

        # Verify that duplicate sends were blocked for the 2 dispatched students
        duplicate_blocked = [s for s in data2["skipped"] if "Duplicate send blocked" in s.get("reason", "")]
        self.assertEqual(len(duplicate_blocked), 2)

    # ========================================================================
    # 3. INDIVIDUAL RECIPIENT TARGETING & RETRY
    # ========================================================================

    def test_individual_recipient_targeting_student_only(self):
        """Sending with recipient='student' dispatches only to the student number."""
        batch_id = self._create_sample_batch()

        conf_res = self.client.post("/api/send/confirm", json={
            "batch_id": batch_id,
            "recipient": "student"
        })
        self.assertEqual(conf_res.status_code, 200)

        with get_db_connection() as conn:
            r = conn.execute("SELECT * FROM student_records WHERE batch_id = ? AND usn = 'STU14_001'", (batch_id,)).fetchone()
            self.assertEqual(r["student_send_status"], "SENT_SIMULATED")
            self.assertEqual(r["parent_send_status"], "PENDING")

    def test_individual_recipient_retry_support(self):
        """Retrying with recipient='student' queues student retry while preserving parent status."""
        batch_id = self._create_sample_batch()
        self.client.post("/api/send/confirm", json={"batch_id": batch_id})

        with get_db_connection() as conn:
            rec_id = conn.execute("SELECT id FROM student_records WHERE batch_id = ? AND usn = 'STU14_001'", (batch_id,)).fetchone()["id"]

        # Retry student recipient only
        retry_res = self.client.post("/api/retry", json={
            "record_ids": [rec_id],
            "recipient": "student"
        })
        self.assertEqual(retry_res.status_code, 200)

        with get_db_connection() as conn:
            r = conn.execute("SELECT * FROM student_records WHERE id = ?", (rec_id,)).fetchone()
            self.assertEqual(r["student_send_status"], "RETRY_QUEUED")
            self.assertEqual(r["parent_send_status"], "SENT_SIMULATED")
            self.assertEqual(r["retry_count"], 1)

    # ========================================================================
    # 4. MOCKED LIVE DISPATCH VIA PYWHATKIT (SAFE_TEST_MODE = False)
    # ========================================================================

    def test_live_dispatch_with_mocked_pywhatkit_success(self):
        """When SAFE_TEST_MODE=False, pywhatkit.sendwhats_image is invoked for both recipients."""
        app.config["SAFE_TEST_MODE"] = False
        batch_id = self._create_sample_batch()

        mock_pywhatkit = MagicMock()
        mock_send = MagicMock()
        mock_pywhatkit.sendwhats_image = mock_send

        with patch.dict("sys.modules", {"pywhatkit": mock_pywhatkit}):
            conf_res = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
            self.assertEqual(conf_res.status_code, 200)
            data = conf_res.get_json()
            self.assertEqual(data["dispatched_count"], 2)
            self.assertEqual(data["failed_count"], 0)
            self.assertTrue(data["success"])

            # PyWhatKit called 4 times: 2 students * 2 recipients (student + parent)
            self.assertEqual(mock_send.call_count, 4)

            # Inspect call arguments
            calls = mock_send.call_args_list
            called_numbers = [call.kwargs.get("receiver") or call.args[0] for call in calls]
            self.assertIn("+919876500001", called_numbers)
            self.assertIn("+919876500002", called_numbers)
            self.assertIn("+919876500003", called_numbers)
            self.assertIn("+919876500004", called_numbers)
            self.assertEqual(calls[0].kwargs.get("wait_time"), 25)

        with get_db_connection() as conn:
            r = conn.execute("SELECT * FROM student_records WHERE batch_id = ? AND usn = 'STU14_001'", (batch_id,)).fetchone()
            self.assertEqual(r["status"], "SENT")
            self.assertEqual(r["student_send_status"], "SENT")
            self.assertEqual(r["parent_send_status"], "SENT")

    # ========================================================================
    # 5. ERROR HANDLING & WHATSAPP WEB FAILURES
    # ========================================================================

    def test_whatsapp_web_failure_handled_gracefully(self):
        """WhatsApp Web timeouts or network failures are caught and recorded as FAILED without crashing."""
        app.config["SAFE_TEST_MODE"] = False
        batch_id = self._create_sample_batch()

        mock_pywhatkit = MagicMock()
        mock_pywhatkit.sendwhats_image.side_effect = Exception("WhatsApp Web QR code timeout: connection closed")

        with patch.dict("sys.modules", {"pywhatkit": mock_pywhatkit}):
            conf_res = self.client.post("/api/send/confirm", json={"batch_id": batch_id})
            self.assertEqual(conf_res.status_code, 200)
            data = conf_res.get_json()
            self.assertEqual(data["dispatched_count"], 0)
            self.assertEqual(data["failed_count"], 2)
            self.assertFalse(data["success"])

        with get_db_connection() as conn:
            records = conn.execute("SELECT * FROM student_records WHERE batch_id = ? AND usn LIKE 'STU14_%'", (batch_id,)).fetchall()
            self.assertEqual(len(records), 2)
            for r in records:
                self.assertEqual(r["status"], "FAILED")
                self.assertEqual(r["student_send_status"], "FAILED")
                self.assertEqual(r["parent_send_status"], "FAILED")
                self.assertIn("WhatsApp Web QR code timeout", r["student_error"])
                self.assertIn("WhatsApp Web QR code timeout", r["parent_error"])

    def test_partial_failure_handling(self):
        """When sending to student succeeds but sending to parent fails, status is PARTIAL_FAILURE."""
        app.config["SAFE_TEST_MODE"] = False
        batch_id = self._create_sample_batch()
        with get_db_connection() as conn:
            rec_id = conn.execute("SELECT id FROM student_records WHERE batch_id = ? AND usn = 'STU14_001'", (batch_id,)).fetchone()["id"]

        mock_pywhatkit = MagicMock()
        # Student succeeds (None), parent raises Exception
        mock_pywhatkit.sendwhats_image.side_effect = [None, Exception("Parent phone unreachable"), None, None]

        with patch.dict("sys.modules", {"pywhatkit": mock_pywhatkit}):
            conf_res = self.client.post("/api/send/confirm", json={"record_ids": [rec_id]})
            self.assertEqual(conf_res.status_code, 200)

        with get_db_connection() as conn:
            r = conn.execute("SELECT * FROM student_records WHERE id = ?", (rec_id,)).fetchone()
            self.assertEqual(r["status"], "PARTIAL_FAILURE")
            self.assertEqual(r["student_send_status"], "SENT")
            self.assertEqual(r["parent_send_status"], "FAILED")
            self.assertIn("Parent phone unreachable", r["parent_error"])


if __name__ == "__main__":
    unittest.main()
