import os
import sys
import re
import uuid
import shutil
import sqlite3
import zipfile
from functools import wraps
from datetime import datetime
import pandas as pd
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# Initialize the Flask application
app = Flask(__name__)

# ============================================================================
# CONFIGURATION
# ============================================================================

# Secret key required for signing session cookies securely
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "student-report-sender-secret-key-2026")

# Limit incoming request payload to 50 MB to prevent Denial of Service (DoS)
# via massive file uploads that could consume all server RAM.
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

def _get_initial_safe_mode() -> bool:
    """
    Evaluates SAFE_TEST_MODE configuration from environment variables.
    Defaults to True (safe simulation mode active).
    Live WhatsApp sending is only enabled if explicitly requested via:
      - ENABLE_LIVE_WHATSAPP='true' / '1' / 'yes'
      - SAFE_TEST_MODE='false' / '0' / 'no'
    Automatically enforces safe mode when running automated unittest test suites.
    """
    if any("unittest" in str(arg).lower() or "discover" in str(arg).lower() for arg in sys.argv):
        return True

    live_flag = os.environ.get("ENABLE_LIVE_WHATSAPP", "").strip().lower()
    safe_env = os.environ.get("SAFE_TEST_MODE", "").strip().lower()

    if live_flag in ("1", "true", "yes") or safe_env in ("0", "false", "no"):
        return False

    return True


# Default safety switch: Enforces simulated mode (SAFE_TEST_MODE=True) by default.
# Live sending is ONLY allowed when explicitly enabled via environment variable.
app.config["SAFE_TEST_MODE"] = _get_initial_safe_mode()

# Define base paths using absolute paths so the app works reliably regardless
# of the current working directory from which Python was launched.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
EXTRACT_FOLDER = os.path.join(BASE_DIR, "extracted_reports")
DATABASE_PATH = os.path.join(BASE_DIR, "reports.db")
app.config["DATABASE_PATH"] = DATABASE_PATH

# Ensure required storage folders exist at startup to prevent FileNotFoundError
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(EXTRACT_FOLDER, exist_ok=True)

# Security constraints for ZIP archives
ALLOWED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}
ALLOWED_INNER_EXTENSIONS = {".csv"} | ALLOWED_IMAGE_EXTENSIONS
MAX_ZIP_ENTRIES = 200                         # Prevents inode exhaustion / huge loop attacks
MAX_UNCOMPRESSED_SIZE = 50 * 1024 * 1024     # 50 MB limit to defend against ZIP bombs


# ============================================================================
# DATABASE SETUP & MANAGEMENT (SQLITE)
# ============================================================================

def get_db_connection():
    """
    Returns an open SQLite database connection with row_factory enabled.
    WHY: row_factory allows accessing columns both by index and by column name.
    """
    db_path = app.config.get("DATABASE_PATH", DATABASE_PATH)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Initializes database tables if they do not already exist.
    WHY: Automatically creates schema on app startup without requiring manual SQL commands.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()

        # 1. Batches table: Records each upload session and summary metrics
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS batches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                csv_path TEXT,
                total_count INTEGER DEFAULT 0,
                matched_count INTEGER DEFAULT 0,
                missing_count INTEGER DEFAULT 0,
                ambiguous_count INTEGER DEFAULT 0,
                invalid_count INTEGER DEFAULT 0
            )
        """)

        # 2. Student records table: Stores per-record USN and processing status.
        # PRIVACY REQUIREMENT: Raw phone numbers and report image binary contents
        # are NEVER stored. Only masked phone numbers (***-***-1234) and relative file names.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS student_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT NOT NULL,
                usn TEXT NOT NULL,
                masked_phone TEXT,
                report_file TEXT,
                status TEXT NOT NULL,
                details TEXT,
                retry_count INTEGER DEFAULT 0,
                last_retry_at TEXT,
                FOREIGN KEY (batch_id) REFERENCES batches (batch_id) ON DELETE CASCADE
            )
        """)

        # Migration check: Ensure retry_count and last_retry_at exist if table already existed
        cursor.execute("PRAGMA table_info(student_records)")
        existing_cols = {row["name"] for row in cursor.fetchall()}
        if "retry_count" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN retry_count INTEGER DEFAULT 0")
        if "last_retry_at" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN last_retry_at TEXT")
        if "sent_at" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN sent_at TEXT")
        # Stage 14: Per-recipient dispatch status and masked numbers
        if "student_phone_masked" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN student_phone_masked TEXT DEFAULT ''")
        if "parent_phone_masked" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN parent_phone_masked TEXT DEFAULT ''")
        if "student_send_status" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN student_send_status TEXT DEFAULT 'PENDING'")
        if "parent_send_status" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN parent_send_status TEXT DEFAULT 'PENDING'")
        if "student_sent_at" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN student_sent_at TEXT")
        if "parent_sent_at" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN parent_sent_at TEXT")
        if "student_error" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN student_error TEXT")
        if "parent_error" not in existing_cols:
            cursor.execute("ALTER TABLE student_records ADD COLUMN parent_error TEXT")

        # 3. Faculty table: Stores registered faculty credentials and department info.
        # SECURITY REQUIREMENT: Passwords are encrypted using Werkzeug generate_password_hash.
        # Plain-text passwords are NEVER stored in the database.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS faculty (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                department TEXT,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        # Auto-seed a default faculty member if table is empty (for immediate testing and evaluation)
        cursor.execute("SELECT COUNT(*) AS count FROM faculty")
        row = cursor.fetchone()
        if row and row["count"] == 0:
            demo_hash = generate_password_hash("password123")
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cursor.execute("""
                INSERT INTO faculty (username, name, email, department, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, ("faculty01", "Dr. Demo Faculty", "faculty01@college.edu", "Computer Science", demo_hash, now_str))

        # 4. Students Master table: Stores permanent student directory (Name, USN, Class/Sem, Student WhatsApp, Parent WhatsApp)
        # Enables registering student contacts once and reusing them across all CIEs.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usn TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                semester_class TEXT NOT NULL,
                student_phone TEXT DEFAULT '',
                parent_phone TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        # Migration check: Ensure student_phone, parent_phone, and phone exist if table already existed
        cursor.execute("PRAGMA table_info(students)")
        student_cols = {row["name"] for row in cursor.fetchall()}
        if "student_phone" not in student_cols:
            cursor.execute("ALTER TABLE students ADD COLUMN student_phone TEXT DEFAULT ''")
            if "phone" in student_cols:
                cursor.execute("UPDATE students SET student_phone = phone WHERE student_phone IS NULL OR student_phone = ''")
        if "parent_phone" not in student_cols:
            cursor.execute("ALTER TABLE students ADD COLUMN parent_phone TEXT DEFAULT ''")
            if "phone" in student_cols:
                cursor.execute("UPDATE students SET parent_phone = phone WHERE parent_phone IS NULL OR parent_phone = ''")
        if "phone" not in student_cols:
            cursor.execute("ALTER TABLE students ADD COLUMN phone TEXT DEFAULT ''")
            if "parent_phone" in student_cols:
                cursor.execute("UPDATE students SET phone = parent_phone WHERE phone IS NULL OR phone = ''")

        # Auto-seed initial demo students if table is empty (matches sample_reports.zip USNs)
        cursor.execute("SELECT COUNT(*) AS count FROM students")
        row = cursor.fetchone()
        if row and row["count"] == 0:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            demo_students = [
                ("TEST001", "Aarav Sharma", "5th Sem - CSE 'A'", "+15550000001", "+15550000011", "+15550000011", now_str, now_str),
                ("TEST002", "Ananya Rao", "5th Sem - CSE 'A'", "+15550000002", "+15550000022", "+15550000022", now_str, now_str),
                ("TEST003", "Rohan Verma", "5th Sem - CSE 'B'", "+15550000003", "+15550000033", "+15550000033", now_str, now_str),
            ]
            cursor.executemany("""
                INSERT INTO students (usn, name, semester_class, student_phone, parent_phone, phone, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, demo_students)

        conn.commit()


def save_batch_history(batch_id: str, csv_path: str, summary: dict, students: list):
    """
    Persists batch summary and per-student processing results to SQLite.
    WHY: Uses parameterized queries (? placeholders) to guarantee immunity against SQL injection.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db_connection() as conn:
        cursor = conn.cursor()

        # Insert batch summary
        cursor.execute(
            """
            INSERT INTO batches (
                batch_id, timestamp, csv_path, total_count,
                matched_count, missing_count, ambiguous_count, invalid_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id,
                now_str,
                csv_path or "N/A",
                summary.get("total", 0),
                summary.get("matched", 0),
                summary.get("missing", 0),
                summary.get("ambiguous", 0),
                summary.get("invalid", 0)
            )
        )

        # Insert per-student records (strictly masked phone numbers, NO raw phone, NO binary images)
        records_to_insert = [
            (
                batch_id,
                s.get("usn", "UNKNOWN"),
                s.get("masked_phone", "N/A"),
                s.get("report_file"),
                s.get("status", "UNKNOWN"),
                s.get("details", ""),
                s.get("student_phone_masked") or s.get("masked_student_phone") or "N/A",
                s.get("parent_phone_masked") or s.get("masked_parent_phone") or s.get("masked_phone") or "N/A",
                "PENDING",
                "PENDING"
            )
            for s in students
        ]

        cursor.executemany(
            """
            INSERT INTO student_records (
                batch_id, usn, masked_phone, report_file, status, details,
                student_phone_masked, parent_phone_masked, student_send_status, parent_send_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            records_to_insert
        )
        conn.commit()


# Initialize database automatically on startup
init_db()


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def cleanup_paths(*paths):
    """
    Safely removes files and directories without raising exceptions.
    WHY: Prevents disk clutter from failed or corrupted uploads while ensuring
    any file locking on Windows does not crash the server.
    """
    for p in paths:
        if not p:
            continue
        try:
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
            elif os.path.isfile(p):
                os.remove(p)
        except OSError:
            pass


def mask_phone(phone_str: str) -> str:
    """
    Masks a phone number to protect privacy, leaving only the last 4 digits visible.
    Example: '+15550000001' -> '***-***-0001'
    WHY: Protects student/parent PII (Personally Identifiable Information) in logs,
    console output, and web UI.
    """
    raw = str(phone_str).strip()
    digits = re.sub(r"\D", "", raw)
    if len(digits) >= 4:
        return f"***-***-{digits[-4:]}"
    return "****"


def is_valid_phone(phone_str: str) -> bool:
    """
    Validates phone format against the international E.164 standard.
    Must start with '+' followed by country code (1-9) and 10 to 15 digits total.
    WHY: pywhatkit and WhatsApp APIs require standard international phone numbers
    with country code to deliver messages successfully.
    """
    if not phone_str:
        return False
    cleaned = re.sub(r"[\s\-()]", "", str(phone_str).strip())
    # Regex: '+' followed by non-zero digit, then 9 to 14 more digits (10-15 total digits)
    return bool(re.match(r"^\+[1-9]\d{9,14}$", cleaned))


def is_safe_path(base_dir: str, target_path: str) -> bool:
    """
    Validates that target_path resolves strictly inside base_dir.
    Protects against Zip Slip vulnerabilities on both Windows and POSIX systems.

    WHY: Malicious archives can contain relative paths ('../', '..\\'),
    Windows drive paths ('C:\\'), UNC network shares ('\\\\server\\share'),
    NTFS Alternate Data Streams ('file.jpg:stream'), null bytes ('\\0'),
    or reserved Windows devices (CON, PRN).
    """
    if not target_path or not str(target_path).strip():
        return False

    cleaned = str(target_path).strip()

    # Reject null bytes (used in path truncation exploits)
    if "\0" in cleaned:
        return False

    # Reject absolute paths, UNC network shares (\\ or //), or Windows drive prefixes (C:)
    if os.path.isabs(cleaned) or cleaned.startswith(("\\\\", "//")):
        return False
    if re.match(r"^[a-zA-Z]:", cleaned):
        return False

    # Reject Windows Alternate Data Streams (e.g. 'file.jpg:stream')
    if ":" in cleaned:
        return False

    # Reject any path containing '..' directory traversal segments
    parts = re.split(r"[\\/]", cleaned)
    if any(p == ".." for p in parts):
        return False

    # Reject Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
    reserved_names = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10))
    }
    for part in parts:
        base_part = part.split(".")[0].upper()
        if base_part in reserved_names:
            return False

    abs_base = os.path.abspath(base_dir)
    # Normalize path separators to match host operating system
    normalized_target = cleaned.replace("/", os.sep).replace("\\", os.sep)
    abs_target = os.path.abspath(os.path.join(base_dir, normalized_target))

    # Path must reside strictly inside base_dir
    return abs_target.startswith(abs_base + os.sep) or abs_target == abs_base


def read_csv_with_fallback(full_csv_path: str) -> pd.DataFrame:
    """
    Reads CSV file handling UTF-8 (with or without BOM) and common legacy encodings.

    WHY:
    - College staff export CSV files from Excel, Google Sheets, or LibreOffice.
    - Excel on Windows frequently adds a UTF-8 BOM or uses Windows-1252 (cp1252).
    - We try utf-8-sig first, then cp1252 fallback, raising a clear error if neither works.
    - dtype=str prevents pandas from dropping leading zeros in USNs or altering phone numbers.
    """
    encodings_to_try = ["utf-8-sig", "cp1252"]
    df = None

    for enc in encodings_to_try:
        try:
            df = pd.read_csv(
                full_csv_path,
                dtype=str,
                encoding=enc,
                keep_default_na=False,
                skipinitialspace=True
            )
            break
        except UnicodeDecodeError:
            continue
        except pd.errors.EmptyDataError:
            raise ValueError("The uploaded 'ff.csv' file is completely empty.")
        except pd.errors.ParserError as pe:
            raise ValueError(f"Malformed CSV content in 'ff.csv': {str(pe)}")

    if df is None:
        raise ValueError(
            "Unable to decode 'ff.csv' due to an unsupported text encoding. "
            "Please ensure the CSV file is saved in UTF-8 format."
        )

    if df.empty:
        raise ValueError("The uploaded 'ff.csv' contains no data rows.")

    return df


def validate_and_match_reports(target_extract_dir: str, csv_relative_path: str):
    """
    Reads ff.csv, normalizes headers, validates student records, and matches each USN
    to its corresponding report image.

    Key capabilities:
    1. Case-insensitive header normalization (USN, usn, Phone, PHONE).
    2. Rejection of duplicate or ambiguous columns (e.g. both 'USN' and 'usn').
    3. Blank row handling: ignores rows where BOTH USN and Phone are blank,
       while continuing to validate rows where only one field is missing.
    4. Ambiguous image detection: flags students with multiple report images
       sharing the same stem across directories as AMBIGUOUS_IMAGE.
    """
    full_csv_path = os.path.join(target_extract_dir, csv_relative_path)

    # 1. Read CSV using resilient encoding fallback (UTF-8 BOM / UTF-8 / cp1252)
    df = read_csv_with_fallback(full_csv_path)

    # 2. Inspect and normalize column headers
    raw_columns = [str(col).strip() for col in df.columns]

    if any(not c for c in raw_columns):
        raise ValueError("CSV contains one or more empty header column names.")

    # Find columns matching 'usn' and 'phone' (case-insensitive)
    usn_matches = [c for c in raw_columns if c.lower() == "usn"]
    phone_matches = [c for c in raw_columns if c.lower() == "phone"]

    # Reject missing or duplicate required columns
    if len(usn_matches) == 0:
        raise ValueError(
            f"CSV is missing required 'USN' column (case-insensitive). Found columns: {raw_columns}"
        )
    if len(usn_matches) > 1:
        raise ValueError(
            f"Ambiguous or duplicate USN column detected: {usn_matches}. Only one USN column is permitted."
        )

    if len(phone_matches) == 0:
        raise ValueError(
            f"CSV is missing required 'Phone' column (case-insensitive). Found columns: {raw_columns}"
        )
    if len(phone_matches) > 1:
        raise ValueError(
            f"Ambiguous or duplicate Phone column detected: {phone_matches}. Only one Phone column is permitted."
        )

    # Rename recognized columns to standard internal names 'USN' and 'Phone'
    col_rename = {
        usn_matches[0]: "USN",
        phone_matches[0]: "Phone"
    }
    df = df.rename(columns=col_rename)

    # 3. Build image candidate lookup dictionary
    # Maps lowercase stem (e.g. 'test001') -> list of matching relative file paths
    # WHY: Allows detecting duplicate/conflicting images across subfolders
    image_candidates = {}
    for root, _, files in os.walk(target_extract_dir):
        for f in files:
            # Skip hidden files
            if f.startswith("."):
                continue
            stem, ext = os.path.splitext(f)
            if ext.lower() in ALLOWED_IMAGE_EXTENSIONS:
                rel_path = os.path.relpath(os.path.join(root, f), target_extract_dir)
                norm_stem = stem.strip().lower()
                if norm_stem not in image_candidates:
                    image_candidates[norm_stem] = []
                image_candidates[norm_stem].append(rel_path)

    # 4. Row-by-row validation & matching
    seen_usns = set()
    summary = {
        "total": 0,
        "matched": 0,
        "missing": 0,
        "ambiguous": 0,
        "invalid": 0
    }
    students = []

    for index, row in df.iterrows():
        raw_usn = str(row.get("USN", "")).strip()
        raw_phone = str(row.get("Phone", "")).strip()

        # Rule: Ignore rows where BOTH USN and Phone are blank or whitespace-only
        # (common with trailing rows produced by Excel exports)
        if not raw_usn and not raw_phone:
            continue

        masked = mask_phone(raw_phone)
        report_file = None

        # Check A: Missing/Empty USN (when Phone is present)
        if not raw_usn:
            status = "INVALID_USN"
            details = "USN is empty or blank."
            summary["invalid"] += 1

        # Check B: Duplicate USN in same CSV
        elif raw_usn.lower() in seen_usns:
            status = "DUPLICATE_USN"
            details = f"Duplicate USN '{raw_usn}' found in CSV."
            summary["invalid"] += 1

        else:
            seen_usns.add(raw_usn.lower())

            # Check C: Invalid Phone Number format
            if not is_valid_phone(raw_phone):
                status = "INVALID_PHONE"
                details = "Invalid phone format. Must begin with '+' and country code, followed by 10-15 digits."
                summary["invalid"] += 1

            else:
                # Check D: Image matching & ambiguous duplicate detection
                usn_key = raw_usn.lower()
                candidates = image_candidates.get(usn_key, [])

                if len(candidates) == 1:
                    status = "MATCHED"
                    report_file = candidates[0]
                    details = "Report image matched successfully."
                    summary["matched"] += 1
                elif len(candidates) > 1:
                    status = "AMBIGUOUS_IMAGE"
                    report_file = None
                    file_list = ", ".join(f"'{p}'" for p in sorted(candidates))
                    details = f"Multiple conflicting report images found: {file_list}. Please remove duplicates."
                    summary["ambiguous"] += 1
                else:
                    status = "MISSING_REPORT"
                    details = f"No image named '{raw_usn}.jpg / .jpeg / .png' found in archive."
                    summary["missing"] += 1

        summary["total"] += 1
        students.append({
            "usn": raw_usn if raw_usn else f"ROW_{index + 1}",
            "masked_phone": masked,
            "student_phone_masked": masked,
            "parent_phone_masked": masked,
            "report_file": report_file,
            "status": status,
            "details": details
        })

    if summary["total"] == 0:
        raise ValueError("The uploaded 'ff.csv' contains no student data rows after skipping blank lines.")

    return summary, students


def match_reports_from_database(target_extract_dir: str):
    """
    Stage 12: Direct Database-Based Student Matching.
    Matches marks card image filenames directly against the permanent SQLite
    'students' master directory without requiring a CSV file for every upload.

    Workflow:
    1. Discovers marks card images across root and subfolders (.jpg, .jpeg, .png).
    2. Extracts USN stem from each image filename (e.g. 'TEST001.jpg' -> 'TEST001').
    3. Detects duplicate/conflicting images across folders (AMBIGUOUS_IMAGE).
    4. Queries permanent 'students' directory to retrieve registered parent phone numbers.
    5. Categorizes records into:
       - MATCHED: Image uploaded & student registered in directory.
       - MISSING_REPORT: Student is registered in directory, but no marks card found in ZIP.
       - UNREGISTERED_STUDENT: Marks card uploaded, but USN is not in student directory.
       - AMBIGUOUS_IMAGE: Multiple conflicting report images found for same USN stem.
    """
    # 1. Discover all image files and group by USN stem
    image_candidates = {}

    for root, _, files in os.walk(target_extract_dir):
        for f in files:
            if f.startswith("."):
                continue
            stem, ext = os.path.splitext(f)
            if ext.lower() in ALLOWED_IMAGE_EXTENSIONS:
                rel_path = os.path.relpath(os.path.join(root, f), target_extract_dir)
                norm_usn = stem.strip().upper()
                if not norm_usn:
                    continue
                if norm_usn not in image_candidates:
                    image_candidates[norm_usn] = []
                image_candidates[norm_usn].append(rel_path)

    if not image_candidates:
        raise ValueError("ZIP archive contains no valid student report images (.jpg, .jpeg, .png).")

    # 2. Fetch all registered students from permanent students master table
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM students ORDER BY usn ASC")
        registered_rows = [dict(r) for r in cursor.fetchall()]

    registered_students = {s["usn"].strip().upper(): s for s in registered_rows}

    summary = {
        "total": 0,
        "matched": 0,
        "missing": 0,
        "ambiguous": 0,
        "invalid": 0
    }
    students_output = []
    processed_usns = set()

    # 3. Process each USN extracted from uploaded images
    for usn, candidates in image_candidates.items():
        processed_usns.add(usn)
        registered_student = registered_students.get(usn)

        # Conflict check: Multiple images with same USN stem across subfolders
        if len(candidates) > 1:
            p_phone = (registered_student.get("parent_phone") or registered_student.get("phone")) if registered_student else None
            s_phone = (registered_student.get("student_phone") or registered_student.get("phone")) if registered_student else None
            masked_p_phone = mask_phone(p_phone) if p_phone else "N/A"
            masked_s_phone = mask_phone(s_phone) if s_phone else "N/A"
            status = "AMBIGUOUS_IMAGE"
            file_list = ", ".join(f"'{p}'" for p in sorted(candidates))
            details = f"Multiple conflicting report images found across folders: {file_list}. Please remove duplicates."
            summary["ambiguous"] += 1
            summary["total"] += 1
            students_output.append({
                "usn": usn,
                "masked_phone": masked_p_phone,
                "student_phone_masked": masked_s_phone,
                "parent_phone_masked": masked_p_phone,
                "report_file": None,
                "status": status,
                "details": details
            })

        # Successfully matched against registered student
        elif registered_student:
            p_phone = registered_student.get("parent_phone") or registered_student.get("phone")
            s_phone = registered_student.get("student_phone") or registered_student.get("phone")
            masked_p_phone = mask_phone(p_phone) if p_phone else "N/A"
            masked_s_phone = mask_phone(s_phone) if s_phone else "N/A"
            status = "MATCHED"
            details = f"Matched with registered student '{registered_student['name']}' ({registered_student['semester_class']})."
            summary["matched"] += 1
            summary["total"] += 1
            students_output.append({
                "usn": usn,
                "masked_phone": masked_p_phone,
                "student_phone_masked": masked_s_phone,
                "parent_phone_masked": masked_p_phone,
                "report_file": candidates[0],
                "status": status,
                "details": details
            })

        # Image found for an unregistered student
        else:
            status = "UNREGISTERED_STUDENT"
            details = f"Marks card uploaded for USN '{usn}', but this student is not registered in the student directory. Please register them in Student Directory."
            summary["invalid"] += 1
            summary["total"] += 1
            students_output.append({
                "usn": usn,
                "masked_phone": "N/A",
                "student_phone_masked": "N/A",
                "parent_phone_masked": "N/A",
                "report_file": candidates[0],
                "status": status,
                "details": details
            })

    # 4. Identify registered students whose marks cards were NOT uploaded in this batch (MISSING_REPORT)
    for reg_usn, reg_stu in registered_students.items():
        if reg_usn not in processed_usns:
            p_phone = reg_stu.get("parent_phone") or reg_stu.get("phone")
            s_phone = reg_stu.get("student_phone") or reg_stu.get("phone")
            status = "MISSING_REPORT"
            details = f"No marks card image found for registered student '{reg_stu['name']}' ({reg_stu['semester_class']})."
            summary["missing"] += 1
            summary["total"] += 1
            students_output.append({
                "usn": reg_usn,
                "masked_phone": mask_phone(p_phone) if p_phone else "N/A",
                "student_phone_masked": mask_phone(s_phone) if s_phone else "N/A",
                "parent_phone_masked": mask_phone(p_phone) if p_phone else "N/A",
                "report_file": None,
                "status": status,
                "details": details
            })

    # Sort output alphabetically by USN for consistent UI presentation
    students_output.sort(key=lambda s: s["usn"])

    return summary, students_output


def safe_dispatch_whatsapp(phone: str, report_path: str, usn: str, recipient_type: str = "PARENT", caption: str = "") -> dict:
    """
    Guarded dispatcher for WhatsApp report delivery.

    STAGE 14: PyWhatKit WhatsApp Integration.
    1. Checks app.config['SAFE_TEST_MODE'] (defaults to True).
    2. When SAFE_TEST_MODE is True: returns simulated dispatch without opening browser or sending.
    3. When SAFE_TEST_MODE is False: executes pywhatkit.sendwhats_image with full exception handling.
    4. Handles WhatsApp Web failures, internet errors, and PyAutoGUI exceptions safely.
    """
    masked = mask_phone(phone)

    # 1. Safe Test Mode (default): Zero external network or GUI activity
    if app.config.get("SAFE_TEST_MODE", True):
        return {
            "success": True,
            "simulated": True,
            "status": "SENT_SIMULATED",
            "usn": usn,
            "recipient_type": recipient_type,
            "masked_phone": masked,
            "report_file": os.path.basename(report_path) if report_path else None,
            "message": f"[SAFE MODE] Simulation: Report for {usn} to {recipient_type} ({masked}) recorded without sending."
        }

    # 2. Live PyWhatKit Sending Mode (when SAFE_TEST_MODE is explicitly False)
    try:
        if not phone or not is_valid_phone(phone):
            raise ValueError(f"Invalid phone number format for {recipient_type}: {masked}")
        if not report_path or not os.path.exists(report_path):
            raise FileNotFoundError(f"Report image file not found on server: {report_path}")

        # Lazy import of pywhatkit inside function to protect offline import
        import pywhatkit

        msg_caption = caption or f"Dear {recipient_type.capitalize()}, please find attached the academic marks report for student {usn}."

        # PyWhatKit sendwhats_image:
        # wait_time=25 gives WhatsApp Web adequate time to load on desktop browser
        # tab_close=True and close_time=3 automatically close the tab after dispatch
        pywhatkit.sendwhats_image(
            receiver=phone,
            img_path=report_path,
            caption=msg_caption,
            wait_time=25,
            tab_close=True,
            close_time=3
        )

        return {
            "success": True,
            "simulated": False,
            "status": "SENT",
            "usn": usn,
            "recipient_type": recipient_type,
            "masked_phone": masked,
            "report_file": os.path.basename(report_path),
            "message": f"Successfully dispatched marks report via WhatsApp Web to {recipient_type} ({masked})."
        }
    except Exception as e:
        error_msg = str(e)
        return {
            "success": False,
            "simulated": False,
            "status": "FAILED",
            "usn": usn,
            "recipient_type": recipient_type,
            "masked_phone": masked,
            "report_file": os.path.basename(report_path) if report_path else None,
            "error": error_msg,
            "message": f"WhatsApp Web dispatch to {recipient_type} ({masked}) failed: {error_msg}"
        }


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(413)
def request_entity_too_large(error):
    """
    Catches Flask's automatic 413 error when upload exceeds MAX_CONTENT_LENGTH.
    WHY: Default Flask 413 returns raw HTML. Returning JSON provides a clean,
    parsable message for the frontend fetch call.
    """
    return jsonify({
        "success": False,
        "error": "File exceeds the maximum allowed size of 50 MB."
    }), 413


# ============================================================================
# AUTHENTICATION & ACCESS CONTROL HELPERS
# ============================================================================

def login_required(view_func):
    """
    Decorator ensuring that only authenticated faculty can access protected routes.
    - Redirects browser GET requests to /login (with next parameter).
    - Returns JSON HTTP 401 for API, AJAX, or upload requests.
    - Respects app.config["LOGIN_DISABLED"] for custom testing overrides.
    """
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if app.config.get("LOGIN_DISABLED", False):
            return view_func(*args, **kwargs)

        if "faculty_id" not in session:
            # If it's an API call, AJAX request, or POST upload, return 401 JSON
            if request.is_json or request.path.startswith("/api/") or request.path == "/upload":
                return jsonify({
                    "success": False,
                    "error": "Authentication required. Please log in with your faculty credentials."
                }), 401

            # Browser page request -> redirect to login with return path
            return redirect(url_for("login", next=request.full_path if request.query_string else request.path))

        return view_func(*args, **kwargs)

    return wrapped_view


@app.context_processor
def inject_faculty():
    """Provides current faculty session data and runtime mode to all Jinja2 templates."""
    faculty = None
    if "faculty_id" in session:
        faculty = {
            "id": session.get("faculty_id"),
            "username": session.get("faculty_username"),
            "name": session.get("faculty_name"),
            "email": session.get("faculty_email"),
            "department": session.get("faculty_dept")
        }
    return {
        "current_faculty": faculty,
        "safe_test_mode": app.config.get("SAFE_TEST_MODE", True)
    }


# ============================================================================
# AUTHENTICATION ROUTES (REGISTRATION, LOGIN, LOGOUT)
# ============================================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    """
    Faculty registration endpoint.
    Validates unique username/email, enforces strong password rules,
    and stores securely hashed passwords in SQLite.
    """
    if "faculty_id" in session:
        return redirect(url_for("index"))

    error = None

    if request.method == "POST":
        if request.is_json:
            data = request.get_json() or {}
        else:
            data = request.form

        username = (data.get("username") or "").strip()
        name = (data.get("name") or "").strip()
        email = (data.get("email") or "").strip().lower()
        department = (data.get("department") or "").strip()
        password = data.get("password") or ""
        confirm_password = data.get("confirm_password") or ""

        # Validation rules
        if not username or not name or not email or not password:
            error = "Please fill in all required fields."
        elif len(username) < 3:
            error = "Faculty ID / Username must be at least 3 characters."
        elif not re.match(r"^[^@]+@[^@]+\.[^@]+$", email):
            error = "Please enter a valid email address (e.g., faculty@college.edu)."
        elif len(password) < 6:
            error = "Password must be at least 6 characters long."
        elif password != confirm_password:
            error = "Passwords do not match. Please re-enter identical passwords."
        else:
            try:
                with get_db_connection() as conn:
                    cursor = conn.cursor()

                    # Check for duplicate username
                    cursor.execute("SELECT id FROM faculty WHERE LOWER(username) = LOWER(?)", (username,))
                    if cursor.fetchone():
                        error = f"Faculty ID / Username '{username}' is already registered."
                    else:
                        # Check for duplicate email
                        cursor.execute("SELECT id FROM faculty WHERE LOWER(email) = LOWER(?)", (email,))
                        if cursor.fetchone():
                            error = f"Email address '{email}' is already registered."
                        else:
                            # Hash password securely using Werkzeug (scrypt / pbkdf2)
                            pw_hash = generate_password_hash(password)
                            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                            cursor.execute(
                                """
                                INSERT INTO faculty (username, name, email, department, password_hash, created_at)
                                VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (username, name, email, department or "General", pw_hash, now_str)
                            )
                            conn.commit()

                            if request.is_json:
                                return jsonify({
                                    "success": True,
                                    "message": "Faculty registered successfully."
                                }), 201

                            flash("Registration successful! Please sign in with your credentials.", "success")
                            return redirect(url_for("login"))

            except Exception as e:
                error = f"Registration failed due to a database error: {str(e)}"

        if request.is_json and error:
            return jsonify({"success": False, "error": error}), 400

    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Faculty login endpoint.
    Authenticates faculty using username or email and verifies password hash.
    Establishes a cryptographically signed user session upon successful authentication.
    """
    if "faculty_id" in session:
        return redirect(url_for("index"))

    error = None
    next_url = request.args.get("next") or ""

    if request.method == "POST":
        if request.is_json:
            data = request.get_json() or {}
        else:
            data = request.form

        login_id = (data.get("username") or "").strip()
        password = data.get("password") or ""
        next_page = data.get("next") or next_url

        if not login_id or not password:
            error = "Please enter both your Faculty ID/Email and password."
        else:
            with get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    SELECT * FROM faculty
                    WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)
                    """,
                    (login_id, login_id.lower())
                )
                faculty = cursor.fetchone()

                if faculty and check_password_hash(faculty["password_hash"], password):
                    # Login successful -> establish session
                    session.clear()
                    session["faculty_id"] = faculty["id"]
                    session["faculty_username"] = faculty["username"]
                    session["faculty_name"] = faculty["name"]
                    session["faculty_email"] = faculty["email"]
                    session["faculty_dept"] = faculty["department"]

                    if request.is_json:
                        return jsonify({
                            "success": True,
                            "message": "Login successful.",
                            "faculty": {
                                "id": faculty["id"],
                                "username": faculty["username"],
                                "name": faculty["name"],
                                "email": faculty["email"]
                            }
                        }), 200

                    # Prevent open redirect vulnerabilities by ensuring next_page is a relative path
                    if next_page and next_page.startswith("/") and not next_page.startswith("//"):
                        return redirect(next_page)
                    return redirect(url_for("index"))
                else:
                    error = "Invalid Faculty ID/Email or password. Please try again."

        if request.is_json and error:
            return jsonify({"success": False, "error": error}), 401

    return render_template("login.html", error=error, next_url=next_url)


@app.route("/logout")
def logout():
    """Logs out the faculty member by clearing the session."""
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("login"))


# ============================================================================
# PROTECTED APPLICATION ROUTES
# ============================================================================

@app.route("/")
@login_required
def index():
    """Renders the main dashboard page."""
    return render_template("index.html")


# ============================================================================
# STUDENT REGISTRATION & DIRECTORY MANAGEMENT (STAGE 11)
# ============================================================================

@app.route("/students")
@login_required
def students_list():
    """
    Renders the student directory and management interface.
    Supports real-time search across USN, Student Name, and Class/Semester.
    Masks parent phone numbers for privacy protection in the UI.
    """
    search_query = request.args.get("q", "").strip()

    with get_db_connection() as conn:
        cursor = conn.cursor()

        if search_query:
            term = f"%{search_query}%"
            cursor.execute(
                """
                SELECT * FROM students
                WHERE usn LIKE ? OR name LIKE ? OR semester_class LIKE ?
                ORDER BY usn ASC
                """,
                (term, term, term)
            )
        else:
            cursor.execute("SELECT * FROM students ORDER BY usn ASC")

        raw_students = [dict(row) for row in cursor.fetchall()]

        # Query total count and distinct classes for summary statistics
        cursor.execute("SELECT COUNT(*) AS total FROM students")
        total_count = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(DISTINCT semester_class) AS class_count FROM students")
        class_count = cursor.fetchone()["class_count"]

    # Format students: mask student phone and parent phone for UI presentation
    formatted_students = []
    for s in raw_students:
        s_phone = s.get("student_phone") or s.get("phone") or ""
        p_phone = s.get("parent_phone") or s.get("phone") or ""
        formatted_students.append({
            "id": s["id"],
            "usn": s["usn"],
            "name": s["name"],
            "semester_class": s["semester_class"],
            "student_phone_raw": s_phone,
            "student_phone_masked": mask_phone(s_phone),
            "parent_phone_raw": p_phone,
            "parent_phone_masked": mask_phone(p_phone),
            "phone_raw": p_phone,
            "phone_masked": mask_phone(p_phone),
            "created_at": s["created_at"],
            "updated_at": s["updated_at"]
        })

    return render_template(
        "students.html",
        students=formatted_students,
        total_count=total_count,
        class_count=class_count,
        search_query=search_query
    )


@app.route("/students/add", methods=["POST"])
@login_required
def student_add():
    """
    Registers a new student into the permanent directory.
    Enforces uppercase normalized USN, uniqueness, and E.164 phone validation
    for both student and parent contact numbers.
    """
    if request.is_json:
        data = request.get_json() or {}
    else:
        data = request.form

    usn = (data.get("usn") or "").strip().upper()
    name = (data.get("name") or "").strip()
    semester_class = (data.get("semester_class") or "").strip()
    parent_phone = (data.get("parent_phone") or data.get("phone") or "").strip()
    student_phone = (data.get("student_phone") or data.get("phone") or "").strip()

    error = None

    if not usn or not name or not semester_class or not parent_phone or not student_phone:
        error = "Please fill in all fields (USN, Student Name, Semester/Class, Student Phone, Parent Phone)."
    elif len(usn) < 3:
        error = "USN must be at least 3 characters long."
    elif not is_valid_phone(parent_phone):
        error = "Invalid parent phone format. Must start with '+' and country code (e.g. +919876543210 or +15550000001)."
    elif not is_valid_phone(student_phone):
        error = "Invalid student phone format. Must start with '+' and country code (e.g. +919876543210 or +15550000001)."
    else:
        try:
            with get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT id FROM students WHERE UPPER(usn) = ?", (usn,))
                if cursor.fetchone():
                    error = f"Student with USN '{usn}' is already registered."
                else:
                    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    cursor.execute(
                        """
                        INSERT INTO students (usn, name, semester_class, student_phone, parent_phone, phone, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (usn, name, semester_class, student_phone, parent_phone, parent_phone, now_str, now_str)
                    )
                    conn.commit()

                    if request.is_json:
                        return jsonify({
                            "success": True,
                            "message": f"Student {name} ({usn}) registered successfully."
                        }), 201

                    flash(f"Student {name} ({usn}) registered successfully!", "success")
                    return redirect(url_for("students_list"))

        except Exception as e:
            error = f"Database error saving student: {str(e)}"

    if request.is_json:
        return jsonify({"success": False, "error": error}), 400

    flash(error, "error")
    return redirect(url_for("students_list"))


@app.route("/students/edit/<int:student_id>", methods=["POST"])
@login_required
def student_edit(student_id):
    """
    Updates an existing student's details (Name, Class/Semester, Student Phone, and Parent Phone).
    """
    if request.is_json:
        data = request.get_json() or {}
    else:
        data = request.form

    usn = (data.get("usn") or "").strip().upper()
    name = (data.get("name") or "").strip()
    semester_class = (data.get("semester_class") or "").strip()
    parent_phone = (data.get("parent_phone") or data.get("phone") or "").strip()
    student_phone = (data.get("student_phone") or data.get("phone") or "").strip()

    error = None

    if not name or not semester_class or not parent_phone or not student_phone:
        error = "Name, Semester/Class, Student Phone, and Parent Phone cannot be empty."
    elif not is_valid_phone(parent_phone):
        error = "Invalid parent phone format. Must follow international E.164 format (e.g. +919876543210 or +15550000001)."
    elif not is_valid_phone(student_phone):
        error = "Invalid student phone format. Must follow international E.164 format (e.g. +919876543210 or +15550000001)."
    else:
        try:
            with get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM students WHERE id = ?", (student_id,))
                student = cursor.fetchone()

                if not student:
                    error = "Student record not found."
                else:
                    target_usn = usn if usn else student["usn"]
                    cursor.execute("SELECT id FROM students WHERE UPPER(usn) = ? AND id != ?", (target_usn, student_id))
                    if cursor.fetchone():
                        error = f"Another student is already registered with USN '{target_usn}'."
                    else:
                        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        cursor.execute(
                            """
                            UPDATE students
                            SET usn = ?, name = ?, semester_class = ?, student_phone = ?, parent_phone = ?, phone = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (target_usn, name, semester_class, student_phone, parent_phone, parent_phone, now_str, student_id)
                        )
                        conn.commit()

                        if request.is_json:
                            return jsonify({
                                "success": True,
                                "message": f"Student {name} ({target_usn}) updated successfully."
                            }), 200

                        flash(f"Student {name} ({target_usn}) updated successfully!", "success")
                        return redirect(url_for("students_list"))

        except Exception as e:
            error = f"Database error updating student: {str(e)}"

    if request.is_json:
        return jsonify({"success": False, "error": error}), 400

    flash(error, "error")
    return redirect(url_for("students_list"))


@app.route("/students/delete/<int:student_id>", methods=["POST"])
@login_required
def student_delete(student_id):
    """
    Deletes a student record from the permanent student master table.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT name, usn FROM students WHERE id = ?", (student_id,))
        student = cursor.fetchone()

        if not student:
            if request.is_json:
                return jsonify({"success": False, "error": "Student record not found."}), 404
            flash("Student record not found.", "error")
            return redirect(url_for("students_list"))

        name, usn = student["name"], student["usn"]
        cursor.execute("DELETE FROM students WHERE id = ?", (student_id,))
        conn.commit()

    if request.is_json:
        return jsonify({"success": True, "message": f"Student {name} ({usn}) deleted successfully."}), 200

    flash(f"Student {name} ({usn}) removed from directory.", "info")
    return redirect(url_for("students_list"))


@app.route("/api/students", methods=["GET"])
@login_required
def api_students_list():
    """API endpoint returning all registered students with masked contact numbers."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM students ORDER BY usn ASC")
        rows = [dict(r) for r in cursor.fetchall()]

    result = []
    for r in rows:
        s_phone = r.get("student_phone") or r.get("phone") or ""
        p_phone = r.get("parent_phone") or r.get("phone") or ""
        result.append({
            "id": r["id"],
            "usn": r["usn"],
            "name": r["name"],
            "semester_class": r["semester_class"],
            "student_phone": mask_phone(s_phone),
            "parent_phone": mask_phone(p_phone),
            "masked_student_phone": mask_phone(s_phone),
            "masked_parent_phone": mask_phone(p_phone),
            "masked_phone": mask_phone(p_phone),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"]
        })

    return jsonify({"success": True, "students": result, "count": len(result)})


@app.route("/api/students/<int:student_id>", methods=["GET"])
@login_required
def api_student_detail(student_id):
    """API endpoint returning single student record for modal pre-population."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM students WHERE id = ?", (student_id,))
        row = cursor.fetchone()

    if not row:
        return jsonify({"success": False, "error": "Student not found."}), 404

    s = dict(row)
    s_phone = s.get("student_phone") or s.get("phone") or ""
    p_phone = s.get("parent_phone") or s.get("phone") or ""
    return jsonify({
        "success": True,
        "student": {
            "id": s["id"],
            "usn": s["usn"],
            "name": s["name"],
            "semester_class": s["semester_class"],
            "student_phone": s_phone,
            "parent_phone": p_phone,
            "phone": p_phone,
            "masked_student_phone": mask_phone(s_phone),
            "masked_parent_phone": mask_phone(p_phone),
            "masked_phone": mask_phone(p_phone),
            "created_at": s["created_at"],
            "updated_at": s["updated_at"]
        }
    })


@app.route("/history")
@login_required
def history():
    """
    Renders the batch processing history dashboard.
    Enables staff to view past batches and inspect their per-student records.
    """
    selected_batch_id = request.args.get("batch_id", "").strip()
    batch_not_found = None

    with get_db_connection() as conn:
        cursor = conn.cursor()

        # Fetch all previous batches, newest first
        cursor.execute("SELECT * FROM batches ORDER BY id DESC")
        batches = [dict(row) for row in cursor.fetchall()]

        selected_batch = None
        records = []

        if selected_batch_id:
            cursor.execute("SELECT * FROM batches WHERE batch_id = ?", (selected_batch_id,))
            batch_row = cursor.fetchone()
            if batch_row:
                selected_batch = dict(batch_row)
                cursor.execute(
                    "SELECT * FROM student_records WHERE batch_id = ? ORDER BY id ASC",
                    (selected_batch_id,)
                )
                records = [dict(r) for r in cursor.fetchall()]
            else:
                batch_not_found = selected_batch_id
                # Fallback to the latest batch if available
                if batches:
                    selected_batch = batches[0]
                    cursor.execute(
                        "SELECT * FROM student_records WHERE batch_id = ? ORDER BY id ASC",
                        (selected_batch["batch_id"],)
                    )
                    records = [dict(r) for r in cursor.fetchall()]
        elif batches:
            # Default to showing the most recent batch
            selected_batch = batches[0]
            cursor.execute(
                "SELECT * FROM student_records WHERE batch_id = ? ORDER BY id ASC",
                (selected_batch["batch_id"],)
            )
            records = [dict(r) for r in cursor.fetchall()]

    return render_template(
        "history.html",
        batches=batches,
        selected_batch=selected_batch,
        records=records,
        batch_not_found=batch_not_found
    )


@app.route("/api/history")
@login_required
def api_history():
    """API endpoint returning batch history in JSON format."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM batches ORDER BY id DESC")
        batches = [dict(row) for row in cursor.fetchall()]
    return jsonify({"success": True, "batches": batches})


@app.route("/api/retry", methods=["POST"])
@login_required
def retry_records():
    """
    Safely queues or simulates retrying eligible failed student records.

    SAFEGUARDS:
    1. Rejects duplicate retries if a record/recipient is already RETRY_QUEUED.
    2. Rejects retrying successfully dispatched records without failure.
    3. Strictly enforces SAFE_TEST_MODE: zero real WhatsApp messages during tests.
    4. Supports individual recipient retries (student, parent, or all).
    5. Tracks retry_count and last_retry_at timestamp per student record.
    6. Uses parameterized SQL queries (? placeholders).
    """
    if not request.is_json:
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    payload = request.get_json() or {}
    record_ids = payload.get("record_ids", [])
    batch_id = payload.get("batch_id", "")
    target_recipient = str(payload.get("recipient", "all")).lower()  # "all", "student", "parent"

    # Support selecting all eligible failed records in a batch
    if record_ids == "all" and batch_id:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT id FROM student_records
                WHERE batch_id = ? AND status NOT IN ('MATCHED', 'RETRY_QUEUED')
                """,
                (batch_id,)
            )
            record_ids = [row["id"] for row in cursor.fetchall()]

    if not record_ids or not isinstance(record_ids, list):
        return jsonify({"success": False, "error": "No eligible record IDs provided for retry."}), 400

    retried = []
    skipped = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db_connection() as conn:
        cursor = conn.cursor()

        for rec_id in record_ids:
            try:
                rec_id_int = int(rec_id)
            except (ValueError, TypeError):
                skipped.append({"id": rec_id, "reason": "Invalid record ID."})
                continue

            cursor.execute("SELECT * FROM student_records WHERE id = ?", (rec_id_int,))
            row = cursor.fetchone()

            if not row:
                skipped.append({"id": rec_id_int, "reason": "Record not found."})
                continue

            current_status = row["status"]
            s_status = row["student_send_status"] if "student_send_status" in row.keys() else "PENDING"
            p_status = row["parent_send_status"] if "parent_send_status" in row.keys() else "PENDING"
            usn = row["usn"]
            phone = row["masked_phone"]

            # Safeguard 1: Do not retry already matched records that have never been queued or failed
            if current_status == "MATCHED":
                skipped.append({
                    "id": rec_id_int,
                    "usn": usn,
                    "reason": "Record is already MATCHED and does not require retry."
                })
                continue

            # Safeguard 2: Do not duplicate retry if already queued
            if target_recipient == "all" and current_status == "RETRY_QUEUED":
                skipped.append({
                    "id": rec_id_int,
                    "usn": usn,
                    "reason": "Duplicate retry prevented: record is already queued for retry."
                })
                continue
            elif target_recipient == "student" and s_status == "RETRY_QUEUED":
                skipped.append({
                    "id": rec_id_int,
                    "usn": usn,
                    "reason": "Duplicate retry prevented: student recipient is already queued for retry."
                })
                continue
            elif target_recipient == "parent" and p_status == "RETRY_QUEUED":
                skipped.append({
                    "id": rec_id_int,
                    "usn": usn,
                    "reason": "Duplicate retry prevented: parent recipient is already queued for retry."
                })
                continue

            # Update per-recipient statuses
            new_s_status = s_status
            new_p_status = p_status
            if target_recipient in ("all", "student"):
                new_s_status = "RETRY_QUEUED"
            if target_recipient in ("all", "parent"):
                new_p_status = "RETRY_QUEUED"

            # Eligible for safe retry simulation
            current_retries = row["retry_count"] or 0
            new_retries = current_retries + 1
            new_status = "RETRY_QUEUED"
            new_details = f"Retry #{new_retries} queued at {now_str} for {target_recipient.upper()}. (Safe mode active, zero WhatsApp messages sent)."

            cursor.execute(
                """
                UPDATE student_records
                SET status = ?, student_send_status = ?, parent_send_status = ?,
                    student_error = NULL, parent_error = NULL,
                    retry_count = ?, last_retry_at = ?, details = ?
                WHERE id = ?
                """,
                (new_status, new_s_status, new_p_status, new_retries, now_str, new_details, rec_id_int)
            )

            retried.append({
                "id": rec_id_int,
                "usn": usn,
                "masked_phone": phone,
                "status": new_status,
                "student_send_status": new_s_status,
                "parent_send_status": new_p_status,
                "target_recipient": target_recipient,
                "retry_count": new_retries,
                "details": new_details
            })

        conn.commit()

    return jsonify({
        "success": True,
        "message": f"Successfully queued {len(retried)} record(s) for retry.",
        "retried_count": len(retried),
        "skipped_count": len(skipped),
        "retried": retried,
        "skipped": skipped
    }), 200


@app.route("/api/send/preview", methods=["POST"])
@login_required
def send_preview():
    """
    Builds a pre-dispatch preview of eligible student reports.
    WHY: Staff must be able to inspect masked contact info, report attachments,
    and message copy before any dispatch simulation is executed.
    """
    if not request.is_json:
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    payload = request.get_json() or {}
    batch_id = payload.get("batch_id", "").strip()
    record_ids = payload.get("record_ids", [])

    if not batch_id and not record_ids:
        return jsonify({"success": False, "error": "Either 'batch_id' or 'record_ids' must be provided."}), 400

    with get_db_connection() as conn:
        cursor = conn.cursor()

        if record_ids and isinstance(record_ids, list):
            placeholders = ",".join("?" for _ in record_ids)
            cursor.execute(f"SELECT * FROM student_records WHERE id IN ({placeholders})", record_ids)
        else:
            cursor.execute("SELECT * FROM student_records WHERE batch_id = ?", (batch_id,))

        rows = [dict(r) for r in cursor.fetchall()]

    eligible = []
    ineligible = []

    for r in rows:
        status = r["status"]
        report_file = r["report_file"]
        usn = r["usn"]
        phone = r["masked_phone"]
        s_phone = r.get("student_phone_masked") or phone
        p_phone = r.get("parent_phone_masked") or phone
        s_status = r.get("student_send_status") or "PENDING"
        p_status = r.get("parent_send_status") or "PENDING"

        # Check eligibility:
        both_sent = (s_status in ("SENT", "SENT_SIMULATED") and p_status in ("SENT", "SENT_SIMULATED")) or status in ("SENT", "SENT_SIMULATED")

        if both_sent:
            ineligible.append({
                "id": r["id"],
                "usn": usn,
                "masked_phone": phone,
                "student_phone_masked": s_phone,
                "parent_phone_masked": p_phone,
                "reason": f"Already dispatched at {r.get('sent_at', 'previous session')}."
            })
        elif (status in ("MATCHED", "RETRY_QUEUED", "PARTIAL_FAILURE") or s_status in ("PENDING", "RETRY_QUEUED") or p_status in ("PENDING", "RETRY_QUEUED")) and report_file:
            eligible.append({
                "id": r["id"],
                "usn": usn,
                "masked_phone": phone,
                "student_phone_masked": s_phone,
                "parent_phone_masked": p_phone,
                "student_send_status": s_status,
                "parent_send_status": p_status,
                "report_file": report_file,
                "status": status,
                "preview_message": f"Dear Parent & Student, please find attached the academic marks report for student {usn}."
            })
        else:
            ineligible.append({
                "id": r["id"],
                "usn": usn,
                "masked_phone": phone,
                "student_phone_masked": s_phone,
                "parent_phone_masked": p_phone,
                "reason": f"Ineligible status '{status}' (cannot dispatch without matched report image)."
            })

    return jsonify({
        "success": True,
        "batch_id": batch_id,
        "safe_mode": app.config.get("SAFE_TEST_MODE", True),
        "eligible_count": len(eligible),
        "ineligible_count": len(ineligible),
        "eligible_records": eligible,
        "ineligible_records": ineligible
    }), 200


@app.route("/api/send/confirm", methods=["POST"])
@login_required
def send_confirm():
    """
    Confirms dispatch of eligible student reports to both student_phone and parent_phone.

    SAFEGUARDS & FEATURES (STAGE 14):
    1. Faculty confirmation required: executed only after preview approval.
    2. SAFE_TEST_MODE=True by default: never sends real WhatsApp messages during tests.
    3. Dual Recipient Dispatch: Sends each matched marks card image to both student_phone and parent_phone using USN matching.
    4. Per-recipient status tracking: Tracks student_send_status and parent_send_status independently.
    5. Duplicate Send Prevention: Prevents resending to recipients already marked SENT or SENT_SIMULATED.
    6. Error Handling: Catches PyWhatKit/WhatsApp Web failures gracefully and marks recipient as FAILED.
    """
    if not request.is_json:
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    payload = request.get_json() or {}
    batch_id = payload.get("batch_id", "").strip()
    record_ids = payload.get("record_ids", [])
    target_recipient = str(payload.get("recipient", "all")).lower()  # "all", "student", "parent"

    if not batch_id and not record_ids:
        return jsonify({"success": False, "error": "Either 'batch_id' or 'record_ids' must be provided."}), 400

    with get_db_connection() as conn:
        cursor = conn.cursor()

        if record_ids and isinstance(record_ids, list):
            placeholders = ",".join("?" for _ in record_ids)
            cursor.execute(f"SELECT * FROM student_records WHERE id IN ({placeholders})", record_ids)
        else:
            cursor.execute("SELECT * FROM student_records WHERE batch_id = ?", (batch_id,))

        records = [dict(r) for r in cursor.fetchall()]

        dispatched = []
        skipped = []
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for r in records:
            rec_id = r["id"]
            usn = r["usn"]
            phone = r["masked_phone"]
            status = r["status"]
            report_file = r["report_file"]
            rec_batch_id = r["batch_id"]

            s_status = r.get("student_send_status") or "PENDING"
            p_status = r.get("parent_send_status") or "PENDING"

            # Safeguard 1: Block duplicate sends
            both_already_sent = (s_status in ("SENT", "SENT_SIMULATED") and p_status in ("SENT", "SENT_SIMULATED")) or status in ("SENT", "SENT_SIMULATED")
            if both_already_sent and target_recipient == "all":
                skipped.append({
                    "id": rec_id,
                    "usn": usn,
                    "reason": f"Duplicate send blocked: Record was already sent at {r.get('sent_at', 'earlier')}."
                })
                continue
            elif target_recipient == "student" and s_status in ("SENT", "SENT_SIMULATED"):
                skipped.append({
                    "id": rec_id,
                    "usn": usn,
                    "reason": f"Duplicate send blocked: Student was already sent at {r.get('student_sent_at', 'earlier')}."
                })
                continue
            elif target_recipient == "parent" and p_status in ("SENT", "SENT_SIMULATED"):
                skipped.append({
                    "id": rec_id,
                    "usn": usn,
                    "reason": f"Duplicate send blocked: Parent was already sent at {r.get('parent_sent_at', 'earlier')}."
                })
                continue

            # Safeguard 2: Block records missing a report file or in invalid status
            if (status not in ("MATCHED", "RETRY_QUEUED", "PARTIAL_FAILURE", "FAILED") and s_status not in ("PENDING", "RETRY_QUEUED") and p_status not in ("PENDING", "RETRY_QUEUED")) or not report_file:
                skipped.append({
                    "id": rec_id,
                    "usn": usn,
                    "reason": f"Record is ineligible with status '{status}' (no report image matched)."
                })
                continue

            # Look up registered student from permanent SQLite master table by USN
            cursor.execute("SELECT student_phone, parent_phone, phone FROM students WHERE UPPER(usn) = ?", (usn.upper(),))
            student_master = cursor.fetchone()

            if student_master:
                real_student_phone = student_master["student_phone"] or student_master["phone"] or ""
                real_parent_phone = student_master["parent_phone"] or student_master["phone"] or ""
            else:
                real_parent_phone = phone
                real_student_phone = phone

            report_full_path = os.path.join(EXTRACT_FOLDER, rec_batch_id, report_file) if report_file else None

            should_send_student = target_recipient in ("all", "student")
            should_send_parent = target_recipient in ("all", "parent")

            new_s_status = s_status
            new_p_status = p_status
            s_sent_at = r.get("student_sent_at")
            p_sent_at = r.get("parent_sent_at")
            s_error = r.get("student_error")
            p_error = r.get("parent_error")
            recipient_details = {}

            # Dispatch to Student WhatsApp
            if should_send_student:
                if s_status in ("SENT", "SENT_SIMULATED"):
                    recipient_details["student"] = {"status": "SKIPPED", "reason": "Already sent"}
                else:
                    caption = f"Dear Student ({usn}), please find attached your academic marks card."
                    s_res = safe_dispatch_whatsapp(
                        phone=real_student_phone,
                        report_path=report_full_path,
                        usn=usn,
                        recipient_type="STUDENT",
                        caption=caption
                    )
                    new_s_status = s_res["status"]
                    recipient_details["student"] = s_res
                    if s_res.get("success"):
                        s_sent_at = now_str
                        s_error = None
                    else:
                        s_error = s_res.get("error")

            # Dispatch to Parent WhatsApp
            if should_send_parent:
                if p_status in ("SENT", "SENT_SIMULATED"):
                    recipient_details["parent"] = {"status": "SKIPPED", "reason": "Already sent"}
                else:
                    caption = f"Dear Parent, please find attached the academic marks report for student {usn}."
                    p_res = safe_dispatch_whatsapp(
                        phone=real_parent_phone,
                        report_path=report_full_path,
                        usn=usn,
                        recipient_type="PARENT",
                        caption=caption
                    )
                    new_p_status = p_res["status"]
                    recipient_details["parent"] = p_res
                    if p_res.get("success"):
                        p_sent_at = now_str
                        p_error = None
                    else:
                        p_error = p_res.get("error")

            # Determine combined overall record status
            if new_s_status in ("SENT", "SENT_SIMULATED") and new_p_status in ("SENT", "SENT_SIMULATED"):
                new_status = "SENT_SIMULATED" if (new_s_status == "SENT_SIMULATED" or new_p_status == "SENT_SIMULATED") else "SENT"
            elif (new_s_status in ("SENT", "SENT_SIMULATED") and new_p_status == "FAILED") or (new_p_status in ("SENT", "SENT_SIMULATED") and new_s_status == "FAILED"):
                new_status = "PARTIAL_FAILURE"
            elif new_s_status == "FAILED" and new_p_status == "FAILED":
                new_status = "FAILED"
            elif new_s_status in ("SENT", "SENT_SIMULATED") or new_p_status in ("SENT", "SENT_SIMULATED"):
                new_status = "SENT_SIMULATED" if app.config.get("SAFE_TEST_MODE", True) else "SENT"
            else:
                new_status = "FAILED"

            s_mask = mask_phone(real_student_phone) if real_student_phone else "N/A"
            p_mask = mask_phone(real_parent_phone) if real_parent_phone else "N/A"

            new_details = (
                f"Dispatched: Student [{new_s_status}] ({s_mask}), "
                f"Parent [{new_p_status}] ({p_mask}) at {now_str}. "
                f"({'Safe test simulation active' if app.config.get('SAFE_TEST_MODE', True) else 'WhatsApp Web live'})."
            )

            cursor.execute(
                """
                UPDATE student_records
                SET status = ?,
                    student_send_status = ?,
                    parent_send_status = ?,
                    student_sent_at = ?,
                    parent_sent_at = ?,
                    student_error = ?,
                    parent_error = ?,
                    student_phone_masked = ?,
                    parent_phone_masked = ?,
                    sent_at = ?,
                    details = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    new_s_status,
                    new_p_status,
                    s_sent_at,
                    p_sent_at,
                    s_error,
                    p_error,
                    s_mask,
                    p_mask,
                    now_str,
                    new_details,
                    rec_id
                )
            )

            dispatched.append({
                "id": rec_id,
                "usn": usn,
                "masked_phone": p_mask,
                "student_phone_masked": s_mask,
                "parent_phone_masked": p_mask,
                "report_file": report_file,
                "status": new_status,
                "student_send_status": new_s_status,
                "parent_send_status": new_p_status,
                "student_sent_at": s_sent_at,
                "parent_sent_at": p_sent_at,
                "sent_at": now_str,
                "simulated": app.config.get("SAFE_TEST_MODE", True),
                "recipients": recipient_details
            })

        conn.commit()

    successful = [r for r in dispatched if r["status"] in ("SENT", "SENT_SIMULATED")]
    failed = [r for r in dispatched if r["status"] in ("FAILED", "PARTIAL_FAILURE")]
    success_count = len(successful)
    failed_count = len(failed)

    if failed_count > 0 and success_count == 0:
        msg = f"Dispatch failed for {failed_count} report(s). Please review errors in the table."
        is_success = False
    elif failed_count > 0:
        msg = f"Dispatch completed with issues: {success_count} succeeded, {failed_count} failed."
        is_success = True
    else:
        msg = f"Successfully dispatched {success_count} report(s)."
        is_success = True

    return jsonify({
        "success": is_success,
        "safe_mode": app.config.get("SAFE_TEST_MODE", True),
        "message": msg,
        "dispatched_count": success_count,
        "success_count": success_count,
        "failed_count": failed_count,
        "skipped_count": len(skipped),
        "dispatched": dispatched,
        "successful": successful,
        "failed": failed,
        "skipped": skipped
    }), 200


@app.route("/api/status")
def status():
    """Health check endpoint to verify backend operational state."""
    return jsonify({
        "status": "running",
        "message": "Server is operational",
        "safe_test_mode": app.config["SAFE_TEST_MODE"]
    })


@app.route("/upload", methods=["POST"])
@login_required
def upload_file():
    """
    Handles ZIP upload, enforces multi-layer security validations,
    safely extracts contents with real-time decompressed size limits,
    matches CSV student entries with their corresponding report images,
    and persists batch history and records into SQLite.
    Guarantees full file cleanup on any validation or extraction failure.
    """
    saved_zip_path = None
    target_extract_dir = None

    try:
        # 1. Verify file part exists in the multipart request
        if "file" not in request.files:
            return jsonify({"success": False, "error": "No file field found in the upload request."}), 400

        file = request.files["file"]

        # 2. Verify user actually selected a file
        if not file or file.filename.strip() == "":
            return jsonify({"success": False, "error": "No file was selected for upload."}), 400

        # 3. Check filename extension
        original_name = file.filename
        if not original_name.lower().endswith(".zip"):
            return jsonify({"success": False, "error": "Invalid file type. Only .zip archives are allowed."}), 400

        # 4. Sanitize the filename
        safe_name = secure_filename(original_name)
        if not safe_name:
            safe_name = "upload.zip"

        # 5. Save uploaded file to uploads/ with unique timestamp to prevent collisions
        timestamp_prefix = datetime.now().strftime("%Y%m%d_%H%M%S")
        unique_zip_name = f"{timestamp_prefix}_{uuid.uuid4().hex[:6]}_{safe_name}"
        saved_zip_path = os.path.join(UPLOAD_FOLDER, unique_zip_name)
        file.save(saved_zip_path)

        # 6. Validate magic bytes (Is it genuinely a ZIP archive?)
        if not zipfile.is_zipfile(saved_zip_path):
            raise ValueError("Uploaded file is corrupted or not a valid ZIP archive.")

        # 7. Create a unique isolated extraction folder under extracted_reports/
        batch_folder_name = f"batch_{timestamp_prefix}_{uuid.uuid4().hex[:6]}"
        target_extract_dir = os.path.join(EXTRACT_FOLDER, batch_folder_name)
        os.makedirs(target_extract_dir, exist_ok=True)

        with zipfile.ZipFile(saved_zip_path, "r") as zip_ref:
            entries = zip_ref.infolist()

            # 8. Check if archive is empty
            if not entries:
                raise ValueError("ZIP archive contains no files.")

            # 9. Limit maximum entry count (ZIP bomb defense)
            if len(entries) > MAX_ZIP_ENTRIES:
                raise ValueError(
                    f"ZIP contains {len(entries)} items, which exceeds the safety limit of {MAX_ZIP_ENTRIES} entries."
                )

            # 10. Preliminary entry inspection & path traversal validation
            has_csv = False
            has_images = False

            for member in entries:
                # Symlink defense: Block symbolic links (prevents symlink-based Zip Slip)
                if (member.external_attr >> 16) & 0o120000 == 0o120000:
                    raise ValueError(f"Security error: symbolic links are forbidden in ZIP archive ('{member.filename}').")

                # Path traversal / Zip Slip validation (including Windows drive letters, UNC, ADS)
                if not is_safe_path(target_extract_dir, member.filename):
                    raise ValueError(f"Security error: path traversal attempt detected in '{member.filename}'.")

                # Skip OS metadata (macOS __MACOSX resource forks or .DS_Store files)
                entry_basename = os.path.basename(member.filename)
                if member.filename.startswith("__MACOSX/") or entry_basename.startswith("."):
                    continue

                # Extension whitelist check for files
                if not member.is_dir():
                    _, ext = os.path.splitext(member.filename.lower())
                    if ext not in ALLOWED_INNER_EXTENSIONS:
                        raise ValueError(
                            f"Forbidden file '{member.filename}'. Only .csv, .jpg, .jpeg, and .png are allowed."
                        )
                    if entry_basename.lower() == "ff.csv":
                        has_csv = True
                    if ext in ALLOWED_IMAGE_EXTENSIONS:
                        has_images = True

            # 11. Verify that archive contains either ff.csv or report images (Stage 12: CSV is optional)
            if not has_csv and not has_images:
                raise ValueError("ZIP archive contains neither 'ff.csv' nor report images (.jpg, .jpeg, .png).")

            # 12. Safe streaming extraction with REAL-TIME decompressed byte counting
            total_extracted_bytes = 0

            for member in entries:
                if member.is_dir():
                    continue

                entry_basename = os.path.basename(member.filename)
                if member.filename.startswith("__MACOSX/") or entry_basename.startswith("."):
                    continue

                normalized_rel = member.filename.replace("/", os.sep).replace("\\", os.sep)
                dest_path = os.path.join(target_extract_dir, normalized_rel)
                os.makedirs(os.path.dirname(dest_path), exist_ok=True)

                # Stream file chunks while checking real bytes written to disk
                with zip_ref.open(member) as source, open(dest_path, "wb") as target:
                    while True:
                        chunk = source.read(65536)  # 64 KB chunk
                        if not chunk:
                            break
                        total_extracted_bytes += len(chunk)
                        if total_extracted_bytes > MAX_UNCOMPRESSED_SIZE:
                            raise ValueError(
                                f"Actual uncompressed ZIP size exceeded safety limit of "
                                f"{MAX_UNCOMPRESSED_SIZE // (1024 * 1024)} MB."
                            )
                        target.write(chunk)

        # 13. Walk the extracted directory to locate ff.csv if present
        detected_csv_path = None
        if has_csv:
            for root, _, files in os.walk(target_extract_dir):
                for f in files:
                    if f.lower() == "ff.csv":
                        detected_csv_path = os.path.relpath(os.path.join(root, f), target_extract_dir)
                        break
                if detected_csv_path:
                    break

        # 14. Match USNs using CSV (Mode A) or Database Student Directory (Mode B - Stage 12)
        if detected_csv_path:
            summary, students = validate_and_match_reports(target_extract_dir, detected_csv_path)
            batch_csv_display = detected_csv_path
            msg = "Archive uploaded, validated, and reports matched successfully (using ff.csv)."
        else:
            summary, students = match_reports_from_database(target_extract_dir)
            batch_csv_display = "Database Directory"
            msg = "Archive uploaded and reports matched successfully using Student Master Directory."

        # 15. Persist processing history to SQLite database (parameterized queries)
        save_batch_history(batch_folder_name, batch_csv_display, summary, students)

        # 16. Return structured JSON with summary statistics and per-student details
        return jsonify({
            "success": True,
            "message": msg,
            "batch_id": batch_folder_name,
            "csv_path": batch_csv_display,
            "matching_mode": "csv" if detected_csv_path else "database",
            "summary": summary,
            "students": students
        }), 200

    except Exception as failure:
        # Guarantee full cleanup of temporary files and extracted folders on any failure
        cleanup_paths(saved_zip_path, target_extract_dir)
        return jsonify({"success": False, "error": str(failure)}), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
