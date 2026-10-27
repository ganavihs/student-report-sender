import os
import re
import uuid
import shutil
import sqlite3
import zipfile
from datetime import datetime
import pandas as pd
from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename

# Initialize the Flask application
app = Flask(__name__)

# ============================================================================
# CONFIGURATION
# ============================================================================

# Limit incoming request payload to 50 MB to prevent Denial of Service (DoS)
# via massive file uploads that could consume all server RAM.
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

# Default safety switch: Ensures simulated mode is active so no real WhatsApp
# messages can be triggered without explicit manual override.
app.config["SAFE_TEST_MODE"] = True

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
                s.get("details", "")
            )
            for s in students
        ]

        cursor.executemany(
            """
            INSERT INTO student_records (
                batch_id, usn, masked_phone, report_file, status, details
            ) VALUES (?, ?, ?, ?, ?, ?)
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
            "report_file": report_file,
            "status": status,
            "details": details
        })

    if summary["total"] == 0:
        raise ValueError("The uploaded 'ff.csv' contains no student data rows after skipping blank lines.")

    return summary, students


def safe_dispatch_whatsapp(phone: str, report_path: str, usn: str) -> dict:
    """
    Guarded dispatcher for WhatsApp report delivery.

    ACCIDENTAL SENDING DEFENSE:
    1. Strictly checks app.config['SAFE_TEST_MODE'] (defaults to True).
    2. When SAFE_TEST_MODE is True, pywhatkit is NEVER imported or called.
    3. All phone numbers are strictly masked in logs and returned responses.
    4. Simulation mode returns a safe mocked delivery confirmation.
    """
    masked = mask_phone(phone)

    # Strict check: if safe test mode is enabled (default), NEVER make external calls
    if app.config.get("SAFE_TEST_MODE", True):
        # Simulation only: zero external network activity
        return {
            "success": True,
            "simulated": True,
            "usn": usn,
            "masked_phone": masked,
            "report_file": os.path.basename(report_path) if report_path else None,
            "message": f"[SAFE MODE] Simulation: Report for {usn} to {masked} recorded without sending."
        }

    # Safety tripwire: If SAFE_TEST_MODE were ever toggled False,
    # prevent accidental execution without explicit administrator setup
    raise RuntimeError(
        "Direct WhatsApp dispatching is disabled by security policy. "
        "SAFE_TEST_MODE must remain True in this development environment."
    )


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
# ROUTES
# ============================================================================

@app.route("/")
def index():
    """Renders the main dashboard page."""
    return render_template("index.html")


@app.route("/history")
def history():
    """
    Renders the batch processing history dashboard.
    Enables staff to view past batches and inspect their per-student records.
    """
    selected_batch_id = request.args.get("batch_id", "").strip()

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
        records=records
    )


@app.route("/api/history")
def api_history():
    """API endpoint returning batch history in JSON format."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM batches ORDER BY id DESC")
        batches = [dict(row) for row in cursor.fetchall()]
    return jsonify({"success": True, "batches": batches})


@app.route("/api/retry", methods=["POST"])
def retry_records():
    """
    Safely queues or simulates retrying eligible failed student records.

    SAFEGUARDS:
    1. Rejects duplicate retries if a record is already RETRY_QUEUED.
    2. Rejects retrying MATCHED records (successful records do not need retry).
    3. Strictly enforces SAFE_TEST_MODE: zero real WhatsApp messages are sent.
    4. Tracks retry_count and last_retry_at timestamp per student record.
    5. Uses parameterized SQL queries (? placeholders).
    """
    if not request.is_json:
        return jsonify({"success": False, "error": "Request body must be valid JSON."}), 400

    payload = request.get_json() or {}
    record_ids = payload.get("record_ids", [])
    batch_id = payload.get("batch_id", "")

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
            usn = row["usn"]
            phone = row["masked_phone"]

            # Safeguard 1: Do not retry already matched/successful records
            if current_status == "MATCHED":
                skipped.append({
                    "id": rec_id_int,
                    "usn": usn,
                    "reason": "Record is already MATCHED and does not require retry."
                })
                continue

            # Safeguard 2: Do not duplicate retry if already queued
            if current_status == "RETRY_QUEUED":
                skipped.append({
                    "id": rec_id_int,
                    "usn": usn,
                    "reason": "Duplicate retry prevented: record is already queued for retry."
                })
                continue

            # Eligible for safe retry simulation
            current_retries = row["retry_count"] or 0
            new_retries = current_retries + 1
            new_status = "RETRY_QUEUED"
            new_details = f"Retry #{new_retries} queued at {now_str}. (Safe mode active, zero WhatsApp messages sent)."

            cursor.execute(
                """
                UPDATE student_records
                SET status = ?, retry_count = ?, last_retry_at = ?, details = ?
                WHERE id = ?
                """,
                (new_status, new_retries, now_str, new_details, rec_id_int)
            )

            retried.append({
                "id": rec_id_int,
                "usn": usn,
                "masked_phone": phone,
                "status": new_status,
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

        # Check eligibility: Must have report file and valid matched status
        if status in ("SENT", "SENT_SIMULATED"):
            ineligible.append({
                "id": r["id"],
                "usn": usn,
                "masked_phone": phone,
                "reason": f"Already dispatched at {r.get('sent_at', 'previous session')}."
            })
        elif status in ("MATCHED", "RETRY_QUEUED") and report_file:
            eligible.append({
                "id": r["id"],
                "usn": usn,
                "masked_phone": phone,
                "report_file": report_file,
                "status": status,
                "preview_message": f"Dear Parent, please find attached the academic progress report for student {usn}."
            })
        else:
            ineligible.append({
                "id": r["id"],
                "usn": usn,
                "masked_phone": phone,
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
def send_confirm():
    """
    Confirms dispatch of eligible student reports.

    ACCIDENTAL SENDING & DUPLICATE SAFEGUARDS:
    1. Strictly enforces SAFE_TEST_MODE (True by default) - zero real messages or pywhatkit calls.
    2. Rejects duplicate sends if a record is already SENT or SENT_SIMULATED.
    3. Rejects records without a matched report image.
    4. Updates database status to 'SENT_SIMULATED' with timestamp.
    5. Masked phone numbers are used in all returned data and logs.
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

            # Safeguard 1: Block duplicate sends
            if status in ("SENT", "SENT_SIMULATED"):
                skipped.append({
                    "id": rec_id,
                    "usn": usn,
                    "reason": f"Duplicate send blocked: Record was already sent at {r.get('sent_at', 'earlier')}."
                })
                continue

            # Safeguard 2: Block records missing a report file or in invalid status
            if status not in ("MATCHED", "RETRY_QUEUED") or not report_file:
                skipped.append({
                    "id": rec_id,
                    "usn": usn,
                    "reason": f"Record is ineligible with status '{status}' (no report image matched)."
                })
                continue

            # Execute safe guarded dispatch simulation (strictly no pywhatkit)
            safe_dispatch_whatsapp(phone, report_file, usn)

            # Update database record status and timestamp
            new_status = "SENT_SIMULATED"
            new_details = f"Simulated dispatch at {now_str} to {phone} with report '{report_file}'. (Safe test mode active)."

            cursor.execute(
                """
                UPDATE student_records
                SET status = ?, sent_at = ?, details = ?
                WHERE id = ?
                """,
                (new_status, now_str, new_details, rec_id)
            )

            dispatched.append({
                "id": rec_id,
                "usn": usn,
                "masked_phone": phone,
                "report_file": report_file,
                "status": new_status,
                "sent_at": now_str,
                "simulated": True
            })

        conn.commit()

    return jsonify({
        "success": True,
        "safe_mode": app.config.get("SAFE_TEST_MODE", True),
        "message": f"Successfully dispatched {len(dispatched)} report(s) in safe test mode.",
        "dispatched_count": len(dispatched),
        "skipped_count": len(skipped),
        "dispatched": dispatched,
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

            # 11. Verify that ff.csv exists anywhere in the archive (including subfolders)
            if not has_csv:
                raise ValueError("Required file 'ff.csv' was not found inside the ZIP archive.")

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

        # 13. Walk the extracted directory to locate ff.csv (supports subfolders)
        detected_csv_path = None
        for root, _, files in os.walk(target_extract_dir):
            for f in files:
                if f.lower() == "ff.csv":
                    detected_csv_path = os.path.relpath(os.path.join(root, f), target_extract_dir)
                    break
            if detected_csv_path:
                break

        # 14. Validate CSV and match USNs to report images
        summary, students = validate_and_match_reports(target_extract_dir, detected_csv_path)

        # 15. Persist processing history to SQLite database (parameterized queries)
        save_batch_history(batch_folder_name, detected_csv_path, summary, students)

        # 16. Return structured JSON with summary statistics and per-student details
        return jsonify({
            "success": True,
            "message": "Archive uploaded, validated, and reports matched successfully.",
            "batch_id": batch_folder_name,
            "csv_path": detected_csv_path,
            "summary": summary,
            "students": students
        }), 200

    except Exception as failure:
        # Guarantee full cleanup of temporary files and extracted folders on any failure
        cleanup_paths(saved_zip_path, target_extract_dir)
        return jsonify({"success": False, "error": str(failure)}), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
