import os
import re
import uuid
import shutil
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

# Ensure required storage folders exist at startup to prevent FileNotFoundError
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(EXTRACT_FOLDER, exist_ok=True)

# Security constraints for ZIP archives
ALLOWED_INNER_EXTENSIONS = {".csv", ".jpg", ".jpeg", ".png"}
MAX_ZIP_ENTRIES = 200                         # Prevents inode exhaustion / huge loop attacks
MAX_UNCOMPRESSED_SIZE = 50 * 1024 * 1024     # 50 MB limit to defend against ZIP bombs


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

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
    WHY: Protects against the 'Zip Slip' vulnerability where malicious archives
    contain relative filenames like '../../app.py' to overwrite system files.
    """
    abs_base = os.path.abspath(base_dir)
    abs_target = os.path.abspath(os.path.join(base_dir, target_path))
    # Target must either be base directory or a subpath inside it
    return abs_target.startswith(abs_base + os.sep) or abs_target == abs_base


def validate_and_match_reports(target_extract_dir: str, csv_relative_path: str):
    """
    Reads ff.csv with pandas, validates student records, and matches each USN
    to its corresponding report image.

    WHY pandas?
    - Automatically handles CSV edge-cases (quotes, whitespace, different line endings).
    - dtype=str prevents pandas from dropping leading zeros (e.g. USN '0042') or converting
      phone numbers like '+15550000001' into floating-point numbers or scientific notation.

    WHY case-insensitive matching?
    - Staff may save images as 'test001.jpg' while the CSV lists 'TEST001'. Normalizing
      both sides to lowercase ensures dependable matching regardless of operating system.
    """
    full_csv_path = os.path.join(target_extract_dir, csv_relative_path)

    # 1. Read CSV using pandas with dtype=str to preserve exact text representation
    try:
        df = pd.read_csv(full_csv_path, dtype=str, encoding="utf-8-sig", keep_default_na=False)
    except pd.errors.EmptyDataError:
        raise ValueError("The uploaded 'ff.csv' file is empty.")

    if df.empty:
        raise ValueError("The uploaded 'ff.csv' contains no data rows.")

    # 2. Strip whitespace from column headers to prevent accidental spacing issues
    df.columns = [col.strip() for col in df.columns]

    # 3. Require presence of 'USN' and 'Phone' columns
    required_cols = {"USN", "Phone"}
    if not required_cols.issubset(df.columns):
        raise ValueError(
            f"CSV is missing required columns. Expected 'USN' and 'Phone', but found: {list(df.columns)}"
        )

    # 4. Build case-insensitive index of all extracted images
    # Maps lowercase base name (e.g., 'test001') -> relative file path
    image_lookup = {}
    for root, _, files in os.walk(target_extract_dir):
        for f in files:
            # Skip hidden files
            if f.startswith("."):
                continue
            stem, ext = os.path.splitext(f)
            if ext.lower() in {".jpg", ".jpeg", ".png"}:
                rel_path = os.path.relpath(os.path.join(root, f), target_extract_dir)
                norm_stem = stem.strip().lower()
                # Store the first occurrence if multiple exist
                if norm_stem not in image_lookup:
                    image_lookup[norm_stem] = rel_path

    # 5. Row-by-row validation & matching
    seen_usns = set()
    summary = {"total": 0, "matched": 0, "missing": 0, "invalid": 0}
    students = []

    for index, row in df.iterrows():
        raw_usn = str(row.get("USN", "")).strip()
        raw_phone = str(row.get("Phone", "")).strip()
        masked = mask_phone(raw_phone)
        report_file = None

        # Check A: Empty USN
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
                details = f"Invalid phone format. Must begin with '+' and country code, followed by 10-15 digits."
                summary["invalid"] += 1

            else:
                # Check D: Case-insensitive image matching ({USN}.jpg/jpeg/png)
                usn_key = raw_usn.lower()
                if usn_key in image_lookup:
                    status = "MATCHED"
                    report_file = image_lookup[usn_key]
                    details = "Report image matched successfully."
                    summary["matched"] += 1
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

    return summary, students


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
    extracts contents into an isolated batch directory, and matches
    CSV student entries with their corresponding report images.
    """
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
        if os.path.exists(saved_zip_path):
            os.remove(saved_zip_path)
        return jsonify({"success": False, "error": "Uploaded file is corrupted or not a valid ZIP archive."}), 400

    # 7. Create a unique isolated extraction folder under extracted_reports/
    batch_folder_name = f"batch_{timestamp_prefix}_{uuid.uuid4().hex[:6]}"
    target_extract_dir = os.path.join(EXTRACT_FOLDER, batch_folder_name)
    os.makedirs(target_extract_dir, exist_ok=True)

    try:
        with zipfile.ZipFile(saved_zip_path, "r") as zip_ref:
            entries = zip_ref.infolist()

            # 8. Check if archive is empty
            if not entries:
                raise ValueError("ZIP archive contains no files.")

            # 9. Limit maximum entry count
            if len(entries) > MAX_ZIP_ENTRIES:
                raise ValueError(
                    f"ZIP contains {len(entries)} items, which exceeds the safety limit of {MAX_ZIP_ENTRIES} entries."
                )

            # 10. Check total uncompressed size & inspect every member path
            total_uncompressed_size = 0
            has_csv = False

            for member in entries:
                total_uncompressed_size += member.file_size
                if total_uncompressed_size > MAX_UNCOMPRESSED_SIZE:
                    raise ValueError(
                        f"Uncompressed archive size exceeds safety limit of {MAX_UNCOMPRESSED_SIZE // (1024 * 1024)} MB."
                    )

                # Path traversal / Zip Slip validation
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

            # 12. Safe extraction
            zip_ref.extractall(target_extract_dir)

    except Exception as validation_error:
        # Clean up both the uploaded ZIP and the batch folder on any validation failure
        if os.path.exists(saved_zip_path):
            os.remove(saved_zip_path)
        shutil.rmtree(target_extract_dir, ignore_errors=True)
        return jsonify({"success": False, "error": str(validation_error)}), 400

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
    try:
        summary, students = validate_and_match_reports(target_extract_dir, detected_csv_path)
    except Exception as match_error:
        # Clean up on data processing error
        if os.path.exists(saved_zip_path):
            os.remove(saved_zip_path)
        shutil.rmtree(target_extract_dir, ignore_errors=True)
        return jsonify({"success": False, "error": str(match_error)}), 400

    # 15. Return structured JSON with summary statistics and per-student details
    return jsonify({
        "success": True,
        "message": "Archive uploaded, validated, and reports matched successfully.",
        "batch_id": batch_folder_name,
        "csv_path": detected_csv_path,
        "summary": summary,
        "students": students
    }), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)