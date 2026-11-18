# Student Report Sender 📊

A secure, educational Flask web application designed for academic departments to automate student report card processing, verification, and simulated WhatsApp dispatch.

Built specifically for college mini-projects, lab examinations, and demonstrations, the application pairs student contact details from a CSV file (`ff.csv`) with corresponding report card images (`{USN}.jpg/.png`) packaged inside a ZIP archive.

> [!IMPORTANT]
> **SAFE TEST MODE IS STRICTLY ENFORCED:**
> Real WhatsApp messaging and `pywhatkit` browser automation are disabled by default (`app.config["SAFE_TEST_MODE"] = True`). The system validates files, tracks delivery history, and logs mock dispatches without sending external network messages.

---

## 🌟 Key Features

### 1. Multi-Layer Archive Security & Hardening
- **ZIP Bomb Defense:** Enforces strict entry limits (maximum 200 files) and streams uncompressed bytes in real time to enforce a 50 MB decompressed storage ceiling.
- **Zip Slip & Path Traversal Prevention:** Uses custom path resolution (`is_safe_path`) to neutralize directory traversal attacks (such as `../../evil.txt`), Windows drive-letter injections (`C:evil.txt`), UNC network shares, Alternate Data Streams (ADS), and symlinks.
- **Strict Whitelisting:** Only extracts `.csv`, `.jpg`, `.jpeg`, and `.png` files. All executable, script, or system files are rejected.
- **Atomic Cleanup:** Automatically purges all uploaded archives and extracted folders whenever a validation check fails.

### 2. Intelligent CSV & Report Matching
- **Case-Insensitive Column Normalization:** Automatically recognizes and normalizes headers such as `USN`, `usn`, `Phone`, `PHONE`, and `phone`. Ambiguous or duplicate columns are rejected with clear error messages.
- **Deep Archive Traversal:** Recursively searches the archive to locate `ff.csv` and report images, even when stored inside nested subdirectories.
- **Ambiguous Image Detection (`AMBIGUOUS_IMAGE`):** Flags conflicting images when files with the same base USN (e.g., `TEST001.jpg` and `TEST001.png`) exist in different subfolders, preventing arbitrary selection.
- **Multi-Encoding Support:** Handles UTF-8, UTF-8 with BOM, and fallback legacy encodings (`cp1252` / `latin1`).
- **Flexible Row Parsing:** Skips completely blank or whitespace-only rows, while strictly validating rows containing partial data.

### 3. Student Data Privacy & Phone Validation
- **E.164 Phone Format Validation:** Verifies international contact numbers (e.g., `+15550000001` or `+919876543210`).
- **End-to-End Phone Masking:** Phone numbers are strictly masked across all UI screens, API endpoints, logs, and database records (`***-***-1234`).
- **Zero Raw Data Persistence:** Raw phone numbers and report image binary contents are never written to the database.

### 4. SQLite Audit History & Batch Tracking
- Automatically records each upload batch, timestamp, CSV path, and processing metrics (`Total`, `Matched`, `Missing`, `Ambiguous`, `Invalid`).
- Database tables (`batches`, `student_records`) initialize automatically on startup with zero external database server required.
- Employs parameterized SQL queries (`?` placeholders) throughout to guarantee immunity from SQL injection.

### 5. Safe Retry Workflow
- Allows administrators to select eligible failed records (e.g., missing images or malformed numbers) and queue them for retry.
- Tracks `retry_count` and `last_retry_at` per record.
- Prevents redundant retries for records that are already queued or matched.

### 6. Pre-Flight Dispatch Preview & Simulation
- **Segregated Audit Modal:** Inspects eligible reports ready for mock dispatch alongside excluded/ineligible records with transparent reasons.
- **Duplicate Send Prevention:** Records marked as `SENT_SIMULATED` cannot be accidentally dispatched twice.
- **Detailed Timestamps:** Tracks exact dispatch timestamps (`sent_at`) displayed on status badges.

### 7. Faculty Authentication & Role-Based Access Control
- **Secure Registration & Login:** Faculty members register with their Faculty ID, full name, college email, department, and password.
- **Strong Password Hashing:** Passwords are cryptographically hashed using Werkzeug (`generate_password_hash` with scrypt/pbkdf2); plain-text passwords are never stored in SQLite.
- **Session-Based Route Protection (`@login_required`):** All sensitive operations (upload, viewing history, queuing retries, previewing, and simulating dispatches) require an active session. Unauthenticated browser visits redirect to `/login`, while unauthorized API calls return HTTP 401.
- **Logout & Safe Navigation:** Easy one-click logout that clears sessions immediately and displays active faculty details in the navigation bar.

### 8. Student Master Directory & Management (Stage 11)
- **Register Once, Reuse Across CIEs:** Faculty can register student details (Student Name, USN, Semester/Class, Parent WhatsApp number) into a permanent master database table (`students`).
- **Enforced Uniqueness & E.164 Phone Format:** Enforces unique, uppercase-normalized USNs and validates parent phone numbers against the international E.164 standard (`+<country_code><number>`).
- **Real-Time Directory Search:** Instant case-insensitive filtering across USN, Student Name, or Class/Semester.
- **Privacy Masking:** Parent phone numbers are strictly masked on all public dashboard views (`***-***-1234`).
- **CRUD Functionality:** Full Create, Read, Update (edit), and Delete capabilities with interactive modals and faculty route protection.

### 9. Database-Based Student Matching (Stage 12)
- **CSV-Free Bulk Upload:** Faculty can upload a ZIP archive containing solely report card images (`{USN}.jpg/.png`) without packaging an `ff.csv`.
- **Automatic Master Directory Lookup:** USNs are parsed directly from image filenames (e.g., `1MS21CS001.jpg` -> `1MS21CS001`) and matched against registered students in the permanent SQLite database to retrieve parent contact details.
- **Smart Record Classification:**
  - `MATCHED`: Registered student with a valid unique marks card image (eligible for dispatch).
  - `UNREGISTERED_STUDENT`: Report image uploaded for a USN not registered in the student master directory.
  - `MISSING_REPORT`: Student registered in the master directory but missing an uploaded report image in the current batch.
  - `AMBIGUOUS_IMAGE`: Multiple report images with conflicting extensions or subfolder paths for the same USN.
- **Backwards Compatibility (Dual Mode):** If `ff.csv` is packaged in the ZIP, the system seamlessly defaults to CSV-based matching mode. If omitted, it automatically switches to database-driven matching.
- **Full Privacy & Security:** Maintains strict file type whitelisting, decompression limits, and masked phone representations across UI and database history.

### 10. Separate Student & Parent WhatsApp Numbers (Stage 13)
- **Dual Contact Persistence:** Permanent student master directory stores separate contact numbers: `student_phone` (direct student communication) and `parent_phone` (parent report card delivery).
- **International E.164 Validation:** Validates both student and parent numbers independently, ensuring international country codes (`+`) and 10–15 total digits.
- **Dual Masking on Directory UI:** Both student and parent contact numbers are displayed in masked format (`***-***-1234`) across the directory table and REST API responses to ensure comprehensive student data privacy.
- **Non-Destructive Database Migration:** Automatically checks and applies schema alterations (`ALTER TABLE students ADD COLUMN ...`) preserving existing records and backwards-compatible with legacy single-phone inputs.
- **Role-Based Protection:** Only authenticated faculty members with active sessions can access, add, edit, or delete student contact information.

### 11. PyWhatKit WhatsApp Integration (Stage 14)
- **Dual-Recipient Dispatch via USN Matching:** Sends each student's matched marks card image to both `student_phone` and `parent_phone` using database USN directory lookup.
- **Faculty Pre-Flight Confirmation:** WhatsApp dispatches require explicit faculty preview inspection (`/api/send/preview`) and confirmation (`/api/send/confirm`) before execution.
- **Safe Test Simulation by Default:** `SAFE_TEST_MODE = True` is enforced by default, preventing unexpected network traffic or browser automation while logging mock dispatches as `SENT_SIMULATED`.
- **Independent Recipient Status Tracking:** Tracks `student_send_status` and `parent_send_status` separately in SQLite (`PENDING`, `SENT_SIMULATED`, `SENT`, `FAILED`) with individual timestamps and error logs.
- **Duplicate Send Prevention & Granular Retries:** Blocks redundant dispatches per recipient and allows faculty to retry failed dispatches individually (student only, parent only, or both).
- **Failure & Exception Handling:** Wraps WhatsApp Web calls in comprehensive exception blocks to gracefully catch and record timeouts, network loss, and PyAutoGUI GUI errors without crashing.
- **Python 3.12 Compatibility:** Implements lazy loading for PyWhatKit to prevent top-level internet connection check crashes in offline test environments.

---

## 🛠️ Technology Stack

| Layer | Technology | Details |
|---|---|---|
| **Backend Framework** | Flask 3.x | Lightweight Python WSGI web framework |
| **Authentication** | Werkzeug Security | Secure password hashing (`generate_password_hash` & `check_password_hash`) and session-based access control |
| **Messaging Engine** | PyWhatKit 5.4 & PyWin32 | Python WhatsApp Web automation wrapper with clipboard handling and guarded safe simulation mode |
| **Data Processing** | Pandas 2.x | High-performance CSV parsing and tabular normalization |
| **Database** | SQLite 3 | Embedded zero-configuration SQL database |
| **Language** | Python 3.10+ | Tested on Python 3.12 |
| **Frontend** | Vanilla HTML5, CSS3, JS | Pure standards-based UI with zero external CDN dependencies |
| **Security Methods** | Safe DOM (`textContent`) | Immune to Cross-Site Scripting (XSS) attacks |
| **Testing** | Python `unittest` | Comprehensive 95-test automated verification suite |

---

## 📁 Project Directory Structure

```text
report_sender/
│
├── app.py                     # Main Flask backend application (routes, auth, validation, DB, API)
├── generate_test_zip.py       # Helper utility to create 'sample_reports.zip' test suite
├── requirements.txt           # Python package dependencies (Flask, pandas)
├── reports.db                 # SQLite database (auto-generated on app launch)
├── sample_reports.zip         # Generated test archive containing mixed test cases
│
├── templates/                 # Jinja2 HTML templates
│   ├── login.html             # Faculty portal sign-in page
│   ├── register.html          # Faculty account registration page
│   ├── index.html             # Dashboard: archive upload, live progress, matching summary
│   ├── history.html           # History & Audit: batch logs, retries, dispatch preview modal
│   └── students.html          # Student Directory: registration, search, edit, delete
│
├── tests/                     # Automated unit and integration tests (95 tests total)
│   ├── test_stage2_validation.py             # Validation, security, Zip Slip, simulation workflow tests
│   ├── test_stage10_auth.py                  # Faculty authentication, session management, route protection
│   ├── test_stage11_students.py              # Permanent student directory CRUD, phone format validation
│   ├── test_stage12_db_matching.py           # Database-driven USN matching without CSV dependency
│   ├── test_stage13_student_parent_phones.py # Separate student and parent WhatsApp contact tracking
│   └── test_stage14_pywhatkit_dispatch.py    # PyWhatKit integration, dual-sending, failure handling
│
├── uploads/                   # Temporary directory for uploaded .zip archives (auto-created, git-ignored)
└── extracted_reports/         # Temporary directory for isolated batch extractions (auto-created, git-ignored)
```

---

## 📋 Prerequisites

Before setting up the project, ensure you have:
1. **Windows 10 or 11** with **Windows PowerShell** or Command Prompt.
2. **Python 3.10 or higher** installed.
   - Verify by running:
     ```powershell
     python --version
     ```
   - Ensure "Add Python to PATH" was checked during installation.

---

## 🚀 Setup & Installation (Windows PowerShell)

Follow these step-by-step instructions to set up the project on Windows:

### 1. Open Windows PowerShell and Navigate to the Project Folder
```powershell
cd C:\Users\Ganavi\Documents\report_sender
```

### 2. Create a Virtual Environment
Isolating dependencies inside a virtual environment prevents conflicts with system packages:
```powershell
python -m venv venv
```

### 3. Activate the Virtual Environment
```powershell
.\venv\Scripts\Activate.ps1
```

> [!NOTE]
> If PowerShell displays a `Script Execution Policy` restriction error (`PSSecurityException`), run the following command in PowerShell, then try activating again:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
> ```

When active, your PowerShell prompt will display `(venv)` at the beginning of the line.

### 4. Install Dependencies
```powershell
pip install -r requirements.txt
```

---

## 🏃 Running the Application

### 1. Start the Flask Server
Ensure your virtual environment is active, then launch:
```powershell
python app.py
```

The console will indicate that the application is running:
```text
 * Serving Flask app 'app'
 * Debug mode: on
 * Running on http://127.0.0.1:5000
```

### 2. Open the Web Application
Open your web browser (Chrome, Edge, Firefox) and navigate to:
```text
http://127.0.0.1:5000
```

---

## 🧪 Generating Test Data

The project includes an automated test data generator that creates a complete test suite archive (`sample_reports.zip`) containing a realistic mix of valid, missing, ambiguous, and invalid student records.

To generate the test archive:
```powershell
python generate_test_zip.py
```

### Included Test Cases in `sample_reports.zip`:
| USN | Parent Phone | File Status | Expected Dashboard Status |
|---|---|---|---|
| `TEST001` | `+15550000001` | `TEST001.jpg` present | `MATCHED` |
| `TEST002` | `+15550000002` | No image provided | `MISSING_REPORT` |
| `TEST003` | `+15550000003` | `TEST003.PNG` in subfolder | `MATCHED` (case-insensitive ext) |
| `TEST004` | `+15550000004` | Two conflicting `TEST004` images | `AMBIGUOUS_IMAGE` |
| `TEST005` | `15550000005`  | Missing `+` country code | `INVALID_PHONE` |
| `TEST006` | `+1555`        | Number too short (<7 digits) | `INVALID_PHONE` |
| `TEST001` | `+15550000001` | Duplicate USN row | `DUPLICATE_USN` |
| Blank row | Empty strings  | Trailing blank line | *Silently ignored* |

---

## 🚦 Testing the Complete User Workflow

1. **Upload & Match:**
   - On the homepage (`http://127.0.0.1:5000`), drag or select `sample_reports.zip`.
   - Click **Upload & Process Archive**.
   - Review the Summary Cards (`Total`, `Matched`, `Missing`, `Ambiguous`, `Invalid`).
   - Click **`🚀 View in History & Dispatch Reports →`**.

2. **Retry Failed Records:**
   - On the History page (`/history`), check the checkboxes next to failed records.
   - Click **`🔄 Retry Selected (N)`**.
   - Notice the status updates to `RETRY_QUEUED` with an updated retry counter and timestamp.

3. **Pre-Flight Preview & Simulated Dispatch:**
   - Click **`👁️ Preview & Dispatch Eligible Reports`**.
   - Review the modal tabs:
     - **Eligible to Dispatch:** Preview matched students and sample message bodies.
     - **Ineligible / Excluded:** Review excluded records and the exact reason they cannot be messaged.
   - Click **Confirm & Simulate Send**.
   - Status transitions to `SENT_SIMULATED` with an emerald badge and timestamp (`🕒 YYYY-MM-DD HH:MM:SS`).
   - Clicking dispatch a second time safely blocks duplicate sends.

---

## 🔬 Running Automated Tests

The application features a comprehensive test suite covering CSV validation, image disambiguation, path security, extraction cleanup, database transactions, retry workflows, and simulated dispatches.

To execute the test suite:
```powershell
python -m unittest discover tests
```

Expected result:
```text
...............................................................................................
----------------------------------------------------------------------
Ran 95 tests in 5.71s

OK
```

---

## 🔧 Troubleshooting & Common Issues

### 1. PowerShell Script Execution Error
- **Symptom:** `Activate.ps1 cannot be loaded because running scripts is disabled on this system.`
- **Solution:** Run this command in your PowerShell window:
  ```powershell
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
  ```

### 2. Address Already in Use (`Port 5000`)
- **Symptom:** `OSError: [WinError 10048] Only one usage of each socket address is normally permitted.`
- **Solution:** Another instance of Flask or a background process is holding port 5000. Terminate it in PowerShell:
  ```powershell
  Get-Process -Id (Get-NetTCPConnection -LocalPort 5000).OwningProcess | Stop-Process -Force
  ```
  Or change the port in `app.py`:
  ```python
  app.run(host="127.0.0.1", port=5001, debug=True)
  ```

### 3. `ModuleNotFoundError: No module named 'flask'`
- **Symptom:** Python throws a module error when running `app.py`.
- **Solution:** Ensure the virtual environment is activated (`.\venv\Scripts\Activate.ps1`) before executing Python.

### 4. Database Schema Reset
- **Symptom:** You want to reset the database and start with clean history.
- **Solution:** Stop Flask (`Ctrl+C`), delete `reports.db` in the root folder, and restart `app.py`. The schema will recreate automatically.

---

## 🎓 Viva Voce & Examiner Q&A Reference

**Q1: Why does this application enforce SAFE_TEST_MODE instead of sending real WhatsApp messages?**
> **Answer:** In academic and evaluation environments, real WhatsApp automation through browser wrappers (like `pywhatkit`) can lead to account bans from WhatsApp for automated mass messaging, incurs potential costs, and exposes real student contact information. `SAFE_TEST_MODE` models the entire dispatch lifecycle—including pre-flight checks, audit logs, duplicate send safeguards, and status transitions—while preserving complete data privacy and safety.

**Q2: What is a Zip Slip vulnerability, and how does the application defend against it?**
> **Answer:** A Zip Slip vulnerability occurs when a malicious ZIP archive contains relative filenames with directory traversal tokens (e.g., `../../Windows/System32/calc.exe`). When extracted naively, it overwrites critical files outside the target directory. The application implements `is_safe_path()`, which resolves canonical paths (`os.path.realpath`) and verifies that the destination strictly begins with the intended extraction directory before any file is extracted. It also validates against Windows drive letters, UNC shares, and symlinks.

**Q3: How does the application protect against Cross-Site Scripting (XSS) on the frontend?**
> **Answer:** Dynamic data originating from uploaded CSVs or user input is injected into the DOM exclusively using safe methods like `element.textContent` and `document.createElement()`, rather than `innerHTML`. This ensures that even if a student name or USN contains `<script>alert('xss')</script>`, the browser interprets it purely as plaintext rather than executable code.

**Q4: How does Database-Based Student Matching (Stage 12) improve real-world faculty workflow over CSV uploads?**
> **Answer:** In traditional CSV workflows, faculty had to recreate or re-upload a student contact spreadsheet for every single Continuous Internal Evaluation (CIE) or semester exam. With the Student Master Directory (Stage 11) and Database Matching (Stage 12), faculty register student USNs and parent contact details once. Subsequent report deliveries require only uploading the ZIP containing report images named after the student USN (`{USN}.jpg/.png`). The backend automatically parses the USN from the filename, matches it with the SQLite directory, and retrieves the verified phone number.

**Q5: How does the system handle students who are missing from the upload or images without registered students?**
> **Answer:** The database matching engine classifies records into four unambiguous states: `MATCHED` (valid registered student with corresponding image), `MISSING_REPORT` (student registered in database but omitted from the uploaded ZIP), `UNREGISTERED_STUDENT` (report card image present in the ZIP, but USN has not yet been registered in the database), and `AMBIGUOUS_IMAGE` (duplicate conflicting images for the same USN). Only `MATCHED` records are marked eligible for dispatch, ensuring messages are never sent to unregistered or unverified recipients.

**Q6: Why is it important to store separate student and parent WhatsApp numbers, and how does the application handle schema migration safely?**
> **Answer:** In academic communication, college notices and academic reports have different intended audiences: reports are sent to parents/guardians, while class announcements may target students directly. Storing separate `student_phone` and `parent_phone` columns ensures data integrity and prevents misdirection. For schema migration, the application queries SQLite's `PRAGMA table_info(students)` on startup and issues non-destructive `ALTER TABLE students ADD COLUMN ...` queries if the new columns are missing, copying existing data from the legacy column so no student records are lost or corrupted.

**Q7: How does Stage 14 integrate PyWhatKit for dual-recipient dispatch, and what safeguards are in place?**
> **Answer:** Stage 14 integrates `pywhatkit.sendwhats_image()` to dispatch each student's marks card image to both `student_phone` and `parent_phone` using USN matching against the master directory. The architecture enforces three vital safeguards: (1) **Pre-Flight Confirmation:** Dispatches require faculty review and explicit confirmation via modal approval; (2) **Default Safe Simulation:** `SAFE_TEST_MODE = True` prevents real messaging and browser popups during testing while tracking simulated dispatches; and (3) **Independent Recipient State & Fault Isolation:** If sending to one recipient fails (due to WhatsApp Web timeouts or network issues), the other recipient can still succeed, the failure is logged under `PARTIAL_FAILURE`, and faculty can retry the failed recipient individually without causing duplicate sends to the successfully messaged recipient.

---

## 👥 How Teammates Can Contribute / Team Workflow

If you are a teammate joining or continuing work on this project, follow this guide to get running immediately:

### 1. Clone the Repository
```powershell
git clone https://github.com/YOUR_USERNAME/student-report-sender.git
cd student-report-sender
```

### 2. Set Up the Local Python Environment
Create a clean virtual environment and install all dependencies:
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Run the Application
```powershell
python app.py
```
Open your browser at `http://127.0.0.1:5000`.

### 4. Faculty Sign-In & Initial Data
- The database (`reports.db`) initializes automatically on first run.
- A default faculty account is pre-seeded for quick local development:
  - **Username:** `faculty01`
  - **Password:** `password123`
- Or click **Register** on the login page to create your own faculty credentials.
- 3 demo students (`TEST001`, `TEST002`, `TEST003`) are automatically populated in the Student Directory.

### 5. Generate Test Archives
To generate a comprehensive test ZIP archive with sample marks cards and edge cases:
```powershell
python generate_test_zip.py
```
Upload the generated `sample_reports.zip` on the dashboard to test the matching and preview flows.

### 6. Run the Test Suite Before Pushing Changes
Always run all 95 automated tests to ensure no regressions:
```powershell
python -m unittest discover -s tests -v
```

### 7. Contributing Guidelines
- **Always preserve Safe Test Mode:** Never hardcode `SAFE_TEST_MODE = False` in `app.py`. Live sending must remain strictly opt-in via environment variables.
- **Never commit databases or private contact info:** Keep `reports.db`, `uploads/`, `extracted_reports/`, and `PyWhatKit_DB.txt` inside `.gitignore`.
- **Write tests for new features:** Ensure any new endpoints, database fields, or routes have corresponding unit tests under `tests/`.

---

## 📜 License & Academic Integrity

This project is developed for educational purposes as a college mini-project. When presenting this project, always retain comments and architectural documentation demonstrating adherence to cybersecurity and safe coding practices.

