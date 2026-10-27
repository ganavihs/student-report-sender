"""
generate_test_zip.py
====================
Utility script to generate 'sample_reports.zip' for testing the Report Sender web app.

WHY THIS SCRIPT EXISTS:
- Quickly recreates a safe test ZIP containing dummy student data (+1555000000X and TEST00X USNs).
- Provides a comprehensive mix of test cases:
  1. Matched reports (lowercase and uppercase extensions: .jpg, .png, .jpeg)
  2. Missing report image
  3. Ambiguous duplicate report images in different subfolders
  4. Invalid phone format (missing '+' country code)
  5. Invalid phone format (too short)
  6. Duplicate USN
  7. Empty / blank USN
  8. Trailing blank rows (safely ignored)
  9. Case-variant CSV headers (usn, Phone)
- Creates valid 1x1 pixel image files so image viewers can open them without errors.
"""

import os
import zipfile

# Minimal valid 1x1 pixel JPEG binary
TINY_JPEG = (
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00\xff\xdb\x00C\x00"
    b"\x08\x06\x06\x07\x06\x05\x08\x07\x07\x07\t\t\x08\n\x0c\x14\r\x0c\x0b\x0b\x0c\x19"
    b"\x12\x13\x0f\x14\x1d\x1a\x1f\x1e\x1d\x1a\x1c\x1c $.\' \",#\x1c\x1c(7),01444\x1f\'"
    b"9=82<.342\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xc4\x00\x1f\x00"
    b"\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03"
    b"\x04\x05\x06\x07\x08\t\n\x0b\xff\xda\x00\x08\x01\x01\x00\x00?\x00\xbf\x00\xff\xd9"
)

# Minimal valid 1x1 pixel PNG binary
TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00"
    b"\x00\x1f\x15c4\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfe\xa74v\xb1"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)

# CSV data featuring diverse real-world validation scenarios
# Notice: 'usn,Phone' tests case-insensitive header normalization
CSV_DATA = """usn,Phone
TEST001,+15550000001
TEST002,+15550000002
TEST003,+15550000003
TEST004,+15550000004
TEST005,15550000005
TEST006,+1555
TEST001,+15550000001
TEST007,+15550000007
,+15550000008
,
   ,   
"""

def create_sample_zip(output_path="sample_reports.zip"):
    print(f"Creating '{output_path}'...")
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zip_file:
        # 1. Write the main CSV file
        zip_file.writestr("ff.csv", CSV_DATA)

        # 2. Write report images
        # test001.jpg (lowercase name to demonstrate case-insensitivity)
        zip_file.writestr("test001.jpg", TINY_JPEG)

        # TEST002.png (uppercase PNG to test PNG extension handling)
        zip_file.writestr("TEST002.png", TINY_PNG)

        # TEST003.jpeg (JPEG extension test)
        zip_file.writestr("TEST003.jpeg", TINY_JPEG)

        # TEST007 has duplicate images in two subfolders (tests AMBIGUOUS_IMAGE)
        zip_file.writestr("folderA/test007.jpg", TINY_JPEG)
        zip_file.writestr("folderB/TEST007.png", TINY_PNG)

        # NOTE: TEST004 has NO image in the zip (tests MISSING_REPORT)
        # NOTE: TEST005 has an invalid phone number without '+' (tests INVALID_PHONE)
        # NOTE: TEST006 has a phone number with fewer than 10 digits (tests INVALID_PHONE)
        # NOTE: Second TEST001 row tests DUPLICATE_USN
        # NOTE: Empty USN row tests INVALID_USN
        # NOTE: Trailing blank rows are ignored automatically

    print(f"[SUCCESS] '{output_path}' created successfully!")
    print("Test cases included in ff.csv:")
    print("  1. TEST001 -> Matched with 'test001.jpg' (case-insensitive test)")
    print("  2. TEST002 -> Matched with 'TEST002.png'")
    print("  3. TEST003 -> Matched with 'TEST003.jpeg'")
    print("  4. TEST004 -> Missing Image (tests MISSING_REPORT status)")
    print("  5. TEST005 -> Invalid Phone (missing '+' country code)")
    print("  6. TEST006 -> Invalid Phone (too short, < 10 digits)")
    print("  7. TEST001 -> Duplicate USN (tests DUPLICATE_USN status)")
    print("  8. TEST007 -> Ambiguous Image (tests AMBIGUOUS_IMAGE status)")
    print("  9. [Empty] -> Empty USN (tests INVALID_USN status)")
    print(" 10. [Blank rows] -> Trailing blank rows safely ignored")


if __name__ == "__main__":
    create_sample_zip()
