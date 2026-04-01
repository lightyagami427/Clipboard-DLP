"""
test_file_and_notifications.py
Tests:
  1. File scanning pipeline  - creates temp text files with sensitive data, reads them,
                               and verifies security_callback blocks them correctly
  2. win10toast notification - fires a real Windows toast to verify it works live
"""

import sys, os, tempfile
from pathlib import Path

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
try:
    import django; django.setup()
    print("Django ready")
except Exception as e:
    print(f"Django skipped: {e}")

from security_callback import security_callback

# ── constants mirrored from clipboard_monitor.py
FILE_MAX_BYTES   = 5 * 1024 * 1024
TEXT_EXTENSIONS  = {'.txt', '.csv', '.log', '.json', '.xml', '.py', '.js', '.html', '.md', '.sql'}
SEP = "-" * 62

# ─────────────────────────────────────────────
# PART 1: FILE SCANNING PIPELINE
# ─────────────────────────────────────────────

def scan_file(path_obj: Path) -> dict | None:
    """Mirrors the file scanning logic inside _scan_files_and_analyse()"""
    if not path_obj.is_file():
        return None
    if path_obj.suffix.lower() not in TEXT_EXTENSIONS:
        print(f"  Skipped (unsupported extension: {path_obj.suffix})")
        return None
    if path_obj.stat().st_size > FILE_MAX_BYTES:
        print(f"  Skipped (too large: {path_obj.stat().st_size / 1024 / 1024:.1f} MB)")
        return None
    with open(path_obj, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read(FILE_MAX_BYTES)
    if not content.strip():
        print(f"  Empty file - nothing to analyse")
        return None
    return security_callback(content, "Windows Explorer", "Unknown")


FILE_TESTS = [
    {
        "name"    : "CSV with credit card numbers",
        "ext"     : ".csv",
        "content" : "name,card_number,cvv\nJohn Doe,4111111111111111,737\nJane Doe,5500005555555559,456",
        "expect"  : "BLOCKED",
    },
    {
        "name"    : "Python source file with AWS key",
        "ext"     : ".py",
        "content" : "import boto3\nAWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\nAWS_SECRET_ACCESS_KEY = 'some_secret'\n",
        "expect"  : "BLOCKED",
    },
    {
        "name"    : "Plain meeting notes - should be ALLOWED",
        "ext"     : ".txt",
        "content" : "Q2 Planning\n- Review roadmap\n- Assign owners\n- Schedule follow-up",
        "expect"  : "ALLOWED",
    },
    {
        "name"    : "Binary/unsupported extension (.exe) - should be skipped",
        "ext"     : ".exe",
        "content" : "MZ\x90\x00\x03\x00",
        "expect"  : "SKIPPED",
    },
]

def run_file_tests():
    print(f"\n{'='*62}")
    print("  FILE SCANNING PIPELINE TEST")
    print(f"{'='*62}\n")

    for i, tc in enumerate(FILE_TESTS, 1):
        name    = tc["name"]
        ext     = tc["ext"]
        content = tc["content"]
        expect  = tc["expect"]

        print(f"Test {i}: {name}")
        print(SEP)

        with tempfile.NamedTemporaryFile(mode='w', suffix=ext,
                                         delete=False, encoding='utf-8',
                                         errors='ignore') as f:
            f.write(content)
            tmp_path = Path(f.name)

        try:
            result = scan_file(tmp_path)

            if result is None:
                action = "SKIPPED"
            else:
                action   = result["action_status"]
                severity = result["severity_score"]
                summary  = result["summary"]
                icon     = "BLOCKED" if action == "BLOCKED" else "ALLOWED"
                print(f"  Action   : {icon}")
                print(f"  Severity : {severity*100:.0f}%")
                print(f"  Summary  : {summary}")

            status = "PASS" if action == expect else "FAIL"
            print(f"  Result   : [{status}] expected={expect}, got={action}\n")
        finally:
            tmp_path.unlink(missing_ok=True)


# ─────────────────────────────────────────────
# PART 2: WINDOWS TOAST NOTIFICATION TEST
# ─────────────────────────────────────────────

def run_notification_test():
    print(f"\n{'='*62}")
    print("  WINDOWS-TOASTS REAL-TIME NOTIFICATION TEST")
    print(f"{'='*62}\n")

    try:
        from windows_toasts import Toast, WindowsToaster
        toaster = WindowsToaster("Clipboard DLP")

        print("  Firing BLOCK toast notification...")
        t = Toast()
        t.text_fields = [
            "Clipboard DLP \u2014 Paste Blocked",
            "Credit Card detected | Severity: 100%\nThis paste has been blocked."
        ]
        toaster.show_toast(t)
        print("  Block toast dispatched \u2014 check your Windows notification tray!")

        import time
        time.sleep(1)

        print("\n  Firing WARNING toast notification...")
        w = Toast()
        w.text_fields = [
            "Clipboard DLP \u2014 Warning",
            "Potentially sensitive data pasted.\nEmail address detected | Severity: 30%"
        ]
        toaster.show_toast(w)
        print("  Warning toast dispatched!\n")

    except ImportError:
        print("  windows-toasts not installed \u2014 run: pip install windows-toasts")

if __name__ == "__main__":
    run_file_tests()
    run_notification_test()
    print(f"{'='*62}")
    print("  All tests complete")
    print(f"{'='*62}\n")
