"""
seed_target_rules.py
Backfills the new target_rules field on all existing DLP policies,
then runs end-to-end verification to confirm precision targeting is working.
"""
import os, django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
django.setup()

from clipboardDLP.models import DLPPolicy
from security_callback import security_callback

SEP = "-" * 70

# ─────────────────────────────────────────────
# STEP 1: Seed target_rules on existing policies
# ─────────────────────────────────────────────
print("=" * 70)
print("  STEP 1 — Seeding target_rules on existing policies")
print("=" * 70)

POLICY_TARGETS = {
    "Block Aadhar numbers":            "Aadhaar Card",
    "Block Source Code":               "Source Code",
    "Strict Database Keys":            "AWS Access Key, AWS Secret Key, Google Cloud API Key, Database Connection String",
    "Block Credit Cards to chat apps": "Credit Card, CVV Code",
}

for name, targets in POLICY_TARGETS.items():
    updated = DLPPolicy.objects.filter(name=name).update(target_rules=targets)
    status = "OK" if updated else "NOT FOUND"
    print(f"  [{status}] {name}")
    print(f"        -> Targets: [{targets}]")

print()

# ─────────────────────────────────────────────
# STEP 2: Verification tests
# ─────────────────────────────────────────────
print("=" * 70)
print("  STEP 2 — Precision Targeting Verification Tests")
print("=" * 70)

TESTS = [
    # ── PII: Aadhaar (should BLOCK to WhatsApp — policy targets it specifically)
    {
        "label":    "Aadhaar → WhatsApp",
        "text":     "My Aadhaar number is 472843739210 for UID verification",
        "src":      "Notepad",
        "dst":      "WhatsApp",
        "expected": "BLOCKED",
    },
    # ── PII: PAN Card (should ALLOW to WhatsApp — policy only targets Aadhaar now)
    {
        "label":    "PAN Card → WhatsApp (false positive FIXED)",
        "text":     "My PAN for income tax is ABCDE1234F",
        "src":      "Notepad",
        "dst":      "WhatsApp",
        "expected": "ALLOWED",
    },
    # ── PII: Aadhaar → ChatGPT (explicitly allowed destination)
    {
        "label":    "Aadhaar → ChatGPT (allowed destination)",
        "text":     "My Aadhaar UID is 472843739210",
        "src":      "Notepad",
        "dst":      "ChatGPT - Google Chrome",
        "expected": "ALLOWED",
    },
    # ── Financial: Credit Card → WhatsApp (should BLOCK)
    {
        "label":    "Credit Card → WhatsApp",
        "text":     "Pay with Visa card 4532015112830366 CVV 737",
        "src":      "Notepad",
        "dst":      "WhatsApp",
        "expected": "BLOCKED",
    },
    # ── Financial: IBAN → WhatsApp (IBAN not in credit card policy — should ALLOW)
    {
        "label":    "IBAN → WhatsApp (not targeted by credit card policy)",
        "text":     "Transfer to IBAN GB29NWBK60161331926819",
        "src":      "Notepad",
        "dst":      "WhatsApp",
        "expected": "ALLOWED",
    },
    # ── Cloud: AWS Key → different app (global block — no destinations configured)
    {
        "label":    "AWS Access Key → Chrome (global block)",
        "text":     "AWS key: AKIAIOSFODNN7EXAMPLE",
        "src":      "Notepad",
        "dst":      "Google Chrome",
        "expected": "BLOCKED",
    },
    # ── IP: Source Code → ChatGPT (policy blocks it)
    {
        "label":    "Source Code → ChatGPT",
        "text":     "def encrypt(key, payload):\n    secret = 'SYSTEM_SALT'\n    return crypto.encrypt(payload + secret, key)\n",
        "src":      "VS Code",
        "dst":      "ChatGPT - Google Chrome",
        "expected": "BLOCKED",
    },
    # ── IP: Source Code → Notepad (allowed destination)
    {
        "label":    "Source Code → Notepad (trusted destination)",
        "text":     "def encrypt(key, payload):\n    secret = 'SYSTEM_SALT'\n    return crypto.encrypt(payload + secret, key)\n",
        "src":      "VS Code",
        "dst":      "Notepad",
        "expected": "ALLOWED",
    },
]

passed = 0
failed = 0

for i, tc in enumerate(TESTS, 1):
    result      = security_callback(tc["text"], tc["src"], tc["dst"])
    action      = result["action_status"]
    severity    = result["severity_score"]
    summary     = result["summary"]
    policy      = result.get("policy_applied") or "—"
    expected    = tc["expected"]
    ok          = action == expected

    icon = "PASS" if ok else "FAIL"
    if ok:
        passed += 1
    else:
        failed += 1

    print(f"\nTest {i}: {tc['label']}")
    print(SEP)
    print(f"  From     : {tc['src']}")
    print(f"  To       : {tc['dst']}")
    print(f"  Action   : {action}  (expected: {expected})  [{icon}]")
    print(f"  Severity : {severity * 100:.0f}%")
    print(f"  Policy   : {policy}")
    print(f"  Summary  : {summary}")

print()
print("=" * 70)
print(f"  Results: {passed} PASSED / {failed} FAILED out of {len(TESTS)} tests")
print("=" * 70)
