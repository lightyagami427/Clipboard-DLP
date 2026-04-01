"""Quick verification test for all changes in this session."""
import os, sys, io, django
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
django.setup()

from clipboardDLP.models import DLPPolicy
from security_callback import DetectionEngine, PolicyEngine, security_callback, validate_ssn, validate_iban

DLPPolicy.objects.filter(name__startswith='VT_').delete()

engine = DetectionEngine()
pe = PolicyEngine()

print("=" * 65)
print("VERIFICATION: All changes from session")
print("=" * 65)

# 1. New rules
print("\n-- New: SSN rule --")
f = engine.detect("SSN: 078-05-1120")
assert any(x.rule_name == "US Social Security Number" for x in f), "SSN not detected"
print(f"  SSN detected, severity={f[0].severity}")

print("-- New: IBAN rule --")
f2 = engine.detect("IBAN: GB82WEST12345698765432 bank transfer")
assert any(x.rule_name == "IBAN" for x in f2), "IBAN not detected"
print(f"  IBAN detected, severity={f2[0].severity}")

# 2. DLPPolicy has no min_severity, no WARN
from django.db import models as dm
field_names = [f.name for f in DLPPolicy._meta.get_fields()]
assert 'min_severity' not in field_names, "min_severity should be removed"
print("\n-- Model: min_severity removed [PASS] --")
choices = dict(DLPPolicy.ACTION_CHOICES)
assert 'WARN' not in choices, "WARN should be removed from ACTION_CHOICES"
print("-- Model: WARN removed from ACTION_CHOICES [PASS] --")

# 3. Binary BLOCK/ALLOW: severity >= 0.5 -> BLOCKED
DLPPolicy.objects.create(
    name='VT_Test_Financial', category='FINANCIAL',
    action='BLOCK', blocked_destinations='telegram',
    is_enabled=True, priority=10
)
cc_text = "Card: 4532015112830366 cvv 123"
findings = engine.detect(cc_text)
result = pe.evaluate(findings, "notepad", "Telegram")
print(f"\n-- Binary BLOCK: CC to Telegram --")
print(f"  Severity: {result['severity_pct']}%  Action: {result['action_status']}")
assert result['action_status'] == 'BLOCKED'
assert result['severity_pct'] == 100.0
print("  [PASS]")

# 4. Default-deny: dest not in blocked list -> also BLOCKED (not ALLOWED)
result2 = pe.evaluate(findings, "notepad", "Slack")
print(f"\n-- Default-deny: CC to Slack (unspecified) --")
print(f"  Severity: {result2['severity_pct']}%  Action: {result2['action_status']}")
assert result2['action_status'] == 'BLOCKED', f"Expected BLOCKED got {result2['action_status']}"
print("  [PASS] Default-deny works")

# 5. No blocked_destinations -> catch-all -> BLOCKED
DLPPolicy.objects.create(
    name='VT_CatchAll', category='FINANCIAL',
    action='BLOCK', blocked_destinations='',
    is_enabled=True, priority=5
)
result3 = pe.evaluate(findings, "notepad", "Any Random App")
print(f"\n-- Catch-all policy (no blocked_destinations): Any dest --")
print(f"  Severity: {result3['severity_pct']}%  Action: {result3['action_status']}")
assert result3['action_status'] == 'BLOCKED'
print("  [PASS]")

# 6. Safe source -> severity * 0.4 -> ALLOWED
DLPPolicy.objects.create(
    name='VT_SafeSource', category='FINANCIAL',
    action='BLOCK', blocked_destinations='telegram',
    allowed_sources='keepass', is_enabled=True, priority=10
)
result4 = pe.evaluate(findings, "KeePass Password Manager", "Telegram")
print(f"\n-- Safe source (KeePass): CC to Telegram --")
print(f"  Severity: {result4['severity_pct']}%  Action: {result4['action_status']}")
assert result4['action_status'] == 'ALLOWED', f"Expected ALLOWED got {result4['action_status']}"
assert result4['severity_pct'] < 50.0
print("  [PASS]")

# 7. severity_pct is in result dict (no confidence_pct)
assert 'severity_pct' in result, "severity_pct should be in result"
assert 'confidence_pct' not in result, "confidence_pct should not be in result"
print("\n-- severity_pct present, confidence_pct removed [PASS] --")

# 8. policy_applied in result
assert result['policy_applied'] is not None
print(f"-- policy_applied = '{result['policy_applied']}' [PASS] --")

DLPPolicy.objects.filter(name__startswith='VT_').delete()

print("\n" + "=" * 65)
print("  ALL VERIFICATIONS PASSED!")
print("=" * 65)
