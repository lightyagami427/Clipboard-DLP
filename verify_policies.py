import os, sys, io, django
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
django.setup()

from clipboardDLP.models import DLPPolicy
from security_callback import DetectionEngine, PolicyEngine

# 1. Clean slate
DLPPolicy.objects.filter(name__startswith='TP_').delete()

# 2. Setup Test Policies
DLPPolicy.objects.create(
    name='TP_SSN_ChatGPT', category='PII', action='BLOCK',
    blocked_destinations='chatgpt', allowed_sources='',
    is_enabled=True, priority=10
)

DLPPolicy.objects.create(
    name='TP_SourceCode_Gemini', category='INTELLECTUAL_PROPERTY', action='BLOCK',
    blocked_destinations='gemini', allowed_sources='',
    is_enabled=True, priority=5
)

DLPPolicy.objects.create(
    name='TP_Creds_Slack', category='CRED', action='BLOCK',
    blocked_destinations='slack, discord', allowed_sources='',
    is_enabled=True, priority=5
)

DLPPolicy.objects.create(
    name='TP_CC_WhatsApp_KeePass', category='FINANCIAL', action='BLOCK',
    blocked_destinations='whatsapp', allowed_sources='keepass, 1password',
    is_enabled=True, priority=10
)

DLPPolicy.objects.create(
    name='TP_CatchAll_IBAN', category='FINANCIAL', action='BLOCK',
    blocked_destinations='', allowed_sources='',
    is_enabled=True, priority=20  # highest
)

engine = DetectionEngine()
pe = PolicyEngine()

def run_test(name, text, src, dest, expected_action, exp_policy_str=None):
    findings = engine.detect(text)
    res = pe.evaluate(findings, src, dest)
    act = res['action_status']
    pol = res['policy_applied']
    
    status = "✅ PASS" if act == expected_action else "❌ FAIL"
    if exp_policy_str and pol:
        if exp_policy_str not in pol:
            status = f"❌ FAIL (Expected policy to contain '{exp_policy_str}', got '{pol}')"
    elif exp_policy_str and not pol:
        status = f"❌ FAIL (Expected policy, got None)"
        
    print(f"{status} | {name.ljust(45)} | Action: {act:7} | Policy: {pol or 'None'}")
    if status.startswith("❌"):
        print(f"    Sev: {res['severity_pct']}% | Categories: {res['categories']} | Findings: {[f.rule_name for f in findings]}")

print("="*80)
print("POLICY ENGINE TEST SUITE")
print("="*80)

# SCENARIO 1: Blacklist skip
ssn_text = "My SSN is 078-05-1120 for background check."
run_test("TC1: Restrict SSN to chatgpt -> Paste Notepad", ssn_text, "chrome", "notepad", "ALLOWED", None)

# SCENARIO 2: Blacklist hit
run_test("TC2: Restrict SSN -> Paste ChatGPT", ssn_text, "chrome", "chatgpt - google chrome", "BLOCKED", "TP_SSN")

# SCENARIO 3: Composite Findings (Source Code + Creds) overlapping
code_w_creds = '''def connect_db():
    # My mongodb creds
    uri = "mongodb://admin:secret123@cluster0.aws.com"
    return db.connect(uri)
''' + 'x'*100 # pad to trigger source code
run_test("TC3a: SourceCode+DBUri -> Paste Gemini", code_w_creds, "vscode", "google gemini", "BLOCKED", "TP_SourceCode")
run_test("TC3b: SourceCode+DBUri -> Paste Slack", code_w_creds, "vscode", "slack chat", "BLOCKED", "TP_Creds")
run_test("TC3c: SourceCode+DBUri -> Paste Notepad", code_w_creds, "vscode", "notepad", "ALLOWED", None)

# SCENARIO 4: Safe Source Override
cc_text = "Visa card 4532015112830366 expires 12/26"
run_test("TC4a: CC to WhatsApp -> No Safe Src", cc_text, "chrome", "whatsapp desktop", "BLOCKED", "TP_CC")
run_test("TC4b: CC to WhatsApp -> KeePass Src", cc_text, "KeePass Password Safe", "whatsapp desktop", "ALLOWED", "TP_CC")

# SCENARIO 5: Catch-All Policy
iban_text = "Send to IBAN: GB82WEST12345698765432 for invoice"
run_test("TC5a: IBAN to Notepad -> Catch-All", iban_text, "chrome", "notepad", "BLOCKED", "TP_CatchAll")
run_test("TC5b: IBAN to RandomApp -> Catch-All", iban_text, "chrome", "some obscure app", "BLOCKED", "TP_CatchAll")

# SCENARIO 6: No Match At All
run_test("TC6: AWS Key to Notepad -> No cloud policy", "AKIAIOSFODNN7EXAMPLE", "chrome", "notepad", "ALLOWED", None)

print("="*80)

# Cleanup
DLPPolicy.objects.filter(name__startswith='TP_').delete()
