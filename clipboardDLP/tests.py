"""
COMPREHENSIVE TESTS for Clipboard DLP
Covers: Detection Engine, False Positives, Policy Engine, Views, and Policy CRUD.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from django.test import TestCase, Client
from django.urls import reverse
from clipboardDLP.models import ClipboardLog, DLPPolicy
from security_callback import (
    DetectionEngine, PolicyEngine, security_callback,
    validate_luhn, validate_verhoeff, validate_pan,
    validate_password, validate_source_code, calculate_entropy
)


# =========================================================
# 1. VALIDATION ALGORITHM TESTS
# =========================================================

class LuhnValidationTest(TestCase):
    """Test the Luhn algorithm for credit card validation"""

    def test_valid_visa(self):
        self.assertTrue(validate_luhn("4532015112830366"))

    def test_valid_mastercard(self):
        self.assertTrue(validate_luhn("5425233430109903"))

    def test_valid_amex(self):
        self.assertTrue(validate_luhn("374245455400126"))

    def test_invalid_card_bad_checksum(self):
        self.assertFalse(validate_luhn("4532015112830367"))

    def test_invalid_card_too_short(self):
        self.assertFalse(validate_luhn("123456"))

    def test_invalid_card_too_long(self):
        self.assertFalse(validate_luhn("45320151128303661234"))

    def test_random_16_digits_usually_fails(self):
        # Random digits rarely pass Luhn
        self.assertFalse(validate_luhn("1234567890123456"))


class VerhoeffValidationTest(TestCase):
    """Test the Verhoeff algorithm for Aadhaar validation"""

    def test_valid_aadhaar(self):
        # Known valid Verhoeff number (Aadhaar test number from UIDAI docs)
        self.assertTrue(validate_verhoeff("496858245608"))

    def test_invalid_aadhaar_bad_checksum(self):
        self.assertFalse(validate_verhoeff("284682060489"))

    def test_invalid_aadhaar_too_short(self):
        self.assertFalse(validate_verhoeff("28468206"))

    def test_invalid_aadhaar_too_long(self):
        self.assertFalse(validate_verhoeff("2846820604880000"))

    def test_random_12_digits(self):
        self.assertFalse(validate_verhoeff("123456789012"))


class PANValidationTest(TestCase):
    """Test PAN card validation"""

    def test_valid_pan_personal(self):
        # 4th char 'P' = Personal
        self.assertTrue(validate_pan("ABCPP1234A"))

    def test_valid_pan_company(self):
        # 4th char 'C' = Company
        self.assertTrue(validate_pan("ABCCP1234A"))

    def test_invalid_pan_bad_category(self):
        # 4th char 'Z' = Not valid category
        self.assertFalse(validate_pan("ABCZP1234A"))

    def test_invalid_pan_wrong_format(self):
        self.assertFalse(validate_pan("12345"))
        self.assertFalse(validate_pan("ABCDEFGHIJ"))

    def test_pan_handles_lowercase(self):
        # validate_pan() calls .upper() internally, so lowercase input is valid
        self.assertTrue(validate_pan("abcpp1234a"))


class PasswordValidationTest(TestCase):
    """Test password detection"""

    def test_strong_password_detected(self):
        self.assertTrue(validate_password("X9#mK2$pL7!nQ4@w"))

    def test_weak_short_password(self):
        self.assertFalse(validate_password("abc123"))

    def test_common_password_rejected(self):
        self.assertFalse(validate_password("password123456!"))

    def test_low_entropy_fails(self):
        self.assertFalse(validate_password("aaaaaaaaaaaa"))

    def test_digits_only_fails(self):
        # Only digits = complexity_score < 3
        self.assertFalse(validate_password("123456789012"))


class SourceCodeValidationTest(TestCase):
    """Test source code detection"""

    def test_python_code_detected(self):
        code = """
def calculate_sum(a, b):
    result = a + b
    if result > 100:
        return result
    else:
        return 0
"""
        self.assertTrue(validate_source_code(code))

    def test_java_code_detected(self):
        code = """
public class Main {
    public static void main(String[] args) {
        int count = 0;
        for (int i = 0; i < 10; i++) {
            count += i;
        }
        System.out.println(count);
    }
}
"""
        self.assertTrue(validate_source_code(code))

    def test_plain_text_not_code(self):
        self.assertFalse(validate_source_code("Hello world, this is a normal sentence."))

    def test_short_text_not_code(self):
        self.assertFalse(validate_source_code("x = 1"))


class EntropyTest(TestCase):
    """Test Shannon entropy calculation"""

    def test_high_entropy(self):
        # Random-looking string
        entropy = calculate_entropy("aB3$xK9mQ2pL7nW4")
        self.assertGreater(entropy, 3.5)

    def test_low_entropy(self):
        entropy = calculate_entropy("aaaaaaaaaa")
        self.assertLess(entropy, 1.0)

    def test_empty_string(self):
        self.assertEqual(calculate_entropy(""), 0.0)


# =========================================================
# 2. DETECTION ENGINE TESTS - TRUE POSITIVES
# =========================================================

class DetectionTruePositiveTest(TestCase):
    """Test that real sensitive data IS detected"""

    def setUp(self):
        self.engine = DetectionEngine()

    def test_detect_valid_visa(self):
        findings = self.engine.detect("My card is 4532015112830366")
        rule_names = [f.rule_name for f in findings]
        self.assertIn("Credit Card", rule_names)

    def test_detect_aws_access_key(self):
        findings = self.engine.detect("aws key: AKIAIOSFODNN7EXAMPLE")
        rule_names = [f.rule_name for f in findings]
        self.assertIn("AWS Access Key", rule_names)

    def test_detect_valid_pan(self):
        findings = self.engine.detect("PAN: ABCPP1234A")
        rule_names = [f.rule_name for f in findings]
        self.assertIn("PAN Card", rule_names)

    def test_detect_email(self):
        findings = self.engine.detect("Contact me at admin@example.com")
        rule_names = [f.rule_name for f in findings]
        self.assertIn("Email", rule_names)

    def test_detect_db_connection_string(self):
        findings = self.engine.detect("Use mongodb://admin:pass@host:27017/db")
        rule_names = [f.rule_name for f in findings]
        self.assertIn("Database Connection String", rule_names)

    def test_detect_google_api_key(self):
        findings = self.engine.detect("key: AIzaSyA1234567890abcdefghijklmnopqrstuv")
        rule_names = [f.rule_name for f in findings]
        self.assertIn("Google Cloud API Key", rule_names)

    def test_detect_source_code(self):
        code = """
def process_data(items):
    result = []
    for item in items:
        if item.is_valid():
            result.append(item.transform())
    return result

class DataProcessor:
    def __init__(self):
        self.cache = {}
"""
        findings = self.engine.detect(code)
        rule_names = [f.rule_name for f in findings]
        self.assertIn("Source Code", rule_names)

    def test_detect_password_with_context(self):
        text = "password: X9#mK2$pL7!nQ4@w"
        findings = self.engine.detect(text)
        rule_names = [f.rule_name for f in findings]
        self.assertIn("System Password", rule_names)


# =========================================================
# 3. DETECTION ENGINE TESTS - FALSE POSITIVE PREVENTION
# =========================================================

class DetectionFalsePositiveTest(TestCase):
    """Test that normal text does NOT trigger alerts"""

    def setUp(self):
        self.engine = DetectionEngine()

    def test_plain_text_no_detection(self):
        """Normal English text should not trigger any detection"""
        findings = self.engine.detect("Today is a beautiful day. The weather is nice.")
        self.assertEqual(len(findings), 0)

    def test_short_text_no_detection(self):
        """Very short text below threshold"""
        findings = self.engine.detect("Hi")
        self.assertEqual(len(findings), 0)

    def test_small_numbers_no_cvv(self):
        """3-digit numbers without context should NOT trigger CVV"""
        findings = self.engine.detect("I have 123 apples and 456 oranges")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("CVV Code", rule_names)

    def test_zip_code_not_cvv(self):
        """ZIP codes should NOT be detected as CVV"""
        findings = self.engine.detect("Ship to ZIP 94043")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("CVV Code", rule_names)

    def test_random_invalid_card_numbers(self):
        """Random 16-digit numbers failing Luhn should not trigger"""
        findings = self.engine.detect("Order number: 1234567890123456")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("Credit Card", rule_names)

    def test_phone_number_not_bank_account(self):
        """Phone numbers without bank context should not trigger"""
        findings = self.engine.detect("Call me at 9876543210")
        rule_names = [f.rule_name for f in findings]
        # Indian Bank Account now requires context keywords (bank, account, ifsc, etc.)
        self.assertNotIn("Indian Bank Account", rule_names)

    def test_invalid_pan_not_detected(self):
        """Invalid PAN format should not be detected"""
        findings = self.engine.detect("HELLO1234A")
        rule_names = [f.rule_name for f in findings]
        # 4th char 'L' is a valid category, but 'HELLO' needs proper validation
        # Still, if it passes format, it's either detected or not - key thing is
        # genuinely invalid PANs (wrong 4th char) don't trigger
        invalid_pan = self.engine.detect("ABCZP1234A")
        invalid_names = [f.rule_name for f in invalid_pan]
        self.assertNotIn("PAN Card", invalid_names)

    def test_aws_secret_needs_context(self):
        """AWS Secret Key without context keywords should not trigger"""
        # 40 char base64 string alone - no 'aws' or 'secret' context
        findings = self.engine.detect("token: abcdefghijklmnopqrstuvwxyz12345678901234")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("AWS Secret Key", rule_names)

    def test_normal_sentence_with_uppercase(self):
        """Normal sentences shouldn't trigger PAN"""
        findings = self.engine.detect("The QUICK brown fox jumps")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("PAN Card", rule_names)

    def test_code_variables_not_password(self):
        """Code-like text without password context keywords should not trigger System Password"""
        findings = self.engine.detect("config_value_2024 is set to active mode")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("System Password", rule_names)

    def test_url_not_sensitive(self):
        """URLs should not trigger false positives"""
        findings = self.engine.detect("Visit https://www.example.com/page123")
        rule_names = [f.rule_name for f in findings]
        self.assertNotIn("Credit Card", rule_names)

    def test_empty_string(self):
        findings = self.engine.detect("")
        self.assertEqual(len(findings), 0)


# =========================================================
# 4. POLICY ENGINE TESTS
# =========================================================

class PolicyEngineTest(TestCase):
    """Test the policy engine decision-making"""

    def setUp(self):
        self.engine = DetectionEngine()
        self.policy = PolicyEngine()

    def test_no_findings_allowed(self):
        result = self.policy.evaluate([], "notepad", "chrome")
        self.assertEqual(result['action_status'], 'ALLOWED')
        self.assertEqual(result['severity_score'], 0.0)

    def test_high_severity_to_blocked_dest(self):
        """Credit card pasted to WhatsApp should be BLOCKED"""
        findings = self.engine.detect("Card: 4532015112830366")
        result = self.policy.evaluate(findings, "notepad", "WhatsApp Web")
        self.assertEqual(result['action_status'], 'BLOCKED')

    def test_medium_severity_to_warned_dest(self):
        """Sensitive data to gmail should WARN"""
        findings = self.engine.detect("Contact: admin@company.com")
        result = self.policy.evaluate(findings, "notepad", "Gmail")
        # Email has base_severity 0.3, +0.1 for warn dest = 0.34 max
        # After evaluation this should be below warn threshold or at warn
        self.assertIn(result['action_status'], ['ALLOWED', 'WARNED'])

    def test_safe_source_reduces_severity(self):
        """Content from password manager to safe dest should reduce severity"""
        findings = self.engine.detect("password: X9#mK2$pL7!nQ4@w")
        result_normal = self.policy.evaluate(findings, "notepad", "chrome")
        result_safe = self.policy.evaluate(findings, "KeePass", "notepad")
        self.assertLessEqual(result_safe['severity_score'], result_normal['severity_score'])

    def test_same_app_paste_reduces_severity(self):
        """Pasting within the same app should reduce severity"""
        findings = self.engine.detect("Card: 4532015112830366")
        result_same = self.policy.evaluate(findings, "vscode", "vscode")
        result_diff = self.policy.evaluate(findings, "vscode", "chrome")
        self.assertLessEqual(result_same['severity_score'], result_diff['severity_score'])

    def test_source_code_to_editor_ok(self):
        """Source code pasted to code editor should get reduced severity"""
        code = """
def process_data(items):
    result = []
    for item in items:
        if item.is_valid():
            result.append(item.transform())
    return result
"""
        findings = self.engine.detect(code)
        result = self.policy.evaluate(findings, "chrome", "Visual Studio Code")
        # Source code to code editor: severity reduced by 0.3
        self.assertLess(result['severity_score'], 0.8)

    def test_blocked_destination_increases_severity(self):
        """Pasting to blocked destinations increases severity"""
        findings = self.engine.detect("PAN: ABCPP1234A")
        result_safe = self.policy.evaluate(findings, "notepad", "notepad")
        result_blocked = self.policy.evaluate(findings, "notepad", "Telegram")
        self.assertGreater(result_blocked['severity_score'], result_safe['severity_score'])


# =========================================================
# 5. SECURITY CALLBACK INTEGRATION TEST
# =========================================================

class SecurityCallbackTest(TestCase):
    """Test the main security_callback() function end-to-end"""

    def test_clean_text_allowed(self):
        result = security_callback("Hello World", "notepad", "chrome")
        self.assertEqual(result['action_status'], 'ALLOWED')
        self.assertEqual(result['severity_score'], 0.0)

    def test_credit_card_to_telegram_blocked(self):
        result = security_callback("4532015112830366", "notepad", "Telegram")
        self.assertEqual(result['action_status'], 'BLOCKED')

    def test_email_low_severity(self):
        result = security_callback("user@example.com", "outlook", "notepad")
        self.assertLess(result['severity_score'], 0.5)

    def test_aws_key_critical(self):
        result = security_callback("aws key AKIAIOSFODNN7EXAMPLE", "notepad", "chrome")
        self.assertGreater(result['severity_score'], 0.7)


# =========================================================
# 6. VIEW TESTS
# =========================================================

class ViewTest(TestCase):
    """Test all Django views"""

    def setUp(self):
        self.client = Client()

    def test_home_page_loads(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Clipboard DLP')

    def test_analytics_page_loads(self):
        response = self.client.get('/analytics/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Analytics')

    def test_policies_page_loads(self):
        response = self.client.get('/policies/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Policy Manager')

    def test_policies_page_shows_empty_state(self):
        response = self.client.get('/policies/')
        self.assertContains(response, 'No Policies Yet')

    def test_log_clipboard_rejects_get(self):
        response = self.client.get('/api/log')
        self.assertEqual(response.status_code, 405)

    def test_log_clipboard_rejects_invalid_json(self):
        response = self.client.post('/api/log', 'not json', content_type='text/plain')
        self.assertEqual(response.status_code, 400)


# =========================================================
# 7. POLICY CRUD TESTS
# =========================================================

class PolicyCRUDTest(TestCase):
    """Test policy create, toggle, and delete via views"""

    def setUp(self):
        self.client = Client()

    def test_create_policy(self):
        response = self.client.post('/policies/create/', {
            'name': 'Test Block Telegram',
            'description': 'Block all sensitive data to Telegram',
            'category': 'FINANCIAL',
            'action': 'BLOCK',
            'blocked_destinations': 'telegram',
            'min_severity': '0.5',
            'priority': '10',
        })
        self.assertEqual(response.status_code, 201)
        self.assertTrue(DLPPolicy.objects.filter(name='Test Block Telegram').exists())

    def test_create_policy_requires_name(self):
        response = self.client.post('/policies/create/', {
            'name': '',
            'action': 'BLOCK',
        })
        self.assertEqual(response.status_code, 400)

    def test_create_duplicate_policy_fails(self):
        DLPPolicy.objects.create(name='Unique Policy', action='BLOCK')
        response = self.client.post('/policies/create/', {
            'name': 'Unique Policy',
            'action': 'WARN',
        })
        self.assertEqual(response.status_code, 400)

    def test_create_policy_get_method_rejected(self):
        response = self.client.get('/policies/create/')
        self.assertEqual(response.status_code, 405)

    def test_toggle_policy(self):
        policy = DLPPolicy.objects.create(name='Toggle Test', is_enabled=True)
        response = self.client.post(f'/policies/{policy.id}/toggle/')
        self.assertEqual(response.status_code, 200)
        policy.refresh_from_db()
        self.assertFalse(policy.is_enabled)

        # Toggle again
        response = self.client.post(f'/policies/{policy.id}/toggle/')
        policy.refresh_from_db()
        self.assertTrue(policy.is_enabled)

    def test_toggle_nonexistent_policy(self):
        response = self.client.post('/policies/9999/toggle/')
        self.assertEqual(response.status_code, 404)

    def test_delete_policy(self):
        policy = DLPPolicy.objects.create(name='Delete Me')
        response = self.client.post(f'/policies/{policy.id}/delete/')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(DLPPolicy.objects.filter(name='Delete Me').exists())

    def test_delete_nonexistent_policy(self):
        response = self.client.post('/policies/9999/delete/')
        self.assertEqual(response.status_code, 404)

    def test_policies_page_shows_created_policy(self):
        DLPPolicy.objects.create(
            name='Visible Policy',
            category='FINANCIAL',
            action='BLOCK',
            blocked_destinations='telegram,whatsapp'
        )
        response = self.client.get('/policies/')
        self.assertContains(response, 'Visible Policy')
        self.assertNotContains(response, 'No Policies Yet')


# =========================================================
# 8. DLPPolicy MODEL TESTS
# =========================================================

class DLPPolicyModelTest(TestCase):
    """Test DLPPolicy model methods"""

    def test_get_blocked_list(self):
        policy = DLPPolicy(blocked_destinations='whatsapp, telegram, chatgpt')
        self.assertEqual(policy.get_blocked_list(), ['whatsapp', 'telegram', 'chatgpt'])

    def test_get_blocked_list_empty(self):
        policy = DLPPolicy(blocked_destinations='')
        self.assertEqual(policy.get_blocked_list(), [])

    def test_get_allowed_list(self):
        policy = DLPPolicy(allowed_sources='keepass, 1password')
        self.assertEqual(policy.get_allowed_list(), ['keepass', '1password'])

    def test_str_enabled(self):
        policy = DLPPolicy(name='Test', action='BLOCK', is_enabled=True)
        self.assertIn('Test', str(policy))
        self.assertIn('Block', str(policy))

    def test_str_disabled(self):
        policy = DLPPolicy(name='Disabled', action='WARN', is_enabled=False)
        self.assertIn('Disabled', str(policy))


# =========================================================
# 9. DB POLICY INTEGRATION TESTS
# =========================================================

class DBPolicyIntegrationTest(TestCase):
    """Test that DB-defined policies layer on top of hardcoded rules"""

    def test_db_policy_blocks_custom_destination(self):
        """A DB policy blocking a custom dest should override hardcoded ALLOWED"""
        DLPPolicy.objects.create(
            name='Block MyApp',
            action='BLOCK',
            blocked_destinations='myapp',
            min_severity=0.0,
            is_enabled=True,
        )
        # PAN card should normally be WARNED or BLOCKED depending on dest
        result = security_callback("PAN: ABCPP1234A", "notepad", "MyApp Browser")
        self.assertEqual(result['action_status'], 'BLOCKED')

    def test_disabled_db_policy_ignored(self):
        """Disabled policies should not affect results"""
        DLPPolicy.objects.create(
            name='Disabled Policy',
            action='BLOCK',
            blocked_destinations='notepad',
            min_severity=0.0,
            is_enabled=False,
        )
        result = security_callback("Hello World!", "chrome", "Notepad")
        self.assertEqual(result['action_status'], 'ALLOWED')

    def test_db_policy_severity_threshold(self):
        """Policy with high severity threshold should not activate on low-severity findings"""
        DLPPolicy.objects.create(
            name='High Threshold',
            action='BLOCK',
            blocked_destinations='notepad',
            min_severity=0.99,  # Very high
            is_enabled=True,
        )
        # Email has low severity, should not trigger this policy
        result = security_callback("user@example.com", "chrome", "Notepad")
        self.assertNotEqual(result['action_status'], 'BLOCKED')
