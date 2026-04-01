"""
security_callback.py — Redesigned DLP Engine (v3)
#updated

Architecture:
  Step 1: Regex match          → raw_severity (base_severity)
  Step 2: Context check        → if context present, use base_severity; else no_context_severity
  Step 3: Entropy/validation   → penalise ambiguous numeric data
  Step 4: Policy evaluation    → blocked_dest boost to 1.0; allowed_sources reduce to <0.5
  Step 5: Final decision       → severity >= 0.5 → BLOCKED; < 0.5 → ALLOWED
  
Design Decisions:
  - No WARN action: only BLOCK or ALLOW (binary, clear)
  - No hardcoded destinations: everything driven by DB policies
  - No blocked_destinations → policy blocks ALL destinations (firewall default-deny)
  - blocked_destinations specified → those get BLOCKED; others also BLOCKED by default
  - allowed_sources → if source is trusted, severity * 0.4 (drops below 0.5 → ALLOWED)
  - Confidence removed; severity shown as percentage (e.g. 85%)
"""

import re
import math
import string
from typing import Dict, List, Tuple, Optional
from collections import namedtuple, Counter, defaultdict


# ─────────────────────────────────────────────
# DATA STRUCTURES
# ─────────────────────────────────────────────

DetectionRule = namedtuple('DetectionRule', [
    'name',
    'category',
    'regex_pattern',
    'validator',
    'context_keywords',
    'base_severity',        # severity when regex match + context present
    'no_context_severity',  # severity when regex matches but NO context
    'requires_context',     # if True, drop finding entirely if no context
])

Finding = namedtuple('Finding', [
    'rule_name',
    'category',
    'value',
    'position',
    'severity',             # 0.0–1.0 (displayed as % in UI)
    'has_context',
    'validated',
])


# ─────────────────────────────────────────────
# UTILITY
# ─────────────────────────────────────────────

def calculate_entropy(text: str) -> float:
    """Shannon entropy — low entropy = repetitive = likely not real data"""
    clean = ''.join(c for c in text if c not in (' ', '-', '_'))
    if not clean:
        return 0.0
    counts = Counter(clean)
    total = len(clean)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


# ─────────────────────────────────────────────
# VALIDATORS
# ─────────────────────────────────────────────

def validate_luhn(number: str) -> bool:
    """Luhn checksum — standard credit card validation"""
    clean = ''.join(c for c in number if c.isdigit())
    if len(clean) not in (13, 14, 15, 16):
        return False
    digits = [int(d) for d in clean]
    checksum = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def validate_verhoeff(number: str) -> bool:
    """Verhoeff checksum — used by UIDAI for Aadhaar"""
    clean = ''.join(c for c in number if c.isdigit())
    if len(clean) != 12:
        return False
    d = [
        [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],
        [2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
        [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
        [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
        [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0],
    ]
    p = [
        [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],
        [5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
        [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
        [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8],
    ]
    c = 0
    for i, digit in enumerate(reversed(clean)):
        c = d[c][p[i % 8][int(digit)]]
    return c == 0


def validate_pan(pan: str) -> bool:
    """Indian PAN: 5 alpha + 4 digit + 1 alpha, 4th char is taxpayer type"""
    clean = pan.upper().replace(' ', '').replace('-', '')
    if len(clean) != 10:
        return False
    if not re.match(r'^[A-Z]{5}\d{4}[A-Z]$', clean):
        return False
    return clean[3] in 'ABCFGHLJPTE'


def validate_password(password: str) -> bool:
    """Only flag passwords that look system-generated/high-entropy."""
    if len(password) < 12:
        return False
    has_upper   = any(c.isupper() for c in password)
    has_lower   = any(c.islower() for c in password)
    has_digit   = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)
    if sum([has_upper, has_lower, has_digit, has_special]) < 3:
        return False
    if calculate_entropy(password) < 3.5:
        return False
    for common in ('password','pass123','admin','letmein','welcome','qwerty','123456','abc123'):
        if common in password.lower():
            return False
    return True


def validate_source_code(text: str) -> bool:
    """
    Detect source code blobs. Score-based: needs at least 6 points.
    """
    if len(text) < 50:
        return False
    lines = text.split('\n')
    if len(lines) < 3:
        return False
    score = 0
    if text.count('{') + text.count('}') >= 2:  score += 2
    if text.count(';') >= 2:                     score += 2
    if text.count('(') + text.count(')') >= 4:   score += 1
    if sum(1 for l in lines if l.startswith(('    ', '\t'))) >= 2:
        score += 3
    programming_keywords = [
        'def ','class ','function','return','import','from ',
        'if ','else','elif','while','for ','void ','int ',
        'public','private','static','const ','let ','var ',
        'SELECT','INSERT','UPDATE','DELETE','FROM','WHERE',
        'try','catch','throw','async','await',
    ]
    if sum(1 for kw in programming_keywords if kw in text) >= 2:
        score += 3
    if re.search(r'(def |function |void |public |private |class )\w+\s*[\(:]', text):
        score += 3
    if re.search(r'\w+\s*=\s*.+', text):
        score += 2
    return score >= 6


def validate_ssn(ssn: str) -> bool:
    """US SSN: NNN-NN-NNNN. Rejects all-zeros and known-invalid patterns."""
    clean = re.sub(r'[-\s]', '', ssn)
    if len(clean) != 9 or not clean.isdigit():
        return False
    if clean[:3] in ('000', '666') or clean[:3].startswith('9'):
        return False
    if clean[3:5] == '00' or clean[5:] == '0000':
        return False
    return True


def validate_iban(iban: str) -> bool:
    """IBAN checksum validation (ISO 13616)"""
    clean = re.sub(r'\s', '', iban.upper())
    if len(clean) < 15 or len(clean) > 34:
        return False
    if not re.match(r'^[A-Z]{2}\d{2}[A-Z0-9]+$', clean):
        return False
    rearranged = clean[4:] + clean[:4]
    numeric = ''.join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1


def no_validation(value: str) -> bool:
    return True


# ─────────────────────────────────────────────
# DETECTION RULES
# ─────────────────────────────────────────────
#
# SEVERITY PHILOSOPHY
# ===================
# base_severity (with context):
#   - 1.0 → Cryptographically-format-verified secret (AWS Key, DB URI, etc.)
#           These have almost zero false-positive rate even alone.
#   - 0.95 → Strong checksum + well-known format (Credit Card w/ Luhn, Aadhaar w/ Verhoeff)
#   - 0.90 → Validated structural format but slightly ambiguous (PAN, IBAN)
#   - 0.85 → Source code blob — clearly IP but not a credential
#   - 0.80 → SSN with context keywords — US-central, region-specific
#
# no_context_severity (without context):
#   - AWS Access Key: 0.90  → AKIA prefix is nearly deterministic; very few FPs
#   - AWS Secret Key: 0.40  → A 40-char base64 string alone is highly ambiguous (logs, tokens, etc.)
#                             requires_context=True so it's dropped entirely
#   - Google API Key: 0.85  → AIza prefix narrows it significantly
#   - Credit Card:    0.70  → Luhn-valid 16-digit still plausible in test data
#   - Aadhaar:        0.60  → Verhoeff-valid 12-digit but no label = uncertain
#   - PAN Card:       0.55  → Structural format passes but could be member ID, code, etc.
#   - System Password:0.00  → requires_context=True; standalone high-entropy string = useless signal
#   - DB Connection:  0.95  → URI scheme (mongodb://, mysql://) is self-contextualizing
#   - SSN:            0.40  → requires_context=True; 9-digit number alone = ambiguous (ZIP+seq)
#   - IBAN:           0.65  → ISO 13616 checksum strong but not region-verified further
#   - Source Code:    0.60  → Might be a snippet; code editors paste routinely
#   - Email:          0.20  → Extremely common everywhere; only notable with context
# ─────────────────────────────────────────────

def create_detection_rules() -> List[DetectionRule]:
    return [
        # ── Source Code (checked first — validator suppresses false positives in code blobs)
        DetectionRule(
            name="Source Code",
            category="INTELLECTUAL_PROPERTY",
            regex_pattern=re.compile(r'.{50,}', re.DOTALL),
            validator=validate_source_code,
            context_keywords=[
                'def ','class ','import ','from ','return','self','__init__',
                'public','private','void','static','int ','String','main(',
                'function','const ','let ','var ','async','await','=>',
                'SELECT','INSERT','UPDATE','DELETE','CREATE','FROM','WHERE',
                'if (','else','while','for (','try','catch','throw',
                '{','}',';','//','/*','*/','"""',"'''",
            ],
            # base_severity=0.85: Source code is IP but not a credential.
            # Even with context (e.g. def/class keywords around it) it won't exceed 0.85
            # because its danger depends on destination (policy boosts it to 1.0).
            base_severity=0.85,
            # no_context_severity=0.60: A code blob without programming keywords
            # might be config/data. Keep below block threshold until policy acts.
            no_context_severity=0.60,
            requires_context=False,
        ),

        # ── Cloud Secrets
        DetectionRule(
            name="AWS Access Key",
            category="CLOUD_SECRET",
            regex_pattern=re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
            validator=no_validation,
            context_keywords=['aws','amazon','key','secret','access','cloud'],
            # base_severity=1.0: Format is AKIA + 16 uppercase chars.
            # It's specific enough that a false positive is virtually impossible.
            base_severity=1.0,
            # no_context_severity=0.90: Even without "aws" nearby, AKIA-prefix
            # is not used in any other standard format. Very safe to flag at 0.90.
            no_context_severity=0.90,
            requires_context=False,
        ),
        DetectionRule(
            name="AWS Secret Key",
            category="CLOUD_SECRET",
            regex_pattern=re.compile(r'\b[A-Za-z0-9/+=]{40}\b'),
            validator=no_validation,
            context_keywords=['aws','secret','access','key'],
            # base_severity=1.0: With an AWS keyword nearby, 40-char base64 = almost certain secret.
            base_severity=1.0,
            # no_context_severity=0.40: 40-char base64 strings appear in logs, JWTs,
            # tokens, hashes routinely. Without "aws" context it's too ambiguous.
            # requires_context=True so it's dropped entirely without context.
            no_context_severity=0.40,
            requires_context=True,
        ),
        DetectionRule(
            name="Google Cloud API Key",
            category="CLOUD_SECRET",
            regex_pattern=re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'),
            validator=no_validation,
            context_keywords=['gcp','google','firebase','api','key','cloud'],
            # base_severity=1.0: AIza prefix is Google's deterministic prefix for API keys.
            base_severity=1.0,
            # no_context_severity=0.85: AIza is still very specific even without context.
            no_context_severity=0.85,
            requires_context=False,
        ),

        # ── Credentials
        DetectionRule(
            name="System Password",
            category="CREDENTIALS",
            regex_pattern=re.compile(r'\b[A-Za-z0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>?]{12,64}\b'),
            validator=validate_password,
            context_keywords=['password','passwd','pwd','credential','login','auth','secret'],
            # base_severity=1.0: With "password:" label nearby, it's a credential leak.
            base_severity=1.0,
            # no_context_severity=0.0 (effectively dropped): requires_context=True.
            # Any high-entropy string without credential keywords is too ambiguous.
            no_context_severity=0.0,
            requires_context=True,
        ),
        DetectionRule(
            name="Database Connection String",
            category="CREDENTIALS",
            regex_pattern=re.compile(
                r'(?:mongodb|mysql|postgresql|sqlserver|oracle)://[^\s]+',
                re.IGNORECASE
            ),
            validator=no_validation,
            context_keywords=['database','db','connection','server','host','uri'],
            # base_severity=1.0: A full URI with scheme + credentials is conclusive.
            base_severity=1.0,
            # no_context_severity=0.95: The URI scheme (mongodb://) is self-contextualizing.
            # Even without keywords around it, it's clearly a DB connection string.
            no_context_severity=0.95,
            requires_context=False,
        ),

        # ── Financial
        DetectionRule(
            name="Credit Card",
            category="FINANCIAL",
            regex_pattern=re.compile(
                r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b'
            ),
            validator=validate_luhn,
            context_keywords=['cvv','visa','card','expiry','credit','mastercard','amex','debit'],
            # base_severity=0.95: Luhn-valid + context keywords = high certainty.
            # Not 1.0 because test data generators also produce valid Luhn numbers.
            base_severity=0.95,
            # no_context_severity=0.70: Luhn is strong but software often generates
            # Luhn-valid numbers for testing. No context → moderate severity.
            no_context_severity=0.70,
            requires_context=False,
        ),
        DetectionRule(
            name="IBAN",
            category="FINANCIAL",
            regex_pattern=re.compile(
                r'\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b'
            ),
            validator=validate_iban,
            context_keywords=['iban','bank','transfer','account','payment','swift','bic'],
            # base_severity=0.90: ISO 13616 checksum + banking context = strong signal.
            base_severity=0.90,
            # no_context_severity=0.65: IBAN checksum is strong (mod-97) so standalone
            # still carries meaningful weight, but country codes + length vary widely.
            no_context_severity=0.65,
            requires_context=False,
        ),
        DetectionRule(
            name="CVV Code",
            category="FINANCIAL",
            regex_pattern=re.compile(r'\b\d{3,4}\b'),
            validator=no_validation,
            context_keywords=['cvv','cvc','cvv2','security code','verification code'],
            # base_severity=0.95: With "cvv" keyword, a 3-4 digit number = card security code.
            base_severity=0.95,
            # no_context_severity=0.20: 3-4 digit numbers appear everywhere (page nums, years,
            # prices, quantities). Without CVV keyword they're meaningless.
            # requires_context=True: drop entirely without keyword.
            no_context_severity=0.20,
            requires_context=True,
        ),
        DetectionRule(
            name="Indian Bank Account",
            category="FINANCIAL",
            regex_pattern=re.compile(r'\b\d{9,18}\b'),
            validator=no_validation,
            context_keywords=['account','bank','ifsc','transfer','deposit','neft','rtgs'],
            # base_severity=0.90: With banking context, a 9-18 digit number = account number.
            base_severity=0.90,
            # no_context_severity=0.30: 9-18 digits appear in order IDs, phone numbers,
            # timestamps, etc. Without context = very ambiguous.
            # requires_context=True: too many FPs otherwise.
            no_context_severity=0.30,
            requires_context=True,
        ),

        # ── PII
        DetectionRule(
            name="Aadhaar Card",
            category="PII",
            regex_pattern=re.compile(r'\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b'),
            validator=validate_verhoeff,
            context_keywords=['uid','aadhaar','aadhar','uidai','vid','unique identification'],
            # base_severity=0.95: Verhoeff checksum is cryptographically strong.
            # With context keywords it's near-certain.
            base_severity=0.95,
            # no_context_severity=0.60: Verhoeff is strong but 12-digit numbers can
            # appear in order IDs, membership numbers, etc. Moderate without context.
            no_context_severity=0.60,
            requires_context=False,
        ),
        DetectionRule(
            name="PAN Card",
            category="PII",
            regex_pattern=re.compile(r'\b[A-Z]{5}\d{4}[A-Z]\b'),
            validator=validate_pan,
            context_keywords=['pan','permanent account','income tax','it department'],
            # base_severity=0.90: Structural format (5 alpha + 4 digit + 1 alpha + 4th-char rule)
            # is specific enough. With context = definitive.
            base_severity=0.90,
            # no_context_severity=0.55: The PAN format can appear in membership IDs,
            # product codes, or serial numbers by coincidence. Below block threshold.
            no_context_severity=0.55,
            requires_context=False,
        ),
        DetectionRule(
            name="US Social Security Number",
            category="PII",
            regex_pattern=re.compile(r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b'),
            validator=validate_ssn,
            context_keywords=['ssn','social security','tax id','taxpayer','sin'],
            # base_severity=0.90: SSN validator + "ssn" keyword = high confidence. Not 1.0
            # because SSN shares the 9-digit format ambiguously without strong checksums.
            base_severity=0.90,
            # no_context_severity=0.40: 9-digit numbers are extremely common. Without
            # "ssn" or "social security" the false positive rate is too high.
            # requires_context=True: never flag without keyword.
            no_context_severity=0.40,
            requires_context=True,
        ),

        # ── Contact
        DetectionRule(
            name="Email Address",
            category="CONTACT",
            regex_pattern=re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'),
            validator=no_validation,
            context_keywords=['email','mail','contact','send','reply','from','to','cc','bcc'],
            # base_severity=0.30: Emails are everywhere and not inherently sensitive on their
            # own. A policy can elevate this if the admin cares about contact leaks.
            base_severity=0.30,
            # no_context_severity=0.20: Email without email-related keywords might appear
            # in neutral context (usernames, identifiers). Very low risk.
            no_context_severity=0.20,
            requires_context=False,
        ),
    ]


# ─────────────────────────────────────────────
# CONTEXT CHECKER
# ─────────────────────────────────────────────

def check_context(text: str, position: int, match_length: int,
                  keywords: Tuple[str, ...], window: int = 60) -> bool:
    start = max(0, position - window)
    end   = min(len(text), position + match_length + window)
    ctx   = text[start:end].lower()
    return any(kw.lower() in ctx for kw in keywords)


# ─────────────────────────────────────────────
# DETECTION ENGINE
# ─────────────────────────────────────────────

class DetectionEngine:
    """
    Step 1 → Regex match
    Step 2 → Validate (Luhn, Verhoeff, PAN, etc.)
    Step 3 → Context check
    Step 4 → Severity assignment:
               has_context  → rule.base_severity
               no_context   → rule.no_context_severity (or drop if requires_context)
    Step 5 → Entropy penalty for numeric rules (avoids FPs on test data)
    """

    def __init__(self):
        self.rules = create_detection_rules()

    def detect(self, text: str) -> List[Finding]:
        if not self._prefilter(text):
            return []

        raw_findings: List[Finding] = []

        for rule in self.rules:
            for match in rule.regex_pattern.finditer(text):
                value    = match.group()
                position = match.start()

                # ── Validate
                if not rule.validator(value):
                    continue

                # ── Context
                has_context = check_context(
                    text, position, len(value), tuple(rule.context_keywords)
                )

                # ── Drop if requires_context and none found
                if rule.requires_context and not has_context:
                    continue

                # ── Severity assignment
                if has_context:
                    severity = rule.base_severity
                else:
                    severity = rule.no_context_severity

                # ── Entropy penalty for numeric-heavy rules (avoids test card FPs)
                if rule.category in ('FINANCIAL', 'PII') and rule.name not in ('Email Address', 'IBAN'):
                    entropy = calculate_entropy(value)
                    if entropy < 2.0:
                        severity *= 0.4   # repetitive digits (e.g. 1111222233334444) → drop
                    elif entropy < 2.5:
                        severity *= 0.7   # low-entropy but not sequential

                raw_findings.append(Finding(
                    rule_name=rule.name,
                    category=rule.category,
                    value=value,
                    position=position,
                    severity=round(severity, 4),
                    has_context=has_context,
                    validated=(rule.validator is not no_validation),
                ))

        return self._deduplicate(raw_findings)

    def _prefilter(self, text: str) -> bool:
        if len(text) < 6:
            return False
        return any(c.isdigit() or c.isupper() for c in text)

    def _deduplicate(self, findings: List[Finding]) -> List[Finding]:
        """
        Deduplication Strategy:
        1. Sort by finding length (descending) so large blocks (Source Code) are processed first.
        2. Detect overlap. A small finding inside a huge finding (like Credentials inside Source Code) 
           should COEXIST, not overwrite the larger finding, to preserve both categories.
        3. If two findings of similar size overlap, keep the one with higher severity/size.
        """
        if not findings:
            return []

        # Sort by length descending, then severity descending
        findings = sorted(findings, key=lambda f: (-len(f.value), -f.severity))
        result: List[Finding] = []

        for finding in findings:
            f_start = finding.position
            f_end   = f_start + len(finding.value)
            f_len   = f_end - f_start

            is_subsumed = False
            for existing in result:
                e_start = existing.position
                e_end   = e_start + len(existing.value)
                e_len   = e_end - e_start
                
                overlap = max(0, min(f_end, e_end) - max(f_start, e_start))
                
                if overlap == 0:
                    continue

                # If finding is fully or mostly contained in existing
                if overlap >= 0.8 * f_len:
                    # Exception: If existing is Source Code, we ALLOW highly specific 
                    # credentials to coexist inside it (they have different policies).
                    if existing.rule_name == "Source Code":
                        # Suppress low-value matches inside code to avoid noise
                        if finding.rule_name in ("CVV Code", "System Password", "Email Address"):
                            is_subsumed = True
                            break
                        else:
                            # Let them coexist (e.g., DB URI inside Source Code)
                            pass
                    else:
                        # For regular overlaps (e.g., PAN vs Aadhaar), the larger/higher severity wins
                        is_subsumed = True
                        break

            if not is_subsumed:
                result.append(finding)

        # Restore chronological order
        return sorted(result, key=lambda f: f.position)


# ─────────────────────────────────────────────
# POLICY ENGINE
# ─────────────────────────────────────────────
#
# DECISION FLOW (Step 3 + 4 + 5 from architecture)
#
# No policies in DB:
#   → ALLOWED (cannot block without admin intent)
#
# allowed_sources match (source app trusted):
#   → severity *= 0.4  →  almost always < 0.5 → ALLOWED
#
# blocked_destinations specified in policy:
#   → if dest matches → severity boosted to 1.0 → BLOCKED
#   → if dest does NOT match → also BLOCKED by default (firewall default-deny)
#     Rationale: admin said "these are the only safe places" implicitly by listing blocked ones.
#     If they wanted to allow elsewhere they'd use allowed_sources.
#
# No blocked_destinations in policy (catch-all):
#   → severity boosted to 1.0 → BLOCKED (policy applies to all)
#
# Final decision:
#   → severity >= 0.5 → BLOCKED
#   → severity <  0.5 → ALLOWED
# ─────────────────────────────────────────────

CATEGORY_ALIASES = {
    'CRED':        'CREDENTIALS',
    'CREDENTIAL':  'CREDENTIALS',
    'FINANCIAL':   'FINANCIAL',
    'PII':         'PII',
    'CLOUD':       'CLOUD_SECRET',
    'CLOUD_SECRET':'CLOUD_SECRET',
    'IP':          'INTELLECTUAL_PROPERTY',
    'INTELLECTUAL_PROPERTY': 'INTELLECTUAL_PROPERTY',
    'CONTACT':     'CONTACT',
    'ALL':         'ALL',
    'CUSTOM':      'CUSTOM',
}

BLOCK_THRESHOLD = 0.5   # severity >= this → BLOCKED  #updated


class PolicyEngine:

    def evaluate(self, findings: List[Finding], source_app: str, dest_app: str) -> Dict:
        if not findings:
            return self._build_result([], set(), 0.0, 'ALLOWED', [], 'No sensitive data detected')

        dest_lower   = dest_app.lower()
        source_lower = source_app.lower()

        base_severity = max(f.severity for f in findings)
        categories    = {CATEGORY_ALIASES.get(f.category, f.category) for f in findings}

        # ── Load policies from DB
        try:
            from clipboardDLP.models import DLPPolicy
            policies = list(DLPPolicy.objects.filter(is_enabled=True))
        except Exception:
            return self._build_result(findings, categories, base_severity,
                                      'ALLOWED', [], '[No DB] Default allow')

        if not policies:
            return self._build_result(findings, categories, base_severity,
                                      'ALLOWED', [], 'No policies configured')

        # ── Find matching policies (category + severity filter)
        matching_policies = []
        for p in policies:
            policy_cat = CATEGORY_ALIASES.get(getattr(p, 'category', 'ALL'), 'ALL')
            if policy_cat not in ('ALL', 'CUSTOM') and policy_cat not in categories:
                continue  # category mismatch
            matching_policies.append(p)

        if not matching_policies:
            return self._build_result(findings, categories, base_severity,
                                      'ALLOWED', [], 'No matching policy — default allow')

        # ── Step 3a: Intra-App Paste Check
        if source_lower and dest_lower and source_lower == dest_lower:
            # User specifically requested: Allow paste if it's the exact same application
            reduced_severity = round(base_severity * 0.49, 4) if base_severity >= 0.5 else base_severity
            reduced_findings = [f._replace(severity=reduced_severity) for f in findings]
            return self._build_result(
                reduced_findings, categories, reduced_severity, 'ALLOWED', [],
                'Allowed — Intra-app paste (source equals destination)'
            )

        # ── Step 3b: Destination check
        # Sort by priority descending
        matching_policies.sort(key=lambda p: -p.priority)

        applied_policy = None
        final_severity = base_severity

        for p in matching_policies:
            blocked = p.get_blocked_list() if hasattr(p, 'get_blocked_list') else []
            allowed = p.get_allowed_list() if hasattr(p, 'get_allowed_list') else []

            # 1. Is destination explicitly allowed? 
            # (User is using "allowed_sources" as "trusted destinations")
            if allowed and any(a in dest_lower for a in allowed):
                # Destination is explicitly trusted by this policy -> skips policy!
                continue
            
            # 2. Is destination explicitly blocked?
            if blocked and any(b in dest_lower for b in blocked):
                # Dest explicitly in blocked list → FULL BLOCK
                final_severity = 1.0  #updated
                applied_policy = p
                break

            # 3. Not in allowed, not in blocked
            # User request: "by default if any app is not mentioned in either of the places then lets take action is blocked"
            final_severity = 1.0
            applied_policy = p
            break

        if applied_policy is None:
            # All matching policies explicitly trusted this destination (skipped)
            reduced_severity = round(base_severity * 0.49, 4) if base_severity >= 0.5 else base_severity
            reduced_findings = [f._replace(severity=reduced_severity) for f in findings]
            return self._build_result(
                reduced_findings, categories, reduced_severity, 'ALLOWED', matching_policies[:1],
                'Allowed — Destination explicitly trusted by policy'
            )

        # ── Step 4 (code editors reduce severity for source code)
        code_editors = ['vscode','pycharm','intellij','sublime','atom','vim','emacs','cursor']
        if any(e in dest_lower for e in code_editors):
            # Pasting source code back to an editor is expected; reduce severity
            has_code_only = all(f.rule_name == "Source Code" for f in findings)
            if has_code_only:
                final_severity = min(final_severity, 0.3)  #updated

        updated_findings = [f._replace(severity=round(final_severity, 4)) for f in findings]

        # ── Step 5: Decision
        action = 'BLOCKED' if final_severity >= BLOCK_THRESHOLD else 'ALLOWED'

        finding_names = [f.rule_name for f in findings]
        if len(finding_names) == 1:
            data_summary = f"{finding_names[0]} detected"
        elif len(finding_names) == 2:
            data_summary = f"{finding_names[0]} and {finding_names[1]} detected"
        else:
            data_summary = f"Multiple patterns: {', '.join(finding_names[:3])}"

        summary = (
            f"[{action}] {data_summary} | "
            f"Severity: {final_severity*100:.0f}% | "
            f"Policy: {applied_policy.name}"
        )

        return self._build_result(updated_findings, categories, final_severity,
                                  action, [applied_policy], summary)

    def _build_result(self, findings, categories, severity,
                      action_status, applied_policies, summary) -> Dict:
        severity_pct = round(severity * 100, 1)
        return {
            'severity_score':   round(severity, 4),
            'severity_pct':     severity_pct,               # e.g. 85.0  #updated
            'action_status':    action_status,
            'categories':       list(categories),
            'findings':         findings,
            'policy_applied':   applied_policies[0].name if applied_policies else None,
            'policies_applied': [p.name for p in applied_policies],
            'summary':          summary,
        }


# ─────────────────────────────────────────────
# PUBLIC ENTRY POINT
# ─────────────────────────────────────────────

def security_callback(copied_text: str, source_app: str, dest_app: str) -> Dict:
    """
    Main DLP entry point.

    Args:
        copied_text: The text being transferred / pasted
        source_app:  App the content came from (e.g. "VS Code")
        dest_app:    App the content is going to (e.g. "ChatGPT")

    Returns:
        Dict with keys: severity_score, severity_pct, action_status,
                        categories, findings, policy_applied, summary
    """
    detector     = DetectionEngine()
    findings     = detector.detect(copied_text)
    policy_engine = PolicyEngine()
    return policy_engine.evaluate(findings, source_app, dest_app)