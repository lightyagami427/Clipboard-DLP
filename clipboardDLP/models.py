from django.db import models
from encrypted_model_fields.fields import EncryptedTextField
import re
import hashlib
# Create your models here.
class ClipboardLog(models.Model):
    system_name=models.CharField(max_length=100,db_index=True)
    source_app=models.CharField(max_length=100)
    destination_app = models.CharField(max_length=200, blank=True, null=True)
    copied_text = EncryptedTextField()
    timestamp=models.DateTimeField(auto_now_add=True,db_index=True)
    severity_score = models.FloatField(default=0.0,help_text="0.0 (Safe) to 1.0 (Critical)")

    action_status = models.CharField(
        max_length=20,
        choices=[
            ('ALLOWED', 'Allowed'),
            ('BLOCKED', 'Blocked'),
            ('WARNED', 'Warning Shown'),
        ],
        default='ALLOWED',
        db_index=True
    )
    
    # Encryption Status
    is_encrypted = models.BooleanField(
        default=True,
        help_text="Whether payload was encrypted"
    )
    
    encryption_algorithm = models.CharField(
        max_length=50,
        default="Hybrid RSA-2048 + Fernet",
        help_text="Encryption method used"
    )
    
    # Integrity Verification
    signature_verified = models.BooleanField(
        default=False,
        help_text="Digital signature verification status"
    )
    
    # Admin Notes
    notes = models.TextField(blank=True, null=True)

    # Add this to track WHICH pure-DB policy triggered the action # updated
    policy_applied = models.CharField(max_length=200, blank=True, null=True, help_text="Name of the DLP Policy that triggered this action") # updated

    # Tamper-detection: SHA-256 hash of immutable fields
    log_hash = models.CharField(
        max_length=64,
        blank=True,
        help_text="SHA-256 integrity hash — recomputed on save, verified by admin action"
    )

    def compute_hash(self):
        """Compute a SHA-256 fingerprint of the log's immutable fields."""
        raw = f"{self.system_name}|{self.source_app}|{self.destination_app}|{self.action_status}|{self.severity_score}"
        return hashlib.sha256(raw.encode('utf-8')).hexdigest()

    def save(self, *args, **kwargs):
        # Always (re)compute the hash before saving so it reflects current values.
        self.log_hash = self.compute_hash()
        super().save(*args, **kwargs)
    # def get_redacted_content(self):
    #     """Dynamic Data Masking: Hides sensitive data from the Django Admin"""
    #     if not self.copied_text:
    #         return ""
            
    #     redacted = self.copied_text
        
    #     # 1. Mask Credit Cards, Aadhaar, and Phone Numbers (Leaves only the last 4 digits visible)
    #     # Matches 10 to 16 digits, even if they have spaces or dashes between them
    #     redacted = re.sub(
    #         r'\b(?:\d[ -]*?){10,16}\b', 
    #         lambda m: '*' * (len(m.group(0)) - 4) + m.group(0)[-4:], 
    #         redacted
    #     )
        
    #     # 2. Mask Indian PAN Cards (Replaces all but the last 2 characters)
    #     redacted = re.sub(
    #         r'\b[A-Z]{5}\d{4}[A-Z]\b', 
    #         lambda m: '********' + m.group(0)[-2:], 
    #         redacted
    #     )
        
    #     # 3. Mask AWS Access Keys (Keeps the AKIA prefix, hides the rest)
    #     redacted = re.sub(r'\bAKIA[0-9A-Z]{16}\b', 'AKIA****************', redacted)
        
    #     # 4. Mask Emails (Keeps the first 2 letters and the domain)
    #     redacted = re.sub(
    #         r'\b([a-zA-Z0-9._%+-]{2})[a-zA-Z0-9._%+-]+(@[a-zA-Z0-9.-]+\.[A-Z|a-z]{2,})\b', 
    #         r'\1***\2', 
    #         redacted
    #     )

    #     return redacted

    # def get_preview(self, length=50):
    #     """Get truncated preview of REDACTED text"""
    #     safe_text = self.get_redacted_content()
    #     if len(safe_text) > length:
    #         return safe_text[:length] + "..."
    #     return safe_text




    class Meta:
        ordering = ['-timestamp']
        verbose_name = 'Clipboard Log'
        verbose_name_plural = 'Clipboard Logs'
        indexes = [
            models.Index(fields=['-timestamp']),
            models.Index(fields=['action_status', '-timestamp']),
            models.Index(fields=['system_name', '-timestamp']),
        ]
    
    def __str__(self):
        return f"{self.system_name} | {self.source_app} | {self.get_action_status_display()}"
    
    def get_preview(self, length=50):
        """Get truncated preview of copied text"""
        if len(self.copied_text) > length:
            return self.copied_text[:length] + "..."
        return self.copied_text
    
    def is_blocked(self):
        """Check if action was blocked"""
        return self.action_status == 'BLOCKED'
    
    def is_critical(self):
        """Check if severity is critical (>= 0.8)"""
        return self.severity_score >= 0.8

class DLPPolicy(models.Model):
    CATEGORY_CHOICES=[('FINANCIAL','Financial Data'),('PII','Personally Identifiable Information'),('CLOUD_SECRET','Cloud Secrets and API Keys'),('CRED','Credentials and Passwords'),('CONTACT','Contact Information'),('INTELLECTUAL_PROPERTY','Intellectual Property'),]
    ACTION_CHOICES=[('BLOCK','Block'),('ALLOW','Allow')]  # #updated: removed WARN — only binary block/allow
    name=models.CharField(max_length=200,unique=True)
    description=models.TextField(blank=True)
    category=models.CharField(max_length=30,choices=CATEGORY_CHOICES)
    action=models.CharField(max_length=10,choices=ACTION_CHOICES,default='BLOCK')
    is_enabled=models.BooleanField(default=True)
    priority=models.IntegerField(default=10, help_text="Higher = evaluated first")
    blocked_destinations = models.TextField(blank=True, help_text="Comma-separated blocked destination apps")
    allowed_sources = models.TextField(blank=True, help_text="Comma-separated allowed destination apps (If destination is in neither list, it is BLOCKED by default)")
    target_rules = models.TextField(
        blank=True,
        help_text=(
            "Optional — Comma-separated list of specific data types this policy applies to. "
            "E.g. 'Aadhaar Card, PAN Card'. "
            "Leave BLANK to target ALL data types in the selected Category."
        )
    )
    # #updated: min_severity removed — threshold is hardcoded at 50% in PolicyEngine
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-priority', '-created_at']
        verbose_name = 'DLP Policy'
        verbose_name_plural = 'DLP Policies'

    def __str__(self):
        status = "✅" if self.is_enabled else "❌"
        return f"{status} {self.name} ({self.get_action_display()})"
    
    def get_blocked_list(self):
        if not self.blocked_destinations:
            return []
        return [d.strip().lower() for d in self.blocked_destinations.split(',') if d.strip()]

    def get_allowed_list(self):
        if not self.allowed_sources:
            return []
        return [s.strip().lower() for s in self.allowed_sources.split(',') if s.strip()]




class AuditEvent(models.Model):
    """Immutable record of any tampering or security-relevant admin action."""
    EVENT_CHOICES = [
        ('DELETE_ATTEMPT',  'Deletion Attempted'),
        ('HASH_TAMPERED',   'Hash Mismatch — Tampered'),
        ('HASH_OK',         'Integrity Verified — OK'),
    ]
    event_type  = models.CharField(max_length=30, choices=EVENT_CHOICES, db_index=True)
    log_id      = models.IntegerField(help_text='ID of the ClipboardLog row involved')
    performed_by = models.CharField(max_length=150, default='admin')
    detail      = models.TextField(blank=True)
    timestamp   = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']
        verbose_name = 'Audit Event'
        verbose_name_plural = 'Audit Events'

    def __str__(self):
        return f"[{self.event_type}] Log #{self.log_id} — {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}"
