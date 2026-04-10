from django.contrib import admin
from django.utils.html import format_html, mark_safe
from django import forms
from .models import ClipboardLog, DLPPolicy, AuditEvent

# ── All specific data-type rule names the DLP engine can detect
ALL_RULE_CHOICES = [
    ('Aadhaar Card',            'Aadhaar Card'),
    ('PAN Card',                'PAN Card'),
    ('Credit Card',             'Credit Card'),
    ('CVV Code',                'CVV Code'),
    ('IBAN',                    'IBAN'),
    ('Indian Bank Account',     'Indian Bank Account'),
    ('AWS Access Key',          'AWS Access Key'),
    ('AWS Secret Key',          'AWS Secret Key'),
    ('Google Cloud API Key',    'Google Cloud API Key'),
    ('Database Connection String', 'Database Connection String'),
    ('System Password',         'System Password'),
    ('Source Code',             'Source Code'),
    ('Email Address',           'Email Address'),
]


class DLPPolicyAdminForm(forms.ModelForm):
    """Custom form that renders target_rules as a checkbox multi-select."""
    target_rules_select = forms.MultipleChoiceField(
        choices=ALL_RULE_CHOICES,
        widget=forms.CheckboxSelectMultiple,
        required=False,
        label='Target Specific Data Types',
        help_text=(
            'Check the exact data types this policy applies to. '
            'Leave ALL boxes unchecked to target every data type in the selected Category.'
        ),
    )

    class Meta:
        model = DLPPolicy
        fields = '__all__'

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Pre-populate the checklist from the stored comma-separated text
        if self.instance and self.instance.target_rules:
            selected = [r.strip() for r in self.instance.target_rules.split(',') if r.strip()]
            self.fields['target_rules_select'].initial = selected
        # Hide the raw text field — we manage it via the checklist
        self.fields['target_rules'].widget = forms.HiddenInput()

    def save(self, commit=True):
        instance = super().save(commit=False)
        selected = self.cleaned_data.get('target_rules_select', [])
        instance.target_rules = ', '.join(selected)
        if commit:
            instance.save()
        return instance

@admin.register(ClipboardLog)
class ClipboardLogAdmin(admin.ModelAdmin):
    
    list_display = [
        'id',
        'timestamp_display',
        'system_name_display',
        'source_dest_display',
        'content_preview', 
        'severity_badge',
        'action_badge',
        'policy_applied_display',  # #updated: show which policy triggered the action
        'encryption_status',
    ]
    
    list_filter = [
        'action_status',
        'system_name',
        'is_encrypted',
        'signature_verified',
        ('timestamp', admin.DateFieldListFilter),
    ]
    
    search_fields = [
        'system_name',
        'source_app',
        'destination_app',
        'copied_text',  # ✅ Can search full text
        'notes'
    ]
    
    readonly_fields = [
        'timestamp',
        'full_content_display',  # ✅ Shows COMPLETE text
        'encryption_details_display',
        'detection_details',  # ✅ NEW: Shows what was detected
    ]
    
    fieldsets = (
        (' Basic Information', {
            'fields': ('system_name', 'source_app', 'destination_app', 'timestamp')
        }),
        (' Complete Content', {  # ✅ Changed from 'Content'
            'fields': ('full_content_display',),
            'description': '⚠️ Complete unredacted content visible to authorized admins'
        }),
        (' Security Analysis', {
            'fields': ('severity_score', 'action_status', 'detection_details', 'encryption_details_display')
        }),
        (' Admin Notes', {
            'fields': ('notes',),
            'classes': ('collapse',)
        }),
    )
    
    list_per_page = 50
    
    # ===== DISPLAY METHODS =====
    
    def timestamp_display(self, obj):
        return obj.timestamp.strftime('%Y-%m-%d %H:%M:%S')
    timestamp_display.short_description = 'Time'
    timestamp_display.admin_order_field = 'timestamp'
    
    def system_name_display(self, obj):
        return format_html(
            '<span style="font-weight: bold; color: #58a6ff;"> {}</span>',
            obj.system_name
        )
    system_name_display.short_description = 'System'
    
    def source_dest_display(self, obj):
        dest = obj.destination_app or 'N/A'
        return format_html(
            '<div style="font-size: 11px; line-height: 1.4;">'
            '<div><strong style="color: #888;">From:</strong> {}</div>'
            '<div><strong style="color: #888;">To:</strong> {}</div>'
            '</div>',
            obj.source_app,
            dest
        )
    source_dest_display.short_description = 'Apps'
    
    def content_preview(self, obj):
        """Preview in list view (still truncated for performance)"""
        preview = obj.get_preview(80)  # Slightly longer preview
        
        if obj.is_blocked():
            return format_html(
                '<span style="background-color: rgba(255, 77, 77, 0.1); color: #ff4d4d; '
                'border: 1px solid rgba(255, 77, 77, 0.2); padding: 3px 6px; border-radius: 4px; '
                'font-family: monospace; font-size: 11px; display: inline-block;">{}</span>',
                preview
            )
        
        return format_html(
            '<span style="background-color: rgba(128, 128, 128, 0.1); color: #a9a9a9; '
            'border: 1px solid rgba(128, 128, 128, 0.2); padding: 3px 6px; border-radius: 4px; '
            'font-family: monospace; font-size: 11px; display: inline-block;">{}</span>',
            preview
        )
    content_preview.short_description = 'Preview'
    
    def full_content_display(self, obj):
        """
        ✅ COMPLETE UNREDACTED TEXT
        
        WHY SHOW FULL TEXT:
        1. Admin needs full context for investigation
        2. Data already encrypted at rest (django-encrypted-model-fields)
        3. Access controlled by Django permissions
        4. Industry standard (FortiGuard, Splunk, etc.)
        """
        # ✅ Show complete text, NO truncation, NO masking
        return format_html(
            '<div style="margin-bottom: 15px;">'
            '<div style="background-color: #fff3cd; border: 1px solid #ffc107; '
            'padding: 10px; border-radius: 5px; margin-bottom: 10px;">'
            '<strong>⚠️ Security Notice:</strong> '
            'Complete unredacted content shown. Handle with care.'
            '</div>'
            '<pre style="background: rgba(128, 128, 128, 0.05); color: inherit; '
            'padding: 20px; border-radius: 8px; max-height: 600px; overflow: auto; '
            'border: 2px solid {}; font-size: 13px; font-family: monospace; '
            'white-space: pre-wrap; word-wrap: break-word; line-height: 1.6;">{}</pre>'
            '<div style="margin-top: 10px; font-size: 12px; color: #666;">'
            '<strong>Length:</strong> {} characters | '
            '<strong>Lines:</strong> {}'
            '</div>'
            '</div>',
            '#ff4d4d' if obj.is_blocked() else 'rgba(128, 128, 128, 0.2)',
            obj.copied_text,  # ✅ FULL TEXT - NO MASKING!
            len(obj.copied_text),
            obj.copied_text.count('\n') + 1
        )
    full_content_display.short_description = 'Complete Content (Unredacted)'
    
    def detection_details(self, obj):
        """
        ✅ NEW: Show what was detected
        Helps admin understand WHY it was blocked
        """
        if obj.severity_score == 0:
            # FIX: Added {} and passed the text as a variable!
            return format_html(
                '<div style="color: #4caf50; font-weight: bold;">{}</div>',
                '✓ No threats detected'
            )
        
        # Parse detection from text (simplified - in production, store this separately)
        details = []
        
        # Check for common patterns
        if 'Credit Card' in str(obj.copied_text) or any(c.isdigit() for c in obj.copied_text):
            import re
            if re.search(r'\b\d{13,16}\b', obj.copied_text):
                details.append('Credit Card pattern detected')
        
        if obj.severity_score >= 0.8:
            severity_class = 'CRITICAL'
            color = '#ff4d4d'
        elif obj.severity_score >= 0.5:
            severity_class = 'HIGH'
            color = '#ff9800'
        else:
            severity_class = 'MEDIUM'
            color = '#fbc02d'
        
        # Show severity as percentage
        pct_score = f"{obj.severity_score * 100:.0f}%"
        
        return format_html(
            '<div style="background-color: rgba(255, 77, 77, 0.1); border: 1px solid {}; '
            'padding: 10px; border-radius: 5px;">'
            '<div style="font-weight: bold; color: {}; margin-bottom: 5px;">⚠️ {} Risk</div>'
            '<div style="font-size: 12px;">Severity: {}</div>'
            '</div>',
            color, color, severity_class, pct_score
        )
    detection_details.short_description = 'Detection Details'
    
    def severity_badge(self, obj):
        score = obj.severity_score
        
        if score >= 0.8:
            color = '#ff4d4d'
            bg_color = 'rgba(255, 77, 77, 0.15)'
            label = 'CRITICAL'
        elif score >= 0.6:
            color = '#ff9800'
            bg_color = 'rgba(255, 152, 0, 0.15)'
            label = 'HIGH'
        elif score >= 0.3:
            color = '#fbc02d'
            bg_color = 'rgba(251, 192, 45, 0.15)'
            label = 'MEDIUM'
        else:
            color = '#4caf50'
            bg_color = 'rgba(76, 175, 80, 0.15)'
            label = 'LOW'
        
        # Show severity as percentage (e.g. 85% instead of 0.85)
        pct_score = f"{score * 100:.0f}%"
        
        return format_html(
            '<div style="text-align: center;">'
            '<div style="background-color: {}; color: {}; border: 1px solid {}; '
            'padding: 3px 8px; border-radius: 12px; font-size: 10px; '
            'font-weight: 800; margin-bottom: 4px;">{}</div>'
            '<div style="font-size: 11px; color: #a0a0a0;">{}</div>'
            '</div>',
            bg_color, color, color, label, pct_score
        )
    severity_badge.short_description = 'Severity'
    severity_badge.admin_order_field = 'severity_score'
    
    def action_badge(self, obj):
        colors = {
            'ALLOWED': ('#4caf50', 'rgba(76, 175, 80, 0.15)', '✓'),
            'BLOCKED': ('#ff4d4d', 'rgba(255, 77, 77, 0.15)', '✗'),
            'WARNED':  ('#ff9800', 'rgba(255, 152, 0, 0.15)', '⚠'),
        }
        
        text_color, bg_color, icon = colors.get(obj.action_status, ('#999', 'rgba(153, 153, 153, 0.15)', '?'))
        
        return format_html(
            '<span style="background-color: {}; color: {}; border: 1px solid {}; '
            'padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: 700; '
            'display: inline-flex; align-items: center; gap: 4px; white-space: nowrap;">'
            '<span style="font-size: 13px;">{}</span>{}</span>',
            bg_color, text_color, text_color, icon, obj.get_action_status_display()
        )
    action_badge.short_description = 'Action'
    action_badge.admin_order_field = 'action_status'

    def policy_applied_display(self, obj):  # #updated: shows triggering policy
        if not obj.policy_applied:
            return mark_safe('<span style="color: #4a5568; font-size: 11px;">&#8212;</span>')
        return format_html(
            '<span title="{}" style="background: rgba(59,130,246,0.15); color: #60a5fa; '
            'border: 1px solid rgba(59,130,246,0.3); padding: 3px 8px; '
            'border-radius: 10px; font-size: 10px; font-weight: 600; '
            'display: inline-block; max-width: 130px; overflow: hidden; '
            'text-overflow: ellipsis; white-space: nowrap; vertical-align: middle;">{}</span>',
            obj.policy_applied,
            obj.policy_applied
        )
    policy_applied_display.short_description = 'Policy Applied'
    
    def encryption_status(self, obj):
        enc_icon = '🔒' if obj.is_encrypted else '🔓'
        enc_color = '#4caf50' if obj.is_encrypted else '#a0a0a0'
        sig_icon = '✓' if obj.signature_verified else '✗'
        sig_color = '#4caf50' if obj.signature_verified else '#ff4d4d'
        
        return format_html(
            '<div style="font-size: 11px; line-height: 1.5;">'
            '<div style="color: {};">{} Encrypted</div>'
            '<div style="color: {};">{} Verified</div>'
            '</div>',
            enc_color, enc_icon, sig_color, sig_icon
        )
    encryption_status.short_description = 'Security'
    
    def encryption_details_display(self, obj):
        return format_html(
            '<div style="font-size: 12px; line-height: 1.6;">'
            '<div><strong>Algorithm:</strong> {}</div>'
            '<div><strong>Encrypted:</strong> <span style="color: {};">{}</span></div>'
            '<div><strong>Signature:</strong> <span style="color: {};">{}</span></div>'
            '</div>',
            obj.encryption_algorithm,
            '#4caf50' if obj.is_encrypted else '#ff4d4d',
            '✓ Yes' if obj.is_encrypted else '✗ No',
            '#4caf50' if obj.signature_verified else '#ff4d4d',
            '✓ Valid' if obj.signature_verified else '✗ Invalid'
        )
    encryption_details_display.short_description = 'Encryption'
    
    # ===== ACTIONS =====
    
    actions = ['export_to_csv', 'mark_as_reviewed', 'verify_integrity']
    
    def export_to_csv(self, request, queryset):
        """Export with FULL TEXT"""
        import csv
        from django.http import HttpResponse
        
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="clipboard_logs_full.csv"'
        
        writer = csv.writer(response)
        writer.writerow([
            'ID', 'Timestamp', 'System', 'Source', 'Destination',
            'Severity', 'Action', 'Full Content'  # ✅ Full content in export
        ])
        
        for log in queryset:
            writer.writerow([
                log.id,
                log.timestamp,
                log.system_name,
                log.source_app,
                log.destination_app or 'N/A',
                log.severity_score,
                log.action_status,
                log.copied_text  # ✅ NO TRUNCATION
            ])
        
        self.message_user(request, f'{queryset.count()} logs exported with full content')
        return response
    export_to_csv.short_description = ' Export with Full Content'
    
    def mark_as_reviewed(self, request, queryset):
        updated = queryset.update(notes='Reviewed by admin')
        self.message_user(request, f'{updated} logs marked as reviewed')
    mark_as_reviewed.short_description = '✓ Mark as Reviewed'

    # ── Tamper Detection ──────────────────────────────────────────────────

    def has_delete_permission(self, request, obj=None):
        """
        Block deletion from the admin UI entirely.
        If someone tries anyway (via URL hack), we log it as a DELETE_ATTEMPT.
        """
        return False

    def delete_model(self, request, obj):
        """Called when a single object is deleted — we block it and log the attempt."""
        AuditEvent.objects.create(
            event_type='DELETE_ATTEMPT',
            log_id=obj.pk,
            performed_by=request.user.username,
            detail=f'Admin attempted to delete Log #{obj.pk} ({obj.source_app} → {obj.destination_app})'
        )
        # Do NOT call super() — deletion is blocked

    def delete_queryset(self, request, queryset):
        """Called when bulk deletion is attempted — we block and log each one."""
        for obj in queryset:
            AuditEvent.objects.create(
                event_type='DELETE_ATTEMPT',
                log_id=obj.pk,
                performed_by=request.user.username,
                detail=f'Bulk-delete attempt on Log #{obj.pk} ({obj.source_app} → {obj.destination_app})'
            )
        # Do NOT call super() — deletion is blocked

    def verify_integrity(self, request, queryset):
        """Admin action: re-hash selected logs and flag any mismatches."""
        ok = 0
        tampered = 0
        for log in queryset:
            expected = log.compute_hash()
            if log.log_hash == expected:
                ok += 1
                AuditEvent.objects.create(
                    event_type='HASH_OK',
                    log_id=log.pk,
                    performed_by=request.user.username,
                    detail=f'Hash verified OK for Log #{log.pk}'
                )
            else:
                tampered += 1
                AuditEvent.objects.create(
                    event_type='HASH_TAMPERED',
                    log_id=log.pk,
                    performed_by=request.user.username,
                    detail=(
                        f'TAMPERED! Log #{log.pk}: '
                        f'stored={log.log_hash[:12]}... expected={expected[:12]}...'
                    )
                )
                # Tag the log itself so it stands out in the list
                log.notes = (
                    f"⚠️ INTEGRITY VIOLATION DETECTED — "
                    f"hash mismatch on {request.user.username}"
                )
                log.save(update_fields=['notes'])

        if tampered:
            self.message_user(
                request,
                f'🚨 {tampered} log(s) show integrity violations! {ok} passed. '
                f'Check Audit Events for details.',
                level='ERROR'
            )
        else:
            self.message_user(request, f'✅ All {ok} selected log(s) passed integrity check.')
    verify_integrity.short_description = '🔍 Verify Integrity (Tamper Check)'


@admin.register(DLPPolicy)
class DLPPolicyAdmin(admin.ModelAdmin):
    form = DLPPolicyAdminForm

    list_display = [
        'status_toggle',
        'name',
        'category_badge',
        'target_rules_display',
        'action_badge',
        'priority',
        'is_enabled',
        'destinations_combined',
        'created_at_display'
    ]
    list_filter = ['is_enabled', 'category', 'action', 'created_at']
    list_editable = ['priority', 'is_enabled']
    search_fields = ['name', 'description', 'blocked_destinations', 'allowed_sources', 'target_rules']
    ordering = ['-priority', '-created_at']
    readonly_fields = ['created_at', 'updated_at']

    fieldsets = (
        ('Policy Info', {
            'fields': ('name', 'description', 'category', 'action', 'is_enabled', 'priority')
        }),
        ('🎯 Precision Targeting (NEW)', {
            'fields': ('target_rules_select', 'target_rules'),
            'description': (
                'Optionally restrict this policy to specific data types. '
                'If nothing is checked, the policy applies to ALL data types in the chosen Category.'
            ),
        }),
        ('Destination Rules', {
            'fields': ('blocked_destinations', 'allowed_sources'),
            'description': (
                'blocked_destinations: leave empty to block ALL destinations. '
                'allowed_sources: listed destinations are trusted and skip enforcement.'
            ),
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )

    #Custom Display Methods

    def status_toggle(self, obj):  # #updated: real clickable toggle tied to is_enabled
        """
        Shows ON/OFF based on obj.is_enabled (the actual DB field).
        Clicking sends a POST to the admin toggle URL via the list_editable checkbox.
        We display a styled badge that reflects the real state.
        """
        if obj.is_enabled:
            badge = mark_safe(
                '<span style="display:inline-flex;align-items:center;gap:5px;'
                'background:rgba(34,197,94,0.15);color:#22c55e;border:1px solid rgba(34,197,94,0.4);'
                'padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700;'
                'cursor:default;">'
                '<span style="width:7px;height:7px;border-radius:50%;background:#22c55e;'
                'box-shadow:0 0 5px #22c55e;"></span>ON</span>'
            )
        else:
            badge = mark_safe(
                '<span style="display:inline-flex;align-items:center;gap:5px;'
                'background:rgba(100,116,139,0.15);color:#64748b;border:1px solid rgba(100,116,139,0.4);'
                'padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700;'
                'cursor:default;">'
                '<span style="width:7px;height:7px;border-radius:50%;background:#64748b;"></span>OFF</span>'
            )
        # Tip: change status via the is_enabled checkbox in the same row, then Save
        return badge
    status_toggle.short_description = 'Status'

    def category_badge(self, obj):
        colors = {
            'FINANCIAL': '#f59e0b',
            'PII': '#ef4444',
            'CLOUD_SECRET': '#8b5cf6',
            'CRED': '#dc2626',
            'CONTACT': '#3b82f6',
            'INTELLECTUAL_PROPERTY': '#10b981',
        }
        color = colors.get(obj.category, '#64748b')
        
        return format_html(
            '<span style="background-color: {}20; color: {}; border: 1px solid {}40; '
            'padding: 3px 8px; border-radius: 12px; font-size: 10px; font-weight: 700; '
            'text-transform: uppercase; white-space: nowrap; display: inline-block;">{}</span>',
            color, color, color, obj.get_category_display()
        )
    category_badge.short_description = 'Category'

    def action_badge(self, obj):  # #updated: removed WARN styling (no longer used)
        colors = {
            'BLOCK': ('#ef4444', 'rgba(239, 68, 68, 0.15)', 'Block'),
            'ALLOW': ('#22c55e', 'rgba(34, 197, 94, 0.15)', 'Allow'),
        }
        color, bg, label = colors.get(obj.action, ('#64748b', 'rgba(100, 116, 139, 0.15)', obj.action))
        return format_html(
            '<span style="background-color: {}; color: {}; border: 1px solid {}; '
            'padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: 700;">'
            '{}</span>',
            bg, color, color, label
        )
    action_badge.short_description = 'Action'

    def target_rules_display(self, obj):
        """Show precision-targeted rule names as individual badges. Blank = whole category."""
        raw = getattr(obj, 'target_rules', '') or ''
        if not raw.strip():
            return format_html(
                '<span style="color:#94a3b8;font-size:11px;font-style:italic;">All in category</span>'
            )
        badges = []
        for rule in raw.split(','):
            rule = rule.strip()
            if rule:
                badges.append(
                    f'<span style="background:rgba(139,92,246,0.15);color:#a78bfa;'
                    f'border:1px solid rgba(139,92,246,0.3);padding:2px 7px;'
                    f'border-radius:10px;font-size:10px;font-weight:600;'
                    f'margin:1px;display:inline-block;">{rule}</span>'
                )
        return mark_safe(' '.join(badges))
    target_rules_display.short_description = '🎯 Targets'

    def min_severity_bar(self, obj):
        pass  # Legacy stub — min_severity field removed

    def destinations_combined(self, obj):
        """Show both blocked and allowed/trusted destinations as styled badge rows."""
        parts = []

        blocked_list = obj.get_blocked_list()
        if blocked_list:
            badge_html = ' '.join(
                f'<span style="background:rgba(239,68,68,0.15);color:#f87171;'
                f'border:1px solid rgba(239,68,68,0.35);padding:2px 7px;'
                f'border-radius:10px;font-size:10px;font-weight:600;'
                f'margin:1px;display:inline-block;">🚫 {dest}</span>'
                for dest in blocked_list[:5]
            )
            if len(blocked_list) > 5:
                badge_html += f' <span style="color:#94a3b8;font-size:10px;">+{len(blocked_list)-5} more</span>'
            parts.append(f'<div style="margin-bottom:3px;"><span style="color:#94a3b8;font-size:9px;text-transform:uppercase;letter-spacing:0.5px;">Blocked:</span><br>{badge_html}</div>')
        elif obj.action == 'BLOCK':
            parts.append(
                '<div><span style="color:#94a3b8;font-size:9px;text-transform:uppercase;letter-spacing:0.5px;">Blocked:</span><br>'
                '<span style="background:rgba(239,68,68,0.12);color:#f87171;'
                'border:1px solid rgba(239,68,68,0.3);padding:2px 9px;'
                'border-radius:10px;font-size:10px;font-weight:600;'
                'display:inline-block;">🚫 ALL destinations</span></div>'
            )

        allowed_list = obj.get_allowed_list()
        if allowed_list:
            badge_html = ' '.join(
                f'<span style="background:rgba(34,197,94,0.12);color:#4ade80;'
                f'border:1px solid rgba(34,197,94,0.35);padding:2px 7px;'
                f'border-radius:10px;font-size:10px;font-weight:600;'
                f'margin:1px;display:inline-block;">✅ {dest}</span>'
                for dest in allowed_list[:5]
            )
            if len(allowed_list) > 5:
                badge_html += f' <span style="color:#94a3b8;font-size:10px;">+{len(allowed_list)-5} more</span>'
            parts.append(f'<div><span style="color:#94a3b8;font-size:9px;text-transform:uppercase;letter-spacing:0.5px;">Trusted:</span><br>{badge_html}</div>')

        if not parts:
            return format_html('<span style="color:#94a3b8;font-size:11px;font-style:italic;">No rules — blocks all</span>')

        return mark_safe('<div style="line-height:1.8;min-width:180px;">' + ''.join(parts) + '</div>')
    destinations_combined.short_description = 'Blocked / Trusted Destinations'

    def destinations_preview(self, obj):
        """Legacy alias"""
        return self.destinations_combined(obj)
    destinations_preview.short_description = 'Blocked Destinations'

    def created_at_display(self, obj):
        return obj.created_at.strftime('%Y-%m-%d %H:%M')
    created_at_display.short_description = 'Created'
    created_at_display.admin_order_field = 'created_at'

    actions=['enable_policies','disable_policies']

    def enable_policies(self,request,queryset):
        updated=queryset.update(is_enabled=True)
        self.message_user(request,f'{updated} policies enabled')
    enable_policies.short_description = '✅ Enable selected policies'

    def disable_policies(self,request,queryset):
        updated=queryset.update(is_enabled=False)
        self.message_user(request,f'{updated} policies disabled')
    disable_policies.short_description = '❌ Disable selected policies'


# ── Audit Event Admin ─────────────────────────────────────────────────────────

@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    list_display  = ['timestamp', 'event_type_badge', 'log_id_link', 'performed_by', 'detail_preview']
    list_filter   = ['event_type', 'performed_by']
    search_fields = ['log_id', 'performed_by', 'detail']
    readonly_fields = ['event_type', 'log_id', 'performed_by', 'detail', 'timestamp']
    list_per_page = 50

    def has_add_permission(self, request):
        return False  # Audit trail is append-only

    def has_delete_permission(self, request, obj=None):
        return False  # Cannot delete audit records

    def has_change_permission(self, request, obj=None):
        return False  # Read-only

    def event_type_badge(self, obj):
        styles = {
            'DELETE_ATTEMPT': ('#ef4444', 'rgba(239,68,68,0.15)', '🗑️ Delete Attempt'),
            'HASH_TAMPERED':  ('#f97316', 'rgba(249,115,22,0.15)', '⚠️ Hash Tampered'),
            'HASH_OK':        ('#22c55e', 'rgba(34,197,94,0.15)',  '✅ Hash OK'),
        }
        color, bg, label = styles.get(obj.event_type, ('#64748b', 'rgba(100,116,139,0.15)', obj.event_type))
        return format_html(
            '<span style="background:{};color:{};border:1px solid {};'
            'padding:3px 10px;border-radius:12px;font-size:11px;font-weight:700;">{}</span>',
            bg, color, color, label
        )
    event_type_badge.short_description = 'Event'

    def log_id_link(self, obj):
        return format_html(
            '<a href="/admin/clipboardDLP/clipboardlog/{}/change/" '
            'style="color:#60a5fa;font-weight:600;">Log #{}</a>',
            obj.log_id, obj.log_id
        )
    log_id_link.short_description = 'Log'

    def detail_preview(self, obj):
        return obj.detail[:80] + '…' if len(obj.detail) > 80 else obj.detail
    detail_preview.short_description = 'Detail'


# Custom admin site
admin.site.site_header = "Clipboard DLP - Security Dashboard"
admin.site.site_title = "Clipboard DLP"
admin.site.index_title = "Security Monitoring & Incident Response"
