from django.contrib import admin
from django.utils.html import format_html, mark_safe
from .models import ClipboardLog,DLPPolicy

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
        'source_app',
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
        ('📋 Basic Information', {
            'fields': ('system_name', 'source_app', 'destination_app', 'timestamp')
        }),
        ('📝 Complete Content', {  # ✅ Changed from 'Content'
            'fields': ('full_content_display',),
            'description': '⚠️ Complete unredacted content visible to authorized admins'
        }),
        ('🔒 Security Analysis', {
            'fields': ('severity_score', 'action_status', 'detection_details', 'encryption_details_display')
        }),
        ('📝 Admin Notes', {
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
            '<span style="font-weight: bold; color: #58a6ff;">🖥️ {}</span>',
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
        
        # FORMAT THE SCORE HERE TO FIX THE BUG
        formatted_score = f"{obj.severity_score:.2f}"
        
        return format_html(
            '<div style="background-color: rgba(255, 77, 77, 0.1); border: 1px solid {}; '
            'padding: 10px; border-radius: 5px;">'
            '<div style="font-weight: bold; color: {}; margin-bottom: 5px;">⚠️ {} Risk</div>'
            '<div style="font-size: 12px;">Severity Score: {}</div>'
            '</div>',
            color, color, severity_class, formatted_score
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
        
        # FORMAT THE SCORE HERE TO FIX THE BUG
        formatted_score = f"{score:.2f}"
        
        return format_html(
            '<div style="text-align: center;">'
            '<div style="background-color: {}; color: {}; border: 1px solid {}; '
            'padding: 3px 8px; border-radius: 12px; font-size: 10px; '
            'font-weight: 800; margin-bottom: 4px;">{}</div>'
            '<div style="font-size: 11px; color: #a0a0a0;">{}</div>'
            '</div>',
            bg_color, color, color, label, formatted_score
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
    
    actions = ['export_to_csv', 'mark_as_reviewed']
    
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
    export_to_csv.short_description = '📥 Export with Full Content'
    
    def mark_as_reviewed(self, request, queryset):
        updated = queryset.update(notes='Reviewed by admin')
        self.message_user(request, f'{updated} logs marked as reviewed')
    mark_as_reviewed.short_description = '✓ Mark as Reviewed'


@admin.register(DLPPolicy)
class DLPPolicyAdmin(admin.ModelAdmin):

    list_display=[
        'status_toggle',    # #updated: toggle-style status instead of plain dot
        'name',
        'category_badge',
        'action_badge',
        'priority',
        'is_enabled',
        'destinations_preview',
        'created_at_display'
    ]
    list_filter = ['is_enabled', 'category', 'action', 'created_at']
    list_editable = ['priority','is_enabled']
    search_fields = ['name', 'description', 'blocked_destinations', 'allowed_sources']
    ordering = ['-priority', '-created_at']
    readonly_fields = ['created_at', 'updated_at']

    fieldsets = (
        ('Policy Info', {
            'fields': ('name', 'description', 'category', 'action', 'is_enabled', 'priority')
        }),
        ('Rules', {
            'fields': ('blocked_destinations', 'allowed_sources'),  # #updated: removed min_severity
            'description': 'blocked_destinations: leave empty to block ALL destinations. allowed_sources: trusted sources get severity reduced below 50%'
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
            'text-transform: uppercase;">{}</span>',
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

    def min_severity_bar(self, obj):  # kept for any legacy references but not shown in list
        pass

    def min_severity_bar(self, obj):
        """Visual severity bar"""
        percentage = int(obj.min_severity * 100)
        
        if obj.min_severity >= 0.8:
            color = '#ef4444'
        elif obj.min_severity >= 0.5:
            color = '#f59e0b'
        else:
            color = '#22c55e'
            
        formatted_severity = f"{obj.min_severity:.2f}"
        
        return format_html(
            '<div style="display: flex; align-items: center; gap: 8px;">'
            '<div style="width: 80px; height: 8px; background: #e5e7eb; border-radius: 4px; overflow: hidden;">'
            '<div style="width: {}%; height: 100%; background: {};"></div>'
            '</div>'
            '<span style="font-size: 11px; color: #64748b;">{}</span>'
            '</div>',
            percentage, color, formatted_severity
        )
    min_severity_bar.short_description = 'Min Severity'

    def destinations_preview(self, obj):
        """Show blocked destinations preview"""
        if not obj.blocked_destinations:
            return format_html('<span style="color: {};">{}</span>', '#94a3b8', 'All')
        
        preview = obj.blocked_destinations[:40]
        if len(obj.blocked_destinations) > 40:
            preview += '...'
        
        return format_html(
            '<span style="font-size: 11px; color: #64748b;" title="{}">{}</span>',
            obj.blocked_destinations,
            preview
        )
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

# Custom admin site
admin.site.site_header = "Clipboard DLP - Security Dashboard"
admin.site.site_title = "Clipboard DLP"
admin.site.index_title = "Security Monitoring & Incident Response"
