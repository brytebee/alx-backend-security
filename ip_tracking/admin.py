# ip_tracking/admin.py
from django.contrib import admin
from .models import RequestLog, BlockedIP, SuspiciousIP

@admin.register(RequestLog)
class RequestLogAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'timestamp', 'path', 'country', 'city']
    list_filter = ['timestamp', 'country', 'path']
    search_fields = ['ip_address', 'path', 'country', 'city']
    readonly_fields = ['timestamp']
    
    def has_add_permission(self, request):
        return False  # Prevent manual addition
    
    def has_change_permission(self, request, obj=None):
        return False  # Make read-only

@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'reason', 'created_at']
    list_filter = ['created_at']
    search_fields = ['ip_address', 'reason']
    readonly_fields = ['created_at']

@admin.register(SuspiciousIP)
class SuspiciousIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'reason', 'request_count', 'detected_at', 'is_resolved']
    list_filter = ['detected_at', 'is_resolved']
    search_fields = ['ip_address', 'reason']
    readonly_fields = ['detected_at']
    actions = ['mark_resolved', 'block_suspicious_ips']
    
    def mark_resolved(self, request, queryset):
        queryset.update(is_resolved=True)
        self.message_user(request, f"Marked {queryset.count()} entries as resolved.")
    mark_resolved.short_description = "Mark selected entries as resolved"
    
    def block_suspicious_ips(self, request, queryset):
        blocked_count = 0
        for suspicious_ip in queryset:
            blocked_ip, created = BlockedIP.objects.get_or_create(
                ip_address=suspicious_ip.ip_address,
                defaults={'reason': f"Blocked via admin: {suspicious_ip.reason}"}
            )
            if created:
                blocked_count += 1
                suspicious_ip.is_resolved = True
                suspicious_ip.save()
        
        self.message_user(request, f"Blocked {blocked_count} suspicious IPs.")
    block_suspicious_ips.short_description = "Block selected suspicious IPs"
