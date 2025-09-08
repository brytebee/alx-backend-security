# ip_tracking/models.py
from django.db import models
from django.utils import timezone

class RequestLog(models.Model):
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(default=timezone.now)
    path = models.CharField(max_length=500)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    
    class Meta:
        db_table = 'ip_tracking_request_log'
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['timestamp']),
            models.Index(fields=['path']),
            models.Index(fields=['country']),
        ]
    
    def __str__(self):
        return f"{self.ip_address} - {self.path} at {self.timestamp}"

class BlockedIP(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    created_at = models.DateTimeField(default=timezone.now)
    reason = models.CharField(max_length=255, blank=True)
    
    class Meta:
        db_table = 'ip_tracking_blocked_ip'
        indexes = [
            models.Index(fields=['ip_address']),
        ]
    
    def __str__(self):
        return f"Blocked IP: {self.ip_address}"

class SuspiciousIP(models.Model):
    ip_address = models.GenericIPAddressField()
    reason = models.CharField(max_length=500)
    detected_at = models.DateTimeField(default=timezone.now)
    request_count = models.IntegerField(default=0)
    is_resolved = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'ip_tracking_suspicious_ip'
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['detected_at']),
            models.Index(fields=['is_resolved']),
        ]
    
    def __str__(self):
        return f"Suspicious IP: {self.ip_address} - {self.reason}"
