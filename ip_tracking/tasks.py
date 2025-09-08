
# ip_tracking/tasks.py
from celery import shared_task
from django.utils import timezone
from datetime import timedelta
from django.db.models import Count, Q
from .models import RequestLog, SuspiciousIP, BlockedIP
import logging

logger = logging.getLogger(__name__)

@shared_task(bind=True, retry_kwargs={'max_retries': 3, 'countdown': 60})
def detect_anomalies(self):
    """
    Celery task to detect suspicious IP activity
    Runs hourly to check for anomalies in the last hour
    """
    try:
        now = timezone.now()
        one_hour_ago = now - timedelta(hours=1)
        
        logger.info(f"Starting anomaly detection for period: {one_hour_ago} to {now}")
        
        # Define sensitive paths
        sensitive_paths = ['/admin', '/login', '/api/auth', '/admin/', '/login/']
        
        # 1. Find IPs with excessive requests (>100/hour)
        high_volume_ips = (
            RequestLog.objects
            .filter(timestamp__gte=one_hour_ago)
            .values('ip_address')
            .annotate(request_count=Count('id'))
            .filter(request_count__gt=100)
        )
        
        for ip_data in high_volume_ips:
            ip_address = ip_data['ip_address']
            request_count = ip_data['request_count']
            
            # Skip if already flagged and not resolved
            if SuspiciousIP.objects.filter(
                ip_address=ip_address, 
                is_resolved=False
            ).exists():
                continue
            
            # Create suspicious IP entry
            SuspiciousIP.objects.create(
                ip_address=ip_address,
                reason=f"Excessive requests: {request_count} requests in 1 hour",
                request_count=request_count
            )
            
            logger.warning(f"Flagged IP {ip_address} for excessive requests: {request_count}")
        
        # 2. Find IPs accessing sensitive paths frequently
        sensitive_access_ips = (
            RequestLog.objects
            .filter(
                timestamp__gte=one_hour_ago,
                path__in=sensitive_paths
            )
            .values('ip_address')
            .annotate(
                sensitive_requests=Count('id'),
                paths=Count('path', distinct=True)
            )
            .filter(sensitive_requests__gt=10)  # More than 10 sensitive path requests
        )
        
        for ip_data in sensitive_access_ips:
            ip_address = ip_data['ip_address']
            sensitive_requests = ip_data['sensitive_requests']
            paths_count = ip_data['paths']
            
            # Skip if already flagged and not resolved
            if SuspiciousIP.objects.filter(
                ip_address=ip_address, 
                is_resolved=False
            ).exists():
                continue
            
            SuspiciousIP.objects.create(
                ip_address=ip_address,
                reason=f"Excessive sensitive path access: {sensitive_requests} requests to {paths_count} different sensitive endpoints",
                request_count=sensitive_requests
            )
            
            logger.warning(f"Flagged IP {ip_address} for sensitive path access: {sensitive_requests} requests")
        
        # 3. Find IPs with unusual path patterns (potential scanning)
        scanning_ips = (
            RequestLog.objects
            .filter(timestamp__gte=one_hour_ago)
            .values('ip_address')
            .annotate(
                unique_paths=Count('path', distinct=True),
                total_requests=Count('id')
            )
            .filter(
                unique_paths__gt=50,  # Accessed more than 50 different paths
                total_requests__gt=100
            )
        )
        
        for ip_data in scanning_ips:
            ip_address = ip_data['ip_address']
            unique_paths = ip_data['unique_paths']
            total_requests = ip_data['total_requests']
            
            # Skip if already flagged and not resolved
            if SuspiciousIP.objects.filter(
                ip_address=ip_address, 
                is_resolved=False
            ).exists():
                continue
            
            SuspiciousIP.objects.create(
                ip_address=ip_address,
                reason=f"Potential scanning: {total_requests} requests to {unique_paths} unique paths",
                request_count=total_requests
            )
            
            logger.warning(f"Flagged IP {ip_address} for potential scanning: {unique_paths} unique paths")
        
        # 4. Auto-block highly suspicious IPs (optional)
        auto_block_ips = SuspiciousIP.objects.filter(
            detected_at__gte=one_hour_ago,
            request_count__gt=200,  # Very high volume
            is_resolved=False
        )
        
        for suspicious_ip in auto_block_ips:
            # Check if not already blocked
            if not BlockedIP.objects.filter(ip_address=suspicious_ip.ip_address).exists():
                BlockedIP.objects.create(
                    ip_address=suspicious_ip.ip_address,
                    reason=f"Auto-blocked: {suspicious_ip.reason}"
                )
                
                # Mark as resolved since we took action
                suspicious_ip.is_resolved = True
                suspicious_ip.save()
                
                logger.critical(f"Auto-blocked IP {suspicious_ip.ip_address}: {suspicious_ip.reason}")
        
        # Clean up old resolved suspicious IPs (older than 7 days)
        old_resolved = SuspiciousIP.objects.filter(
            detected_at__lt=now - timedelta(days=7),
            is_resolved=True
        )
        deleted_count = old_resolved.count()
        old_resolved.delete()
        
        if deleted_count > 0:
            logger.info(f"Cleaned up {deleted_count} old resolved suspicious IP entries")
        
        logger.info("Anomaly detection completed successfully")
        
        return {
            'status': 'success',
            'high_volume_count': len(high_volume_ips),
            'sensitive_access_count': len(sensitive_access_ips),
            'scanning_count': len(scanning_ips),
            'auto_blocked_count': len(auto_block_ips),
            'cleaned_up_count': deleted_count
        }
        
    except Exception as exc:
        logger.error(f"Anomaly detection failed: {exc}")
        # Retry the task
        raise self.retry(exc=exc)

@shared_task
def cleanup_old_logs():
    """Clean up old request logs to prevent database bloat"""
    try:
        # Remove logs older than 30 days
        cutoff_date = timezone.now() - timedelta(days=30)
        deleted_count = RequestLog.objects.filter(timestamp__lt=cutoff_date).delete()[0]
        
        logger.info(f"Cleaned up {deleted_count} old request log entries")
        return {'deleted_count': deleted_count}
        
    except Exception as e:
        logger.error(f"Log cleanup failed: {e}")
        raise
