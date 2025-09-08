# ip_tracking/middleware.py
from django.utils.deprecation import MiddlewareMixin
from django.http import HttpResponseForbidden
from .models import RequestLog, BlockedIP
from .geolocation import GeolocationService
import logging

logger = logging.getLogger(__name__)

class IPLoggingMiddleware(MiddlewareMixin):
    def __init__(self, get_response):
        super().__init__(get_response)
        self.geo_service = GeolocationService()
    
    def process_request(self, request):
        """Log IP address with geolocation data and check if it's blacklisted"""
        try:
            # Get the real IP address (handles proxies, load balancers)
            x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
            if x_forwarded_for:
                ip_address = x_forwarded_for.split(',')[0].strip()
            else:
                ip_address = request.META.get('REMOTE_ADDR')
            
            # Check if IP is blocked
            if BlockedIP.objects.filter(ip_address=ip_address).exists():
                logger.warning(f"Blocked IP attempted access: {ip_address} to {request.path}")
                return HttpResponseForbidden("Access denied: Your IP address has been blocked.")
            
            # Get geolocation data
            location_data = self.geo_service.get_location_data(ip_address)
            
            # Log the request with geolocation
            RequestLog.objects.create(
                ip_address=ip_address,
                path=request.path,
                country=location_data['country'],
                city=location_data['city']
            )
            
        except Exception as e:
            # Don't let logging errors break the application
            logger.error(f"IP logging error: {e}")
        
        return None