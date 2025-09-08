# ip_tracking/geolocation.py
import requests
import logging
from django.core.cache import cache
from django.conf import settings

logger = logging.getLogger(__name__)

class GeolocationService:
    def __init__(self):
        # You can use ipinfo.io (free tier: 50k requests/month)
        # Or ipstack.com, or any other service
        self.base_url = "http://ipinfo.io"
    
    def get_location_data(self, ip_address):
        """Get geolocation data for an IP address with caching"""
        # Skip private/local IPs
        if self._is_private_ip(ip_address):
            return {'country': 'Local', 'city': 'Local'}
        
        # Check cache first (24 hours = 86400 seconds)
        cache_key = f"geo_{ip_address}"
        cached_data = cache.get(cache_key)
        if cached_data:
            return cached_data
        
        try:
            # Make API request
            response = requests.get(
                f"{self.base_url}/{ip_address}/json",
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                location_data = {
                    'country': data.get('country', 'Unknown'),
                    'city': data.get('city', 'Unknown')
                }
                
                # Cache for 24 hours
                cache.set(cache_key, location_data, 86400)
                return location_data
            else:
                logger.warning(f"Geolocation API error: {response.status_code}")
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Geolocation request failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected geolocation error: {e}")
        
        # Return default if API fails
        default_data = {'country': 'Unknown', 'city': 'Unknown'}
        cache.set(cache_key, default_data, 3600)  # Cache failures for 1 hour
        return default_data
    
    def _is_private_ip(self, ip_address):
        """Check if IP is private/local"""
        private_ranges = [
            '127.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
            '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
            '172.30.', '172.31.', '192.168.'
        ]
        return any(ip_address.startswith(prefix) for prefix in private_ranges)
