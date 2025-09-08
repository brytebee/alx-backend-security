
# ip_tracking/management/commands/analyze_traffic.py
from django.core.management.base import BaseCommand
from django.db.models import Count, Q
from django.utils import timezone
from datetime import timedelta
from ip_tracking.models import RequestLog

class Command(BaseCommand):
    help = 'Analyze traffic patterns'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--hours',
            type=int,
            default=24,
            help='Number of hours to analyze (default: 24)'
        )
    
    def handle(self, *args, **options):
        hours = options['hours']
        since = timezone.now() - timedelta(hours=hours)
        
        self.stdout.write(f'\nTraffic Analysis for the last {hours} hours:')
        self.stdout.write('=' * 50)
        
        # Total requests
        total_requests = RequestLog.objects.filter(timestamp__gte=since).count()
        self.stdout.write(f'Total Requests: {total_requests}')
        
        # Top IPs by request count
        top_ips = (
            RequestLog.objects
            .filter(timestamp__gte=since)
            .values('ip_address')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )
        
        self.stdout.write('\nTop 10 IPs by Request Count:')
        for i, ip_data in enumerate(top_ips, 1):
            self.stdout.write(f'{i}. {ip_data["ip_address"]}: {ip_data["count"]} requests')
        
        # Top countries
        top_countries = (
            RequestLog.objects
            .filter(timestamp__gte=since)
            .exclude(country__isnull=True)
            .exclude(country='')
            .values('country')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )
        
        self.stdout.write('\nTop 10 Countries:')
        for i, country_data in enumerate(top_countries, 1):
            self.stdout.write(f'{i}. {country_data["country"]}: {country_data["count"]} requests')
        
        # Most accessed paths
        top_paths = (
            RequestLog.objects
            .filter(timestamp__gte=since)
            .values('path')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )
        
        self.stdout.write('\nTop 10 Most Accessed Paths:')
        for i, path_data in enumerate(top_paths, 1):
            self.stdout.write(f'{i}. {path_data["path"]}: {path_data["count"]} requests')



# Requirements.txt
"""
Django>=4.2.0
celery>=5.3.0
redis>=4.5.0
django-ratelimit>=4.1.0
requests>=2.31.0
psycopg2-binary>=2.9.0  # For PostgreSQL
"""

# Setup instructions
"""
SETUP INSTRUCTIONS:

1. Install dependencies:
   pip install -r requirements.txt

2. Run migrations:
   python manage.py makemigrations ip_tracking
   python manage.py migrate

3. Create cache table (if using database cache):
   python manage.py createcachetable

4. Create superuser:
   python manage.py createsuperuser

5. Start Redis (required for Celery and caching):
   redis-server

6. Start Celery worker (in separate terminal):
   celery -A your_project worker --loglevel=info

7. Start Celery beat (in separate terminal):
   celery -A your_project beat --loglevel=info

8. Run Django development server:
   python manage.py runserver

TESTING THE IMPLEMENTATION:

1. Test basic logging:
   - Make requests to your Django app
   - Check admin panel for logged requests

2. Test IP blocking:
   python manage.py block_ip 192.168.1.100 --reason "Testing"
   - Try accessing from that IP (should get 403)

3. Test rate limiting:
   - Make multiple rapid requests to /login/
   - Should get rate limited after threshold

4. Test anomaly detection:
   - Generate high volume of requests
   - Wait for hourly Celery task or run manually:
     python manage.py shell
     >>> from ip_tracking.tasks import detect_anomalies
     >>> detect_anomalies.delay()

5. Traffic analysis:
   python manage.py analyze_traffic --hours 24
"""