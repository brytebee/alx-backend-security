# Django IP Tracking System

A comprehensive Django middleware system for IP tracking, security monitoring, and anomaly detection.

## Features

- **IP Logging**: Automatic logging of all requests with geolocation data
- **IP Blacklisting**: Block malicious IPs with admin interface
- **Rate Limiting**: Prevent abuse with configurable request limits
- **Anomaly Detection**: Automated detection of suspicious behavior patterns
- **Analytics**: Traffic analysis and security monitoring

## Quick Start

### 1. Install Dependencies

```bash
pip install django celery redis django-ratelimit requests
```

### 2. Django Setup

```python
# settings.py
INSTALLED_APPS = [
    # ... your apps
    'django_ratelimit',
    'ip_tracking',
]

MIDDLEWARE = [
    # ... other middleware
    'ip_tracking.middleware.IPLoggingMiddleware',
]

# Redis for caching and rate limiting
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': 'redis://127.0.0.1:6379/1',
    }
}

# Celery for anomaly detection
CELERY_BROKER_URL = 'redis://localhost:6379/0'
CELERY_RESULT_BACKEND = 'redis://localhost:6379/0'

from celery.schedules import crontab
CELERY_BEAT_SCHEDULE = {
    'detect-anomalies': {
        'task': 'ip_tracking.tasks.detect_anomalies',
        'schedule': crontab(minute=0),  # Run hourly
    },
}
```

### 3. Run Migrations

```bash
python manage.py makemigrations ip_tracking
python manage.py migrate
```

### 4. Start Services

```bash
# Terminal 1: Redis
redis-server

# Terminal 2: Celery Worker
celery -A your_project worker --loglevel=info

# Terminal 3: Celery Beat
celery -A your_project beat --loglevel=info

# Terminal 4: Django
python manage.py runserver
```

## Usage

### Block/Unblock IPs

```bash
python manage.py block_ip 192.168.1.100 --reason "Malicious activity"
python manage.py unblock_ip 192.168.1.100
```

### Rate Limiting in Views

```python
from django_ratelimit.decorators import ratelimit

@ratelimit(key='ip', rate='5/m', method='POST', block=True)
def login_view(request):
    # Your login logic
    pass
```

### Traffic Analysis

```bash
python manage.py analyze_traffic --hours 24
```

## Models

- **RequestLog**: Stores IP, timestamp, path, and geolocation data
- **BlockedIP**: Manages IP blacklist
- **SuspiciousIP**: Flags detected anomalies

## Anomaly Detection

Automatically detects:

- High-volume requests (>100/hour)
- Excessive sensitive path access (/admin, /login)
- Potential scanning behavior (>50 unique paths)
- Auto-blocks severe cases

## Configuration

### Rate Limits

```python
# In views.py
@ratelimit(key='ip', rate='10/m')  # 10 requests per minute
@ratelimit(key='user', rate='100/h')  # 100 requests per hour for authenticated users
```

### Geolocation

Uses ipinfo.io API with 24-hour caching. Handles private IPs automatically.

### Security

- Logs rotation and cleanup
- GDPR-compliant data retention
- Error handling and graceful degradation

## Admin Interface

Access `/admin/` to:

- View request logs with filtering
- Manage blocked IPs
- Review suspicious activity
- Bulk actions for IP management

## File Structure

```
ip_tracking/
├── models.py          # Database models
├── middleware.py      # IP logging and blocking
├── tasks.py          # Celery anomaly detection
├── views.py          # Rate-limited views
├── admin.py          # Admin interface
├── geolocation.py    # IP location service
└── management/
    └── commands/
        ├── block_ip.py
        ├── unblock_ip.py
        └── analyze_traffic.py
```

## Requirements

- Python 3.8+
- Django 4.2+
- Redis 6.0+
- Celery 5.3+

## License

MIT License
