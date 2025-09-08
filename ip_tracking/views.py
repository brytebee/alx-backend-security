# ip_tracking/views.py
from django.shortcuts import render
from django.contrib.auth import authenticate, login
from django.http import JsonResponse, HttpResponseTooManyRequests
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django_ratelimit.decorators import ratelimit
from django_ratelimit.exceptions import Ratelimited
import json
import logging

logger = logging.getLogger(__name__)

def ratelimit_key(group, request):
    """Custom rate limit key function that differentiates by authentication status"""
    # Get IP address
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0].strip()
    else:
        ip = request.META.get('REMOTE_ADDR')
    
    # Different limits for authenticated vs anonymous users
    if request.user.is_authenticated:
        return f"auth_{ip}"
    else:
        return f"anon_{ip}"

@csrf_exempt
@require_http_methods(["POST"])
@ratelimit(key=ratelimit_key, rate='10/m', method='POST', block=True)  # 10/min for authenticated
@ratelimit(key=lambda g, r: f"anon_{r.META.get('REMOTE_ADDR')}", rate='5/m', method='POST', block=True)  # 5/min for anonymous
def sensitive_login_view(request):
    """Login view with rate limiting"""
    try:
        data = json.loads(request.body)
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return JsonResponse({
                'success': False,
                'error': 'Username and password required'
            }, status=400)
        
        # Attempt authentication
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            login(request, user)
            logger.info(f"Successful login for {username} from {request.META.get('REMOTE_ADDR')}")
            return JsonResponse({
                'success': True,
                'message': 'Login successful'
            })
        else:
            logger.warning(f"Failed login attempt for {username} from {request.META.get('REMOTE_ADDR')}")
            return JsonResponse({
                'success': False,
                'error': 'Invalid credentials'
            }, status=401)
            
    except json.JSONDecodeError:
        return JsonResponse({
            'success': False,
            'error': 'Invalid JSON'
        }, status=400)
    except Ratelimited:
        logger.warning(f"Rate limit exceeded for {request.META.get('REMOTE_ADDR')}")
        return HttpResponseTooManyRequests("Too many requests. Please try again later.")
    except Exception as e:
        logger.error(f"Login error: {e}")
        return JsonResponse({
            'success': False,
            'error': 'Internal server error'
        }, status=500)

@ratelimit(key='ip', rate='20/m', method='GET', block=True)
def api_endpoint(request):
    """Example API endpoint with rate limiting"""
    return JsonResponse({
        'message': 'API response',
        'timestamp': timezone.now().isoformat()
    })

# Custom rate limit exceeded handler
def ratelimit_exceeded_handler(request, exception):
    """Custom handler for rate limit exceeded"""
    ip_address = request.META.get('REMOTE_ADDR')
    logger.warning(f"Rate limit exceeded for IP: {ip_address} on path: {request.path}")
    
    return JsonResponse({
        'error': 'Rate limit exceeded',
        'message': 'Too many requests. Please try again later.',
        'retry_after': 60  # seconds
    }, status=429)
