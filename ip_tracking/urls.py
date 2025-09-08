# ip_tracking/urls.py

from django.urls import path
from . import views

urlpatterns = [
    path('login/', views.sensitive_login_view, name='sensitive_login'),
    path('api/endpoint/', views.api_endpoint, name='api_endpoint'),
]
