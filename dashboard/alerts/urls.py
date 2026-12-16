from django.urls import path
from . import views

urlpatterns = [
    path('receive/', views.receive_alert, name='receive_alert'),
    path('receive-log/', views.receive_log, name='receive_log'),
    path('latest/', views.get_recent_alerts, name='get_recent_alerts'),
]