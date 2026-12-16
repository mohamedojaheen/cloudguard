from django.contrib import admin
from django.urls import include, path

from alerts import views as alert_views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/alerts/', include('alerts.urls')),
    path('', alert_views.dashboard, name='dashboard'),
]
