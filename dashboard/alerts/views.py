from django.http import JsonResponse
from django.conf import settings
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.core.mail import send_mail
from django.core.cache import cache
import hmac
import json
import logging
from functools import wraps

from .models import Alert, RawLog

logger = logging.getLogger('cloudguard')

MAX_RAW_LOGS = 100 
COOLDOWN_SECONDS = 300  # 5 minutes


def require_api_key(view):
    """Reject ingestion without the shared key, when one is configured."""
    @wraps(view)
    def checked(request, *args, **kwargs):
        expected = settings.INGEST_API_KEY
        if expected and not hmac.compare_digest(request.headers.get('X-API-Key', '').encode(), expected.encode()):
            return JsonResponse({"status": "error", "message": "Missing or wrong API key"}, status=401)
        return view(request, *args, **kwargs)
    return checked

# ─────────────────────────────────────────────────────────────────────────────
# Alert ingestion — called by Lambda / local Jupyter pipeline
# ─────────────────────────────────────────────────────────────────────────────

@csrf_exempt
@require_http_methods(["POST"])
@require_api_key
def receive_alert(request):
    try:
        data = json.loads(request.body)
        
        src_ip = data.get('src_ip', 'Unknown')
        severity = data.get('threat_level', 'NORMAL')
        anomaly_type = data.get('classification', 'Unknown')
        score = float(data.get('anomaly_score', 0.0))

        alert = Alert.objects.create(
            source_ip         = src_ip,
            anomaly_type      = anomaly_type,
            severity          = severity,
            anomaly_score     = score,
            action            = data.get('action', 'MONITOR'),
            reason            = data.get('reason', ''),
            bytes_transferred = int(data.get('bytes_transferred', 0)),
            packets_per_second= float(data.get('packets_per_second', 0.0)),
        )

        # --- EMAIL NOTIFICATION LOGIC ---
        if alert.severity == 'CRITICAL':
            cache_key = f"email_cooldown_{src_ip}"
            
            # If this cache key doesn't exist, the IP is not on cooldown
            if not cache.get(cache_key):
                # Send the email
                send_mail(
                    subject=f"🚨 [CloudGuard] CRITICAL Threat Detected: {src_ip}",
                    message=(
                        f"CloudGuard has intercepted a CRITICAL event.\n\n"
                        f"Source IP: {src_ip}\n"
                        f"Threat Type: {anomaly_type}\n"
                        f"Anomaly Score: {score}\n"
                        f"Action Taken: {alert.action}\n\n"
                        f"Login to the dashboard to view full telemetry."
                    ),
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    recipient_list=[settings.ALERT_EMAIL_TO],
                    fail_silently=True,
                )
                
                # Set the cooldown flag in the cache for 300 seconds
                cache.set(cache_key, True, COOLDOWN_SECONDS)
                logger.info(f"Notification sent for {src_ip}. Cooldown activated.")
            else:
                logger.info(f"CRITICAL alert suppressed for {src_ip} (Cooldown Active).")

        return JsonResponse({"status": "success", "id": alert.id}, status=201) # type: ignore

    except json.JSONDecodeError:
        return JsonResponse({"status": "error", "message": "Invalid JSON"}, status=400)
    except Exception as e:
        logger.error(f"receive_alert error: {e}")
        return JsonResponse({"status": "error", "message": str(e)}, status=400)

# ─────────────────────────────────────────────────────────────────────────────
# Raw log ingestion — VPC flow log lines or any string message
# ─────────────────────────────────────────────────────────────────────────────

@csrf_exempt
@require_http_methods(["POST"])
@require_api_key
def receive_log(request):
    try:
        data = json.loads(request.body)

        RawLog.objects.create(
            log_source    = data.get('source', 'Unknown'),
            event_message = data.get('message', ''),
        )

        # Keep table bounded — delete oldest when over limit
        count = RawLog.objects.count()
        if count > MAX_RAW_LOGS:
            oldest_ids = (
                RawLog.objects.order_by('timestamp')
                .values_list('id', flat=True)[:count - MAX_RAW_LOGS]
            )
            RawLog.objects.filter(id__in=list(oldest_ids)).delete()

        return JsonResponse({"status": "success"}, status=201)

    except json.JSONDecodeError:
        return JsonResponse({"status": "error", "message": "Invalid JSON"}, status=400)
    except Exception as e:
        logger.error(f"receive_log error: {e}")
        return JsonResponse({"status": "error", "message": str(e)}, status=400)

# ─────────────────────────────────────────────────────────────────────────────
# Dashboard page view
# ─────────────────────────────────────────────────────────────────────────────

def dashboard(request):
    return render(request, 'alerts/dashboard.html')

# ─────────────────────────────────────────────────────────────────────────────
# Telemetry API — polled by dashboard JS every 500ms
# ─────────────────────────────────────────────────────────────────────────────

def get_recent_alerts(request):
    """
    Returns the most recent alerts and summary statistics.
    Buffer set to 200 for better persistence on the frontend.
    """
    alerts = Alert.objects.all().order_by('-timestamp')[:200]
    
    alert_data = [
        {
            'id':                 alert.id, # type: ignore
            'timestamp':          alert.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            'source_ip':          alert.source_ip,
            'anomaly_type':       alert.anomaly_type,
            'severity':           alert.severity,
            'anomaly_score':      round(alert.anomaly_score, 4),
            'action':             alert.action,
            'reason':             alert.reason,
            'bytes_transferred':  alert.bytes_transferred,
            'packets_per_second': round(alert.packets_per_second, 2),
        }
        for alert in alerts
    ]

    # Summary stats calculated from the ENTIRE database
    total      = Alert.objects.count()
    critical   = Alert.objects.filter(anomaly_score__gte=0.99).count()
    normal     = Alert.objects.filter(anomaly_score__lt=0.99).count()

    return JsonResponse({
        'alerts': alert_data,
        'stats': {
            'total_alerts':  total,
            'critical_count': critical,
            'normal_count':  normal,
        }
    })