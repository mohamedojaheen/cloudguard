from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
import json
import logging

from .models import Alert, RawLog

logger = logging.getLogger('cloudguard')

MAX_RAW_LOGS = 100  # keep the log table small


# ─────────────────────────────────────────────────────────────────────────────
# Alert ingestion — called by Lambda after pipeline.predict()
# ─────────────────────────────────────────────────────────────────────────────

@csrf_exempt
@require_http_methods(["POST"])
def receive_alert(request):
    """
    Accepts the exact payload produced by pipeline.predict() in the S3 poller
    and Lambda inference function.

    Expected JSON body:
    {
        "src_ip":           "203.0.113.10",
        "threat_level":     "CRITICAL",          # NORMAL / MEDIUM / HIGH / CRITICAL
        "classification":   "SYN_Flood",         # Engine B label
        "anomaly_score":    0.87,                # Engine A score
        "action":           "DROP",              # MONITOR / ALERT / DROP
        "reason":           "Engine A threshold exceeded + Engine B: SYN_Flood",
        "bytes_transferred": 52400,              # from raw VPC flow field
        "packets_per_second": 312.5             # packet_rate from feature engineering
    }
    """
    try:
        data = json.loads(request.body)

        alert = Alert.objects.create(
            source_ip         = data.get('src_ip', 'Unknown'),
            anomaly_type      = data.get('classification', 'Unknown'),
            severity          = data.get('threat_level', 'NORMAL'),
            anomaly_score     = float(data.get('anomaly_score', 0.0)),
            action            = data.get('action', 'MONITOR'),
            reason            = data.get('reason', ''),
            bytes_transferred = int(data.get('bytes_transferred', 0)),
            packets_per_second= float(data.get('packets_per_second', 0.0)),
        )

        logger.info(
            f"Alert saved: [{alert.severity}] {alert.anomaly_type} "
            f"from {alert.source_ip} score={alert.anomaly_score:.3f}"
        )

        return JsonResponse({"status": "success", "id": alert.id}, status=201)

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
def receive_log(request):
    """
    Accepts raw log lines for the terminal widget on the dashboard.

    Expected JSON body:
    {
        "source":  "VPCFlowLog",
        "message": "2 123456789012 eni-... ACCEPT OK"
    }
    """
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
# Dashboard page
# ─────────────────────────────────────────────────────────────────────────────

def dashboard(request):
    return render(request, 'alerts/dashboard.html')


# ─────────────────────────────────────────────────────────────────────────────
# Telemetry API — polled by dashboard JS every 1500ms
# ─────────────────────────────────────────────────────────────────────────────

def get_recent_alerts(request):
    """
    Returns the 50 most recent alerts and 20 most recent raw logs.
    Supports optional severity filter: /api/alerts/latest/?severity=CRITICAL
    """
    severity_filter = request.GET.get('severity', None)

    qs = Alert.objects.all()
    if severity_filter:
        qs = qs.filter(severity=severity_filter.upper())

    alerts = qs.order_by('-timestamp')[:50]
    logs   = RawLog.objects.order_by('-timestamp')[:20]

    alert_data = [
        {
            'id':                 alert.id,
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

    log_data = [
        {
            'timestamp': log.timestamp.strftime("%H:%M:%S"),
            'source':    log.log_source,
            'message':   log.event_message,
        }
        for log in logs
    ]

    # Summary stats for the metric pills
    total      = Alert.objects.count()
    critical   = Alert.objects.filter(severity='CRITICAL').count()
    high       = Alert.objects.filter(severity='HIGH').count()
    total_logs = RawLog.objects.count()

    return JsonResponse({
        'alerts':      alert_data,
        'logs':        log_data,
        'stats': {
            'total_alerts':  total,
            'critical_count': critical,
            'high_count':    high,
            'total_logs':    total_logs,
        }
    })
