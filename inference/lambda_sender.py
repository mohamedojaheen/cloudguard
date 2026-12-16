"""
lambda_sender.py

Drop this function into your Lambda inference handler.
Call send_alert_to_django(result, raw_row) immediately after
pipeline.predict() returns a HIGH or CRITICAL result.

Environment variables required on the Lambda function:
    DJANGO_ALERT_URL  = http://<your-ec2-ip>/api/alerts/receive/
    DJANGO_LOG_URL    = http://<your-ec2-ip>/api/alerts/receive-log/
"""

import os
import json
import logging
import urllib.request
import urllib.error

logger = logging.getLogger('cloudguard')

DJANGO_ALERT_URL = os.environ.get('DJANGO_ALERT_URL', '')
DJANGO_LOG_URL   = os.environ.get('DJANGO_LOG_URL', '')


def send_alert_to_django(result: dict, raw_row: dict) -> bool:
    """
    Sends a pipeline.predict() result to the Django SIEM dashboard.

    Args:
        result:  dict returned by pipeline.predict() — must contain
                 threat_level, classification, anomaly_score, action, reason
        raw_row: the original parsed VPC flow dict — used to extract
                 bytes_transferred and packets_per_second

    Returns:
        True if Django accepted the alert, False otherwise.
    """
    if not DJANGO_ALERT_URL:
        logger.warning("DJANGO_ALERT_URL not set — alert not forwarded")
        return False

    # Build payload matching receive_alert() in views.py
    payload = {
        'src_ip':            raw_row.get('srcaddr', 'Unknown'),
        'threat_level':      result.get('threat_level', 'NORMAL'),
        'classification':    result.get('classification', 'Unknown'),
        'anomaly_score':     float(result.get('anomaly_score', 0.0)),
        'action':            result.get('action', 'MONITOR'),
        'reason':            result.get('reason', ''),
        'bytes_transferred': int(float(raw_row.get('bytes', 0) or 0)),
        'packets_per_second': float(result.get('confidence', 0.0)),
    }

    return _post_json(DJANGO_ALERT_URL, payload, label='alert')


def send_log_to_django(raw_line: str, source: str = 'VPCFlowLog') -> bool:
    """
    Sends a raw VPC flow log line to the Django log terminal widget.

    Args:
        raw_line: the raw whitespace-separated VPC flow log string
        source:   log source label shown in the terminal (default: VPCFlowLog)

    Returns:
        True if accepted, False otherwise.
    """
    if not DJANGO_LOG_URL:
        return False

    payload = {
        'source':  source,
        'message': raw_line[:500],  # cap length for terminal display
    }

    return _post_json(DJANGO_LOG_URL, payload, label='log')


def _post_json(url: str, payload: dict, label: str = '') -> bool:
    """Low-level JSON POST using stdlib only — no requests dependency needed in Lambda."""
    try:
        body = json.dumps(payload).encode('utf-8')
        req  = urllib.request.Request(
            url,
            data=body,
            headers={'Content-Type': 'application/json'},
            method='POST',
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status in (200, 201):
                return True
            logger.warning(f"Django {label} POST returned {resp.status}")
            return False
    except urllib.error.URLError as e:
        logger.error(f"Django {label} POST failed: {e.reason}")
        return False
    except Exception as e:
        logger.error(f"Django {label} POST unexpected error: {e}")
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Integration example — paste this into your Lambda handler
# ─────────────────────────────────────────────────────────────────────────────

EXAMPLE = """
# Inside process_file() or your Kinesis Lambda handler:

result = pipeline.predict(X_raw, FINAL_FEATURES)
threat = result['threat_level']

# Always send raw log line to Django terminal
send_log_to_django(raw_flow_line, source='VPCFlowLog')

# Only send alert to Django for HIGH or CRITICAL
if threat in ('HIGH', 'CRITICAL'):
    send_alert_to_django(result, raw_row)
"""
