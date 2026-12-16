import json

from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from .models import Alert, RawLog


class IngestionTests(TestCase):
    def setUp(self):
        cache.clear()

    def post(self, name, body):
        return self.client.post(reverse(name), body, content_type="application/json")

    def alert(self, severity="CRITICAL", score=0.997, ip="203.0.113.24"):
        return self.post("receive_alert", json.dumps({
            "src_ip": ip, "classification": "SYN_Flood", "threat_level": severity,
            "anomaly_score": score, "action": "DROP"}))

    def test_alert_is_stored_and_listed(self):
        self.assertEqual(self.alert().status_code, 201)
        data = self.client.get(reverse("get_recent_alerts")).json()
        self.assertEqual(data["stats"], {"total_alerts": 1, "critical_count": 1, "normal_count": 0})
        self.assertEqual(data["alerts"][0]["source_ip"], "203.0.113.24")

    def test_critical_alerts_are_emailed_once_per_source(self):
        self.alert()
        self.alert()
        self.alert(ip="198.51.100.7")
        self.assertEqual(len(mail.outbox), 2)

    def test_lower_severity_sends_no_email(self):
        self.alert(severity="HIGH")
        self.assertEqual(mail.outbox, [])

    @override_settings(INGEST_API_KEY="test-only-key")
    def test_api_key_is_required_when_configured(self):
        self.assertEqual(self.alert().status_code, 401)
        self.assertFalse(Alert.objects.exists())
        response = self.client.post(reverse("receive_alert"), "{}", content_type="application/json",
                                    headers={"X-API-Key": "test-only-key"})
        self.assertEqual(response.status_code, 201)

    def test_invalid_json_is_rejected(self):
        self.assertEqual(self.post("receive_alert", "not json").status_code, 400)
        self.assertFalse(Alert.objects.exists())

    def test_log_table_stays_bounded(self):
        for number in range(105):
            self.post("receive_log", json.dumps({"source": "VPCFlowLog", "message": str(number)}))
        self.assertEqual(RawLog.objects.count(), 100)

    def test_dashboard_renders_and_escapes_network_text(self):
        self.assertContains(self.client.get(reverse("dashboard")), "const esc =")
