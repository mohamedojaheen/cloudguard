import json

from django.test import TestCase
from django.urls import reverse

from .models import Alert, RawLog


class IngestionTests(TestCase):
    def post(self, name, body):
        return self.client.post(reverse(name), body, content_type="application/json")

    def test_alert_is_stored_and_listed(self):
        body = json.dumps({"src_ip": "203.0.113.24", "classification": "SYN_Flood",
                           "threat_level": "CRITICAL", "anomaly_score": 0.94, "action": "DROP"})
        self.assertEqual(self.post("receive_alert", body).status_code, 201)
        data = self.client.get(reverse("latest_alerts")).json()
        self.assertEqual(data["stats"]["critical_count"], 1)
        self.assertEqual(data["alerts"][0]["source_ip"], "203.0.113.24")

    def test_invalid_json_is_rejected(self):
        self.assertEqual(self.post("receive_alert", "not json").status_code, 400)
        self.assertFalse(Alert.objects.exists())

    def test_log_table_stays_bounded(self):
        for number in range(105):
            self.post("receive_log", json.dumps({"source": "VPCFlowLog", "message": str(number)}))
        self.assertEqual(RawLog.objects.count(), 100)

    def test_dashboard_renders_and_escapes_network_text(self):
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "data.alerts.map(clean)")
