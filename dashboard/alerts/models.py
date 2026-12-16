from django.db import models


class Alert(models.Model):

    SEVERITY_CHOICES = [
        ('NORMAL',   'Normal'),
        ('MEDIUM',   'Medium'),
        ('HIGH',     'High'),
        ('CRITICAL', 'Critical'),
    ]

    ACTION_CHOICES = [
        ('MONITOR', 'Monitor'),
        ('ALERT',   'Alert'),
        ('DROP',    'Drop'),
    ]

    # Core identification
    timestamp     = models.DateTimeField(auto_now_add=True)
    source_ip     = models.CharField(max_length=50, db_index=True)

    # Pipeline output fields — all produced by pipeline.predict()
    anomaly_type  = models.CharField(max_length=100)          # classification: SYN_Flood, Nmap_SYN_Scan, etc.
    severity      = models.CharField(max_length=20, choices=SEVERITY_CHOICES, db_index=True)
    anomaly_score = models.FloatField(default=0.0)            # Engine A raw score
    action        = models.CharField(max_length=20, choices=ACTION_CHOICES, default='MONITOR')
    reason        = models.TextField(default='')              # why the alert fired

    # Flow metrics — from the raw VPC flow record
    bytes_transferred  = models.BigIntegerField(default=0)
    packets_per_second = models.FloatField(default=0.0)

    class Meta:
        ordering = ['-timestamp']
        indexes  = [
            models.Index(fields=['-timestamp']),
            models.Index(fields=['severity', '-timestamp']),
            models.Index(fields=['source_ip', '-timestamp']),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.anomaly_type} from {self.source_ip}"


class RawLog(models.Model):
    timestamp     = models.DateTimeField(auto_now_add=True)
    log_source    = models.CharField(max_length=50)
    event_message = models.TextField()

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.log_source} log @ {self.timestamp}"
