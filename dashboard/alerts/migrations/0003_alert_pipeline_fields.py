from django.db import migrations, models


class Migration(migrations.Migration):
    """
    Adds anomaly_score, action, reason to Alert.
    Widens bytes_transferred to BigIntegerField.
    Widens packets_per_second to FloatField.
    Adds database indexes for dashboard query patterns.
    Depends on 0002_rawlog.
    """

    dependencies = [
        ('alerts', '0002_rawlog'),
    ]

    operations = [

        # New fields required by pipeline.predict() output
        migrations.AddField(
            model_name='alert',
            name='anomaly_score',
            field=models.FloatField(default=0.0),
        ),
        migrations.AddField(
            model_name='alert',
            name='action',
            field=models.CharField(
                max_length=20,
                choices=[('MONITOR', 'Monitor'), ('ALERT', 'Alert'), ('DROP', 'Drop')],
                default='MONITOR',
            ),
        ),
        migrations.AddField(
            model_name='alert',
            name='reason',
            field=models.TextField(default=''),
        ),

        # Widen existing fields to match real VPC flow values
        migrations.AlterField(
            model_name='alert',
            name='bytes_transferred',
            field=models.BigIntegerField(default=0),
        ),
        migrations.AlterField(
            model_name='alert',
            name='packets_per_second',
            field=models.FloatField(default=0.0),
        ),

        # Indexes for dashboard query patterns
        migrations.AddIndex(
            model_name='alert',
            index=models.Index(fields=['-timestamp'], name='alert_ts_idx'),
        ),
        migrations.AddIndex(
            model_name='alert',
            index=models.Index(fields=['severity', '-timestamp'], name='alert_sev_ts_idx'),
        ),
        migrations.AddIndex(
            model_name='alert',
            index=models.Index(fields=['source_ip', '-timestamp'], name='alert_ip_ts_idx'),
        ),
    ]
