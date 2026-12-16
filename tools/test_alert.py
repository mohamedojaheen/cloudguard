import json
import uuid
import requests
import os

HEADERS = {'X-API-Key': os.environ['CLOUDGUARD_API_KEY']} if os.environ.get('CLOUDGUARD_API_KEY') else {}
import time
import random
from datetime import datetime, timezone

DJANGO_ALERT_URL = 'http://127.0.0.1:8000/api/alerts/receive/'
DJANGO_LOG_URL = 'http://127.0.0.1:8000/api/alerts/receive-log/'

def generate_log():
    log_type = random.choice(["CloudTrail", "VPCFlowLog"])
    ip = f"{random.randint(10, 192)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
    
    if log_type == "CloudTrail":
        # Realistic CloudTrail JSON structure
        message = json.dumps({
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser", 
                "principalId": f"AIDA{random.randint(10000000, 99999999)}", 
                "userName": random.choice(["admin", "dev-ops", "system", "audit"])
            },
            "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": random.choice(["ec2.amazonaws.com", "s3.amazonaws.com", "iam.amazonaws.com"]),
            "eventName": random.choice(["DescribeInstances", "PutObject", "AssumeRole", "AuthorizeSecurityGroupIngress"]),
            "sourceIPAddress": ip,
            "userAgent": "aws-cli/2.0.0 Python/3.8.0 Linux/5.4.0"
        })
    else:
        # Realistic VPC Flow Log format: version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
        dst_port = random.choice([80, 443, 22, 53, 3306])
        src_port = random.randint(1024, 65535)
        packets = random.randint(1, 500)
        bytes_transferred = packets * random.randint(40, 1500)
        start_time = int(time.time())
        end_time = start_time + random.randint(10, 60)
        action = random.choice(["ACCEPT", "REJECT"])
        message = f"2 123456789012 eni-0{random.randint(1000000, 9999999)}a {ip} REDACTED {src_port} {dst_port} 6 {packets} {bytes_transferred} {start_time} {end_time} {action} OK"

    payload = {
        "source": log_type,
        "message": message
    }
    
    try:
        requests.post(DJANGO_LOG_URL, headers=HEADERS, json=payload, headers={'Content-Type': 'application/json'})
        print(f"Log sent: {log_type}")
    except Exception as e:
        pass

def generate_alert():
    # Threat type removed; using a generic network anomaly designation
    severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    severity = random.choice(severities)
    
    current_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    account_id = "123456789012"
    source_ip = f"{random.randint(10, 192)}.168.1.{random.randint(1, 255)}"
    
    aws_alert_payload = {
        "SchemaVersion": "2018-10-08",
        "Id": f"arn:aws:securityhub:us-east-1:{account_id}:cloudguard/finding/{str(uuid.uuid4())}",
        "Types": ["Software and Configuration Checks/Anomalous Behavior/NetworkAnomaly"],
        "Severity": {"Label": severity, "Normalized": random.randint(10, 100)},
        "Network": {
            "SourceIpV4": source_ip,
            "DestinationIpV4": "REDACTED",
        },
        "ProductFields": {
            "CloudGuard:BytesTransferred": str(random.randint(5000, 500000)),
            "CloudGuard:PacketsPerSecond": str(random.randint(100, 10000)),
        }
    }

    try:
        requests.post(DJANGO_ALERT_URL, headers=HEADERS, json=aws_alert_payload, headers={'Content-Type': 'application/json'})
        print(f"*** ALERT SENT: Network Anomaly ({severity}) from {source_ip} ***")
    except Exception as e:
        pass

if __name__ == "__main__":
    print("Starting CloudGuard Telemetry Generator...")
    counter = 0
    while True:
        if random.random() > 0.1:
            generate_log()
            
        if counter % random.randint(5, 10) == 0:
            generate_alert()
            
        counter += 1
        time.sleep(random.uniform(0.3, 1.2))