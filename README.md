# CloudGuard

**AI-powered anomaly detection for AWS: a dual-engine intrusion detection system on VPC Flow Logs, with a live SOC dashboard and email alerting.**

[![Tests](https://github.com/mohamedojaheen/cloudguard/actions/workflows/ci.yml/badge.svg)](https://github.com/mohamedojaheen/cloudguard/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white) ![PyTorch](https://img.shields.io/badge/PyTorch-autoencoders-EE4C2C?logo=pytorch&logoColor=white) ![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6-F7931E?logo=scikitlearn&logoColor=white) ![XGBoost](https://img.shields.io/badge/XGBoost-ensemble-337AB7) ![Django](https://img.shields.io/badge/Django-dashboard-092E20?logo=django&logoColor=white) ![AWS](https://img.shields.io/badge/AWS-VPC%20Flow%20Logs-FF9900?logo=amazonwebservices&logoColor=white)

![CloudGuard dashboard with sample alerts](docs/dashboard.png)

<sub>The dashboard running locally with made-up sample events.</sub>

---

## Contents

[Why](#why) · [At a glance](#at-a-glance) · [Architecture](#architecture) · [Data](#data) · [Features](#feature-engineering) · [Engine B](#engine-b-known-attack-classifier) · [Engine A](#engine-a-anomaly-detector) · [Decision logic](#hybrid-decision-logic) · [Live testing](#live-attack-testing) · [Design history](#design-history) · [Cost](#running-cost) · [Run it](#run-it) · [Limitations](#limitations) · [Roadmap](#future-work)

## Why

Rule-based tools miss attacks they have no signature for, and commercial SIEMs are expensive and hard to inspect. CloudGuard is a graduation project that asks how far a transparent, self-hosted alternative can get using only the connection metadata AWS already produces. No packet payloads, no agents on the target.

## At a glance

| | |
|---|---|
| **Telemetry** | AWS VPC Flow Logs, 1-minute aggregation, delivered to CloudWatch Logs |
| **Features** | 31 per flow, including per-source behaviour over a sliding window |
| **Engine A** | Fusion of 5 unsupervised detectors trained on normal traffic only |
| **Engine B** | Soft-voting ensemble of XGBoost, Random Forest and SVM |
| **Offline result** | Ensemble 99.99% accuracy, Cohen's κ 0.9915 · Anomaly fusion recall 1.00 at 0.41% false positives |
| **Live result** | 8 of 14 attacks detected, the other 6 explained [below](#live-attack-testing) |
| **Detection latency** | About 75 to 100 seconds from attack to dashboard |
| **Estimated cost** | About $46 a month on AWS |

## Architecture

```mermaid
flowchart TB
    subgraph VPC["AWS VPC"]
        T[Target EC2<br/>e-commerce web app]
    end
    K[Attack host] --> T
    J[JMeter shoppers] --> T
    T -.flow metadata.-> CW[(CloudWatch Logs)]
    CW --> S3[(S3 archive)]
    CW --> P[poller.py<br/>session state + 31 features]
    P --> A[Engine A<br/>anomaly fusion]
    P --> B[Engine B<br/>classifier]
    A --> H{Hybrid decision}
    B --> H
    H --> D[Django dashboard]
    D --> E[Email on CRITICAL]
```

The target web shop ran on a small EC2 instance inside a dedicated CloudGuard VPC, whose interface produced the flow logs. The engine and dashboard ran on a second instance in the account's default VPC, behind Nginx and Gunicorn, kept apart from the monitored network. The engine's IAM role could only **read** one CloudWatch log group.

### Network topology

![AWS network topology](docs/diagrams/network.png)

<sub>Diagrams on this page come from the project report, with identifiers redacted. Where one differs from the committed code, the code is right.</sub>

## Data

All data came from the project's own lab. No public or synthetic corpus was used.

- **Normal traffic:** Apache JMeter simulating shoppers, collected over seven days.
- **Attack traffic:** Kali Linux, on one controlled day, labelled by source and time window.
- **Classes:** `Normal`, `Reconnaissance`, `Nmap_SYN_Scan`, `SYN_Flood`, `Hydra_BruteForce`.
- **Split:** stratified **chronological** 80/20, so the model trains on earlier traffic and is tested on later traffic: 55,117 training and 13,780 test flows.
- **Realistic imbalance:** attacks are about 1% of traffic. The test set holds 13,662 normal and 118 attack flows.

## Feature engineering

A single flow says very little: one SYN packet could be a shopper or the start of a scan. So each flow is described both by itself and by what its source has been doing.

| Group | Features |
|---|---|
| Timing and volume | `duration`, `packet_rate`, `byte_rate`, `bytes_per_packet` |
| Security group verdict | `is_accepted`, `is_rejected` |
| Ports and protocol | `is_privileged_port`, `is_high_port`, `is_tcp`, `is_udp`, `is_icmp` |
| TCP flags | `flag_syn`, `flag_ack`, `flag_rst`, `flag_fin`, `flag_psh`, `flag_urg`, `syn_ack_flow`, `syn_only` |
| Address class | `src_is_private`, `dst_is_private` |
| Behaviour per source | `unique_dst_ports_per_src`, `syn_to_ack_ratio_per_src`, `rejected_ratio_per_src`, `flow_count_per_src_window` |
| Window heuristics | `short_flow_ratio`, `bytes_per_packet_std_dev`, `abnormal_flags_per_window` |
| Fixed placeholders | `flows_per_window`, `unique_ports_window`, `avg_bytes_window` |

Ratios are held at zero until a source has produced five flows, so one early packet cannot swing them.

![Feature distributions, normal against attack](docs/feature-distributions.png)

<details>
<summary>Feature correlation matrix</summary>

![Correlation matrix](docs/feature-correlation.png)

</details>

## Engine B: known-attack classifier

| Model | Configuration | Accuracy | F1 (weighted) | Cohen's κ |
|---|---|---|---|---|
| XGBoost | 200 trees, lr 0.05, depth 7 | 0.9971 | 0.9976 | 0.853 |
| Random Forest | 200 trees, depth 15 | 0.9961 | 0.9967 | 0.812 |
| SVM (RBF) | C = 1.0 | 0.9988 | 0.9984 | 0.926 |
| DNN (128-64-32) | BatchNorm, dropout, early stopping | 0.9996 | 0.9994 | 0.974 |
| **Voting ensemble** | soft vote: XGBoost + RF + SVM | **0.9999** | **0.9999** | **0.992** |

With attacks at 1% of traffic, accuracy alone flatters every model; **κ** is the column to read. The DNN was benchmarked but left out of the ensemble. Five-fold cross-validation varied by ±0.0001.

![Engine B voting ensemble](docs/diagrams/engine-b.png)

## Engine A: anomaly detector

Seven detectors were trained on 20,000 **normal** flows and benchmarked alone. Recall came first, because a missed attack costs more than a false alarm.

| Detector | Recall | Precision | F1 | False positive rate | Used |
|---|---|---|---|---|---|
| Elliptic Envelope | 1.000 | 0.663 | 0.797 | 0.0044 | ✅ |
| Transformer autoencoder | 1.000 | 0.621 | 0.766 | 0.0053 | ✅ |
| One-Class SVM | 1.000 | 0.602 | 0.752 | 0.0057 | ✅ |
| MLP autoencoder | 1.000 | 0.404 | 0.576 | 0.0127 | ✅ |
| PCA reconstruction | 1.000 | 0.115 | 0.206 | 0.0665 | ✅ |
| Isolation Forest | 0.848 | 0.565 | 0.678 | 0.0056 | ❌ missed attacks |
| Local Outlier Factor | 0.000 | 0.000 | 0.000 | 0.0309 | ❌ caught none |

**Fusion.** The detectors score on wildly different scales, so each score is first converted to its percentile against 15,000 held-out normal flows, then averaged with weights proportional to each detector's F1.

**Threshold.** 100 candidates were scored as `recall − 2 × false positive rate`, penalising false alarms double. The result, **0.9945**, gives recall 1.000, precision 0.678, F1 0.808 and a 0.41% false positive rate (174 flagged of 13,780).

![Engine A detector fusion](docs/diagrams/engine-a.png)

## Hybrid decision logic

| Engine A | Engine B | Verdict | Action |
|---|---|---|---|
| anomaly | `Normal` with ≥ 90% confidence | **MEDIUM** | allow, but show it |
| anomaly | anything else | **CRITICAL** | drop |
| quiet | a known attack | **HIGH** | drop |
| quiet | `Normal` | **LOW** | allow |

The first row is the false-positive brake: Engine A is deliberately aggressive, and a very confident classifier downgrades it without hiding the signal. `DROP` is a recommendation; nothing here changes firewall rules.

![Decision cascade](docs/diagrams/decision-logic.png)

**Checked against the committed models** with hand-made flows:

| Traffic | Verdict | Classifier said | Anomaly score |
|---|---|---|---|
| Ordinary web request | LOW | Normal | 0.738 |
| Sweep of 200 ports | CRITICAL | Normal | 0.999 |
| SYN flood | CRITICAL | SYN_Flood | 1.000 |

The second row is why there are two engines: the classifier missed the sweep, and the anomaly engine caught it.

## Live attack testing

Fourteen attacks were run against the lab while normal shopper traffic continued.

**Detected (8):** Nmap SYN scan · Nmap aggressive scan · hping3 SYN flood · Hydra HTTP brute force · Slowloris-style connection holding · HTTP flood · TCP port sweep · TCP RST flood.

Seven were caught by the anomaly engine; the Hydra brute force was caught by the classifier.

**Not detected (6):**

| Attack | Why |
|---|---|
| TCP FIN flood | FIN appears in every normal close; no malicious example to contrast |
| Fragmented handshake | Flow logs merge the connection into one normal-looking record |
| Directory enumeration | Ordinary HTTP requests; no such traffic in training |
| Nmap NULL scan | Dropped by the security group before any flow record exists |
| Nmap XMAS scan | Same |
| Nmap ACK scan | Same |

The first three are training-data gaps. The last three are a limit of flow logs themselves: no flow-log-based system can see traffic that is never logged.

### Where the time goes

![Detection latency breakdown](docs/diagrams/latency.png)

<sub>The pipeline measurement was 60 to 70 seconds; end-to-end timing during attack tests was 75 to 100.</sub>

## Design history

The first working design was serverless: Lambda for features, SageMaker for inference, DynamoDB for state. It was **abandoned** because attack traffic consistently scored *lower* than normal traffic, traced to missing TCP flags on rejected flows and to session features that stateless functions could not compute consistently.

The current design (v3.0) is one long-running poller with in-memory state. It is simpler, behaves like the training pipeline, and removes the Lambda and SageMaker bills.

![Serverless design compared with the local poller](docs/diagrams/serverless-vs-poller.png)

## Running cost

Estimated for Frankfurt at on-demand prices (June 2026):

| Item | Monthly |
|---|---|
| EC2 t3.medium (engine and dashboard) | $35.71 |
| EC2 t3.micro (target) | $8.93 |
| Flow logs, storage, transfer | about $1.30 |
| **Total** | **about $46** (about $550 a year) |

Reserved instances would cut the yearly figure to about $330. For scale, the report estimates entry-level commercial SIEM and NDR options from about $1,800 to well over $24,000 a year.

## The live engine, stage by stage

| Stage | What happens |
|---|---|
| Startup | Load all model files once; no disk reads during inference |
| Poll | Read new CloudWatch events every second, skipping the last 60 seconds so records are complete |
| Parse | Map each space-delimited record to named fields; drop invalid ones |
| Session state | Add the flow to its source's history and expire old entries |
| Features | Build the 31-value vector |
| Scale | Apply the RobustScaler fitted on normal training traffic |
| Engine A | Rank-normalised, weighted anomaly score |
| Engine B | Class and confidence |
| Decide | The four-case table above |
| Dispatch | POST to the dashboard with a 1-second timeout, never blocking the loop |

![Execution flow of poller.py](docs/diagrams/poller.png)

## Dashboard

- Totals for events, critical and normal
- Top source addresses, and average score per address
- Live anomaly score line against the 0.99 display threshold
- Separate feeds for normal and critical activity
- One email per source per 5 minutes on critical alerts
- Raw log storage capped at 100 rows

## Goals against outcomes

| Goal set in the proposal | Outcome |
|---|---|
| Recognise known attack classes | Met on lab data |
| Detect at least 60% of unseen behaviour | 8 of 14 live attacks |
| Alert within 10 seconds | **Not met:** 75 to 100 seconds, set by flow-log delivery |
| Cut detection and response time by 40% | Not measured |
| Three automated response actions | **Not built:** verdicts are recommendations, plus email |
| Run at low cost | About $46 a month estimated |

## Porting to Azure and GCP

A feasibility study found that native flow logs on both clouds omit TCP flags, which nine of the 31 features depend on. The proposal is a host-level **eBPF** agent that captures packet headers, sends them through Pub/Sub or Event Hubs, and rebuilds the same features, so the trained models need no retraining. It has not been implemented.

## Repository layout

```
dashboard/     Django app: ingestion API, live dashboard, email alerts, tests
inference/     poller.py and the trained model files it loads
notebooks/     Data cleaning, features, training, evaluation, export
tools/         Sample event generator for the dashboard
docs/          Figures and screenshot
```

## Run it

### Dashboard

```bash
git clone https://github.com/mohamedojaheen/cloudguard.git
cd cloudguard
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cd dashboard
python manage.py migrate
python manage.py test              # 7 tests
python manage.py runserver
```

Send it an alert, or run `python tools/test_alert.py` for a stream of them:

```bash
curl -X POST http://127.0.0.1:8000/api/alerts/receive/ \
  -H "Content-Type: application/json" \
  -d '{"src_ip":"203.0.113.24","classification":"SYN_Flood","threat_level":"CRITICAL","anomaly_score":0.997,"action":"DROP"}'
```

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Dashboard |
| `/api/alerts/receive/` | POST | Store an alert; email if CRITICAL (5-minute cooldown per source) |
| `/api/alerts/receive-log/` | POST | Store a raw log line (latest 100 kept) |
| `/api/alerts/latest/` | GET | Latest 200 alerts and totals |

### Live detection

```bash
export AWS_REGION=eu-central-1
export DASHBOARD_URL=http://127.0.0.1:8000/api/alerts/receive/
cd inference
python poller.py
```

It reads the `/cloudguard/flowlogs` log group using your AWS role or `aws configure` credentials. Flow logs need the extended format with `tcp-flags`.

### Configuration

| Variable | Purpose |
|---|---|
| `DJANGO_SECRET_KEY`, `DJANGO_DEBUG`, `DJANGO_ALLOWED_HOSTS` | Set all three before deploying |
| `USE_POSTGRES`, `DB_*` | Switch from SQLite to PostgreSQL |
| `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `ALERT_EMAIL_TO` | Email alerts; without a password they print to the console |
| `AWS_REGION`, `DASHBOARD_URL`, `STATE_WINDOW_SEC` | Engine settings (window defaults to 60) |
| `CLOUDGUARD_API_KEY` | If set on both sides, ingestion requires it in an `X-API-Key` header |

## Security notes

- Set `CLOUDGUARD_API_KEY` to protect the ingestion endpoints. Without it they are open, and the dashboard itself has no login, so keep it on a private network.
- Model files are pickles: only load files you trust.
- Alert text is escaped before it reaches the page.
- Never put credentials in code. Use roles and environment variables.

## Limitations

- **Lab data.** One environment and one attack day. These results do not show how the models behave on someone else's traffic.
- **Few attack samples.** 118 in the test set, so small changes move the metrics.
- **Precision of 0.68** for the anomaly engine: about one alert in three from it alone is a false alarm.
- **State in memory.** Restarting the poller empties every source's history.
- **AWS constraints.** One-minute aggregation sets the latency floor, rejected flows carry no TCP flags, and some scans are never logged.
- **Warm-up.** Behavioural features need five flows from a source.

## Future work

- Automated response: block or isolate on a critical verdict.
- Sequence models such as LSTMs for slow, multi-stage attacks.
- A rule layer for known-bad addresses and simple rate limits, closing the FIN-flood gap.
- **Multi-cloud.** A feasibility study for Azure and GCP proposes host-level eBPF capture, rebuilding the same 31 features so the models need no retraining.
